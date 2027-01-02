package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/internal/config"
)

// lastUsedBump throttles the per-token last_used_at UPDATE (id -> last write time.Time).
var lastUsedBump sync.Map

// ── Introspection cache ──────────────────────────────────────────────────────
// Validate a token once per short TTL instead of re-running argon2id + the token/
// user SELECTs on EVERY /oauth/introspect. This is the fix for BOTH failure modes
// seen in prod: (1) the OOM-under-load (lumid-data-service floods introspect; each
// call held ~s of slow serial DB + a goroutine, piling up until the pod OOMed) and
// (2) the ~sub-second per-call latency every authed lum.id/llm request pays. Keyed
// by sha256(token). TTL is short (default 45s) so a revoked/expired token stops
// validating within the window — set INTROSPECT_CACHE_TTL_SEC=0 to disable.
type introCacheEntry struct {
	resp IntrospectResponse
	exp  time.Time
}

var (
	introCache     sync.Map // sha256hex(token) -> introCacheEntry
	introSweepOnce sync.Once
)

func introspectTTL() time.Duration {
	if s := os.Getenv("INTROSPECT_CACHE_TTL_SEC"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 45 * time.Second
}

func introCacheKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// introCacheSweep starts one background goroutine that evicts expired entries so
// the map can't grow unbounded across the token population over time.
func introCacheSweep() {
	introSweepOnce.Do(func() {
		go func() {
			t := time.NewTicker(2 * time.Minute)
			for range t.C {
				now := time.Now()
				introCache.Range(func(k, v any) bool {
					if e, ok := v.(introCacheEntry); ok && now.After(e.exp) {
						introCache.Delete(k)
					}
					return true
				})
			}
		}()
	})
}

// IntrospectResponse follows RFC 7662 with lum.id-specific extras.
// Anyone calling introspect gets the same shape regardless of which
// token prefix went in — this is the whole point of consolidating
// auth on lum.id.
type IntrospectResponse struct {
	Active   bool   `json:"active"`
	Sub      string `json:"sub,omitempty"`      // canonical user id
	Username string `json:"username,omitempty"` // DISPLAY name (historic key) — never a login name
	// PosixUsername is the unified login name chosen on the Sandboxes page (nil until chosen). Consumers that need
	// a login (sandbox-control, host agents) read THIS, never `username`.
	PosixUsername *string `json:"posix_username,omitempty"`
	Email         string  `json:"email,omitempty"`
	// Role from the user record — "user" or "admin". Downstream
	// services (Runmesh admin UI via lum.id, etc.) read this to
	// decide whether a lum.id-issued token is allowed to hit admin
	// endpoints without an extra permission map of their own.
	Role      string   `json:"role,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	Scope     string   `json:"scope,omitempty"` // space-separated, RFC 7662 shape
	ClientID  string   `json:"client_id,omitempty"`
	TokenType string   `json:"token_type,omitempty"` // pat | jwt
	Exp       int64    `json:"exp,omitempty"`
	Iat       int64    `json:"iat,omitempty"`
	Source    string   `json:"source,omitempty"` // native | legacy-lqa | legacy-runmesh
	Reason    string   `json:"reason,omitempty"` // why active=false
	// EmailVerified is a pointer so "identity did not say" (nil, omitted) stays distinct from
	// "identity says no". The claude-proxy MCP bridge forwards it to the runmesh broker, which
	// overwrites accounts.email_verified with it on every call; before this field existed the
	// bridge always sent false. Set for native PATs and JWTs; the legacy-LQA path leaves it unset.
	EmailVerified *bool `json:"email_verified,omitempty"`
	// Aud — the JWT's audiences (RFC 7662 `aud`). Empty for PATs. Consumers
	// that verify locally can check it; consumers that introspect should
	// instead send `audience=<their service>` and let identity refuse.
	Aud []string `json:"aud,omitempty"`
	// What the bearer was minted for (common.RunClaims), JWTs only: a tenant
	// run's app / loop / run id, or a central measurement's one pooled model.
	// claude-proxy forwards App/RunID on its usage charge, and serves
	// MeasureModel genuinely for that model alone.
	App          string `json:"app,omitempty"`
	Loop         string `json:"loop,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	MeasureModel string `json:"measure_model,omitempty"`
	// unboundAud is set when a service-specific JWT was accepted only through
	// the migration allowance (caller sent no `audience`). Never serialised.
	unboundAud string
	// AllowOnprem — may this identity reach the SELF-HOSTED models (the GB10
	// fleet behind lumid-llm)? Resolved from the caller's effective Claude
	// pool; see ClaudeOnpremAllowedFor.
	//
	// Rides on introspection rather than on the lease because claude-proxy
	// gates the model BEFORE it leases an account, and for a self-hosted model
	// it never leases one at all.
	//
	// DELIBERATELY NOT omitempty. `false` is the restrictive verdict, and
	// omitempty would drop it from the wire — leaving the consumer unable to
	// tell "denied" from "this identity server is too old to have an opinion".
	// The consumer decodes it as a *bool and treats absent as allowed, so the
	// pair only fails open when identity genuinely predates the field.
	AllowOnprem bool `json:"allow_onprem"`
	// AllowOpenrouter — may this identity reach EXTERNALLY BILLED models?
	// Same non-omitempty reasoning as AllowOnprem, opposite default: the
	// consumer treats an absent value as DENIED, because an old identity
	// server must not be able to open a spend path.
	AllowOpenrouter bool `json:"allow_openrouter"`
	// AllowFable — may this identity use the Fable tier? Same non-omitempty
	// and fail-closed reasoning as AllowOpenrouter.
	AllowFable bool `json:"allow_fable"`
	// ClaudePoolID — the Claude account pool this identity actually draws
	// from (hint > primary > default), resolved alongside the three verdicts
	// above at no extra query cost.
	//
	// claude-proxy caches a leased pooled credential per session for up to 30
	// minutes. That lease was pool-scoped WHEN ISSUED; nothing re-scopes it
	// afterwards, so a user moved between pools would keep serving from their
	// old pool's subscription for the rest of the lease. The proxy compares
	// this against the pool stamped on the lease and re-leases on a mismatch.
	//
	// omitempty is FINE here, unlike the three flags above: the consumer's
	// check is a comparison, not a verdict, and it skips the comparison when
	// either side is empty. An identity too old to send this therefore
	// degrades to today's behaviour rather than to a wrong answer.
	ClaudePoolID string `json:"claude_pool_id,omitempty"`
}

// Introspect — POST /oauth/introspect (form or JSON body).
//
// During shadow phase (config.Legacy.Enabled=true) we read LQA's
// tbl_rm_personal_access_token directly so the response is
// byte-for-byte a mirror of LQA's /api/v1/identity/introspect —
// that's the acceptance gate for Phase 1.
//
// Response envelope: when the route is the legacy LQA-compatible
// alias `/api/v1/identity/introspect`, we wrap in LQA's
// `{ret_code,message,data}` so Runmesh's existing mapLqaResponse
// stays happy. The OIDC-standard `/oauth/introspect` stays flat
// per RFC 7662.
func Introspect(c *gin.Context) {
	token, audience, use := extractIntrospectRequest(c)
	forModel := use == "model" && fleetHubCaller(c)

	if token == "" {
		writeIntrospect(c, IntrospectResponse{Active: false, Reason: "no token"})
		return
	}

	// Phase 8 metric: record which prefixes are still seen in the
	// wild so we can time the sunset of legacy rm_pat_*/rmk_*/flm-*.
	// Written async — introspect is on the hot path for every
	// downstream service + must not block on a DB insert.
	go recordIntrospectAudit(c.ClientIP(), c.GetHeader("User-Agent"), token)

	// Cache lookup: a hit skips argon2id + the token/user SELECTs entirely.
	ttl := introspectTTL()
	var key string
	if ttl > 0 {
		introCacheSweep()
		// The verdict depends on the caller's audience, so it is part of the
		// key: a JWT cached as active for its own service must not be served
		// from cache to a different one.
		key = introCacheKey(token + "\x00" + audience)
		if v, ok := introCache.Load(key); ok {
			if e, ok := v.(introCacheEntry); ok && time.Now().Before(e.exp) {
				writeIntrospect(c, modelOnlyVerdict(e.resp, forModel))
				return
			}
		}
	}

	resp := enrichClaudePolicy(resolveIntrospect(token, audience))
	if resp.unboundAud != "" {
		logUnboundAudience(resp.unboundAud, c.GetHeader("User-Agent"), c.ClientIP())
	}

	// Cache determinate verdicts (active, or a real inactive reason like
	// revoked/expired). Skip "unknown token" so a not-yet-provisioned token
	// isn't pinned negative. Revocation/expiry takes effect within the TTL.
	if ttl > 0 && resp.Reason != "unknown token" {
		introCache.Store(key, introCacheEntry{resp: resp, exp: time.Now().Add(ttl)})
	}
	writeIntrospect(c, modelOnlyVerdict(resp, forModel))
}

// modelOnlyVerdict calls a claude:model token inactive for everybody but
// claude-proxy, because many services take any active token without reading its
// scopes. The proxy says `"use": "model"` and proves itself with the bridge
// secret; others hold that secret too, so it alone is not enough. Applied after
// the cache, so the cached answer never depends on who asked.
func modelOnlyVerdict(resp IntrospectResponse, forModel bool) IntrospectResponse {
	if resp.Active && !forModel && isModelOnly(resp.Scope) {
		return IntrospectResponse{Active: false, Reason: "model only"}
	}
	return resp
}

// resolveIntrospect runs the actual (expensive) validation: prefix-routed to the
// legacy/native/JWT paths. Split out of Introspect so the cache wraps it.
func resolveIntrospect(token, audience string) IntrospectResponse {
	// Fast path for legacy prefixes during shadow.
	if config.G.Legacy.Enabled && strings.HasPrefix(token, "rm_pat_") {
		if resp := introspectLegacyLQA(token); resp != nil {
			return *resp
		}
	}
	// Native lm_* tokens (Phase 3 onward)
	if strings.HasPrefix(token, "lm_") {
		if resp := introspectNative(token); resp != nil {
			return *resp
		}
	}
	// JWT (lm_session cookies, Bearer Authorization headers)
	if strings.Count(token, ".") == 2 {
		if resp := introspectJWT(token, audience); resp != nil {
			return *resp
		}
	}
	return IntrospectResponse{Active: false, Reason: "unknown token"}
}

// enrichClaudePolicy fills the per-identity model-access verdicts.
//
// Applied once here rather than in introspectLegacyLQA/Native/JWT because all
// three build the same struct and the policy is derived purely from (sub,
// scopes) — three copies would be three places to forget. Only for active
// tokens: an inactive verdict carries no identity to resolve a pool for.
func enrichClaudePolicy(resp IntrospectResponse) IntrospectResponse {
	if !resp.Active {
		return resp
	}
	// ONE resolution for all three verdicts. Calling the single-verdict
	// helpers here cost up to nine queries per introspection, all re-reading
	// the same pool row, on the auth path for the whole platform.
	pol := claudePolicyFor(resp.Sub, resp.Scopes)
	resp.AllowOnprem = pol.Onprem
	resp.AllowOpenrouter = pol.Openrouter
	resp.AllowFable = pol.Fable
	resp.ClaudePoolID = pol.PoolID
	return resp
}

// extractIntrospectRequest pulls the token, and the caller's optional
// `audience`, out of form body, JSON body, or Authorization header — whichever
// the caller used. Runmesh sends JSON `{"token": "..."}` via WebClient; curl
// tends to use form; OAuth2 clients may use either per the RFC 7662 spec.
//
// `audience` (form field, JSON field, `?audience=` or X-Introspect-Audience)
// is the name of the service doing the introspection. When present, a JWT is
// active only if it was minted for that service or for the general
// `lumid-ecosystem` audience. See common.IntrospectAudienceVerdict.
//
// `use` is read from a JSON body only; see modelOnlyVerdict.
func extractIntrospectRequest(c *gin.Context) (token, audience, use string) {
	audience = strings.TrimSpace(c.GetHeader("X-Introspect-Audience"))
	if a := strings.TrimSpace(c.Query("audience")); a != "" {
		audience = a
	}
	if t := strings.TrimSpace(c.PostForm("token")); t != "" {
		if a := strings.TrimSpace(c.PostForm("audience")); a != "" {
			audience = a
		}
		return t, audience, ""
	}
	// Try JSON body.
	ct := c.ContentType()
	if strings.Contains(ct, "application/json") {
		var body struct {
			Token    string `json:"token"`
			Audience string `json:"audience"`
			Use      string `json:"use"`
		}
		if err := c.ShouldBindJSON(&body); err == nil {
			if a := strings.TrimSpace(body.Audience); a != "" {
				audience = a
			}
			if t := strings.TrimSpace(body.Token); t != "" {
				return t, audience, body.Use
			}
		}
	}
	// Final fallback: raw body (handles `token=xxx` without proper
	// Content-Type header, which some hand-rolled curl scripts send).
	if c.Request.ContentLength > 0 {
		b, _ := c.GetRawData()
		raw := strings.TrimSpace(string(b))
		if strings.HasPrefix(raw, "token=") {
			v := strings.TrimPrefix(raw, "token=")
			if i := strings.Index(v, "&audience="); i >= 0 {
				if a := strings.TrimSpace(v[i+len("&audience="):]); a != "" {
					audience = a
				}
				v = v[:i]
			}
			return v, audience, ""
		}
		// Accept a bare JWT in the body too.
		return raw, audience, ""
	}
	// Authorization header: Bearer <token>.
	if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")), audience, ""
	}
	return "", audience, ""
}

// logUnboundAudience names, at most once per 10 minutes per (aud, UA), a
// consumer that still relies on the unbound-audience allowance — the list of
// consumers to migrate before INTROSPECT_UNBOUND_AUDIENCES is emptied.
func logUnboundAudience(aud, ua, ip string) {
	k := aud + "|" + ua
	now := time.Now()
	if v, ok := unboundLogged.Load(k); ok && now.Sub(v.(time.Time)) < 10*time.Minute {
		return
	}
	unboundLogged.Store(k, now)
	log.Printf("[introspect] UNBOUND aud=%s accepted for a caller that sent no audience (ua=%q ip=%s) — have it send audience=%s", aud, ua, ip, aud)
}

var unboundLogged sync.Map

// writeIntrospect picks the envelope shape per route. /oauth/introspect
// stays flat (RFC 7662 + OIDC-compatible); the LQA-compatible alias
// at /api/v1/identity/introspect wraps in `{ret_code,message,data}`
// because downstream Runmesh code reads `envelope.data`.
func writeIntrospect(c *gin.Context, resp IntrospectResponse) {
	if strings.HasPrefix(c.FullPath(), "/api/v1/identity/") {
		ok(c, "operation.success", resp)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// introspectLegacyLQA mirrors the shape of LQA's IdentityLogic.Introspect.
// We read the same tbl_rm_personal_access_token rows, so if the row
// exists, is not revoked, and is not expired, active=true. Scopes are
// stored space-separated in LQA too — just pass them through unchanged
// so downstream consumers don't have to learn a new vocabulary until
// Phase 8.
func introspectLegacyLQA(token string) *IntrospectResponse {
	if common.LegacyDB == nil {
		return nil
	}
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])

	// LQA schema: tbl_rm_personal_access_token has columns
	// user_id, token_hash, scopes, expires_at, revoked_at, name.
	// We query by raw SQL to avoid importing LQA's GORM models.
	var row struct {
		UserID    int64  `gorm:"column:user_id"`
		Scopes    string `gorm:"column:scopes"`
		ExpiresAt *int64 `gorm:"column:expires_at"`
		RevokedAt *int64 `gorm:"column:revoked_at"`
		Name      string `gorm:"column:name"`
	}
	err := common.LegacyDB.Raw(`
		SELECT user_id, scopes, expires_at, revoked_at, name
		FROM tbl_rm_personal_access_token
		WHERE token_hash = ?
		LIMIT 1`, hash).Scan(&row).Error
	if err != nil || row.UserID == 0 {
		return &IntrospectResponse{Active: false, Reason: "no such token"}
	}
	now := time.Now().Unix()
	if row.RevokedAt != nil && *row.RevokedAt > 0 {
		return &IntrospectResponse{Active: false, Reason: "revoked"}
	}
	if row.ExpiresAt != nil && *row.ExpiresAt > 0 && *row.ExpiresAt < now {
		return &IntrospectResponse{Active: false, Reason: "expired"}
	}

	// Pull the LQA user. This is an AUTHORIZATION step, not just enrichment:
	// the query keys on token_hash alone, so without it a legacy PAT stays
	// Active after its owner is deleted -- a live credential with an empty
	// role. Measured 2026-09-14; see admin_users.go deleteLegacyUser, which
	// closes the delete path while this closes every other orphaning route.
	var u struct {
		ID       int64  `gorm:"column:id"`
		Email    string `gorm:"column:email"`
		Username string `gorm:"column:username"`
		Role     string `gorm:"column:role"`
		Status   string `gorm:"column:status"`
	}
	common.LegacyDB.Raw(`SELECT id, email, username, role, status FROM tbl_user WHERE id = ? LIMIT 1`,
		row.UserID).Scan(&u)
	if reason, ok := ownerRejection(u.ID == 0, u.Status); ok {
		if u.ID == 0 {
			log.Printf("[introspect] legacy PAT %q rejected: owner user_id=%d no longer exists",
				row.Name, row.UserID)
		}
		return &IntrospectResponse{Active: false, Reason: reason}
	}

	// LQA stores scopes comma-separated; Runmesh stores space-separated.
	// Accept either and normalize so downstream consumers see a clean array.
	raw := strings.ReplaceAll(row.Scopes, ",", " ")
	scopeList := common.ExpandFlowmeshScopes(strings.Fields(raw))
	if u.Role == "admin" || u.Role == "super_admin" {
		scopeList = ensureAdminFlowmeshScopes(scopeList)
	}
	var exp int64
	if row.ExpiresAt != nil {
		exp = *row.ExpiresAt
	}
	return &IntrospectResponse{
		Active:    true,
		Sub:       itoa(row.UserID),
		Email:     u.Email,
		Username:  u.Username,
		Role:      u.Role,
		Scopes:    scopeList,
		Scope:     strings.Join(scopeList, " "),
		TokenType: "pat",
		Aud:       patIntrospectAud(),
		Exp:       exp,
		Source:    "legacy-lqa",
	}
}

// introspectNative — native lm_* token lookup against lumid_identity.tokens.
// Uses the dual-path lookup (argon2id for new tokens, SHA-256 for legacy).
// Bumps last_used_at on hit so the dashboard can show stale tokens.
func introspectNative(token string) *IntrospectResponse {
	row, ok := findPATRow(token)
	if !ok {
		return &IntrospectResponse{Active: false, Reason: "no such token"}
	}
	now := time.Now()
	if row.RevokedAt != nil {
		return &IntrospectResponse{Active: false, Reason: "revoked"}
	}
	if row.ExpiresAt != nil && row.ExpiresAt.Before(now) {
		return &IntrospectResponse{Active: false, Reason: "expired"}
	}
	// async last_used_at bump; don't block the reply. THROTTLED per-token (>=60s) so a
	// high-frequency service token (e.g. lumid-data-service hammering introspect) doesn't
	// flood the DB with UPDATEs — that write storm contends the synchronous token/user
	// SELECTs (~2s each observed) and piles up goroutines/connections until OOM. The
	// dashboard only needs minute-granular "last used", so a 60s cooldown is lossless there.
	if last, ok := lastUsedBump.Load(row.ID); !ok || now.Sub(last.(time.Time)) >= time.Minute {
		lastUsedBump.Store(row.ID, now)
		go common.DB.Exec(`UPDATE tokens SET last_used_at = ? WHERE id = ?`, now, row.ID)
	}

	// Look up the OWNER -- not just for enrichment. A token is a claim about
	// a principal, so a token whose principal is gone or suspended must not
	// authenticate. This lookup already happened for email/name; it now also
	// decides.
	var u struct {
		ID       string
		Email    string
		Name     string
		Role     string
		Status   string
		Username *string
		// EmailVerified is read here, once, with the rest of the owner row.
		EmailVerified bool
	}
	common.DB.Raw(`SELECT id, email, name, role, status, username, email_verified FROM users WHERE id = ? LIMIT 1`,
		row.UserID).Scan(&u)
	if reason, ok := ownerRejection(u.ID == "", u.Status); ok {
		// Orphans should be rare -- AdminUsersDelete removes a user's tokens in
		// the same transaction -- so log it: a steady trickle here means some
		// other path is deleting users without their tokens.
		if u.ID == "" {
			log.Printf("[introspect] native token %s rejected: owner %s no longer exists",
				row.ID, row.UserID)
		}
		return &IntrospectResponse{Active: false, Reason: reason}
	}

	// Expand flowmesh:read/write shortcuts to the fine-grained vocab
	// FlowMesh's plugin v0.2.0+ requires. See common/scopes.go.
	scopes := common.ExpandFlowmeshScopes(strings.Fields(row.Scopes))
	if (u.Role == "admin" || u.Role == "super_admin") && !isModelOnly(row.Scopes) {
		scopes = ensureAdminFlowmeshScopes(scopes)
	}
	var exp int64
	if row.ExpiresAt != nil {
		exp = row.ExpiresAt.Unix()
	}
	return &IntrospectResponse{
		Active:        true,
		Sub:           row.UserID,
		Email:         u.Email,
		Username:      u.Name,
		PosixUsername: u.Username,
		Role:          u.Role,
		Scopes:        scopes,
		Scope:         strings.Join(scopes, " "),
		TokenType:     "pat",
		Aud:           patIntrospectAud(),
		Exp:           exp,
		Source:        "native",
		EmailVerified: &u.EmailVerified,
	}
}

// introspectJWT — verify the signature against our JWKS + check
// the session isn't revoked. Used when downstream services bounce
// the bearer cookie through introspect instead of verifying locally.
func introspectJWT(token, audience string) *IntrospectResponse {
	claims, err := common.VerifyJWT(token)
	if err != nil {
		return &IntrospectResponse{Active: false, Reason: "jwt verify: " + err.Error()}
	}
	// Audience: a JWT minted for one service (a bridge token, an OIDC
	// id_token for a client) is not a credential for another. Until
	// 2026-11-25 this path checked only the signature, so e.g. a 10-minute
	// FlowMesh session-bearer authenticated at lum.id/data with the user's
	// full role.
	okAud, unbound := common.IntrospectAudienceVerdict(claims, audience)
	if !okAud {
		if audience != "" {
			return &IntrospectResponse{Active: false, Reason: "audience mismatch: token not minted for " + audience}
		}
		return &IntrospectResponse{Active: false, Reason: "audience not accepted: send audience=<your service>"}
	}
	// Session revocation: one row per jti. Logout flips revoked_at.
	// We treat "no such session" as expired (the JWT verified fine
	// but the server has no record — could be post-restart before the
	// session table was migrated; let it through to avoid lockout).
	var sess struct {
		ID        string     `gorm:"column:id"`
		RevokedAt *time.Time `gorm:"column:revoked_at"`
	}
	common.DB.Raw(`SELECT id, revoked_at FROM sessions WHERE jti = ? LIMIT 1`, claims.ID).Scan(&sess)
	if sess.ID != "" && sess.RevokedAt != nil {
		return &IntrospectResponse{Active: false, Reason: "session revoked"}
	}
	scopes := common.ExpandFlowmeshScopes(strings.Fields(claims.Scopes))
	var posix struct {
		Username      *string
		EmailVerified bool
	}
	common.DB.Raw(`SELECT username, email_verified FROM users WHERE id = ? LIMIT 1`, claims.Subject).Scan(&posix)
	return &IntrospectResponse{
		EmailVerified: &posix.EmailVerified,
		Active:        true,
		PosixUsername: posix.Username,
		Sub:           claims.Subject,
		Email:         claims.Email,
		Role:          claims.Role,
		Scopes:        scopes,
		Scope:         strings.Join(scopes, " "),
		TokenType:     "jwt",
		Exp:           claims.ExpiresAt.Unix(),
		Iat:           claims.IssuedAt.Unix(),
		Source:        "native",
		Aud:           []string(claims.Audience),
		App:           claims.App,
		Loop:          claims.Loop,
		RunID:         claims.RunID,
		MeasureModel:  claims.MeasureModel,
		unboundAud: func() string {
			if unbound && len(claims.Audience) > 0 {
				return claims.Audience[0]
			}
			return ""
		}(),
	}
}

// recordIntrospectAudit writes one row per /oauth/introspect hit so
// the deprecation dashboard can see which legacy prefixes are still
// in play. Token body is never logged — only its prefix.
func recordIntrospectAudit(ip, ua, token string) {
	prefix := "unknown"
	switch {
	case strings.HasPrefix(token, "lm_pat_"):
		prefix = "lm_pat"
	case strings.HasPrefix(token, "rm_pat_"):
		prefix = "rm_pat-legacy"
	case strings.HasPrefix(token, "rmk_"):
		prefix = "rmk-legacy"
	case strings.HasPrefix(token, "flm-"):
		prefix = "flm-legacy"
	case strings.Count(token, ".") == 2:
		prefix = "jwt"
	}
	// Only LEGACY prefixes matter for the deprecation-sunset dashboard. The current
	// lm_pat/jwt paths are the high-volume hot path (lumid-data-service et al.) — auditing
	// every hit was a pure write-flood that contended the synchronous token/user SELECTs
	// and drove the introspect OOM. Skip them; keep recording the legacy prefixes we're
	// actually trying to retire.
	switch prefix {
	case "rm_pat-legacy", "rmk-legacy", "flm-legacy":
		common.DB.Exec(
			// created_at is set explicitly: raw SQL bypasses GORM's autoCreateTime,
			// and the column has no DB default. Every row this statement wrote
			// before 2026-09-19 has created_at NULL (755k of them), which made
			// them invisible to every time-windowed reader AND to the retention
			// sweep's age predicate.
			`INSERT INTO audit_log (event, source, path, detail, ip, user_agent, created_at)
			 VALUES ('introspect', ?, '/oauth/introspect', ?, ?, ?, ?)`,
			prefix, `{"prefix":"`+prefix+`"}`, ip, ua, time.Now().UTC(),
		)
	}
}

// ensureAdminFlowmeshScopes appends flowmesh:workflows:write for admin/super_admin
// users unless an alias already grants it ("*", "flowmesh:*", "flowmesh:admin").
// JWT tokens already carry "*" so this only fires for PATs with narrower scopes.
func ensureAdminFlowmeshScopes(scopes []string) []string {
	const target = "flowmesh:workflows:write"
	for _, s := range scopes {
		switch s {
		case "*", "flowmesh:*", "flowmesh:admin", target:
			return scopes
		}
	}
	return append(scopes, target)
}

func itoa(i int64) string {
	// small helper, avoids importing strconv for a single call site
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [20]byte
	n := len(buf)
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		buf[n] = '-'
	}
	return string(buf[n:])
}

// ownerRejection decides whether a token must be refused because of the state
// of the principal behind it, and returns the introspection `reason`.
//
// Deliberately mirrors the LOGIN gate (auth.go: `if u.Status == "suspended"`)
// rather than demanding status == "active". `status` is active | suspended |
// pending, and a pending user can log in -- so rejecting everything non-active
// here would cut off API access that the interactive path still allows, which
// is a behaviour change nobody asked for. Empty status is treated as active,
// matching findUserOrMirror's firstNonEmpty(legacy.Status, "active").
//
// Missing owner is unconditional: a token is a claim about a principal, and
// there is no principal.
func ownerRejection(missing bool, status string) (string, bool) {
	if missing {
		return "user not found", true
	}
	if status == "suspended" {
		return "user suspended", true
	}
	return "", false
}

// patIntrospectAud: a PAT is platform-general, so its introspection reports the
// general audience (what every session JWT carries). Informational: PAT
// acceptance is unchanged, but a consumer that allowlists `aud` now sees one.
func patIntrospectAud() []string { return []string{common.AudienceEcosystem} }
