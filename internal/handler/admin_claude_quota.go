package handler

// Claude Code quota status — super_admin view across all org accounts.
//
// GET /api/v1/admin/claude-quota  (RequireSuperAdmin)
//
// Reads every row in claude_quota_tokens (admin-managed, email-keyed),
// decrypts each token, and calls api.anthropic.com/v1/messages with a
// 1-token probe to read the unified rate-limit headers:
//   anthropic-ratelimit-unified-5h-utilization  (0-1 float)
//   anthropic-ratelimit-unified-7d-utilization
//   anthropic-ratelimit-unified-5h-reset         (Unix seconds)
//   anthropic-ratelimit-unified-7d-reset
//   anthropic-ratelimit-unified-5h-status        (allowed | throttled | exceeded)
//   anthropic-ratelimit-unified-7d-status
//
// Results are cached in claude_quota_snapshots; stale (>5 min) snapshots
// trigger a fresh probe. api.anthropic.com is not Cloudflare-gated, so this
// works from K8s pods.
//
// DELETE /api/v1/admin/claude-token/:email  (RequireSuperAdmin)
// Removes a Claude token and its snapshots for the given email.

// POST /api/v1/internal/claude-quota/report  (RequireBridge)
// Legacy bridge path — kept for any external push reporter.

import (
	"bytes"
	"crypto/sha256"
	base64Stdlib "encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	claudeOAuthTokenURL = "https://platform.claude.com/v1/oauth/token"
	// UUID-format client_id expected by platform.claude.com/v1/oauth/token.
	// The metadata document URL (https://claude.ai/oauth/claude-code-client-metadata)
	// is used for initial authorization but NOT for token refresh — the endpoint
	// validates the client_id as a UUID and rejects URLs with "Invalid request format".
	claudeOAuthClientID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	// Scopes required by Claude Code — must be present in the refresh body.
	claudeOAuthScopes = "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"
)

// fieldRelays maps an account Label (e.g. "denmark") to its field-box relay's
// base URL. Identity NO LONGER ROUTES ANY TRAFFIC through these — the OAuth
// refresh went direct as of 2026-08-08 (see refreshTokenLocked for why: a lost
// response on a rotating credential is destructive). The map is retained purely
// as the source of truth for whether a Label actually routes, reported by
// AdminClaudeTokenLabel's relay_configured field, so an operator learns
// immediately that a label is unwired instead of discovering it later from
// via_relay. Same env var and "label=url,label=url" shape as claude-proxy, which
// does still route Messages API traffic through them.
var fieldRelays = parseFieldRelays(os.Getenv("LUMID_CLAUDE_FIELD_RELAYS"))

// ClaudeCentralLabel is the RESERVED account Label meaning "egress DIRECT from
// the cluster, no relay hop". claude-proxy owns the routing behaviour (see its
// pickRelay); identity only needs to know that the label is a REAL egress and
// not an unwired typo, so an operator allocating an account to it is not warned
// that it does not route.
//
// Deliberately a second copy rather than a shared package: identity and
// claude-proxy are separate services that already keep parallel copies of
// parseFieldRelays and the same env contract. Keep the two in step.
const ClaudeCentralLabel = "central"

// IsClaudeCentralLabel reports whether a Label names cluster-direct egress.
// "direct" is accepted as an input alias, matching claude-proxy.
func IsClaudeCentralLabel(label string) bool {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case ClaudeCentralLabel, "direct":
		return true
	}
	return false
}

// claudeLabelRoutes reports whether a Label will actually get traffic somewhere
// deliberate: a configured field box, the central sentinel, or "" (unlabeled,
// which claude-proxy adopts onto a box). Anything else is an unwired label —
// the quiet failure this predicate exists to surface.
func claudeLabelRoutes(label string) bool {
	if label == "" || IsClaudeCentralLabel(label) {
		return true
	}
	_, known := fieldRelays[label]
	return known
}

func parseFieldRelays(spec string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 {
			continue
		}
		label, base := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
		if label == "" || base == "" {
			continue
		}
		if _, err := url.Parse(base); err != nil {
			continue
		}
		out[label] = base
	}
	return out
}

// refreshFlights coalesces concurrent refreshes per email. Anthropic rotates the
// refresh token on every exchange, so two concurrent refreshes with the same
// refresh token (e.g. a dashboard probe racing a pool lease) would invalidate
// one side's rotated credentials.
//
// This REPLACES a plain per-email mutex, which serialised callers but did not
// coalesce them: N queued callers each performed their own full exchange, so a
// burst of 401s produced N rotations instead of one. That is the rate coupling
// behind the 2026-08-11 quarantines. A rotation invalidates every access token
// issued before it, so redundant rotations don't just waste an exchange — they
// invalidate the leases still being handed out, which produces more 401s, which
// queue more refreshes. Each extra rotation is also an extra draw at the
// lost-response window (see refreshTokenLocked) that permanently kills the
// family. One 401 storm could therefore rotate an account a dozen times in a
// minute and quarantine it on any one of them.
//
// With singleflight, N concurrent 401s on an account produce exactly ONE
// exchange and all N callers receive its result.
type refreshFlight struct {
	done  chan struct{}
	token string
	err   error
}

var refreshFlights sync.Map // email -> *refreshFlight

// beginRefresh returns the in-flight refresh for this email, or claims the slot.
// leader is true for the caller that must actually perform the exchange.
func beginRefresh(email string) (f *refreshFlight, leader bool) {
	mine := &refreshFlight{done: make(chan struct{})}
	if existing, loaded := refreshFlights.LoadOrStore(email, mine); loaded {
		return existing.(*refreshFlight), false
	}
	return mine, true
}

func (f *refreshFlight) finish(email, token string, err error) {
	f.token, f.err = token, err
	refreshFlights.Delete(email)
	close(f.done)
}

// withEmailLock runs fn while holding a MySQL named lock scoped to the email.
// The in-process refreshMutex only serialises within ONE pod; identity runs
// 2 replicas, and two pods exchanging the same (single-use, rotated-on-every-
// exchange) refresh token concurrently trips Anthropic's rotation-reuse
// detection, which revokes the whole token family. GET_LOCK is session-scoped,
// so acquire/callback/release are pinned to one pooled connection.
func withEmailLock(email string, fn func() error) error {
	sum := sha256.Sum256([]byte(strings.ToLower(email)))
	name := "cqr:" + fmt.Sprintf("%x", sum)[:32] // MySQL lock names cap at 64 chars
	return common.DB.Connection(func(tx *gorm.DB) error {
		var got int
		if err := tx.Raw("SELECT GET_LOCK(?, 20)", name).Scan(&got).Error; err != nil {
			return fmt.Errorf("acquire refresh lock: %w", err)
		}
		if got != 1 {
			return fmt.Errorf("refresh lock busy for %s", email)
		}
		defer tx.Exec("DO RELEASE_LOCK(?)", name)
		return fn()
	})
}

// tryRefreshToken attempts to exchange a stored refresh token for a new access
// token. On success it updates the DB row and returns the new access token.
// Serialised per email in-process AND across replicas (withEmailLock); if
// another refresher rotated within the last 30s the already-rotated access
// token is returned without a second exchange. Rows quarantined by a prior
// invalid_grant are never re-presented to Anthropic — re-add clears them.
func tryRefreshToken(row *models.ClaudeQuotaToken, caller string) (string, error) {
	f, leader := beginRefresh(row.Email)
	if !leader {
		// A refresh for this account is already in flight. Wait for it and take
		// its result rather than starting a second, redundant rotation.
		select {
		case <-f.done:
			if f.err != nil {
				return "", f.err
			}
			// Adopt the row the leader persisted, so callers that go on to use
			// *row (the lease path re-reads, the sweep does not) see the rotated
			// credential rather than their stale copy.
			var fresh models.ClaudeQuotaToken
			if common.DB.Where("email = ?", row.Email).First(&fresh).Error == nil {
				*row = fresh
			}
			return f.token, nil
		case <-time.After(refreshExchangeTimeout + 10*time.Second):
			return "", fmt.Errorf("refresh already in flight for %s — timed out waiting", row.Email)
		}
	}

	var tok string
	err := withEmailLock(row.Email, func() error {
		var innerErr error
		tok, innerErr = refreshTokenLocked(row, caller)
		return innerErr
	})
	f.finish(row.Email, tok, err)
	return tok, err
}

// recordExchange writes the outcome of one OAuth refresh attempt onto the row.
// Every attempt is recorded, not just failures: a quarantine is only
// interpretable next to the exchange that preceded it, and on 2026-08-13 that
// context was exactly what was missing.
//
// Best-effort by construction — instrumentation must never fail a refresh, so
// errors here are swallowed and the caller's result stands.
func recordExchange(row *models.ClaudeQuotaToken, caller, outcome string, started time.Time, detail string) {
	ms := int(time.Since(started).Milliseconds())
	at := time.Now()
	common.DB.Model(row).Updates(map[string]interface{}{
		"last_exchange_at":      at,
		"last_exchange_outcome": outcome,
		"last_exchange_ms":      ms,
	})
	row.LastExchangeAt, row.LastExchangeOutcome, row.LastExchangeMs = &at, outcome, ms
	if detail = strings.TrimSpace(detail); detail != "" {
		detail = " detail=" + strconv.Quote(truncStr(detail, 200))
	}
	log.Printf("claude-refresh-exchange: account=%s caller=%s outcome=%s dur=%dms%s",
		row.Email, caller, outcome, ms, detail)
}

// markIndeterminate records an exchange whose OUTCOME UPSTREAM IS UNKNOWN — the
// request was sent (or answered 200) but we never got a usable response body.
// Anthropic rotates the family on receipt, so from this instant our stored
// refresh token may already be dead while still looking valid, and the next
// exchange is what will discover it.
//
// The marker is deliberately NOT cleared by a later success. It is an evidence
// trail, not a state machine: when a quarantine eventually lands, the question
// "did we lose a rotation earlier?" must still be answerable.
func markIndeterminate(row *models.ClaudeQuotaToken, caller string, started time.Time, reason string) {
	at := time.Now()
	common.DB.Model(row).Updates(map[string]interface{}{
		"indeterminate_at":     at,
		"indeterminate_reason": truncStr(reason, 500),
	})
	row.IndeterminateAt, row.IndeterminateReason = &at, truncStr(reason, 500)
	recordExchange(row, caller, "indeterminate", started, reason)
	log.Printf("claude-refresh: %s: INDETERMINATE caller=%s (%s) — the family may have rotated upstream; "+
		"our stored refresh token could already be superseded", row.Email, caller, truncStr(reason, 200))
}

// hasForensicState reports whether row carries anything a re-add's upsert
// would clear (see claudeTokenReAddColumns) that is worth preserving — an
// already-clean/healthy account being re-added (e.g. a routine credential
// rotation) should not write a noise row.
func hasForensicState(row *models.ClaudeQuotaToken) bool {
	return row.RevokedAt != nil || row.RevokeReason != "" || row.BenchDead || row.BenchUntil != nil
}

// snapshotHistory records a forensic copy of row's current state into
// claude_quota_token_history before something is about to overwrite it —
// either the quarantine write itself (event="quarantined") or an operator's
// re-add clearing a prior quarantine/bench (event="re_added"). Best-effort:
// this must never block the write it is protecting, so failures are logged
// and swallowed, same treatment reportMidLife401 already gets.
func snapshotHistory(row *models.ClaudeQuotaToken, event string) {
	h := models.ClaudeQuotaTokenHistory{
		Email: row.Email, Event: event, Label: row.Label,
		RevokedAt: row.RevokedAt, RevokeReason: row.RevokeReason,
		IndeterminateAt: row.IndeterminateAt, IndeterminateReason: row.IndeterminateReason,
		PreExpiry401At: row.PreExpiry401At, PreExpiry401Reason: row.PreExpiry401Reason,
		RotatedAt:      row.RotatedAt,
		LastExchangeAt: row.LastExchangeAt, LastExchangeOutcome: row.LastExchangeOutcome,
		LastExchangeMs: row.LastExchangeMs,
		BenchUntil:     row.BenchUntil, BenchReason: row.BenchReason, BenchDead: row.BenchDead,
		DrainingSince: row.DrainingSince, DrainReason: row.DrainReason,
	}
	if err := common.DB.Create(&h).Error; err != nil {
		log.Printf("claude-quota-history: %s: failed to record %s snapshot: %v (forensics for this event are lost)",
			row.Email, event, err)
	}
}

func refreshTokenLocked(row *models.ClaudeQuotaToken, caller string) (string, error) {
	// Re-read: another refresher (this pod or the other replica) may have
	// rotated while we waited on the locks. singleflight collapses concurrent
	// callers within one pod; this is the cross-replica arm of the same idea.
	//
	// The test is "did the stored access token CHANGE since the copy I set out
	// to replace", not "was the row written recently". A wall-clock window (this
	// was 30s) silently stops collapsing exactly when collapsing matters most:
	// under a burst, callers queue behind a lock whose exchange can take up to
	// refreshExchangeTimeout, so anyone past the first couple of places in line
	// arrives after the window has closed and rotates redundantly — the deeper
	// the queue, the more redundant rotations, which is backwards. A changed
	// value is proof someone rotated for us regardless of how long we waited;
	// all we owe it is a check that what we'd hand back is actually usable.
	var fresh models.ClaudeQuotaToken
	if err := common.DB.Where("email = ?", row.Email).First(&fresh).Error; err == nil {
		if fresh.ValueEncrypted != row.ValueEncrypted && fresh.RevokedAt == nil {
			if tok, err := common.DecryptGrant(fresh.ValueEncrypted); err == nil && !tokenExpiringSoon(tok) {
				*row = fresh
				return tok, nil
			}
		}
		*row = fresh
	}

	if row.RevokedAt != nil {
		return "", fmt.Errorf("token family revoked (%s) — re-add the account with a fresh `claude auth login`", row.RevokeReason)
	}
	if row.RefreshTokenEncrypted == "" {
		return "", fmt.Errorf("no refresh token stored")
	}
	refreshTok, err := common.DecryptGrant(row.RefreshTokenEncrypted)
	if err != nil {
		return "", fmt.Errorf("decrypt refresh token: %w", err)
	}

	// Anthropic's token endpoint accepts JSON (not form-encoded).
	// Must include client_id (UUID, not metadata URL) and scope.
	bodyMap := map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
		"client_id":     claudeOAuthClientID,
		"scope":         claudeOAuthScopes,
	}
	bodyJSON, _ := json.Marshal(bodyMap)

	// The OAuth refresh ALWAYS goes DIRECT to platform.claude.com — never through
	// a field-box relay, even for a labelled account.
	//
	// This is a deliberate reversal of the original field-box design, which
	// routed both hops (Messages API + refresh) through the box so every
	// Anthropic-facing call for an account shared one origin. That reasoning
	// holds for the Messages API. It does NOT hold here, because a refresh is not
	// an idempotent read — Anthropic ROTATES the token family on receipt, and the
	// new refresh token exists only in the response body:
	//
	//   request lands -> family rotated -> response LOST (relay hang / timeout)
	//   -> we persist nothing -> next attempt presents the dead token
	//   -> invalid_grant -> family revoked -> manual `claude auth login` required
	//
	// So a lossy hop in front of a rotating credential converts transient box
	// flakiness into permanent credential loss. Observed twice on 2026-08-08:
	// yao@yao.lu (denmark) was revoked twice within hours while its box was
	// saturated and its relay timing out, whereas chicago/nyc — same code, healthy
	// relays — were never revoked.
	//
	// The trade is lopsided: refresh is a handful of calls per account per day
	// against thousands of relayed Messages API turns from the same box IP, so
	// origin consistency barely moves, while the downside is losing the account.
	// Health-gating the relay would NOT fix it — a relay healthy at check time can
	// still hang mid-request, and the window cannot be closed, only narrowed.
	//
	// fieldRelays is still consulted elsewhere (AdminClaudeTokenLabel's
	// relay_configured check); it is only the refresh ROUTING that is reverted.
	refreshURL := claudeOAuthTokenURL

	req, err := http.NewRequest(http.MethodPost, refreshURL, bytes.NewReader(bodyJSON))
	if err != nil {
		return "", fmt.Errorf("build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")

	// Did the request actually reach Anthropic? This is the whole question when a
	// refresh fails without an answer. Anthropic rotates the family ON RECEIPT,
	// so a request we know was fully written but got no response leaves us
	// holding a token that may already be superseded — while looking valid. A
	// connection we never established rotates nothing and is harmless. The two
	// are indistinguishable from the error alone (both surface as some transport
	// error), so trace WroteRequest and let the wire tell us.
	var wroteRequest bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest = true },
	}))

	cl := &http.Client{Timeout: refreshExchangeTimeout}
	started := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		if wroteRequest {
			// Sent, never answered: the family's state upstream is UNKNOWN.
			markIndeterminate(row, caller, started, fmt.Sprintf("no response after send: %v", err))
			return "", fmt.Errorf("token refresh indeterminate (request sent, no response): %w", err)
		}
		recordExchange(row, caller, "unreachable", started, err.Error())
		return "", fmt.Errorf("token refresh network error: %w", err)
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if readErr != nil && resp.StatusCode == 200 {
		// A 200 we could not read is a rotation we cannot keep: Anthropic issued
		// a new family and the only copy of it was in that body.
		markIndeterminate(row, caller, started, fmt.Sprintf("200 with unreadable body: %v", readErr))
		return "", fmt.Errorf("token refresh indeterminate (200, body unreadable): %w", readErr)
	}

	if resp.StatusCode != 200 {
		var errResp struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &errResp)
		if errResp.Error == "invalid_grant" {
			// The family is gone. Quarantine the row so no path re-presents the
			// revoked token, and classify the cause BEFORE persisting so the
			// verdict lands in revoke_reason rather than only in the log.
			//
			// The classification already existed here but lived exclusively in the
			// log line — which dies with the pod, and there has been no log
			// aggregation since the obs stack was removed. So the one fact that
			// decides what the operator must DO never survived the incident that
			// produced it. Persisting it means the verdict rides revoke_reason into
			// /internal/claude-pool/health, into the sweep's "quarantined account(s)
			// awaiting re-add" line, and into the opsagent alert — i.e. it reaches a
			// human while it still matters.
			//
			// The two causes need OPPOSITE responses, which is why guessing is
			// expensive: a second holder means someone must stop using the credential
			// (a re-add alone just gets revoked again), whereas a lost response means
			// nothing is misconfigured and a re-add is the whole fix.
			// THREE causes, not two. The original binary split treated "not a lost
			// response" as proof of a second holder, which is a non-sequitur — it
			// is only proof that WE did not lose a rotation. On 2026-08-18
			// ac9@yao.lu was quarantined with this verdict while no second holder
			// existed: its access token was refused 31 minutes into a life that a
			// sibling account minted 2 seconds earlier survived for 43, i.e. the
			// family was killed upstream mid-life. Asserting a second holder there
			// sent the operator hunting a person who was never there, so the bare
			// case now names its own ambiguity instead of guessing.
			verdict := "SECOND-HOLDER OR UPSTREAM REVOCATION: no indeterminate exchange preceded " +
				"this, so no rotation of ours was lost — but that does not distinguish another " +
				"holder rotating the family from Anthropic revoking it. Read the upstream detail " +
				"above before going looking for a holder."
			switch {
			case row.IndeterminateAt != nil:
				verdict = fmt.Sprintf("LOST-RESPONSE SUSPECTED: prior indeterminate exchange %s ago (%s) — "+
					"our own rotation may have landed without us reading the reply; no second holder implied.",
					time.Since(*row.IndeterminateAt).Round(time.Second),
					truncStr(row.IndeterminateReason, 80))
			case strings.Contains(caller, preExpiry401Marker):
				verdict = "REVOKED-UPSTREAM: the access token was refused while still INSIDE its own " +
					"JWT expiry and our last exchange completed cleanly, so nothing stale of ours was " +
					"re-presented and no rotation was lost. The family was invalidated upstream rather " +
					"than by anything this pool did. A re-add restores service but will NOT stop it " +
					"recurring — the question is what upstream objected to, not who else holds the token."
			}
			reason := truncStr(strings.TrimSpace(errResp.Error+" — "+errResp.Desc), 180) + " | " + verdict
			reason = truncStr(reason, 500)
			now := time.Now()
			common.DB.Model(row).Updates(map[string]interface{}{
				"revoked_at":    now,
				"revoke_reason": reason,
			})
			row.RevokedAt = &now
			row.RevokeReason = reason
			// Capture the verdict now, while it is true — AdminClaudeTokenAdd's
			// re-add (the operator's own recovery step) clears revoked_at/
			// revoke_reason to restore service, and would otherwise be the last
			// thing to ever see this text.
			snapshotHistory(row, "quarantined")
			recordExchange(row, caller, "invalid_grant", started, reason)
			log.Printf("claude-refresh: %s: QUARANTINED caller=%s — %s; re-add with a fresh `claude auth login` required",
				row.Email, caller, reason)
			return "", fmt.Errorf("token refresh failed: %s (account quarantined — re-add required)", reason)
		}
		if errResp.Error != "" {
			recordExchange(row, caller, "error:"+errResp.Error, started, errResp.Desc)
			return "", fmt.Errorf("token refresh failed: %s — %s", errResp.Error, errResp.Desc)
		}
		recordExchange(row, caller, fmt.Sprintf("http_%d", resp.StatusCode), started,
			strings.TrimSpace(string(raw[:min(len(raw), 200)])))
		return "", fmt.Errorf("token refresh HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 200)])))
	}

	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		// Include what actually came back. The bare "invalid response body" sent
		// an operator hunting a parser bug and then the relay, when the body said
		// plainly it was HTML from the wrong endpoint. Content-Type + a snippet
		// makes a wrong-URL or throttled-upstream answer obvious on sight.
		ct := resp.Header.Get("Content-Type")
		snippet := strings.TrimSpace(string(raw[:min(len(raw), 160)]))
		// Same class as a lost response: a 200 means the family rotated, and if
		// we cannot read the new credential out of it, we no longer hold it.
		markIndeterminate(row, caller, started,
			fmt.Sprintf("200 unparseable (content-type=%q): %s", ct, snippet))
		return "", fmt.Errorf("token refresh: HTTP 200 but unparseable body (url=%s, content-type=%q): %s",
			refreshURL, ct, snippet)
	}

	// Persist updated access token (and new refresh token if rotated).
	//
	// EVERY LINE BELOW IS POST-ROTATION. Anthropic rotated the family the instant
	// it answered 200, so a failure from here on is exactly as destructive as a
	// lost response: we are holding a credential the server has already
	// superseded. Until 2026-08-18 all three failure paths here were SILENT —
	// the access-token encrypt error returned the token without persisting it,
	// the rotated refresh token's encrypt error was dropped on the floor with
	// `_`, and the UPDATE's error was never checked at all. A lost rotation was
	// therefore indistinguishable from a clean one, the row kept a bumped
	// rotated_at and kept passing probes, and the NEXT exchange took the blame —
	// with a confident "SECOND-HOLDER SUSPECTED" verdict naming a person who did
	// not exist. markIndeterminate is precisely the right marker for all three:
	// it says "the family may have moved upstream without us", and it flips the
	// eventual quarantine verdict to LOST-RESPONSE, which is the truth.
	newEnc, err := common.EncryptGrant(tok.AccessToken)
	if err != nil {
		markIndeterminate(row, caller, started,
			fmt.Sprintf("200 but the new access token could not be encrypted: %v", err))
		return "", fmt.Errorf("token refresh indeterminate (200, access token unstorable): %w", err)
	}
	now := time.Now()
	updates := map[string]interface{}{
		"value_encrypted": newEnc,
		// A successful exchange proves the family is alive — clear any stale
		// quarantine (e.g. a row re-added out-of-band).
		"revoked_at":    nil,
		"revoke_reason": "",
		// The true rotation clock the sweep damps on. See ClaudeQuotaToken.
		"rotated_at": now,
	}
	if tok.RefreshToken != "" && tok.RefreshToken != refreshTok {
		newRefEnc, encErr := common.EncryptGrant(tok.RefreshToken)
		if encErr != nil || newRefEnc == "" {
			// Storing the new ACCESS token while silently keeping the OLD refresh
			// token is the worst outcome on offer: the row looks freshly rotated
			// and probes keep succeeding for the access token's whole life, while
			// the stored refresh token is already dead upstream. The failure then
			// surfaces up to an hour later, on an unrelated caller, with every
			// local signal saying the last rotation was clean.
			if encErr == nil {
				encErr = errors.New("encrypt returned empty ciphertext")
			}
			markIndeterminate(row, caller, started,
				fmt.Sprintf("200 but the rotated refresh token could not be stored: %v", encErr))
			return "", fmt.Errorf("token refresh indeterminate (200, rotated refresh token unstorable): %w", encErr)
		}
		updates["refresh_token_encrypted"] = newRefEnc
	}
	if err := common.DB.Model(row).Updates(updates).Error; err != nil {
		markIndeterminate(row, caller, started,
			fmt.Sprintf("200 but the rotation could not be persisted: %v", err))
		return "", fmt.Errorf("token refresh indeterminate (200, persist failed): %w", err)
	}
	// Only now is the in-memory row true. ValueEncrypted especially: leaving it
	// stale made this row claim a value the DB no longer held, which is the exact
	// input the collapse guard above compares against.
	row.RotatedAt = &now
	row.ValueEncrypted = newEnc
	if enc, ok := updates["refresh_token_encrypted"].(string); ok {
		row.RefreshTokenEncrypted = enc
	}
	row.RevokedAt, row.RevokeReason = nil, ""
	recordExchange(row, caller, "ok", started, "")
	return tok.AccessToken, nil
}

const (
	quotaCacheTTL = 5 * time.Minute
	// nearExhaustCeiling is the EXHAUSTION VALVE for per-user routing: an
	// account at/above it on either window drops to the last-resort band, so a
	// heavy user pinned to one account degrades to a sibling instead of hard
	// -failing while other accounts sit idle. Availability beats pinning.
	//
	// Package-level because PLACEMENT reads it too (claude_balance.go). The two
	// must agree: an account the valve will never select must not be given
	// users, or they end up homed somewhere they can never actually egress from.
	nearExhaustCeiling = 92.0
	quotaFetchTimeout  = 20 * time.Second
	// refreshExchangeTimeout bounds the OAuth refresh POST specifically, and is
	// deliberately far more patient than quotaFetchTimeout. The two calls fail
	// asymmetrically: abandoning a quota PROBE costs one stale snapshot, while
	// abandoning a refresh mid-flight can cost the ACCOUNT — Anthropic rotates
	// the family on receipt, so a response we hang up on is a rotation we can
	// never persist, and the next attempt presents a dead token (invalid_grant
	// → quarantine → manual `claude auth login`). Waiting a slow upstream out is
	// always cheaper than that, so this is sized to outlast a slow response
	// rather than to keep the caller snappy.
	refreshExchangeTimeout = 60 * time.Second
	// Minimal probe model — cheapest, fastest; we only need the response headers.
	quotaProbeModel = "claude-haiku-4-5-20251001"
)

// fetchClaudeUsage calls api.anthropic.com/v1/messages with a 1-token probe
// and reads the unified rate-limit response headers. Works from any server
// (no Cloudflare on api.anthropic.com). Returns a partially-filled snapshot
// (Email + Ts are set by the caller).
func fetchClaudeUsage(token string) (*models.ClaudeQuotaSnapshot, error) {
	probeBody := []byte(`{"model":"` + quotaProbeModel + `","max_tokens":1,"messages":[{"role":"user","content":"quota"}]}`)
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(probeBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")

	cl := &http.Client{Timeout: quotaFetchTimeout}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("api.anthropic.com unreachable: %w", err)
	}
	defer resp.Body.Close()
	probeBodyRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		// KEEP THE BODY. It is the only place Anthropic states WHY a credential
		// was refused, and an ordinary expiry, a rotated family and a policy
		// revocation are distinguishable there and nowhere else on our side.
		// Discarding it (as this did until 2026-08-18) is exactly what left the
		// ac9@yao.lu quarantine unattributable: the row recorded "HTTP 401" and
		// the sentence that would have explained it was thrown away unread.
		return nil, fmt.Errorf("token invalid or unauthorized (HTTP %d): %s",
			resp.StatusCode, truncStr(strings.TrimSpace(string(probeBodyRaw)), 300))
	}
	// 200=ok, 429=rate-limited (headers still present), 400=keyed but bad body — all usable.
	if resp.StatusCode != 200 && resp.StatusCode != 429 && resp.StatusCode != 400 {
		return nil, fmt.Errorf("unexpected HTTP %d from Anthropic API", resp.StatusCode)
	}

	h := resp.Header
	get := func(k string) string { return h.Get(k) }

	snap := &models.ClaudeQuotaSnapshot{}

	if u, err := strconv.ParseFloat(get("anthropic-ratelimit-unified-5h-utilization"), 64); err == nil {
		snap.FiveHourPct = u * 100
	}
	if u, err := strconv.ParseFloat(get("anthropic-ratelimit-unified-7d-utilization"), 64); err == nil {
		snap.SevenDayPct = u * 100
	}
	// An absent or unparsable reset header leaves these nil → NULL in the row.
	// Do NOT fall back to time.Time{}: that is '0000-00-00', which MySQL rejects
	// (Error 1292) and which took the whole snapshot down with it.
	if ts, err := strconv.ParseInt(get("anthropic-ratelimit-unified-5h-reset"), 10, 64); err == nil {
		snap.FiveHourReset = models.ResetPtr(time.Unix(ts, 0))
	}
	if ts, err := strconv.ParseInt(get("anthropic-ratelimit-unified-7d-reset"), 10, 64); err == nil {
		snap.SevenDayReset = models.ResetPtr(time.Unix(ts, 0))
	}

	fiveStatus := get("anthropic-ratelimit-unified-5h-status")
	sevenStatus := get("anthropic-ratelimit-unified-7d-status")

	switch {
	case fiveStatus == "exceeded" || sevenStatus == "exceeded":
		snap.Severity = "critical"
	case fiveStatus == "throttled" || sevenStatus == "throttled" ||
		snap.FiveHourPct >= 85 || snap.SevenDayPct >= 85:
		snap.Severity = "warning"
	default:
		snap.Severity = "normal"
	}

	// Build a limits array in the shape the UI expects so the badge row renders.
	type limitEntry struct {
		Kind     string `json:"kind"`
		Percent  int    `json:"percent"`
		IsActive bool   `json:"is_active"`
		Severity string `json:"severity"`
		ResetsAt string `json:"resets_at"`
	}
	limits := []limitEntry{
		{
			Kind:     "five_hour",
			Percent:  int(snap.FiveHourPct),
			IsActive: true,
			Severity: severityFromStatus(fiveStatus, snap.FiveHourPct),
			ResetsAt: models.ResetAt(snap.FiveHourReset).Format(time.RFC3339),
		},
		{
			Kind:     "seven_day",
			Percent:  int(snap.SevenDayPct),
			IsActive: true,
			Severity: severityFromStatus(sevenStatus, snap.SevenDayPct),
			ResetsAt: models.ResetAt(snap.SevenDayReset).Format(time.RFC3339),
		},
	}
	raw, _ := json.Marshal(map[string]interface{}{
		"limits": limits,
		"meta": map[string]string{
			"five_hour_status":     fiveStatus,
			"seven_day_status":     sevenStatus,
			"representative_claim": get("anthropic-ratelimit-unified-representative-claim"),
			"fallback_percentage":  get("anthropic-ratelimit-unified-fallback-percentage"),
			"source":               "anthropic_api_headers",
		},
	})
	snap.Raw = string(raw)
	return snap, nil
}

func severityFromStatus(status string, pct float64) string {
	switch status {
	case "exceeded":
		return "critical"
	case "throttled":
		return "warning"
	}
	if pct >= 85 {
		return "warning"
	}
	return "normal"
}

// preExpiry401Marker rides in the refresh caller string when the access token
// that triggered the refresh was refused while still inside its own JWT expiry.
// It travels as part of `caller` deliberately: caller is already threaded into
// recordExchange, the exchange log line and the quarantine verdict, so the fact
// reaches all three without a schema change or a new parameter on every hop.
const preExpiry401Marker = "pre-expiry-401"

// refreshSnapshot fetches live quota and upserts a ClaudeQuotaSnapshot row.
// If the probe returns 401 and the row has a refresh token, it auto-refreshes
// the access token and retries once.
func refreshSnapshot(row *models.ClaudeQuotaToken, token string) (*models.ClaudeQuotaSnapshot, error) {
	snap, err := fetchClaudeUsage(token)
	if err != nil {
		// On auth failure, try to refresh if we have a refresh token.
		if strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "HTTP 403") {
			// Was the token refused BEFORE it was due to expire? A token that
			// simply aged out is routine bookkeeping; one refused mid-life means
			// the family was invalidated under us, and that is the difference
			// between "re-add it" and "find out what upstream objected to". It
			// MUST be decided here: once the refresh has failed, the expiry of
			// the token that actually got the 401 is no longer recoverable.
			caller := "snapshot-probe"
			if exp := jwtExpiry(token); !exp.IsZero() && time.Now().Before(exp) {
				caller += "(" + preExpiry401Marker + ")"
				reason := fmt.Sprintf("refused with %s of its own life left (exp %s): %v",
					time.Until(exp).Round(time.Second), exp.UTC().Format(time.RFC3339), err)
				log.Printf("claude-quota: %s: access token REFUSED with %s of its own life left "+
					"(exp %s) — the family was invalidated upstream, not by expiry: %v",
					row.Email, time.Until(exp).Round(time.Second),
					exp.UTC().Format(time.RFC3339), err)
				// Persist it. Until now this fact reached only the log — and, if a
				// quarantine happened to follow, revoke_reason. A pre-expiry 401
				// whose refresh then succeeds was logged and forgotten, which is
				// the case that most needs to be seen: it means something else is
				// touching the family while the account still works.
				at := time.Now()
				common.DB.Model(row).Updates(map[string]interface{}{
					"pre_expiry_401_at":     at,
					"pre_expiry_401_reason": truncStr(reason, 500),
				})
				row.PreExpiry401At, row.PreExpiry401Reason = &at, truncStr(reason, 500)
			}
			newTok, refreshErr := tryRefreshToken(row, caller)
			if refreshErr != nil {
				return nil, fmt.Errorf("%w (refresh also failed: %s)", err, refreshErr.Error())
			}
			snap, err = fetchClaudeUsage(newTok)
			if err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	snap.Email = row.Email
	if err := common.DB.Create(snap).Error; err != nil {
		return nil, fmt.Errorf("save snapshot: %w", err)
	}
	return snap, nil
}

// poolIDOrDefault normalises a ClaudeQuotaToken's pool_id for the wire.
//
// The column carries a DB-level default of "default", but rows written before
// the pool feature existed (and any raw INSERT that bypassed it) can still hold
// "". Every reader treats "" as the default pool — the lease query's own
// COALESCE(t.pool_id, ?) in AdminClaudeAccountUsers does exactly this — so
// emitting the blank verbatim would make the UI's pool <select> fall back to
// "default" by accident rather than by statement. Normalise once, here.
func poolIDOrDefault(id string) string {
	if id == "" {
		return models.DefaultClaudePoolID
	}
	return id
}

type quotaResult struct {
	Email string `json:"email"`
	// Label — set when this account belongs to a field box (e.g. "dublin"),
	// so /code can display and monitor it as such. Empty for every ordinary
	// pooled account.
	Label string `json:"label,omitempty"`
	// PoolID — WHICH POOL may draw on this account, orthogonal to Label
	// (which is egress-network routing only). Without this the /code accounts
	// table rendered `acc.pool_id || 'default'` against an absent field, so
	// EVERY account displayed "Default Pool" regardless of its real pool, and
	// the pool <select>'s change handler compared against that same undefined
	// and silently no-op'd — an account could not be moved back to default
	// through the UI at all. Never empty on the wire: a legacy row with a
	// blank column is normalised to DefaultClaudePoolID so the select always
	// matches one of its options.
	PoolID        string          `json:"pool_id"`
	Ts            time.Time       `json:"ts"`
	FiveHourPct   float64         `json:"five_hour_pct"`
	SevenDayPct   float64         `json:"seven_day_pct"`
	FiveHourReset time.Time       `json:"five_hour_reset"`
	SevenDayReset time.Time       `json:"seven_day_reset"`
	Severity      string          `json:"severity"`
	Stale         bool            `json:"stale"`
	Error         string          `json:"error,omitempty"`
	Limits        json.RawMessage `json:"limits,omitempty"`
	// Quarantine state — the token family was revoked (invalid_grant);
	// the account needs a re-add with a fresh `claude auth login`.
	Revoked      bool   `json:"revoked,omitempty"`
	RevokeReason string `json:"revoke_reason,omitempty"`
	// Pool-wide bench — claude-proxy saw Anthropic 401/403 this account and
	// benched it across every replica. Surfaced because a benched account still
	// reports perfectly healthy utilization headers, so without this the
	// dashboard shows a green account that is serving nobody. BenchDead means
	// the consecutive-failure threshold was reached and only a re-add clears it.
	BenchedUntil *time.Time `json:"benched_until,omitempty"`
	BenchReason  string     `json:"bench_reason,omitempty"`
	BenchDead    bool       `json:"bench_dead,omitempty"`
	// Operator pause (graceful drain). Reported separately from the bench
	// because they read the same on a dashboard and mean opposite things: a
	// bench is Anthropic refusing us and clears itself, a drain is a human
	// deliberately winding the account down and clears only when they say so.
	// A paused account is still SERVING its existing users, so rendering it as
	// simply "down" would be wrong too.
	DrainingSince *time.Time `json:"draining_since,omitempty"`
	DrainReason   string     `json:"drain_reason,omitempty"`
	// PauseEnforcedAt is when the pin grace ends and lease-time refuses the
	// account even to sessions already on it, which claude-proxy then moves to
	// a sibling straight away. Lets /code say "live sessions move at HH:MM"
	// instead of implying the account keeps serving them indefinitely.
	PauseEnforcedAt *time.Time `json:"pause_enforced_at,omitempty"`
	// DrainOverriddenAt is the last time the availability backstop served this
	// paused account anyway, because nothing else in the pool was free. A
	// recent value means the pause is not holding.
	DrainOverriddenAt *time.Time `json:"drain_overridden_at,omitempty"`
}

// applyAccountState copies the OPERATOR-VISIBLE state of a pooled account onto
// the wire result: pause and bench.
//
// Extracted so it can be tested without a DB. Both of these are fields that were
// declared on quotaResult and then not assigned — the drain pair shipped that
// way, and the symptom was maddening rather than obvious: the write worked every
// time, but the dashboard could not see it, so the button never flipped and a
// second press hit the idempotent no-op, which logs nothing. It looked like the
// control did nothing. A declared-but-unpopulated wire field fails silently in
// exactly this shape, so it gets a test.
func applyAccountState(res *quotaResult, row models.ClaudeQuotaToken, now time.Time) {
	// Unconditional: a drain has no expiry. It clears only on resume.
	res.DrainingSince = row.DrainingSince
	res.DrainReason = row.DrainReason
	res.PauseEnforcedAt = pauseEnforcedAt(row)
	res.DrainOverriddenAt = drainOverrideShown(row)
	// Report a standing bench alongside whatever the quota headers say — the two
	// are independent, and a benched account otherwise looks green.
	if row.BenchUntil != nil && now.Before(*row.BenchUntil) {
		res.BenchedUntil = row.BenchUntil
		res.BenchReason = row.BenchReason
		res.BenchDead = row.BenchDead
	}
}

func fillFromSnap(res *quotaResult, snap *models.ClaudeQuotaSnapshot) {
	res.Ts = snap.Ts
	res.FiveHourPct = snap.FiveHourPct
	res.SevenDayPct = snap.SevenDayPct
	res.FiveHourReset = models.ResetAt(snap.FiveHourReset)
	res.SevenDayReset = models.ResetAt(snap.SevenDayReset)
	res.Severity = snap.Severity
	if snap.Raw != "" {
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(snap.Raw), &raw) == nil {
			res.Limits = raw["limits"]
		}
	}
}

// GET /api/v1/admin/claude-quota  (RequireSuperAdmin)
func AdminClaudeQuota(c *gin.Context) {
	results, err := collectClaudeQuota()
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "query tokens: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"accounts": results,
			"count":    len(results),
		},
	})
}

// collectClaudeQuota is the body of AdminClaudeQuota, shared with the redacted
// read-only view every signed-in user gets (me_code_public.go).
func collectClaudeQuota() ([]quotaResult, error) {
	var rows []models.ClaudeQuotaToken
	if err := common.DB.Order("updated_at DESC").Find(&rows).Error; err != nil {
		return nil, err
	}

	results := make([]quotaResult, len(rows))
	var wg sync.WaitGroup
	for i, row := range rows {
		wg.Add(1)
		go func(i int, row models.ClaudeQuotaToken) {
			defer wg.Done()
			res := quotaResult{Email: row.Email, Label: row.Label, PoolID: poolIDOrDefault(row.PoolID)}
			applyAccountState(&res, row, time.Now())

			var snap models.ClaudeQuotaSnapshot
			snapErr := common.DB.
				Where("email = ?", row.Email).
				Order("ts DESC, id DESC").
				Take(&snap).Error

			// Quarantined family: don't probe (the access token died with the
			// refresh token) — report the state and the fix explicitly.
			if row.RevokedAt != nil {
				res.Revoked = true
				res.RevokeReason = row.RevokeReason
				res.Stale = true
				res.Error = "token family revoked — re-add with a fresh `claude auth login`"
				if snapErr == nil {
					fillFromSnap(&res, &snap)
				}
				results[i] = res
				return
			}

			// A snapshot whose 5h/7d reset moment has already passed reports a
			// PRE-reset utilization that Anthropic has since rolled toward 0.
			// Serving it is what produced the "100% ↺now" that looked stuck:
			// the reset clock says "now" while the cached % is still the old
			// high value. Treat a passed-reset snapshot as a miss so we re-probe
			// the true post-reset number (the fresh snapshot gets a future
			// reset and caches normally again).
			now := time.Now()
			r5, r7 := models.ResetAt(snap.FiveHourReset), models.ResetAt(snap.SevenDayReset)
			resetPassed := (!r5.IsZero() && now.After(r5)) || (!r7.IsZero() && now.After(r7))
			cacheHit := snapErr == nil && time.Since(snap.Ts) < quotaCacheTTL && !resetPassed

			if cacheHit {
				fillFromSnap(&res, &snap)
				results[i] = res
				return
			}

			token, err := common.DecryptGrant(row.ValueEncrypted)
			if err != nil {
				res.Error = "decrypt: " + err.Error()
				res.Stale = true
				if snapErr == nil {
					fillFromSnap(&res, &snap)
				}
				results[i] = res
				return
			}
			fresh, err := refreshSnapshot(&row, token)
			if err != nil {
				res.Stale = true
				res.Error = err.Error()
				if snapErr == nil {
					fillFromSnap(&res, &snap)
				}
				results[i] = res
				return
			}
			fillFromSnap(&res, fresh)
			results[i] = res
		}(i, row)
	}
	wg.Wait()
	return results, nil
}

// claudeTokenReAddColumns is the ON DUPLICATE KEY UPDATE set a re-add writes.
//
// Extracted so the tombstone test can assert against the SET THE HANDLER USES
// rather than a copy of it — the whole failure mode here is a column quietly
// going missing from this list.
//
// "deleted_at" is the load-bearing one: the row may be a TOMBSTONE from a
// previous removal (AdminClaudeTokenDelete soft-deletes so the forensics
// survive). Its unique key is still occupied, so the INSERT ... ON DUPLICATE
// KEY UPDATE lands on the tombstone; without clearing deleted_at the new
// credential is written onto a row every query still filters out, and the
// account silently never rejoins the pool.
//
// "label" is included ONLY when the caller supplied one — an unrelated re-add
// (e.g. a refresh-token rotation) must not wipe an existing field-box tag.
func claudeTokenReAddColumns(withLabel, withPool bool) []string {
	cols := []string{
		"value_encrypted", "refresh_token_encrypted", "updated_at",
		"revoked_at", "revoke_reason",
		"bench_until", "bench_reason", "bench_dead",
		"deleted_at",
	}
	if withLabel {
		cols = append(cols, "label")
	}
	if withPool {
		cols = append(cols, "pool_id")
	}
	return cols
}

// POST /api/v1/admin/claude-token  (RequireAdmin)
func AdminClaudeTokenAdd(c *gin.Context) {
	var body struct {
		Email        string `json:"email"         binding:"required"`
		Token        string `json:"token"         binding:"required"`
		RefreshToken string `json:"refresh_token"` // optional; enables auto-refresh on 401
		// Label — optional field-box tag (e.g. "dublin"). Set only when this
		// account should route its Messages API + refresh traffic through
		// that box's relay (LUMID_CLAUDE_FIELD_RELAYS). Omit for a normal
		// pooled account.
		Label string `json:"label"`
		// PoolID — optional. Which pool may draw on this account; defaults to
		// "default" (ClaudeQuotaToken.PoolID's own column default) when
		// omitted, so an older UI/caller that never sends it keeps today's
		// exact behavior. Orthogonal to Label — see PoolID's doc comment.
		PoolID string `json:"pool_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	token := strings.TrimSpace(body.Token)
	email := strings.TrimSpace(strings.ToLower(body.Email))
	refreshTok := strings.TrimSpace(body.RefreshToken)
	label := strings.TrimSpace(body.Label)
	poolID := strings.ToLower(strings.TrimSpace(body.PoolID))
	if poolID != "" {
		if !claudePoolIDPattern.MatchString(poolID) {
			fail(c, http.StatusBadRequest, 1400, "invalid pool_id")
			return
		}
		if common.DB.Where("id = ?", poolID).First(&models.ClaudePool{}).Error != nil {
			fail(c, http.StatusNotFound, 1404, "no such pool: "+poolID)
			return
		}
	}

	// Verify against Anthropic before storing.
	valid, status, reason := verifyAnthropic(token)
	if !valid {
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "invalid",
			"data": gin.H{
				"email": email, "valid": false, "stored": false,
				"upstream_status": status, "reason": reason,
			},
		})
		return
	}

	// Encrypt and upsert into claude_quota_tokens (email is PK).
	enc, err := common.EncryptGrant(token)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "encrypt: "+err.Error())
		return
	}
	row := models.ClaudeQuotaToken{Email: email, ValueEncrypted: enc, Label: label, PoolID: poolID}
	if refreshTok != "" {
		refEnc, err := common.EncryptGrant(refreshTok)
		if err != nil {
			fail(c, http.StatusInternalServerError, 1500, "encrypt refresh: "+err.Error())
			return
		}
		row.RefreshTokenEncrypted = refEnc
	}
	// Upsert: INSERT ... ON DUPLICATE KEY UPDATE only the token columns.
	// DB.Save() with a string PK includes created_at=zero in the UPDATE clause
	// which MySQL strict mode rejects with Error 1292. Explicit DoUpdates avoids it.
	// A re-add is the recovery path for a revoked family — clear the quarantine.
	// It is equally the documented recovery path for a pool-wide bench (the alert
	// claude-proxy prints says "re-add the account to restore it"), so clear that
	// too: `row` is freshly built, so these columns assign their zero values.
	// "label"/"pool_id" are only included in the update set when this request
	// actually supplied one — an unrelated re-add (e.g. refresh-token
	// rotation) with no label/pool_id field must not silently wipe an
	// existing field-box tag or move the account to "default".
	// Safety-net capture: the quarantine branch in refreshTokenLocked already
	// snapshots at the moment revoked_at/revoke_reason are SET, but this
	// upsert is the moment they (and bench state) are CLEARED — the last
	// chance to preserve anything set by a path other than that branch. Only
	// worth a row when there is something to lose; a re-add of an already
	// clean/healthy account (e.g. a routine credential rotation) writes none.
	var existing models.ClaudeQuotaToken
	if err := common.DB.Unscoped().Where("email = ?", email).First(&existing).Error; err == nil {
		if hasForensicState(&existing) {
			snapshotHistory(&existing, "re_added")
		}
	}

	updateCols := claudeTokenReAddColumns(label != "", poolID != "")
	if err := common.DB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "email"}},
		DoUpdates: clause.AssignmentColumns(updateCols),
	}).Create(&row).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "save: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"email": email, "valid": true, "stored": true,
			"has_refresh_token": refreshTok != "",
			"upstream_status":   status, "reason": reason,
			"label": label, "pool_id": poolID,
		},
	})
}

// AdminClaudeTokenDelete removes a tracked Claude account from the pool by email.
// DELETE /api/v1/admin/claude-token/:email  (RequireSuperAdmin)
//
// SOFT delete, and the snapshots are deliberately KEPT. Removing an account is
// what an operator does in the first minutes of a quarantine incident, and the
// old hard delete + snapshot cascade destroyed the entire forensic record at
// exactly that moment: revoke_reason, rotated_at, indeterminate_at,
// pre_expiry_401_at and last_exchange_* all went with the row, and the snapshot
// history went with them. See the DeletedAt comment on models.ClaudeQuotaToken
// for the two incidents this cost.
//
// The account leaves the pool just as completely as before — GORM filters
// soft-deleted rows out of every Find/First, so lease, sweep, placement and
// pool health stop seeing it without any change at their call sites.
func AdminClaudeTokenDelete(c *gin.Context) {
	email := strings.TrimSpace(strings.ToLower(c.Param("email")))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}
	if err := common.DB.Where("email = ?", email).Delete(&models.ClaudeQuotaToken{}).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "delete token: "+err.Error())
		return
	}
	// Snapshots are NOT cascaded. They are the only record of how long this
	// account's tokens actually lived, which is what distinguishes a mid-life
	// revocation from an ordinary expiry when the next account dies.
	log.Printf("claude-pool: %s removed from the pool (tombstoned — row and snapshots retained for forensics)", email)
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok"})
}

// AdminClaudeTokenHistory returns the forensic snapshots recorded for a
// pooled account — one row per quarantine and per re-add that cleared one.
//
// GET /api/v1/admin/claude-token/:email/history  (RequireAdmin)
//
// This is the read side of snapshotHistory: before it existed, the verdict
// in claude_quota_tokens.revoke_reason (LOST-RESPONSE SUSPECTED /
// REVOKED-UPSTREAM / SECOND-HOLDER OR UPSTREAM REVOCATION) only survived
// until the next re-add, which is also an operator's own recovery step —
// so diagnosing a quarantine after the fact meant racing the fix. This
// endpoint is what makes that unnecessary going forward.
func AdminClaudeTokenHistory(c *gin.Context) {
	email := strings.TrimSpace(strings.ToLower(c.Param("email")))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}
	var rows []models.ClaudeQuotaTokenHistory
	if err := common.DB.Where("email = ?", email).
		Order("recorded_at DESC").Limit(50).Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "query history: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": gin.H{"email": email, "history": rows}})
}

// AdminClaudeTokenLabel updates a pooled account's field-box Label and/or its
// ClaudePool assignment. Despite the name (kept for URL/route stability —
// this is the endpoint an operator already knows), it now handles two
// ORTHOGONAL axes: Label (egress network routing) and PoolID (who may draw
// on this account) — see models/claude_quota.go's PoolID doc for why they
// must never be conflated.
//
// PATCH /api/v1/admin/claude-token/:email  {"label"?, "pool_id"?, "pool_sort_order"?}  (RequireAdmin)
//
// Moving an account between field boxes previously meant re-adding it through
// /code, which means re-running `claude auth login` and pasting OAuth tokens —
// an absurd cost for changing one string, and one that risks rotating a
// perfectly good credential. Label/pool are pure metadata; nothing about the
// token changes.
//
// An empty label is allowed and means "unlabelled": dispatch direct from the
// cluster. Callers should be aware that pointing a label at a box with no
// matching LUMID_CLAUDE_FIELD_RELAYS entry is NOT an error — claude-proxy falls
// through to direct dispatch — so the account keeps working while silently
// leaving from the wrong network. Check via_relay after any change.
//
// Moving an account to a DIFFERENT pool is placement-affecting, so this
// handler runs EnsureAssignments(true) for both the old and new pool
// synchronously after the write — bounded (single-digit accounts per pool
// today) — so the dashboard reflects the move immediately rather than
// waiting for the next reclaim tick.
func AdminClaudeTokenLabel(c *gin.Context) {
	email := strings.TrimSpace(strings.ToLower(c.Param("email")))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}
	var body struct {
		Label         *string `json:"label"`
		PoolID        *string `json:"pool_id"`
		PoolSortOrder *int    `json:"pool_sort_order"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if body.Label == nil && body.PoolID == nil && body.PoolSortOrder == nil {
		fail(c, http.StatusBadRequest, 1400, `body must set at least one of "label", "pool_id", "pool_sort_order"`)
		return
	}
	var row models.ClaudeQuotaToken
	if err := common.DB.Where("email = ?", email).First(&row).Error; err != nil {
		fail(c, http.StatusNotFound, 1404, "account not found: "+email)
		return
	}
	updates := map[string]interface{}{}
	prevLabel, prevPool := row.Label, row.PoolID
	if body.Label != nil {
		label := strings.TrimSpace(*body.Label)
		if len(label) > 64 {
			fail(c, http.StatusBadRequest, 1400, "label too long (max 64)")
			return
		}
		updates["label"] = label
	}
	poolChanged := false
	if body.PoolID != nil {
		poolID := strings.ToLower(strings.TrimSpace(*body.PoolID))
		if !claudePoolIDPattern.MatchString(poolID) {
			fail(c, http.StatusBadRequest, 1400, "invalid pool_id")
			return
		}
		if common.DB.Where("id = ?", poolID).First(&models.ClaudePool{}).Error != nil {
			fail(c, http.StatusNotFound, 1404, "no such pool: "+poolID)
			return
		}
		updates["pool_id"] = poolID
		poolChanged = poolID != prevPool
	}
	if body.PoolSortOrder != nil {
		updates["pool_sort_order"] = *body.PoolSortOrder
	}
	if err := common.DB.Model(&row).Updates(updates).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "update account: "+err.Error())
		return
	}
	if body.Label != nil {
		label := updates["label"].(string)
		log.Printf("claude-token label: %s %q -> %q (relay configured: %v)", email, prevLabel, label, claudeLabelRoutes(label))
	}
	if poolChanged {
		newPool := updates["pool_id"].(string)
		log.Printf("claude-token pool: %s %q -> %q", email, prevPool, newPool)
		if err := EnsureAssignments(true); err != nil {
			log.Printf("claude-pool: post-move placement refresh failed: %v", err)
		}
	}
	resp := gin.H{"email": email, "updated": updates}
	if body.Label != nil {
		label := updates["label"].(string)
		// Surfaced so a caller can see immediately whether this label actually
		// routes, rather than discovering it later from via_relay. central is a
		// deliberate cluster-direct egress, so it reports configured.
		resp["relay_configured"] = claudeLabelRoutes(label)
	}
	ok(c, "ok", resp)
}

// InternalClaudeTokenLease hands the claude-proxy service the healthiest
// pooled account's decrypted access token.
//
// POST /api/v1/internal/claude-token/lease  (RequireBridge)
// Body (all optional): {"prefer_email": "...", "exclude": ["...", ...]}
//
// Selection: prefer_email if usable, else lowest 5h utilization among accounts
// whose latest snapshot isn't critical (5h exceeded). Accounts with a stale
// (>5 min) or missing snapshot are probed via refreshSnapshot — which also
// auto-refreshes an expired access token. Unusable accounts are skipped.
// hrwScore is the rendezvous-hashing (HRW) weight for a (user, account) pair,
// uniformly distributed in [0,1) and stable for the life of both identifiers.
//
// Rendezvous rather than `index % len(accounts)` on purpose: modulo reshuffles
// EVERY user the moment an account is added or removed, which would move the
// whole org's traffic to new IPs at once — the exact "many identities changing
// origin together" signal the field-box work exists to avoid. HRW moves only
// ~1/N of users when the pool changes.
//
// It is also stateless, so claude-proxy's two replicas agree without sharing a
// round-robin counter.
func hrwScore(userSub, email string) float64 {
	h := sha256.Sum256([]byte(userSub + "\x00" + strings.ToLower(email)))
	// Top 53 bits → exactly representable as float64 in [0,1).
	return float64(binary.BigEndian.Uint64(h[:8])>>11) / float64(uint64(1)<<53)
}

// InternalClaudeAccountBench records a pool-wide cooldown for a pooled account,
// reported by claude-proxy when Anthropic returned 401/403 for it.
//
// Why this lives here rather than in the proxy: the proxy's bench is an
// in-process map, so with CLAUDE_PROXY_REPLICAS=2 only the pod that observed the
// failure stopped using the account. The sibling kept leasing it and kept
// presenting the same bad credential to Anthropic — the exact re-probing that
// claude-proxy's authFailCooldown was written to prevent, and that hardens a
// suspension rather than containing it. Identity is where every replica already
// agrees on pool state, so the bench belongs here.
//
// seconds <= 0 releases the bench, including a `dead` one — the proxy only ever
// sends seconds<=0 from one call site (main.go, ModifyResponse), gated on an
// ACTUAL non-error response from api.anthropic.com for that account
// (resp.StatusCode < 400) via noteAccountSuccess. That is unfalsifiable proof
// the credential is live: a truly dead/revoked token cannot produce a 200.
//
// This used to be a one-way ratchet ("dead bench held; re-add the account to
// restore it"), on the theory that a full 3-strike streak was strong enough
// evidence to require a human before trusting the account again. Reversed
// 2026-08-19 after it caused a real outage: ac2@nati hit a false 3-streak
// during a token-refresh race (three probes all replayed the SAME stale
// sticky-cached access token — see the leaseByKey comment in claude-proxy —
// while fresh leases on the account kept succeeding the whole time), got
// marked bench_dead at 17:02:14, and then served a real 200 thirty-six seconds
// later and hundreds more overnight. Because the dashboard had no way to ever
// un-say "dead — re-add", an operator reading it hours later, with no way to
// see the overnight successes, deleted the (perfectly healthy) account —
// collapsing the pool to one already-quota-exhausted account and taking
// lum.id/claude down. A proven-live credential must not stay flagged dead.
// Benches are still extend-only for EXTENDING (seconds>0), so a short probe
// bench from one replica can never shorten a longer one already set by the
// other — that part is unchanged.
// AdminClaudeAccountDrain pauses or resumes a pooled account from lum.id/code.
//
// POST /api/v1/admin/claude-account/drain  {email, draining, reason}
//
// A PAUSE IS NOT A BENCH, and the difference is the whole feature. A bench is a
// timed cooldown claude-proxy reports after Anthropic refuses a credential; it
// expires on its own and, because the proxy REHOMEs a session whose home is
// benched beyond sessionPinMaxWait, it moves live conversations onto a sibling
// subscription. That is the 2026-08-16 ac7 shape.
//
// A drain instead:
//   - removes the account from placement TARGETS, so nobody is newly homed;
//   - keeps lease-time serving whoever is already homed or session-pinned there,
//     so conversations finish where they started;
//   - never expires — only a human resumes it.
//
// Users leave as they go idle, on the normal placement cadence. Sessions still
// live when drainPinGrace runs out are moved to a sibling, one split each:
// claude-proxy learns of the pause from the quota-report response and from
// prefer_paused on the lease, and moves them straight away (see
// claude_pause.go). A pause is guaranteed to take effect, at a bounded cost.
//
// ADMIN, not super_admin — the same level as deleting an account, which an admin
// can already do. Gating a reversible pause more tightly than an irreversible
// delete is incoherent, and in practice it just hid the control from the people
// who run the pool. Contrast claude-pool/reset-window, which is super_admin
// because it hands out budget; this only stops an account taking new work.
func AdminClaudeAccountDrain(c *gin.Context) {
	var body struct {
		Email    string `json:"email"`
		Draining *bool  `json:"draining"`
		Reason   string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}
	// Pointer so "absent" is a client bug rather than silently meaning resume —
	// a mis-serialised field must not un-pause an account.
	if body.Draining == nil {
		fail(c, http.StatusBadRequest, 1400, "draining (true|false) required")
		return
	}

	var row models.ClaudeQuotaToken
	if err := common.DB.Where("email = ?", email).First(&row).Error; err != nil {
		fail(c, http.StatusNotFound, 1404, "no such pooled account")
		return
	}

	was := row.DrainingSince
	if !*body.Draining {
		if err := common.DB.Model(&row).Updates(map[string]interface{}{
			"draining_since": nil, "drain_reason": "", "drain_overridden_at": nil,
		}).Error; err != nil {
			fail(c, http.StatusInternalServerError, 1500, "persist resume: "+err.Error())
			return
		}
		log.Printf("claude-pool: %s RESUMED by operator (was paused since %v) — it becomes a placement target on the next tick",
			email, was)
		ok(c, "ok", gin.H{"email": email, "draining": false, "was_draining_since": was})
		return
	}

	if row.DrainingSince != nil {
		// Idempotent: keep the original timestamp so "paused 40m ago" stays
		// true and a double-click cannot restart the clock. Checked BEFORE the
		// guard: re-confirming a pause that already exists must not 409 just
		// because the siblings have since filled up.
		ok(c, "ok", gin.H{"email": email, "draining": true, "since": row.DrainingSince, "unchanged": true,
			"enforced_at": pauseEnforcedAt(row)})
		return
	}

	// Refuse a pause that cannot take effect. Pausing the last usable account
	// does not drain the pool: placement has no target and the lease backstop
	// serves the paused account anyway, so the operator gets a control that
	// silently does nothing. "Usable" is pool-scoped and quota-aware (see
	// pauseGuard). The old check counted any non-revoked account in ANY pool,
	// which let ac5 be paused on 2026-11-25 with ac4 at 98% on 7d as its only
	// sibling besides ylu.
	refuse, warn, gerr := pauseGuard(row)
	if gerr != nil {
		fail(c, http.StatusInternalServerError, 1500, "count servable: "+gerr.Error())
		return
	}
	if refuse != "" {
		fail(c, http.StatusConflict, 1409, refuse)
		return
	}

	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 512 {
		reason = reason[:512]
	}
	now := time.Now()
	if err := common.DB.Model(&row).Updates(map[string]interface{}{
		"draining_since": now, "drain_reason": reason, "drain_overridden_at": nil,
	}).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "persist drain: "+err.Error())
		return
	}
	log.Printf("claude-pool: %s PAUSED by operator (%s) — no new placements; users already homed there keep being served until they go idle",
		email, reason)
	// Run placement NOW rather than waiting up to assignmentTTL (10m, and
	// per-process so worse with replicas). The first wave of already-idle users
	// should move while the operator is still looking at the page — a pause that
	// appears to do nothing for ten minutes reads as broken. GET_LOCK-serialised,
	// so forcing it is safe.
	EnsureAssignments(true)
	row.DrainingSince = &now
	if warn != "" {
		log.Printf("claude-pool: %s pause WARNING: %s", email, warn)
	}
	ok(c, "ok", gin.H{"email": email, "draining": true, "since": now, "reason": reason,
		"enforced_at": pauseEnforcedAt(row), "warning": warn})
}

func InternalClaudeAccountBench(c *gin.Context) {
	var body struct {
		Email   string `json:"email"`
		Seconds int    `json:"seconds"`
		Dead    bool   `json:"dead"`
		Reason  string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}

	var row models.ClaudeQuotaToken
	if err := common.DB.Where("email = ?", email).First(&row).Error; err != nil {
		fail(c, http.StatusNotFound, 1404, "no such pooled account")
		return
	}

	if body.Seconds <= 0 {
		wasDead := row.BenchDead
		common.DB.Model(&row).Updates(map[string]interface{}{
			"bench_until": nil, "bench_reason": "", "bench_dead": false,
		})
		if wasDead {
			log.Printf("claude-pool: %s bench_dead CLEARED — proxy reported a live success, overriding the earlier dead verdict", email)
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "benched": false})
		return
	}

	until := time.Now().Add(time.Duration(body.Seconds) * time.Second)
	// Extend-only: never let a 30s probe bench from one replica cut short a 6h
	// dead bench already recorded by the other.
	if row.BenchUntil != nil && row.BenchUntil.After(until) {
		until = *row.BenchUntil
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 512 {
		reason = reason[:512]
	}
	updates := map[string]interface{}{"bench_until": until, "bench_reason": reason}
	if body.Dead {
		updates["bench_dead"] = true
	}
	if err := common.DB.Model(&row).Updates(updates).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "persist bench: "+err.Error())
		return
	}
	if body.Dead && !row.BenchDead {
		log.Printf("claude-pool: %s BENCHED pool-wide until %s (%s) — re-add the account to restore it",
			email, until.Format(time.RFC3339), reason)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "benched": true, "until": until, "dead": body.Dead || row.BenchDead})
}

// InternalClaudeAccountMidLife401 records that claude-proxy was refused on a
// FRESHLY LEASED access token — the serving-path half of the pre-expiry-401
// signal.
//
// Why this exists, and why it is not folded into the bench report above.
//
// pre_expiry_401_at had exactly one writer: refreshSnapshot, which sets it just
// before calling tryRefreshToken. That is too late to be a warning. When the
// probe is the discoverer and the refresh then fails, the marker and the
// quarantine are written in the same call — at_risk and quarantined go from 0
// to 1 together and nobody is ever paged during the window when the cheap fix
// ("find the other holder") still exists. Worse, refreshSnapshot only sets it
// when jwtExpiry() can prove the token had life left; our own 45-minute sweep
// means the probe usually meets a token that has aged out naturally, so the
// branch is skipped and the signal is never written at all. That is exactly
// what happened on 2026-08-21: both quarantine lines read caller=snapshot-probe
// with no (pre-expiry-401) marker, and at_risk was 0 throughout.
//
// claude-proxy is the earliest and by far the highest-volume 401 detector in
// the system — it serves thousands of requests against every account, where the
// probe touches each one every couple of minutes. On 2026-08-21 it saw ac2@nati
// refused at 19:28:41; identity's probe did not find out until 19:32:55. Those
// four minutes were available and unused.
//
// The signal is deliberately NARROW: the proxy calls this only for a 401 whose
// upstream body says the access token was REVOKED, and only after its rotation
// excuse has declined to absorb it — i.e. the proxy re-leased, got a token
// identity considers current, and was refused on that. A token we just leased
// being refused is a mid-life refusal by definition, which is why this can set
// the same column refreshSnapshot does without widening its meaning.
//
// Separate from /claude-account/bench on purpose. That handler's seconds<=0
// path RELEASES a bench, including a dead one, and its semantics were the
// subject of a real outage (see its comment); overloading it with a
// signal-only mode would put an evidence write behind a branch nobody wants to
// re-reason about. It also could not carry this signal anyway: the proxy
// reports a bench only once it goes pool-wide, and the first genuine revoked
// 401 — the one that matters — benches locally and is never reported.
//
// Never quarantines and never benches. It writes evidence; the operator and
// the at-risk alert decide what to do with it.
func InternalClaudeAccountMidLife401(c *gin.Context) {
	var body struct {
		Email  string `json:"email"`
		Detail string `json:"detail"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email == "" {
		fail(c, http.StatusBadRequest, 1400, "email required")
		return
	}

	var row models.ClaudeQuotaToken
	if err := common.DB.Where("email = ?", email).First(&row).Error; err != nil {
		fail(c, http.StatusNotFound, 1404, "no such pooled account")
		return
	}
	// An already-quarantined family has nothing left to warn about, and
	// stamping it would only restart the 6h at-risk window on a dead account.
	if row.RevokedAt != nil {
		c.JSON(http.StatusOK, gin.H{"ok": true, "recorded": false, "reason": "already quarantined"})
		return
	}

	at := time.Now()
	reason := truncStr("claude-proxy: refused on a freshly leased access token: "+
		strings.TrimSpace(body.Detail), 500)
	// Fresh signal = no previous mark, or the previous one has aged out of the
	// alert window. Re-stamping inside the window keeps the alert alive (the
	// condition is still true) but must not re-log on every request of a burst.
	fresh := row.PreExpiry401At == nil || at.Sub(*row.PreExpiry401At) >= preExpiry401Window
	if err := common.DB.Model(&row).Updates(map[string]interface{}{
		"pre_expiry_401_at":     at,
		"pre_expiry_401_reason": reason,
	}).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "persist mid-life 401: "+err.Error())
		return
	}
	if fresh {
		log.Printf("claude-quota: %s: access token REFUSED mid-life on the SERVING path (claude-proxy) — "+
			"the family is being invalidated by something other than our rotation; "+
			"find the other holder before it quarantines: %s", email, reason)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "recorded": true, "fresh": fresh})
}

// sessionPinPrefer resolves the cross-replica session pin: which pooled
// account last served this session, for a pod that has no memory of it.
//
// SCOPED TO THE CALLER, and that is the whole reason it is a function. The
// session key is x-claude-code-session-id — a value the CLIENT sends, on a
// request identity has already authenticated as somebody else's. Matching on
// it alone made this an unauthenticated lookup into a table of other people's
// account bindings: present someone else's id and their account came back as
// your prefer_email. Pool scoping keeps that from crossing pools (candidates
// are WHERE pool_id = ?, and an account belongs to exactly one pool), but
// inside a pool it still let one user steer another's session onto their
// subscription.
//
// Rows written before user_sub existed carry "", and are matched only for a
// caller that sends no sub — the same legacy shape, not a wildcard.
func sessionPinPrefer(sessionKey, userSub string) string {
	if sessionKey == "" {
		return ""
	}
	var b models.ClaudeSessionBinding
	if common.DB.Where("session_key = ? AND user_sub = ?", sessionKey, userSub).First(&b).Error != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(b.Email))
}

func InternalClaudeTokenLease(c *gin.Context) {
	var body struct {
		PreferEmail string   `json:"prefer_email"`
		UserSub     string   `json:"user_sub"`
		SessionKey  string   `json:"session_key"`
		Exclude     []string `json:"exclude"`
		// PoolIDHint — optional, extracted by claude-proxy from a
		// "claude-pool:<id>" scope on the caller's own PAT (identity never
		// sees that PAT on this internal-bridge call, only what claude-proxy
		// chooses to forward). Additive: an older claude-proxy that never
		// sends it falls straight through resolveUserPool to the user's
		// primary pool, i.e. today's exact behavior. A hint naming a pool the
		// user is NOT a member of is logged and ignored, never trusted blind —
		// identity, not claude-proxy, owns membership truth.
		PoolIDHint string `json:"pool_id_hint"`
	}
	_ = c.ShouldBindJSON(&body) // empty body is fine

	excluded := map[string]bool{}
	for _, e := range body.Exclude {
		excluded[strings.ToLower(strings.TrimSpace(e))] = true
	}
	prefer := strings.ToLower(strings.TrimSpace(body.PreferEmail))
	sessionKey := truncStr(strings.TrimSpace(body.SessionKey), 128)

	// SHARED SESSION PIN. The caller's own prefer_email always wins — it is that
	// pod's live binding and it knows things this table does not (whether the
	// session is mid-wait, whether the home was just benched). This only fills in
	// when the caller has NO memory of the session, which is exactly the two holes
	// an in-memory pin cannot cover: the sibling replica seeing the session for the
	// first time, and every pod after a rollout. See models.ClaudeSessionBinding.
	//
	// Excluded accounts are skipped rather than deleted: an exclusion is a
	// momentary condition (in-flight ceiling, a transient bench), not evidence the
	// binding is wrong. Deleting here would let one busy moment permanently
	// re-home a conversation, which is the 2026-08-16 regression.
	if prefer == "" && sessionKey != "" {
		if e := sessionPinPrefer(sessionKey, body.UserSub); e != "" && !excluded[e] {
			prefer = e
		}
	}

	// Keep placements current: no-op unless the table is stale (assignmentTTL)
	// AND the pool is genuinely skewed. Errors are non-fatal — a stale
	// assignment still routes correctly, it is just less well balanced.
	if err := EnsureAssignments(false); err != nil {
		log.Printf("claude assignment refresh: %v", err)
	}

	poolID, poolMode := resolveUserPool(body.UserSub, body.PoolIDHint)

	var rows []models.ClaudeQuotaToken
	if err := common.DB.Where("pool_id = ?", poolID).Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "query tokens: "+err.Error())
		return
	}

	type cand struct {
		row  models.ClaudeQuotaToken
		snap *models.ClaudeQuotaSnapshot
	}
	// Why each row was passed over. A caller that gets nothing back needs to know
	// WHICH constraint bound, because the operator response is different for each:
	// quota frees itself on a rolling window, a bench expires on a timer, but a
	// QUARANTINE is terminal until a human re-adds the account. Collapsing all
	// three into one "no account with available quota" is what let a fully
	// quarantined pool masquerade as a busy one on 2026-08-13 — every user was
	// told to retry in 5 minutes, for a day, against a pool that could never
	// recover on its own.
	var nExcluded, nQuarantined, nBenched, nExhausted, nDraining int
	// Paused accounts skipped this pass, kept for the availability fallback below.
	var drainFallback []models.ClaudeQuotaToken
	// preferPaused: the caller's prefer_email (its live session's home) was
	// passed over because an operator paused it and the pin grace is over.
	// Sent back as prefer_paused so claude-proxy moves the session straight
	// away. Otherwise the proxy reads "identity gave me someone else" as "home
	// is busy" and refuses the user for sessionPinMaxWait (2 min) first, which
	// is what everyone still on ac5 hit on 2026-11-25. usedBackstop: the
	// lease came from drainFallback below.
	preferPaused, usedBackstop := false, false

	var cands []cand
	for _, row := range rows {
		if excluded[row.Email] {
			nExcluded++
			continue
		}
		// Quarantined family — its access token dies with the refresh token,
		// so it can't serve proxy traffic. Skip until re-added.
		if row.RevokedAt != nil {
			nQuarantined++
			continue
		}
		// Benched pool-wide after Anthropic 401/403'd it for some proxy replica.
		// Honouring it here is what makes the bench apply to every replica
		// instead of only the pod that saw the failure.
		if row.BenchUntil != nil && time.Now().Before(*row.BenchUntil) {
			nBenched++
			continue
		}
		// OPERATOR-PAUSED (draining). Closed to newcomers, still open to whoever
		// is already here.
		//
		// The exception is the entire point. Refusing a user their own home for
		// >= sessionPinMaxWait makes claude-proxy fire PIN RELEASED and rebind
		// the session to a sibling — subscription B picking up turn N of a
		// conversation it never saw, with no prompt-cache history. That is the
		// suspension signal a pause is supposed to remove, so a pause that
		// caused it would be strictly worse than doing nothing. Placement moves
		// these users off as they go idle; the drain finishes on its own.
		// `prefer` and ONLY `prefer` — not the user's assigned home.
		//
		// `prefer` is the live session's account: claude-proxy sends it for any
		// session it holds a binding for, and identity fills it from
		// ClaudeSessionBinding above when the proxy cannot (sibling replica, or
		// after a rollout). So it is exactly the set of conversations already in
		// flight, which is exactly what a graceful pause protects.
		//
		// Honouring the ASSIGNED HOME instead would defeat the drain and then
		// entrench it. A user homed here who opens a BRAND-NEW conversation has
		// no binding and no pin — nothing is in flight, so nothing needs
		// protecting — yet the account would take the new session anyway. Worse,
		// that traffic keeps them inside activeUsers(30m), so placementWrites
		// keeps deferring their move, so their home never changes, so the next
		// new session lands here too. The drain would never finish.
		if row.DrainingSince != nil {
			// The pin exception is TIME-BOXED — see drainPinGrace. Unbounded, it
			// makes the pause cosmetic: the binding refreshes on every serve, so
			// an actively-worked session holds a paused account open forever.
			pinned := row.Email == prefer && time.Since(*row.DrainingSince) < drainPinGrace
			if !pinned {
				nDraining++
				drainFallback = append(drainFallback, row)
				if row.Email == prefer {
					preferPaused = true
				}
				continue
			}
		}
		var snap models.ClaudeQuotaSnapshot
		var sp *models.ClaudeQuotaSnapshot
		if common.DB.Where("email = ?", row.Email).Order("ts DESC, id DESC").Take(&snap).Error == nil {
			sp = &snap
		}
		// Skip accounts that are unusable on a fresh snapshot: severity=critical
		// OR genuinely exhausted on either window (≥98%). The window check is
		// load-bearing — an account can sit at 7d=100% with severity only
		// "warning", and leasing it wastes a request that Anthropic 429s (no
		// weekly budget), which then cascades the whole retry loop. A stale
		// snapshot falls through to the re-probe below.
		// An exhausted snapshot outlives quotaCacheTTL (see
		// exhaustedSnapshotStillTrue). Without this, a stale-but-still-true
		// exhausted row fell through to the live re-probe below, so slowing the
		// background sweep would only have relocated those probes onto the lease
		// path — inline, on a user's latency, and just as synthetic.
		if snapshotIsExhausted(sp, time.Now()) {
			nExhausted++
			continue
		}
		cands = append(cands, cand{row, sp})
	}

	// AVAILABILITY BACKSTOP: a pause must never be able to cause an outage.
	//
	// The admin endpoint refuses to pause the last un-paused account, but that
	// only checks the pool as it stands at the moment of the click. Pause one of
	// three, then have the other two quarantine overnight, and this loop yields
	// zero candidates while a perfectly good credential sits in drainFallback —
	// a hard 503 for everyone, caused by a control whose whole purpose was to be
	// safe. Same doctrine as servableAccounts' never-return-empty fallback:
	// serving from a paused account is a degraded state, refusing everyone is an
	// incident. Loud, because the operator needs to know their pause is not
	// being honoured.
	if len(cands) == 0 && len(drainFallback) > 0 {
		log.Printf("claude-lease: every usable account is PAUSED (%d) — serving a paused account rather than refusing; resume one or add capacity",
			len(drainFallback))
		usedBackstop = true
		for _, row := range drainFallback {
			var snap models.ClaudeQuotaSnapshot
			var sp *models.ClaudeQuotaSnapshot
			if common.DB.Where("email = ?", row.Email).Order("ts DESC, id DESC").Take(&snap).Error == nil {
				sp = &snap
			}
			cands = append(cands, cand{row, sp})
		}
		nDraining = 0
	}

	// Order (ascending key, lowest picked first): "use it or lose it", driven by
	// the SCARCE window — the 7d weekly budget.
	//   1. prefer_email — explicit stickiness (the proxy also caches leases
	//      per-user for prompt-cache locality; honor a real match).
	//   2. Among usable accounts (both windows below the ceiling), prefer the one
	//      whose 7d window resets SOONEST: its unused weekly allocation is wiped
	//      at that reset and can never be reclaimed, so drain the nearest-due
	//      weekly budget first. The 5h window refreshes every few hours, so its
	//      tail-waste is negligible next to a week's budget — it's only a
	//      tiebreaker when two accounts share a 7d reset.
	//   3. Near-exhausted on EITHER window (≥ ceiling) → back: 7d-spent means no
	//      weekly budget left; 5h-spent means it 429s immediately this window
	//      (it re-enters when its 5h resets). Ordered least-spent-first.
	//   4. No snapshot → probe last.
	// The key packs these into disjoint numeric bands so the ordering is total.
	// nearExhaustCeiling is package-level (see below) so PLACEMENT can honour
	// the same threshold this valve enforces. When only the valve knew about
	// it, placement kept homing users onto an account lease-time would always
	// refuse, and those users silently egressed from someone else's box.
	// Reset-bias tuning. Only accounts below resetBiasMaxPct on the 7d window
	// are worth pulling extra users onto (above it there is little to reclaim,
	// and it would race the exhaustion valve).
	const (
		resetBiasWindowHrs = 12.0
		resetBiasMaxPct    = 70.0
	)
	// Conservative-mode fill order, computed once per request (not memoized
	// long-term — one extra indexed query alongside the `rows` query above is
	// cheap, matching this handler's existing per-request-query style).
	// Position lookups fall back to "unknown -> last" so an account outside
	// this ordering (shouldn't happen — cands is already pool_id-scoped) never
	// wins by accident.
	var conservativePos map[string]int
	if poolMode == models.ClaudePoolModeConservative {
		if ordered, oerr := conservativeOrder(poolID); oerr == nil {
			conservativePos = make(map[string]int, len(ordered))
			for i, email := range ordered {
				conservativePos[email] = i
			}
		} else {
			log.Printf("claude-lease[%s]: conservativeOrder failed, falling back to distributed ordering: %v", poolID, oerr)
		}
	}
	sortKey := func(cd cand) float64 {
		if cd.row.Email == prefer {
			return -1
		}
		if cd.snap == nil {
			return 2e9 // probe cost — behind everything with a snapshot
		}
		s := cd.snap
		// Band 3: near-exhausted on either window — last resort, least-spent first.
		// Applies REGARDLESS of mode: a conservative pool's "current" account
		// still needs to sort last once it is genuinely unusable, which is
		// exactly what triggers the roll to the next account in fixed order.
		if s.FiveHourPct >= nearExhaustCeiling || s.SevenDayPct >= nearExhaustCeiling {
			worst := s.FiveHourPct
			if s.SevenDayPct > worst {
				worst = s.SevenDayPct
			}
			return 1e9 + worst
		}
		// CONSERVATIVE MODE: no load/HRW spreading at all — the entire ordering
		// is this account's fixed position (ClaudeQuotaToken.PoolSortOrder,
		// then CreatedAt), the SAME order placement's conservativeOrder
		// computes, so lease-time and placement never disagree about "the
		// order." An account this pass didn't find a position for (shouldn't
		// happen) sorts last within this band rather than winning by accident.
		if conservativePos != nil {
			pos, ok := conservativePos[cd.row.Email]
			if !ok {
				pos = len(conservativePos)
			}
			return 3e8 + float64(pos)
		}
		// ── Band 2 (primary): per-user HRW assignment ────────────────────────
		//
		// Each user has a stable "home" account, so one subscription is used by
		// a small, stable set of people from one field-box IP. The 2026-08-04
		// suspensions came from the opposite shape: 8 accounts each serving 4-6
		// distinct users, fully interleaved (see claude-proxy's incident doc).
		// Field boxes fixed the IP dimension; this fixes the identity fan-out.
		//
		// Requires user_sub. Without it (older claude-proxy that doesn't send
		// it yet) every user would hash identically and land on one account, so
		// fall through to the legacy soonest-7d-reset ordering instead — that
		// keeps behaviour correct during a staged rollout.
		if body.UserSub != "" {
			// BALANCED ASSIGNMENT (supersedes rendezvous hashing). The user's
			// account is a persisted, load-balanced placement — see
			// claude_balance.go. HRW is kept only as the fallback for a user with
			// no row yet, so a brand-new caller still gets a deterministic,
			// spread-out home instead of piling onto whoever sorts first.
			if want := assignedAccount(poolID, body.UserSub); want != "" {
				if cd.row.Email == want {
					return 50 // assigned home — ahead of everything but prefer_email
				}
				// Not home: still a valid fallback if home is excluded/benched,
				// but ranked behind it. HRW orders the fallbacks so the choice is
				// deterministic across replicas.
				return 200 + (1 - hrwScore(body.UserSub, cd.row.Email))
			}
			hrw := hrwScore(body.UserSub, cd.row.Email)

			// Reset bias: a 7d window that resets with budget unspent wipes
			// that budget for good. As an account nears its reset while still
			// underused, pull a GROWING DETERMINISTIC FRACTION of users onto
			// it — never all of them at once, which would itself be a mass
			// origin change. `hrw < pull` selects a pull-sized stable subset,
			// and because hrw is fixed per (user, account) the same users move
			// first every time rather than the assignment churning.
			if r7 := models.ResetAt(s.SevenDayReset); !r7.IsZero() && s.SevenDayPct < resetBiasMaxPct {
				hrsLeft := time.Until(r7).Hours()
				if hrsLeft < 0 {
					hrsLeft = 0
				}
				if hrsLeft < resetBiasWindowHrs {
					urgency := 1 - hrsLeft/resetBiasWindowHrs // →1 at reset
					unused := (resetBiasMaxPct - s.SevenDayPct) / resetBiasMaxPct
					if pull := urgency * unused; hrw < pull {
						return 0 + (1 - hrw) // urgent band, ahead of home
					}
				}
			}
			return 100 + (1 - hrw) // home band: best HRW weight wins
		}

		// Legacy ordering (no user_sub): soonest 7d reset first. Key = seconds
		// until the 7d window resets (due-now → 0 → highest priority), with the
		// 5h reset as a sub-second tiebreaker that can never override it.
		if sd := models.ResetAt(s.SevenDayReset); !sd.IsZero() {
			r7 := time.Until(sd).Seconds()
			if r7 < 0 {
				r7 = 0
			}
			r5 := 0.0
			if fh := models.ResetAt(s.FiveHourReset); !fh.IsZero() {
				if v := time.Until(fh).Seconds(); v > 0 {
					r5 = v
				}
			}
			return r7 + r5/1e6 // r7 ∈ [0, ~604800]; r5/1e6 ≤ 0.018 → tiebreak only
		}
		// Usable but no 7d reset timestamp — behind timed accounts, ahead of
		// near-exhausted; most-7d-headroom first.
		return 9e8 + s.SevenDayPct
	}
	for i := 1; i < len(cands); i++ {
		for j := i; j > 0 && sortKey(cands[j]) < sortKey(cands[j-1]); j-- {
			cands[j], cands[j-1] = cands[j-1], cands[j]
		}
	}

	for _, cd := range cands {
		row := cd.row
		token, err := common.DecryptGrant(row.ValueEncrypted)
		if err != nil {
			continue
		}
		// Never lease a credential that is about to expire. claude-proxy now caps
		// its lease cache at the token's own expiry, so handing out a nearly-dead
		// token would give it a lease that is stale on arrival and send it back
		// here on the very next request — a lease storm in place of the 401 storm
		// this pairing exists to remove. Rotate first (coalesced, so a burst of
		// callers still produces one exchange) and lease the result.
		if tokenExpiringSoon(token) {
			newTok, err := tryRefreshToken(&row, "lease")
			if err != nil {
				log.Printf("claude-lease: %s: token near expiry and refresh failed: %v — skipping", row.Email, err)
				continue
			}
			token = newTok
		}
		snap := cd.snap
		if snap == nil || time.Since(snap.Ts) >= quotaCacheTTL {
			fresh, err := refreshSnapshot(&row, token)
			if err != nil {
				continue // dead token with no working refresh — skip
			}
			snap = fresh
			if snap.Severity == "critical" || snap.FiveHourPct >= 98 || snap.SevenDayPct >= 98 {
				continue
			}
			// refreshSnapshot may have rotated the access token — re-read.
			var r2 models.ClaudeQuotaToken
			if common.DB.Where("email = ?", row.Email).First(&r2).Error == nil {
				if t2, err := common.DecryptGrant(r2.ValueEncrypted); err == nil {
					token = t2
				}
			}
		}
		// access_token_exp lets claude-proxy bound its lease cache by the life of
		// the credential inside it rather than by a fixed TTL. Without it a cached
		// lease kept presenting a token this service had since rotated — every
		// rotation invalidates the previous access token immediately — so each
		// rotation produced a burst of "OAuth access token has been revoked" 401s
		// from whichever leases were still holding the old one. Zero when the
		// token carries no parseable exp; the proxy falls back to its fixed TTL.
		var tokenExp int64
		if exp := jwtExpiry(token); !exp.IsZero() {
			tokenExp = exp.Unix()
		}
		// Remember which account served this session, for whichever pod sees it
		// next. Written on every successful lease rather than only on the first:
		// the account CAN legitimately change (a bench, a pin release), and a
		// stale row would then hand the next pod an answer the pin has already
		// moved on from.
		if sessionKey != "" {
			now := time.Now()
			common.DB.Save(&models.ClaudeSessionBinding{
				SessionKey: sessionKey,
				Email:      row.Email,
				UserSub:    truncStr(body.UserSub, 64),
				CreatedAt:  now,
				LastSeenAt: now,
			})
		}
		// Mark the account in use, so the background loops know it is not
		// dormant. Throttled: dormancy is judged in hours, so a write per lease
		// would be pure churn on the row claude-proxy's bench reporter already
		// writes to most often.
		if usedBackstop && row.DrainingSince != nil {
			noteDrainOverride(row.Email, time.Now())
		}
		if row.LastLeasedAt == nil || time.Since(*row.LastLeasedAt) > leaseStampThrottle {
			at := time.Now()
			common.DB.Model(&row).Update("last_leased_at", at)
			row.LastLeasedAt = &at
		}
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "ok",
			"data": gin.H{
				"email":            row.Email,
				"access_token":     token,
				"access_token_exp": tokenExp,
				"five_hour_pct":    snap.FiveHourPct,
				"seven_day_pct":    snap.SevenDayPct,
				"severity":         snap.Severity,
				"label":            row.Label,
				// The pool this lease was scoped by. claude-proxy caches a
				// lease per session for up to 30 minutes and cannot otherwise
				// tell that the caller has since moved pools — the candidate
				// scoping below happened once, when the lease was issued.
				"pool_id": poolID,
				// Operator-pause signals, read by claude-proxy cp-<sha> and
				// later (an older proxy ignores unknown fields):
				//   paused: this account is paused, and the lease is either a
				//     session inside its pin grace or the backstop.
				//   prefer_paused: the session's home was refused because it
				//     is paused. Move the session now; do not wait for it.
				//   lease_ttl_sec: cache this lease for at most this long, so
				//     a lease on a paused account cannot outlive the grace or
				//     a backstop moment. 0 means no cap.
				"paused":        row.DrainingSince != nil,
				"prefer_paused": preferPaused && row.Email != prefer,
				"lease_ttl_sec": pauseLeaseTTL(row, time.Now(), usedBackstop),
			},
		})
		return
	}

	// Nothing leasable. Say which constraint bound, so the caller can tell a
	// wait-it-out condition from one that needs a human.
	//
	// A quarantine is only the BINDING constraint when nothing else could have
	// recovered on its own: if even one account is merely quota-exhausted or
	// benched, waiting genuinely does help and the retryable wording is correct.
	// Only when every non-excluded account is quarantined is retrying futile.
	// The leading `pool_state=` token is the MACHINE contract with claude-proxy;
	// the prose after it is for humans reading logs. Keep them separate: the
	// counts that follow necessarily mention every constraint by name
	// ("quarantined=0"), so a consumer matching on a bare word would classify a
	// perfectly ordinary dry pool as a quarantined one. Match the token, not the
	// vocabulary.
	breakdown := fmt.Sprintf("total=%d quarantined=%d benched=%d exhausted=%d excluded=%d draining=%d",
		len(rows), nQuarantined, nBenched, nExhausted, nExcluded, nDraining)
	if nQuarantined > 0 && nBenched == 0 && nExhausted == 0 {
		// Deliberately does NOT contain "available quota": claude-proxy's legacy
		// path keys off that phrase, and this state must not reach users as a
		// quota problem they can retry away.
		log.Printf("claude-lease: pool UNAVAILABLE — every account quarantined (%s); re-add with a fresh `claude auth login`", breakdown)
		fail(c, http.StatusServiceUnavailable, 1503,
			"pool_state=quarantined no pooled account usable: all accounts quarantined — operator re-add required ("+breakdown+")")
		return
	}
	// SATURATION, not exhaustion. If the only reason nothing was leasable is
	// that the CALLER excluded every account — each at its per-account in-flight
	// ceiling, or locally benched by the proxy — then quota is untouched and the
	// accounts are merely busy. A freed slot returns in SECONDS.
	//
	// Reporting this as quota_exhausted told users "out of quota — retry in ~5
	// minutes" while the pool's own snapshots read 8% and 25% of their 5h
	// windows at severity normal (measured 2026-08-16, breakdown
	// "exhausted=0 excluded=2"). Wrong cause, and retry advice off by ~60x, on a
	// condition the caller could not act on because nothing was exhausted. The
	// real constraint was 2 accounts x 4 in-flight = 8 concurrent slots org-wide.
	//
	// Deliberately omits "available quota" for the same reason the quarantine
	// branch does — but note that alone is NOT sufficient: claude-proxy's
	// classifier also matches a bare "1503", which every refusal here carries.
	// It ranks this state out explicitly (isPoolSaturated), so this change and
	// claude-proxy cp-<sha> are a matched pair. Against an older proxy this
	// still reads as a quota problem — no worse than before, just not yet fixed.
	if nExcluded > 0 && nQuarantined == 0 && nBenched == 0 && nExhausted == 0 {
		fail(c, http.StatusServiceUnavailable, 1503,
			"pool_state=saturated no pooled account currently free: every candidate is at its "+
				"in-flight ceiling — retry shortly ("+breakdown+")")
		return
	}
	fail(c, http.StatusServiceUnavailable, 1503,
		"pool_state=quota_exhausted no pooled account with available quota ("+breakdown+")")
}

// AdminClaudeUserUsage lists per-user pool consumption over the fixed 5h/7d
// windows anchored in claude_pool_windows — the per-PAT/user counterpart of
// the account quota table.
//
// GET /api/v1/admin/claude-user-usage  (RequireAdmin)
// claudeUserUsageCache: the table is computed at most once per claudeUserUsageTTL and shared by every viewer. The
// bulk query scans a week of usage_events (~340k rows, 6-11 s on the data node, 2026-11-29) and the DB connection's
// readTimeout is 10 s, so an uncached call per viewer every 2 min turned into intermittent 500s — and /code then
// silently showed no per-user table at all. A failed refresh serves the last good table (marked stale) instead.
var (
	claudeUserUsageMu     sync.Mutex
	claudeUserUsageData   gin.H
	claudeUserUsageAt     time.Time
	claudeUserUsageBusy   bool
	claudeUserUsageTTL    = 60 * time.Second
	claudeUserUsageMaxAge = 30 * time.Minute
)

// AdminClaudeUserUsage serves the per-user pool table from the shared cache; ?fresh=1 forces a recompute.
func AdminClaudeUserUsage(c *gin.Context) {
	fresh := c.Query("fresh") == "1"
	claudeUserUsageMu.Lock()
	data, at, busy := claudeUserUsageData, claudeUserUsageAt, claudeUserUsageBusy
	if !fresh && data != nil && (time.Since(at) < claudeUserUsageTTL || busy) {
		claudeUserUsageMu.Unlock()
		ok_(c, "ok", withCacheAge(data, at, false)) // fresh enough, or another request is already refreshing
		return
	}
	if busy && data == nil {
		// Nothing cached yet and a compute is already running: do NOT start another. After a restart every poll used to
		// start its own week-long scan; each outlived the 10 s read timeout inside MySQL, the cache never filled, and
		// 22 of them (up to 10 min old) pinned the data node's CPU and slowed every page (2026-12-17).
		claudeUserUsageMu.Unlock()
		c.Header("Retry-After", "30")
		fail(c, http.StatusServiceUnavailable, 1503, "the per-user table is being computed, retry in a minute")
		return
	}
	claudeUserUsageBusy = true
	claudeUserUsageMu.Unlock()

	d, err := claudeUserUsageCompute()

	claudeUserUsageMu.Lock()
	claudeUserUsageBusy = false
	if err == nil {
		claudeUserUsageData, claudeUserUsageAt = d, time.Now()
	}
	data, at = claudeUserUsageData, claudeUserUsageAt
	claudeUserUsageMu.Unlock()
	if err != nil {
		if data != nil && time.Since(at) < claudeUserUsageMaxAge {
			ok_(c, "ok", withCacheAge(data, at, true))
			return
		}
		fail(c, http.StatusInternalServerError, 1500, err.Error())
		return
	}
	ok_(c, "ok", withCacheAge(d, time.Now(), false))
}

// withCacheAge copies the cached table and says how old it is, so the page can show "as of" instead of guessing.
func withCacheAge(d gin.H, at time.Time, stale bool) gin.H {
	out := gin.H{}
	for k, v := range d {
		out[k] = v
	}
	out["computed_at"] = at.UTC().Format(time.RFC3339)
	out["stale"] = stale
	return out
}

// claudeUserUsageCompute builds the per-user pool table (the expensive part).
func claudeUserUsageCompute() (gin.H, error) {
	now := time.Now().UTC()
	far := now.AddDate(100, 0, 0)

	// One row per user who has ever committed a claude_proxy charge — a
	// claude_pool_windows row only exists once ClaudePoolCommit has run,
	// which only happens right after a usage_events row for that user was
	// created, so the INNER JOIN below never drops a real user.
	//
	// five_eff/seven_eff are each either the LIVE anchor (still within its
	// window) or the far-future sentinel — mirrors ClaudePoolUsage's
	// per-user logic, just computed once for the whole table instead of a
	// query per user. Model inclusion is left broader than poolCapApplies
	// deliberately (this admin table intentionally surfaces ALL claude_proxy
	// spend per user, not just what counts against the pool cap).
	rows := []struct {
		UserSub       string
		Email         string
		Role          string
		FiveTokens    int
		SevenTokens   int
		ClaudeFive    int
		ClaudeSeven   int
		OpusFive      int
		OpusSeven     int
		RawInput      int
		RawOutput     int
		RawCacheRead  int
		RawCacheWrite int
		CostCents     int
		Reqs          int
		// True rolling windows, anchor-independent. See the query comment.
		Trailing4hRaw       int
		Trailing7dRaw       int
		Trailing4hWeighted  int
		Trailing7dWeighted  int
		Trailing7dReqs      int
		Trailing4hClaudeRaw int
		Trailing7dClaudeRaw int
		LastTs              time.Time
	}{}
	// Model-weighted, using the SAME shared expression the gate uses. If this
	// table and ClaudePoolUsage disagreed about how much someone has drawn, the
	// dashboard would show a user comfortably inside their cap while the proxy
	// 429s them — the same class of bug as the 5h/4h window skew.
	// Trailing bounds for the anchor-independent totals.
	trail4h := now.Add(-common.ClaudePoolShortWindow())
	trail7d := now.Add(-7 * 24 * time.Hour)

	wsql := common.ClaudeWeightedTokensSQL("ue.")
	// Claude-only weighted draw: the same expression gated to claude-* models.
	// The 4h/7d bars reflect POOLED CLAUDE ONLY (the gate's enforcePoolQuota
	// exempts deepseek/on-prem from the cap), so the dashboard must not show
	// OpenRouter/on-prem drawing against the Claude budget.
	claudeOnly := `CASE WHEN ue.model LIKE 'claude-%' THEN 1 ELSE 0 END`
	err := common.DB.Raw(fmt.Sprintf(`
		SELECT /*+ MAX_EXECUTION_TIME(9500) */ ue.user_sub                             AS user_sub,
		       COALESCE(u.email, ue.user_sub)                                           AS email,
		       COALESCE(u.role, '')                                                     AS role,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.five_eff  THEN %[1]s ELSE 0 END), 0) AS five_tokens,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN %[1]s ELSE 0 END), 0) AS seven_tokens,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.five_eff  THEN %[1]s * %[2]s ELSE 0 END), 0) AS claude_five,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN %[1]s * %[2]s ELSE 0 END), 0) AS claude_seven,
		       -- Opus-only, same windows/weighting as the per-admin Opus cap
		       -- (common.ClaudePoolUsage / ClaudeOpusLimitsForRole).
		       COALESCE(SUM(CASE WHEN ue.ts >= w.five_eff  AND ue.model LIKE 'claude-opus%%' THEN %[1]s ELSE 0 END), 0) AS opus_five,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff AND ue.model LIKE 'claude-opus%%' THEN %[1]s ELSE 0 END), 0) AS opus_seven,
		       -- RAW totals alongside the weighted ones, so the quota number can be
		       -- reconciled against Anthropic's own record instead of taken on trust.
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN ue.input_tokens ELSE 0 END), 0)         AS raw_input,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN ue.output_tokens ELSE 0 END), 0)        AS raw_output,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN ue.cache_read_tokens ELSE 0 END), 0)    AS raw_cache_read,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN ue.cache_creation_tokens ELSE 0 END), 0) AS raw_cache_write,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN ue.cost_cents ELSE 0 END), 0)                      AS cost_cents,
		       COALESCE(SUM(CASE WHEN ue.ts >= w.seven_eff THEN 1 ELSE 0 END), 0)                                  AS reqs,
		       -- TRAILING totals: a true rolling 4h / 7d, independent of the anchor.
		       --
		       -- Everything above is WINDOW-scoped, which is right for the cap and
		       -- wrong for the question "how much has this person used". The window
		       -- opens on first charge and rolls only once fully elapsed, so a
		       -- continuously-active user's "7d" figure can cover as little as an
		       -- hour: measured 2026-08-24, admin@lum.id's 7d anchor was 18h old and
		       -- the column read 1.8B tokens against 6.6B actually used in seven
		       -- days -- understated 3.7x. Worse, an EXPIRED window contributes
		       -- nothing at all, so two users who had burned ~1.7B tokens between
		       -- them rendered as 0/0, i.e. indistinguishable from idle.
		       COALESCE(SUM(CASE WHEN ue.ts >= ? THEN ue.input_tokens + ue.output_tokens
		                        + ue.cache_read_tokens + ue.cache_creation_tokens ELSE 0 END), 0) AS trailing4h_raw,
		       COALESCE(SUM(CASE WHEN ue.ts >= ? THEN ue.input_tokens + ue.output_tokens
		                        + ue.cache_read_tokens + ue.cache_creation_tokens ELSE 0 END), 0) AS trailing7d_raw,
		       COALESCE(SUM(CASE WHEN ue.ts >= ? THEN %[1]s ELSE 0 END), 0) AS trailing4h_weighted,
		       COALESCE(SUM(CASE WHEN ue.ts >= ? THEN %[1]s ELSE 0 END), 0) AS trailing7d_weighted,
		       COALESCE(SUM(CASE WHEN ue.ts >= ? THEN 1 ELSE 0 END), 0)     AS trailing7d_reqs,
		       -- POOL-ONLY trailing totals. This table is "per-user POOL usage", and
		       -- the pool is the Anthropic accounts: enforcePoolQuota exempts
		       -- deepseek/on-prem, so counting it here overstates what the shared
		       -- resource actually bore. Measured 2026-08-24, suzhengy's headline
		       -- was 26%% non-pool traffic (1.7B of 6.5B tokens).
		       COALESCE(SUM(CASE WHEN ue.ts >= ? AND ue.model LIKE 'claude-%%'
		                    THEN ue.input_tokens + ue.output_tokens
		                       + ue.cache_read_tokens + ue.cache_creation_tokens ELSE 0 END), 0) AS trailing4h_claude_raw,
		       COALESCE(SUM(CASE WHEN ue.ts >= ? AND ue.model LIKE 'claude-%%'
		                    THEN ue.input_tokens + ue.output_tokens
		                       + ue.cache_read_tokens + ue.cache_creation_tokens ELSE 0 END), 0) AS trailing7d_claude_raw,
		       MAX(ue.ts)                                                               AS last_ts
		FROM   usage_events ue
		JOIN  (SELECT user_sub,
		              CASE WHEN five_hour_anchor + INTERVAL ? SECOND > ? THEN five_hour_anchor ELSE ? END AS five_eff,
		              CASE WHEN seven_day_anchor + INTERVAL 7 DAY > ? THEN seven_day_anchor ELSE ? END AS seven_eff
		       FROM   claude_pool_windows) w ON w.user_sub = ue.user_sub
		LEFT JOIN users u ON u.id = ue.user_sub
		-- LEAST must include the trailing bound too: the anchor can be far more
		-- recent than 7 days ago, and without this the trailing sums above would
		-- silently see only the rows the WINDOW already admitted -- reproducing
		-- the very understatement they exist to correct.
		WHERE  ue.kind = 'claude_proxy' AND ue.ts >= LEAST(w.five_eff, w.seven_eff, ?)
		GROUP  BY ue.user_sub, u.email`, wsql, claudeOnly),
		// ORDER IS BY POSITION IN THE SQL TEXT, not by logical grouping. The five
		// trailing placeholders sit in the SELECT list, which precedes the JOIN
		// subquery, so they bind FIRST. Appending them after the window args (the
		// obvious-looking thing) silently shifts every parameter by five and the
		// query still runs — it just returns wrong numbers. Caught by
		// TestAdminClaudeUserUsage_FixedWindowJoin, which saw an expired window
		// report 599 tokens instead of 0.
		trail4h, trail7d, trail4h, trail7d, trail7d, // SELECT: trailing sums (raw 4h/7d, weighted 4h/7d, reqs)
		trail4h, trail7d, // SELECT: pool-only trailing sums
		int(common.ClaudePoolShortWindow().Seconds()), now, far, now, far, // JOIN: window anchors
		trail7d). // WHERE: widened lower bound
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("query usage: %w", err)
	}

	// Per-model breakdown, anchor-bounded to the 7d window (same seven_eff
	// shape as above, recomputed inline since this is a separate query).
	modelRows := []struct {
		UserSub        string
		Model          string
		Tokens         int
		WeightedTokens int
		CostCents      int
	}{}
	common.DB.Raw(fmt.Sprintf(`
		SELECT /*+ MAX_EXECUTION_TIME(9500) */ ue.user_sub        AS user_sub,
		       COALESCE(ue.model, '')                             AS model,
		       -- RAW tokens, on the SAME basis for every model.
		       --
		       -- This used to be input+output only, which silently put Claude and
		       -- non-Claude rows on DIFFERENT footings in the same table: a Claude
		       -- Code turn is 90-95%% cache-read (see the proxy's meteredInput), so
		       -- omitting the cache columns showed Claude at a twentieth of its real
		       -- volume, while deepseek/kimi -- which do no prompt caching and carry
		       -- their whole prompt in input_tokens -- showed at ~100%%. Ranking one
		       -- against the other was therefore meaningless.
		       COALESCE(SUM(ue.input_tokens + ue.output_tokens
		                    + ue.cache_read_tokens + ue.cache_creation_tokens), 0) AS tokens,
		       -- Weighted quota units, the same expression the gate and the
		       -- top-level columns use, so per-model rows sum to the user total.
		       COALESCE(SUM(%[1]s), 0)                AS weighted_tokens,
		       COALESCE(SUM(ue.cost_cents), 0)                    AS cost_cents
		FROM   usage_events ue
		JOIN  (SELECT user_sub,
		              CASE WHEN seven_day_anchor + INTERVAL 7 DAY > ? THEN seven_day_anchor ELSE ? END AS seven_eff
		       FROM   claude_pool_windows) w ON w.user_sub = ue.user_sub
		WHERE  ue.kind = 'claude_proxy' AND ue.ts >= w.seven_eff
		GROUP  BY ue.user_sub, ue.model`, wsql),
		now, far).Scan(&modelRows)

	// Also find users who hold a claude:proxy (or wildcard) PAT used recently
	// — they show even if chargeUser failed (0/0 token rows).
	var patHolders []struct {
		UserSub    string
		Email      string
		Role       string
		LastUsedAt time.Time
	}
	common.DB.Raw(`
		SELECT t.user_id AS user_sub, u.email, COALESCE(u.role,'') AS role,
		       MAX(t.last_used_at) AS last_used_at
		FROM   tokens t
		JOIN   users u ON u.id = t.user_id
		WHERE  t.revoked_at IS NULL
		  AND  t.last_used_at >= ?
		  AND (t.scopes = '*'
		       OR t.scopes = 'claude:proxy'
		       OR t.scopes LIKE 'claude:proxy %'
		       OR t.scopes LIKE '% claude:proxy'
		       OR t.scopes LIKE '% claude:proxy %')
		GROUP  BY t.user_id, u.email, u.role`,
		now.Add(-7*24*time.Hour)).Scan(&patHolders)

	cap5, cap7 := common.ClaudePoolLimits()

	// Anchor rows, for the reset instants — a trivial small-table read
	// (claude_pool_windows has at most one row per user who's ever used the
	// pool, PK-indexed) plus a Go-side ClaudeWindowLive per row, replacing
	// the old oldest-event query entirely.
	var anchorRows []models.ClaudePoolWindow
	common.DB.Find(&anchorRows)

	type modelUsage struct {
		// Tokens is RAW tokens (input+output+cache), identical in meaning for
		// every model. WeightedTokens is the price-ratio quota unit that only
		// gates the Claude pool. Surfacing both is what keeps a Claude row and a
		// deepseek row comparable instead of accidentally an order of magnitude
		// apart -- see the query above.
		Tokens         int `json:"tokens_7d"`
		WeightedTokens int `json:"weighted_tokens_7d"`
		CostCents      int `json:"cost_cents_7d"`
	}
	type userUsage struct {
		Email string `json:"email"`
		// The user's role. Display surfaces need it because the Claude-pool
		// chrome — 4h/7d bars, reset clocks, window-reset buttons — is
		// meaningless for role `user`: aliasClaudeForRole rewrites their
		// sonnet/haiku to the in-house deepseek, so they never draw on the
		// pool at all and their bars are permanently empty.
		Role        string  `json:"role"`
		FiveHour    int     `json:"five_hour_tokens"`
		SevenDay    int     `json:"seven_day_tokens"`
		FiveHourPct float64 `json:"five_hour_pct"`
		SevenDayPct float64 `json:"seven_day_pct"`
		// Claude-only weighted draw (subset of FiveHour/SevenDay) + pct — the bars
		// reflect POOLED CLAUDE ONLY (the gate's enforcePoolQuota exempts
		// deepseek/on-prem from the cap), so the dashboard must not show
		// OpenRouter/on-prem drawing against the Claude budget. Full-window
		// numbers stay in five_hour_tokens/seven_day_tokens.
		ClaudeFive     int     `json:"claude_five_hour_tokens"`
		ClaudeSeven    int     `json:"claude_seven_day_tokens"`
		ClaudeFivePct  float64 `json:"claude_five_hour_pct"`
		ClaudeSevenPct float64 `json:"claude_seven_day_pct"`
		// Per-admin Opus cap (role=admin only; 0 limits = not capped): Opus-only
		// draw in the same windows as the gate, the caps, and whether it is used up.
		OpusFive       int                   `json:"opus_five_hour_tokens"`
		OpusSeven      int                   `json:"opus_seven_day_tokens"`
		OpusFiveLimit  int                   `json:"opus_five_hour_limit"`
		OpusSevenLimit int                   `json:"opus_seven_day_limit"`
		OpusExhausted  bool                  `json:"opus_exhausted"`
		CostCents7d    int                   `json:"cost_cents_7d"`
		Requests       int                   `json:"requests_7d"`
		LastTs         time.Time             `json:"last_ts"`
		FiveHourReset  string                `json:"five_hour_reset,omitempty"`
		SevenDayReset  string                `json:"seven_day_reset,omitempty"`
		Models         map[string]modelUsage `json:"models"`
		// Provider-grouped 7d subtotals: "claude" | "openrouter" | "onprem" →
		// {tokens_7d, cost_cents_7d}. Lets the dashboard show per-user provider
		// splits without the reader mentally summing model chips.
		Providers map[string]modelUsage `json:"providers"`
		// RAW 7d totals exactly as Anthropic reported them. five_hour_tokens and
		// seven_day_tokens above are the WEIGHTED quota unit (cache reads at a
		// tenth, model by price ratio), which is deliberately not a token count —
		// these are here so the two can be reconciled against Anthropic's record
		// rather than the quota number being taken on trust.
		// TRAILING totals — a true rolling 4h/7d, independent of the anchor.
		// The window-scoped figures above answer "how much of the cap is spent";
		// these answer "how much has this person used", which is what a reader
		// assumes a column labelled 7d means. They diverge sharply: a
		// continuously-active user's window can be hours old, and an EXPIRED
		// window contributes zero, rendering a heavy user as idle.
		Trailing4hTokens   int `json:"trailing_4h_tokens"`
		Trailing7dTokens   int `json:"trailing_7d_tokens"`
		Trailing4hWeighted int `json:"trailing_4h_weighted"`
		Trailing7dWeighted int `json:"trailing_7d_weighted"`
		Trailing7dReqs     int `json:"trailing_7d_requests"`
		// Pool-only (claude-*) trailing raw tokens — what the SHARED pool actually
		// bore. The fields above include deepseek/on-prem, which the cap exempts.
		Trailing4hClaudeTokens int `json:"trailing_4h_claude_tokens"`
		Trailing7dClaudeTokens int `json:"trailing_7d_claude_tokens"`
		// Age of each window in seconds, so a UI can say "7d (18h in)" rather
		// than presenting an 18-hour figure as if it covered seven days.
		FiveWindowAgeSec  int `json:"five_window_age_seconds"`
		SevenWindowAgeSec int `json:"seven_window_age_seconds"`
		RawInput          int `json:"raw_input_tokens_7d"`
		RawOutput         int `json:"raw_output_tokens_7d"`
		RawCacheRead      int `json:"raw_cache_read_tokens_7d"`
		RawCacheWrite     int `json:"raw_cache_creation_tokens_7d"`
		RawTotal          int `json:"raw_total_tokens_7d"`
		// THIS user's tier, which is what their pct above is computed against.
		// The top-level five_hour_tokens/seven_day_tokens are the default tier
		// and no longer describe every row: admins are uncapped and role `user`
		// carries LUMID_QUOTA_CLAUDE_USER_*. Render these per row, or the
		// dashboard silently attributes one tier's percentage to another.
		Cap5h        int  `json:"cap_5h"`
		Cap7d        int  `json:"cap_7d"`
		CapUnlimited bool `json:"cap_unlimited"`
		// Pool membership (many-to-many). PrimaryPool is the one used when no
		// PAT carries an explicit "claude-pool:<id>" scope override.
		Pools       []string `json:"pools,omitempty"`
		PrimaryPool string   `json:"primary_pool,omitempty"`
	}
	byUser := map[string]*userUsage{}
	for _, r := range rows {
		u, ok := byUser[r.UserSub]
		if !ok {
			u = &userUsage{Email: r.Email, Role: r.Role, Models: map[string]modelUsage{}, Providers: map[string]modelUsage{}}
			byUser[r.UserSub] = u
		}
		u.FiveHour = r.FiveTokens
		u.SevenDay = r.SevenTokens
		u.ClaudeFive = r.ClaudeFive
		u.ClaudeSeven = r.ClaudeSeven
		u.OpusFive, u.OpusSeven = r.OpusFive, r.OpusSeven
		u.OpusFiveLimit, u.OpusSevenLimit = common.ClaudeOpusLimitsForRole(r.Role)
		u.OpusExhausted = (u.OpusSevenLimit > 0 && u.OpusSeven >= u.OpusSevenLimit) ||
			(u.OpusFiveLimit > 0 && u.OpusFive >= u.OpusFiveLimit)
		u.RawInput, u.RawOutput = r.RawInput, r.RawOutput
		u.RawCacheRead, u.RawCacheWrite = r.RawCacheRead, r.RawCacheWrite
		u.RawTotal = r.RawInput + r.RawOutput + r.RawCacheRead + r.RawCacheWrite
		u.Trailing4hTokens = r.Trailing4hRaw
		u.Trailing7dTokens = r.Trailing7dRaw
		u.Trailing4hWeighted = r.Trailing4hWeighted
		u.Trailing7dWeighted = r.Trailing7dWeighted
		u.Trailing7dReqs = r.Trailing7dReqs
		u.Trailing4hClaudeTokens = r.Trailing4hClaudeRaw
		u.Trailing7dClaudeTokens = r.Trailing7dClaudeRaw
		u.CostCents7d = r.CostCents
		u.Requests = r.Reqs
		u.LastTs = r.LastTs
	}
	// Attach per-user reset times from the anchor table.
	for _, win := range anchorRows {
		u, ok := byUser[win.UserSub]
		if !ok {
			continue
		}
		// MUST be the configured short window, not a literal. This read is the
		// third of the three sites ClaudePoolShortWindow warns must never
		// disagree, and it was the one still hardcoded at 5h after the window
		// moved to 4h — so the admin usage table reported resets up to an hour
		// beyond the window that actually governs the budget (a user 23 min into
		// their window was shown "resets in 4h37m", which a 4h window can never
		// produce). Only the displayed reset was wrong; enforcement and the anchor
		// roll already used the configured length.
		if live, resetAt := common.ClaudeWindowLive(win.FiveHourAnchor, common.ClaudePoolShortWindow(), now); live {
			u.FiveHourReset = resetAt.UTC().Format(time.RFC3339)
			// How far INTO the window we are. Without this a reader cannot tell a
			// figure covering seven days from one covering seven minutes.
			u.FiveWindowAgeSec = int(now.Sub(win.FiveHourAnchor).Seconds())
		}
		if live, resetAt := common.ClaudeWindowLive(win.SevenDayAnchor, 7*24*time.Hour, now); live {
			u.SevenDayReset = resetAt.UTC().Format(time.RFC3339)
			u.SevenWindowAgeSec = int(now.Sub(win.SevenDayAnchor).Seconds())
		}
	}
	// Attach per-model breakdown + aggregate into provider subtotals.
	for _, mr := range modelRows {
		u, ok := byUser[mr.UserSub]
		if !ok {
			continue
		}
		m := u.Models[mr.Model]
		m.Tokens += mr.Tokens
		m.WeightedTokens += mr.WeightedTokens
		m.CostCents += mr.CostCents
		u.Models[mr.Model] = m
		// Provider grouping — same classification the chips use.
		p := u.Providers[string(common.ClassifyProvider(mr.Model))]
		p.Tokens += mr.Tokens
		p.WeightedTokens += mr.WeightedTokens
		p.CostCents += mr.CostCents
		u.Providers[string(common.ClassifyProvider(mr.Model))] = p
	}
	// Merge PAT holders who haven't charged tokens yet.
	for _, ph := range patHolders {
		if _, ok := byUser[ph.UserSub]; !ok {
			byUser[ph.UserSub] = &userUsage{
				Email:     ph.Email,
				Role:      ph.Role,
				LastTs:    ph.LastUsedAt,
				Models:    map[string]modelUsage{},
				Providers: map[string]modelUsage{},
			}
		}
	}
	// Pool membership, batched (one query for every user on this page) rather
	// than a lookup per row.
	subs := make([]string, 0, len(byUser))
	for sub := range byUser {
		subs = append(subs, sub)
	}
	var memberRows []models.ClaudePoolMember
	if len(subs) > 0 {
		common.DB.Where("user_sub IN ?", subs).Find(&memberRows)
	}
	poolsBySub := make(map[string][]string, len(subs))
	primaryBySub := make(map[string]string, len(subs))
	for _, m := range memberRows {
		poolsBySub[m.UserSub] = append(poolsBySub[m.UserSub], m.PoolID)
		if m.IsPrimary {
			primaryBySub[m.UserSub] = m.PoolID
		}
	}

	users := make([]userUsage, 0, len(byUser))
	for sub, u := range byUser {
		u.Pools = poolsBySub[sub]
		u.PrimaryPool = primaryBySub[sub]
		// Divide each user by THEIR OWN tier, not by the global. Caps are
		// role-tiered (admins uncapped, role `user` on LUMID_QUOTA_CLAUDE_USER_*),
		// so a single divisor mis-states everyone whose tier is not the default —
		// and this dashboard is what an operator reads to decide whether the pool
		// is under pressure. The role lookup is memoised (roleCache), so this is
		// a map hit per user, not a query per user.
		uCap5, uCap7 := common.ClaudePoolLimitsForUser(common.DB, sub)
		u.Cap5h = uCap5
		u.Cap7d = uCap7
		u.CapUnlimited = common.ClaudePoolIsUnlimited(uCap5)
		u.FiveHourPct = float64(u.FiveHour) / float64(uCap5) * 100
		u.SevenDayPct = float64(u.SevenDay) / float64(uCap7) * 100
		// Claude-only pcts power the bars so OpenRouter/on-prem don't draw
		// against the Claude budget on-screen. Divide by the same caps.
		u.ClaudeFivePct = float64(u.ClaudeFive) / float64(uCap5) * 100
		u.ClaudeSevenPct = float64(u.ClaudeSeven) / float64(uCap7) * 100
		users = append(users, *u)
	}
	// BUSIEST FIRST — by what they actually used, not by how full their window is.
	//
	// This sorted on FiveHourPct, which is WINDOW-SCOPED: ClaudePoolUsage returns
	// 0 outright when neither anchor is live. So the heaviest user on the
	// platform sank to the BOTTOM of the table the moment their window lapsed,
	// ranked below someone who had just started, and the person you most wanted
	// to see was the hardest to find. Same root cause as the 0% bar reading as
	// idle — the window answers "how much of the cap is spent", never "how busy
	// is this person".
	//
	// Rank on the TRAILING pooled-Claude figure instead: a true rolling 4h, then
	// 7d as the tiebreak for users quiet in the last few hours but heavy across
	// the week, then pct so the ordering stays total and deterministic across
	// replicas. Pool-only (claude-*) on purpose — this table is per-user POOL
	// usage, and ranking by deepseek volume would put the cheapest traffic on
	// top of a page about a scarce shared subscription.
	busier := func(a, b *userUsage) bool {
		if a.Trailing4hClaudeTokens != b.Trailing4hClaudeTokens {
			return a.Trailing4hClaudeTokens > b.Trailing4hClaudeTokens
		}
		if a.Trailing7dClaudeTokens != b.Trailing7dClaudeTokens {
			return a.Trailing7dClaudeTokens > b.Trailing7dClaudeTokens
		}
		if a.FiveHourPct != b.FiveHourPct {
			return a.FiveHourPct > b.FiveHourPct
		}
		return a.Email < b.Email
	}
	for i := 1; i < len(users); i++ {
		for j := i; j > 0 && busier(&users[j], &users[j-1]); j-- {
			users[j], users[j-1] = users[j-1], users[j]
		}
	}
	// ON-PREM SAVINGS — what the GB10-served share WOULD have cost if bought.
	//
	// Nothing new is measured here. usage_events.cost_cents already prices
	// non-Anthropic models at their metered rate rather than at zero (see
	// claude-proxy modelCostCents: "priced at the METERED rate the model would
	// cost if bought"), and ClassifyProvider already separates the locally
	// served id `deepseek-v4-flash` from the overflow id
	// `deepseek/deepseek-v4-flash-0731`. So the onprem bucket's cost IS the
	// counterfactual, and the openrouter bucket's cost is real spend. This just
	// names them, because an unlabelled "onprem: $X" reads as money SPENT — the
	// exact opposite of what it means.
	//
	// CAVEAT worth keeping in view: deepseek reports its whole prompt in
	// input_tokens (it does no cache accounting through this path), so the
	// counterfactual charges every token at full input price. A real OpenRouter
	// buyer would get prefix-cache reads at 1/5. Our own hit rate is ~97%, so if
	// that carried over, true avoided spend is materially LOWER than this figure
	// — treat it as an upper bound, which is why the field says so.
	var onPremSavingsCents, openRouterSpendCents int
	for _, u := range users {
		onPremSavingsCents += u.Providers[string(common.ProviderOnPrem)].CostCents
		openRouterSpendCents += u.Providers[string(common.ProviderOpenRouter)].CostCents
	}
	opusAdmin5, opusAdmin7 := common.ClaudeOpusLimitsForRole("admin")
	return gin.H{
		"users":            users,
		"five_hour_tokens": cap5,
		"seven_day_tokens": cap7,
		// Upper bound: no prefix-cache credit. See the comment above.
		"onprem_savings_cents_7d_max": onPremSavingsCents,
		// Same tokens valued with cache reads at 1/5 of input, the discount a
		// real buyer would get on this workload. The truth sits between.
		"onprem_savings_cents_7d_min": onPremSavingsCents / 5,
		// What the overflow actually cost, for the comparison that matters:
		// savings are only impressive next to what we still pay.
		"openrouter_spend_cents_7d": openRouterSpendCents,
		// The short window is env-tunable (LUMID_QUOTA_CLAUDE_SHORT_WINDOW)
		// and is no longer 5h, so the UI must render this rather than a
		// hardcoded "5h" — otherwise the dashboard silently lies the next
		// time the window moves. The JSON keys above keep their historical
		// five_hour_* names for wire compatibility.
		"short_window_label": shortWindowLabel(),
		// Per-admin Opus cap (role=admin), for the panel header.
		"opus_admin_five_hour_tokens": opusAdmin5,
		"opus_admin_seven_day_tokens": opusAdmin7,
	}, nil
}

// shortWindowLabel renders the per-user short window for display ("4h", "90m").
// Whole hours read as "4h"; anything else falls back to Go's duration string
// with the zero-value units trimmed.
func shortWindowLabel() string {
	d := common.ClaudePoolShortWindow()
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	if d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + "m"
	}
	return d.String()
}

// AdminClaudeAccountUsers reports how many distinct users are homed on each
// pooled account right now, straight from claude_user_assignments — the
// ground truth the user-count cap (ClaudeMaxUsersPerAccount) enforces
// against. Exists so the cap can be verified via API instead of a raw
// production DB query.
//
// GET /api/v1/admin/claude-account-users  (RequireAdmin)
func AdminClaudeAccountUsers(c *gin.Context) {
	rows := []struct {
		Account    string
		Label      string
		PoolID     string
		UserSub    string
		Email      string
		Load7d     int64
		AssignedAt time.Time
		Reason     string
	}{}
	err := common.DB.Raw(`
		SELECT a.account                     AS account,
		       COALESCE(t.label, '')         AS label,
		       COALESCE(t.pool_id, ?)        AS pool_id,
		       a.user_sub                    AS user_sub,
		       COALESCE(u.email, a.user_sub) AS email,
		       a.load_7d                     AS load_7d,
		       a.assigned_at                 AS assigned_at,
		       a.reason                      AS reason
		FROM   claude_user_assignments a
		LEFT JOIN users u ON u.id = a.user_sub
		LEFT JOIN claude_quota_tokens t ON t.email = a.account
		ORDER  BY a.account, a.assigned_at DESC`, models.DefaultClaudePoolID).Scan(&rows).Error
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "query assignments: "+err.Error())
		return
	}
	// Per-pool cap, not one global number: a "conservative" pool is DESIGNED
	// to legitimately concentrate up to its own ceiling (default 6) on one
	// account, which used to read as OverCap against the global distributed-
	// mode headcount gate (default 5) — a false alarm on the very feature
	// this dashboard exists to show working correctly.
	var pools []models.ClaudePool
	common.DB.Find(&pools)
	poolByID := make(map[string]models.ClaudePool, len(pools))
	for _, p := range pools {
		poolByID[p.ID] = p
	}
	capForPool := func(poolID string) int {
		p, ok := poolByID[poolID]
		if ok && p.Mode == models.ClaudePoolModeConservative {
			return conservativeCeiling(p) // 0 means unlimited here too
		}
		return common.ClaudeMaxUsersPerAccount()
	}

	type userEntry struct {
		UserSub    string    `json:"user_sub"`
		Email      string    `json:"email"`
		Load7d     int64     `json:"load_7d"`
		AssignedAt time.Time `json:"assigned_at"`
		Reason     string    `json:"reason"`
	}
	type accountGroup struct {
		Account   string      `json:"account"`
		Label     string      `json:"label,omitempty"`
		PoolID    string      `json:"pool_id,omitempty"`
		Cap       int         `json:"cap"`
		NUsers    int         `json:"n_users"`
		OverCap   bool        `json:"over_cap"`
		TotalLoad int64       `json:"total_load_7d"`
		Users     []userEntry `json:"users"`
	}
	byAccount := map[string]*accountGroup{}
	order := []string{}
	for _, r := range rows {
		g, ok := byAccount[r.Account]
		if !ok {
			g = &accountGroup{Account: r.Account, Label: r.Label, PoolID: r.PoolID}
			byAccount[r.Account] = g
			order = append(order, r.Account)
		}
		g.Users = append(g.Users, userEntry{
			UserSub: r.UserSub, Email: r.Email, Load7d: r.Load7d,
			AssignedAt: r.AssignedAt, Reason: r.Reason,
		})
		g.NUsers++
		g.TotalLoad += r.Load7d
	}

	// Deterministic account-name order (insertion sort — small N, avoids a new import).
	for i := 1; i < len(order); i++ {
		for j := i; j > 0 && order[j] < order[j-1]; j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}

	overCapAccounts := 0
	groups := make([]accountGroup, 0, len(order))
	for _, acct := range order {
		g := byAccount[acct]
		cap := capForPool(g.PoolID)
		g.Cap = cap
		if cap > 0 && g.NUsers > cap {
			g.OverCap = true
			overCapAccounts++
		}
		groups = append(groups, *g)
	}

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"accounts": groups,
			// configured_cap kept for wire compatibility with older callers —
			// now only meaningful for distributed-mode accounts; each row's
			// own "cap" field is authoritative (per-pool, per-mode).
			"configured_cap":    common.ClaudeMaxUsersPerAccount(),
			"over_cap_accounts": overCapAccounts,
		},
	})
}

// reportBody is the wire shape for the legacy bridge path.
type claudeQuotaReportBody struct {
	Email         string  `json:"email"          binding:"required"`
	FiveHourPct   float64 `json:"five_hour_pct"`
	SevenDayPct   float64 `json:"seven_day_pct"`
	FiveHourReset string  `json:"five_hour_reset"`
	SevenDayReset string  `json:"seven_day_reset"`
	Severity      string  `json:"severity"`
	Raw           string  `json:"raw"`
}

// POST /api/v1/internal/claude-quota/report  (RequireBridge)
func InternalClaudeQuotaReport(c *gin.Context) {
	var body claudeQuotaReportBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if body.Severity == "" {
		body.Severity = "normal"
	}
	snap := models.ClaudeQuotaSnapshot{
		Email:       body.Email,
		FiveHourPct: body.FiveHourPct,
		SevenDayPct: body.SevenDayPct,
		Severity:    body.Severity,
		Raw:         body.Raw,
	}
	if t, err := time.Parse(time.RFC3339, body.FiveHourReset); err == nil {
		snap.FiveHourReset = models.ResetPtr(t)
	}
	if t, err := time.Parse(time.RFC3339, body.SevenDayReset); err == nil {
		snap.SevenDayReset = models.ResetPtr(t)
	}
	if err := common.DB.Create(&snap).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "insert snapshot: "+err.Error())
		return
	}
	// Pause state rides back on the report. claude-proxy sends it about once
	// a minute for every account that is actually serving, which is exactly
	// the set whose cached leases matter. pause_enforced=true means the pin
	// grace is over: the proxy drops every cached lease on this account, so
	// its sessions re-lease and move. Without this, a cached lease kept a
	// paused account serving for up to leaseTTL (30m) after the grace, which
	// is about 20 of the ~50 minutes ac5 kept serving on 2026-11-25.
	//
	// A lookup failure answers false. That is the old behaviour (the lease
	// expires on its own), never a spurious eviction.
	data := gin.H{"paused": false, "pause_enforced": false}
	var row models.ClaudeQuotaToken
	if common.DB.Select("email", "draining_since").Where("email = ?", body.Email).First(&row).Error == nil {
		data["paused"] = row.DrainingSince != nil
		data["pause_enforced"] = pauseEnforced(row, time.Now())
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": data})
}

// ── proactive token refresh loop ───────────────────────────────────────────
//
// Claude OAuth access tokens expire in ~1 hour. StartTokenRefreshLoop starts
// a background goroutine that wakes every 12 hours and proactively exchanges
// every stored refresh token for a fresh access+refresh token pair, keeping
// the pool perpetually valid without any manual intervention.
//
// Only rows with a stored RefreshTokenEncrypted are processed; rows with only
// an access token are left alone (they must be re-added manually when they
// expire). Requests are staggered by 2 s to avoid simultaneous Anthropic hits.

// tokenRefreshInterval is how often the proactive loop sweeps all accounts.
// Claude OAuth access tokens expire in roughly 1 hour; 45 minutes ensures they
// are refreshed before expiry even if the proxy hasn't been used recently.
const tokenRefreshInterval = 45 * time.Minute

// claudeSessionBindingTTL matches claude-proxy's own sessionSeenTTL. Both bound
// the binding by LAST USE rather than age, because outliving the 30-minute token
// lease is the entire point.
const claudeSessionBindingTTL = 24 * time.Hour

// minHealthyPoolAccounts is the floor below which the sweep warns. Two is not a
// comfort level, it is the point at which losing one more account leaves the
// pool with a single credential serving every user.
const minHealthyPoolAccounts = 2

func StartTokenRefreshLoop() {
	go func() {
		// Small initial delay so the DB is ready and startup noise settles.
		time.Sleep(3 * time.Minute)
		for {
			proactiveRefreshAll()
			time.Sleep(tokenRefreshInterval)
		}
	}()
}

// jwtExpiry extracts the exp claim from a JWT without verifying the signature.
// Returns zero time on any parse error.
func jwtExpiry(rawToken string) time.Time {
	// sk-ant-oat01-<header>.<payload>.<sig> — strip vendor prefix.
	tok := rawToken
	if idx := strings.Index(rawToken, "eyJ"); idx != -1 {
		tok = rawToken[idx:]
	}
	parts := strings.SplitN(tok, ".", 3)
	if len(parts) < 2 {
		return time.Time{}
	}
	payload, err := base64DecodeJWT(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

// tokenExpiringSoon reports whether an access token is too close to expiry to be
// worth handing back in place of a rotation. An opaque token (no parseable exp)
// is treated as usable — the collapse guard's other arm already proved it was
// freshly written by another refresher.
func tokenExpiringSoon(rawToken string) bool {
	exp := jwtExpiry(rawToken)
	return !exp.IsZero() && time.Until(exp) < accessTokenMinLife
}

// accessTokenMinLife is the headroom a leased access token must still have. It
// bounds both the collapse guard above and the lease TTL claude-proxy derives
// from `access_token_exp`, so a lease can never outlive the credential inside it.
const accessTokenMinLife = 5 * time.Minute

func base64DecodeJWT(s string) ([]byte, error) {
	// JWT uses base64url without padding; add padding back.
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	// Replace url-safe chars.
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	return base64Stdlib.StdEncoding.DecodeString(s)
}

// claudeIdleAfter / claudeIdleHeartbeat govern DORMANCY — the pool's answer to
// the fact that every refresh exchange is a draw at the lost-response window
// that permanently kills a token family.
//
// Measured 2026-08-19: the sweep exchanged every account at every 45-minute
// tick, ~32 a day each, and ac5@mlsys took its full share while serving ZERO
// requests all day. The two gates that look like they prevent that — skip if the
// token has >2×tokenRefreshInterval of life left, damp if rotated within
// tokenRefreshInterval/2 — never fire, because the access token does not live
// that long. So an idle account was paying full quarantine exposure for a
// credential nobody was going to use.
//
// A dormant account is skipped by BOTH background loops. Gating only the token
// sweep would make things worse, not better: the snapshot sweeper probes with
// the ACCESS token every few minutes, so letting it expire would turn a
// 45-minute rotation into a 401-driven one every snapshot cycle.
//
// The heartbeat is what bounds the two risks of doing this at all:
//
//   - a refresh token left unused indefinitely might expire on its own (we do
//     not know Anthropic's TTL, and finding out by losing an account is the
//     wrong experiment);
//   - a standby account that has silently died is worth nothing, and dormancy
//     delays discovering it.
//
// Exchanging at least every claudeIdleHeartbeat caps both: the family is
// exercised well inside any plausible TTL, and "this standby still works" is
// never more than one heartbeat stale. At the defaults that is 4 exchanges a
// day instead of 32 — an 8× cut in exposure for the accounts that were getting
// nothing for it — while a busy account is completely unaffected.
var (
	claudeIdleAfter     = envDurationOr("CLAUDE_POOL_IDLE_AFTER", 2*time.Hour)
	claudeIdleHeartbeat = envDurationOr("CLAUDE_POOL_IDLE_HEARTBEAT", 6*time.Hour)
)

// accountIsDormant reports whether the background loops should leave an account
// alone this tick. Never true for an account in recent use, never true for one
// that has never been exchanged, and never true once the heartbeat is due.
//
// Self-healing: the lease path stamps LastLeasedAt, so an account wakes the
// instant it is used. The cost of waking is one inline refresh plus one inline
// snapshot probe on that first lease — the path that already exists for a cold
// account, paid once instead of avoided 32 times a day.
// dormancyFloor decides which accounts may actually be left alone this tick.
//
// accountIsDormant answers "is this account unused"; that is NOT the same
// question as "is it safe to let it go cold", and conflating the two was a real
// flaw in the first cut of dormancy. The accounts dormancy puts to sleep are
// BY DEFINITION the ones the pool fails over TO. On the live pool that meant
// one busy account hot and both reserves cold — so at the moment the busy one
// quarantined, every candidate needed an inline token refresh AND an inline
// snapshot probe before it could serve. That is exactly the cost
// snapshotRefreshInterval exists to avoid, and its own comment records what it
// looks like: inline re-probes serialize a fan-out burst and produced spurious
// "no pooled account with available quota" 503s on the tail.
//
// An out-of-quota account is the sharpest case. It is never leased, so it looks
// idle forever, while being precisely the reserve the pool is waiting on to
// come back. Its family stayed alive on the heartbeat, but its readiness did
// not, so the window rolling over would have been discovered the expensive way.
//
// So: keep at least minHealthyPoolAccounts accounts warm at all times, and only
// let the SURPLUS sleep. As the pool thins the reserves wake automatically —
// when the busy account is quarantined it leaves this population entirely, hot
// drops below the floor, and both reserves are promoted on the next tick.
//
// Ranking for promotion prefers accounts that could take a lease right now:
// not-exhausted before exhausted (an exhausted one cannot serve this minute
// however warm it is), then oldest-rotated, then email for determinism.
func dormancyFloor(rows []models.ClaudeQuotaToken, now time.Time) map[string]bool {
	// The exhaustion lookup is injected so the policy above can be tested
	// without a database; nothing else in it touches one.
	return dormancyFloorWith(rows, now, func(email string) bool {
		var snap models.ClaudeQuotaSnapshot
		if common.DB.Where("email = ?", email).Order("ts DESC, id DESC").Take(&snap).Error != nil {
			return false
		}
		return snapshotIsExhausted(&snap, now)
	})
}

func dormancyFloorWith(rows []models.ClaudeQuotaToken, now time.Time, isExhausted func(string) bool) map[string]bool {
	dormant := map[string]bool{}
	var candidates []models.ClaudeQuotaToken
	hot := 0
	for _, row := range rows {
		if accountIsDormant(&row, now) {
			candidates = append(candidates, row)
		} else {
			hot++
		}
	}
	if len(candidates) == 0 {
		return dormant
	}
	keepHot := minHealthyPoolAccounts - hot
	if keepHot < 0 {
		keepHot = 0
	}
	if keepHot > 0 {
		sort.Slice(candidates, func(i, j int) bool {
			a, b := candidates[i], candidates[j]
			if ea, eb := isExhausted(a.Email), isExhausted(b.Email); ea != eb {
				return !ea // usable reserves warm first
			}
			if a.RotatedAt != nil && b.RotatedAt != nil && !a.RotatedAt.Equal(*b.RotatedAt) {
				return a.RotatedAt.Before(*b.RotatedAt)
			}
			return a.Email < b.Email
		})
	}
	for i, row := range candidates {
		if i < keepHot {
			continue // held warm to satisfy the floor
		}
		dormant[row.Email] = true
	}
	return dormant
}

// leaseStampThrottle bounds how often the lease path rewrites last_leased_at.
// Far below claudeIdleAfter, so throttling can never make a busy account look
// dormant.
const leaseStampThrottle = 5 * time.Minute

func accountIsDormant(row *models.ClaudeQuotaToken, now time.Time) bool {
	if row.LastLeasedAt != nil && now.Sub(*row.LastLeasedAt) < claudeIdleAfter {
		return false // in use
	}
	if row.RotatedAt == nil {
		return false // never exchanged — a new account must get its first refresh
	}
	return now.Sub(*row.RotatedAt) < claudeIdleHeartbeat
}

func proactiveRefreshAll() {
	// Single-sweeper election across replicas: GET_LOCK with 0 timeout —
	// if the other pod is mid-sweep, skip this tick entirely. Every sweep
	// rotates every refresh token, so duplicate sweeps double the rotation
	// rate and widen the crash window where a rotated-but-unpersisted token
	// loses the family.
	_ = common.DB.Connection(func(tx *gorm.DB) error {
		var got int
		if err := tx.Raw("SELECT GET_LOCK('cqr:sweep', 0)").Scan(&got).Error; err != nil || got != 1 {
			log.Printf("token-refresh-loop: another replica is sweeping — skipping this tick")
			return nil
		}
		defer tx.Exec("DO RELEASE_LOCK('cqr:sweep')")
		sweepAllTokens()
		return nil
	})
}

// snapshotRefreshInterval is how often the background sweeper looks for stale
// account quota snapshots. Kept well under quotaCacheTTL so the lease path
// (InternalClaudeTokenLease) always finds a warm snapshot and never has to pay
// a ~1-2s live re-probe inline. Inline re-probes serialize a fan-out burst and
// widen the window where healthy accounts look saturated, which surfaced as
// spurious "no pooled account with available quota" 503s on the burst tail.
const snapshotRefreshInterval = 2 * time.Minute

// StartSnapshotRefreshLoop keeps every non-revoked account's quota snapshot warm
// in the background so leases stay on the fast (~10ms) cache path. Single-sweeper
// across replicas via the shared 'cqr:sweep' lock — which also serializes with
// the token sweep, since a snapshot probe can rotate the access token on a 401
// and concurrent rotations can lose the refresh-token family.
func StartSnapshotRefreshLoop() {
	go func() {
		time.Sleep(90 * time.Second) // let startup settle (token loop waits 3m)
		for {
			refreshAllSnapshots()
			time.Sleep(snapshotRefreshInterval)
		}
	}()
}

func refreshAllSnapshots() {
	_ = common.DB.Connection(func(tx *gorm.DB) error {
		var got int
		if err := tx.Raw("SELECT GET_LOCK('cqr:sweep', 0)").Scan(&got).Error; err != nil || got != 1 {
			// Another sweep (token or snapshot) holds it — try again next tick.
			return nil
		}
		defer tx.Exec("DO RELEASE_LOCK('cqr:sweep')")
		sweepStaleSnapshots()
		return nil
	})
}

// leaseExhaustPct is the per-window utilization at which the lease path refuses
// an account outright (see InternalClaudeTokenLease). Named so the probe-
// suppression rule below cannot drift away from the rule it is reasoning about.
const leaseExhaustPct = 98.0

// drainPinGrace bounds how long a PAUSED account keeps honouring an existing
// session pin.
//
// Without a bound the pause never takes effect. claude-proxy keys stickiness on
// x-claude-code-session-id, refreshes the binding on every serve, and keeps it
// across lease renewals by design ("what keeps a long session on one
// subscription"). A Claude Code session does not end while someone is working,
// so "let conversations finish" is unbounded: measured 2026-08-25, ac5 was
// paused with 0 users still ASSIGNED to it and was still taking 100% of traffic
// (144/144 requests, all via relay=nyc) because every one of them arrived with
// prefer=ac5.
//
// So the exception is time-boxed instead. Inside the window a live conversation
// is protected exactly as before; past it the account is refused even to its
// own preferrer, claude-proxy accrues sessionPinMaxWait (2 min of 429s with
// Retry-After) and then releases the pin and rebinds to a sibling — its normal
// "home never became servable" path, the same one an exhausted home uses.
//
// The cost is therefore bounded and predictable: at most one split per session
// still running when the window closes, plus a ~2 min tail. That is the trade
// an operator asked for: a pause that is guaranteed to take effect beats one
// that never splits a session but also never does anything.
//
// 30m matches activeSessionWindow, so it lines up with the definition of
// "active" that placement already uses.
var drainPinGrace = func() time.Duration {
	if v := strings.TrimSpace(os.Getenv("LUMID_CLAUDE_DRAIN_PIN_GRACE")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			return d
		}
	}
	return 30 * time.Minute
}()

// exhaustedSnapshotStillTrue reports whether a snapshot showing an exhausted
// window can still be believed past quotaCacheTTL.
//
// It can, and this is the whole basis of the fix. Utilization only ever RISES
// until its window resets, and anything that could raise it is traffic — which
// would itself refresh the snapshot, because claude-proxy reports the real
// rate-limit headers off live responses roughly once a minute per account. So
// "98%, resets Saturday" is still 98%-or-worse on Thursday, and an account that
// is already excluded stays excluded. Re-probing to rediscover that costs a
// synthetic /v1/messages call and learns nothing.
//
// WHY IT MATTERS BEYOND COST. The probe is a bare Go HTTP client — no
// User-Agent, none of the Claude Code identity that account's real traffic
// carries — and it egresses from the cluster, not from the account's field
// relay. On a BUSY account that is a rounding error hidden in real traffic. On
// an idle, exhausted account it is the ONLY thing the credential does: ac9@yao.lu
// spent its last ~6 hours emitting nothing but ~90 of these before its token
// family was revoked mid-life on 2026-08-18. Suppressing them removes the
// anomaly by removing the request, which is the only honest way to remove it.
//
// Returns false for a nil snapshot (nothing known — a probe is warranted) and
// false once the reset has passed (the window rolled; go find out what is true).
func exhaustedSnapshotStillTrue(snap *models.ClaudeQuotaSnapshot, now time.Time) bool {
	if snap == nil {
		return false
	}
	spent := func(pct float64, reset *time.Time) bool {
		r := models.ResetAt(reset)
		return pct >= leaseExhaustPct && !r.IsZero() && r.After(now)
	}
	return spent(snap.FiveHourPct, snap.FiveHourReset) ||
		spent(snap.SevenDayPct, snap.SevenDayReset)
}

// snapshotIsExhausted reports whether sp currently excludes its account from a
// lease — either a persisted exhaustion that hasn't rolled past its reset
// (exhaustedSnapshotStillTrue) or a fresh snapshot already at leaseExhaustPct.
// Factored out of the lease-candidate loop so InternalClaudePoolHealth can
// answer "would this account actually be leased right now" the same way the
// lease path does — see that endpoint's doc comment. Before this existed, the
// health endpoint counted an account as healthy purely on having a live
// refresh token, so a pool sitting on ONE genuinely servable account (the rest
// quarantined or ≥98% spent) still reported `healthy:true`, and opsagent's P0
// alert — which trusts that field verbatim — never fired.
func snapshotIsExhausted(sp *models.ClaudeQuotaSnapshot, now time.Time) bool {
	if exhaustedSnapshotStillTrue(sp, now) {
		return true
	}
	return sp != nil && time.Since(sp.Ts) < quotaCacheTTL &&
		(sp.Severity == "critical" || sp.FiveHourPct >= leaseExhaustPct || sp.SevenDayPct >= leaseExhaustPct)
}

// sweepStaleSnapshots refreshes any non-revoked account whose latest snapshot is
// missing, older than (quotaCacheTTL - snapshotRefreshInterval), or past a
// window reset — i.e. anything that would otherwise force the lease path to
// re-probe live. Probes are staggered to avoid a shared-egress IP burst.
func sweepStaleSnapshots() {
	var rows []models.ClaudeQuotaToken
	if err := common.DB.Where("revoked_at IS NULL").Find(&rows).Error; err != nil {
		log.Printf("snapshot-refresh-loop: db query failed: %v", err)
		return
	}
	staleAfter := quotaCacheTTL - snapshotRefreshInterval // 3m at defaults
	now := time.Now()
	dormantRows := dormancyFloor(rows, now)
	for _, row := range rows {
		// Dormant accounts are skipped here too, and this arm is the load-bearing
		// one. This loop probes with the ACCESS token; if the token sweep has
		// stopped refreshing a dormant account, probing it would 401 and trigger
		// a refresh every few minutes — turning an 8× reduction into a large
		// increase. Both loops share dormancyFloor so they can never disagree
		// about which accounts are being kept warm.
		if dormantRows[row.Email] {
			continue
		}
		var snap models.ClaudeQuotaSnapshot
		if common.DB.Where("email = ?", row.Email).Order("ts DESC, id DESC").Take(&snap).Error == nil {
			r5, r7 := models.ResetAt(snap.FiveHourReset), models.ResetAt(snap.SevenDayReset)
			resetPassed := (!r5.IsZero() && now.After(r5)) || (!r7.IsZero() && now.After(r7))
			// Known out of quota, window not yet rolled: the answer cannot have
			// changed, so do not go ask for it again.
			if exhaustedSnapshotStillTrue(&snap, now) {
				continue
			}
			if time.Since(snap.Ts) < staleAfter && !resetPassed {
				continue // still warm — leave it (also spares a rotation)
			}
		}
		token, err := common.DecryptGrant(row.ValueEncrypted)
		if err != nil {
			log.Printf("snapshot-refresh-loop: %s: decrypt err: %v — skipping", row.Email, err)
			continue
		}
		if _, err := refreshSnapshot(&row, token); err != nil {
			log.Printf("snapshot-refresh-loop: %s: probe failed: %v", row.Email, err)
		}
		time.Sleep(2 * time.Second) // stagger — avoid a shared-egress IP-burst 429
	}
}

func sweepAllTokens() {
	var rows []models.ClaudeQuotaToken
	if err := common.DB.
		Where("refresh_token_encrypted != '' AND revoked_at IS NULL").
		Find(&rows).Error; err != nil {
		log.Printf("token-refresh-loop: db query failed: %v", err)
		return
	}
	// Name them. A bare count told an operator that something was wrong but not
	// which account, so diagnosing a thin pool meant inferring identities from
	// traffic going quiet in the proxy logs.
	var quarantinedRows []models.ClaudeQuotaToken
	common.DB.Where("revoked_at IS NOT NULL").Find(&quarantinedRows)
	if len(quarantinedRows) > 0 {
		parts := make([]string, 0, len(quarantinedRows))
		for _, q := range quarantinedRows {
			parts = append(parts, fmt.Sprintf("%s (%s)", q.Email, q.RevokeReason))
		}
		log.Printf("token-refresh-loop: %d quarantined account(s) awaiting re-add: %s",
			len(quarantinedRows), strings.Join(parts, "; "))
	}

	// A pool this thin is one bad credential away from a total outage, and the
	// symptom (every user pinned to one account) is invisible from any single
	// request. Warn on the sweep so it lands before the outage does.
	//
	// Refreshable alone undercounts the risk: an account can hold a live
	// refresh token and still be unable to take a lease right now because it's
	// ≥98% spent on its 5h/7d window (snapshotIsExhausted — the same check
	// InternalClaudePoolHealth and the lease path use). Report servable so this
	// line and /internal/claude-pool/health can't tell two different stories.
	now := time.Now()
	exhaustedNow := 0
	for _, row := range rows {
		var snap models.ClaudeQuotaSnapshot
		if common.DB.Where("email = ?", row.Email).Order("ts DESC, id DESC").Take(&snap).Error == nil &&
			snapshotIsExhausted(&snap, now) {
			exhaustedNow++
		}
	}
	if servable := len(rows) - exhaustedNow; servable < minHealthyPoolAccounts {
		log.Printf("token-refresh-loop: WARNING pool is down to %d servable account(s) "+
			"(%d refreshable, %d exhausted; want servable >= %d) — re-add quarantined accounts "+
			"or wait out the exhausted window(s)", servable, len(rows), exhaustedNow, minHealthyPoolAccounts)
	}

	// Bound the session-binding table on the same clock the proxy uses in memory
	// (sessionSeenTTL). Cheap, and it rides a sweep that already holds the
	// single-sweeper lock, so it needs no scheduling of its own.
	if err := common.DB.Where("last_seen_at < ?", now.Add(-claudeSessionBindingTTL)).
		Delete(&models.ClaudeSessionBinding{}).Error; err != nil {
		log.Printf("token-refresh-loop: session-binding prune failed: %v", err)
	}

	if len(rows) == 0 {
		return
	}
	dormantRows := dormancyFloor(rows, now)
	for _, row := range rows {
		// Damping: if any refresher (a lease, a dashboard probe, the other
		// replica's earlier sweep) rotated this row recently, leave it alone —
		// each rotation is a fresh chance to lose the family.
		//
		// Damps on RotatedAt, never UpdatedAt: UpdatedAt is bumped by every write
		// to the row, and the busiest writer is claude-proxy's bench reporter. On
		// UpdatedAt this check inverted under load — the accounts being benched
		// most were the ones whose proactive refresh got deferred longest, so
		// their tokens drifted to expiry and the pool rediscovered it as a 401
		// burst. A row that has never rotated (nil) is always eligible.
		if row.RotatedAt != nil && time.Since(*row.RotatedAt) < tokenRefreshInterval/2 {
			continue
		}
		// Dormant AND surplus to the warm floor (see dormancyFloor): nobody is
		// leasing it, the family is still being exercised, and the pool has
		// enough warm reserves without it. Skip the draw.
		if dormantRows[row.Email] {
			log.Printf("token-refresh-loop: %s: dormant (no lease in %v, rotated %v ago) — skipping; "+
				"heartbeat exchange due in %v",
				row.Email, claudeIdleAfter,
				time.Since(*row.RotatedAt).Round(time.Minute),
				(claudeIdleHeartbeat - time.Since(*row.RotatedAt)).Round(time.Minute))
			continue
		}
		tok, err := common.DecryptGrant(row.ValueEncrypted)
		if err != nil {
			log.Printf("token-refresh-loop: %s: decrypt err: %v — skipping", row.Email, err)
			continue
		}
		// Only refresh if the token expires within 2 × the sweep interval
		// (i.e. within ~90 min). Tokens still valid for longer are left alone.
		if exp := jwtExpiry(tok); !exp.IsZero() && time.Until(exp) > 2*tokenRefreshInterval {
			log.Printf("token-refresh-loop: %s: exp in %v — skipping", row.Email, time.Until(exp).Round(time.Minute))
			continue
		}
		if _, err := tryRefreshToken(&row, "sweep"); err != nil {
			log.Printf("token-refresh-loop: %s: FAILED: %v", row.Email, err)
		} else {
			log.Printf("token-refresh-loop: %s: ok", row.Email)
		}
		time.Sleep(2 * time.Second)
	}
}
