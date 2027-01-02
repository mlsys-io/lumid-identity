package handler

// /api/v1/me/limits             — user-auth read; "today's totals + caps + reset"
// /api/v1/internal/usage/charge — bridge-auth atomic check + record
//
// Phase 0.6 (Tier-1 limits). See internal/common/quota.go for the
// underlying semantics. The picker (Python) calls the bridge endpoint
// at cycle-fire time + at every LLM/external-API call; the web UI calls
// the user endpoint to render the "free tier reached" banner on
// /app/loops.

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

// RequireBridge gates a route on the X-Bridge-Secret header matching the
// env-configured shared secret. Used for service-to-service paths the
// Python scheduler/picker hits — never exposed to the public surface.
//
// If LUMID_IDENTITY_BRIDGE_SECRET is empty (dev/operator-only mode), the
// gate refuses everything — operators must explicitly opt in to service
// callers. This keeps the endpoint from being a footgun on a fresh box
// where the env var simply wasn't set.
func RequireBridge() gin.HandlerFunc {
	return func(c *gin.Context) {
		want := os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET")
		if want == "" {
			fail(c, http.StatusServiceUnavailable, 1503, "bridge secret not configured")
			c.Abort()
			return
		}
		got := c.GetHeader("X-Bridge-Secret")
		if got == "" || got != want {
			fail(c, http.StatusUnauthorized, 1401, "invalid bridge secret")
			c.Abort()
			return
		}
		c.Next()
	}
}

// GET /api/v1/me/limits
//
// Returns the current user's today-totals + the active limit numbers +
// the next reset time. No write. Used by /app/loops to render the
// "Free tier reached" banner and "X cycles left today" hints.
func MeLimits(c *gin.Context) {
	userID, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	totals, err := common.FetchTodayTotals(common.DB, userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "fetch totals: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"today":    totals,
			"limits":   common.LimitsFor(common.DB, userID),
			"reset_at": common.NextResetAt().Format("2006-01-02T15:04:05Z07:00"),
		},
	})
}

// internalChargeBody is the wire shape for /internal/usage/charge.
// user_sub is passed explicitly because the bridge has no session;
// the caller (scheduler/picker) supplies it from the cycle's tenant root.
type internalChargeBody struct {
	UserSub      string `json:"user_sub"      binding:"required"`
	Kind         string `json:"kind"          binding:"required"`
	Endpoint     string `json:"endpoint,omitempty"`
	Model        string `json:"model,omitempty"`
	InputTokens  int    `json:"input_tokens,omitempty"`
	OutputTokens int    `json:"output_tokens,omitempty"`
	// RAW cached-input counts from claude-proxy, unweighted. Optional so an
	// older proxy that doesn't send them still charges correctly (it folds the
	// weighted total into input_tokens, which the read-time formula passes
	// through untouched).
	CacheReadTokens       int    `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens   int    `json:"cache_creation_tokens,omitempty"`
	CacheCreation1hTokens int    `json:"cache_creation_1h_tokens,omitempty"`
	Count                 int    `json:"count,omitempty"`
	CostCents             int    `json:"cost_cents,omitempty"`
	DryRun                bool   `json:"dry_run,omitempty"`
	RecordOnly            bool   `json:"record_only,omitempty"`
	Meta                  string `json:"meta,omitempty"`
	// Attribution (claude-proxy sends these from the bearer's run claims). A
	// run-credential caller cannot choose them: they come from its credential.
	App   string `json:"app,omitempty"`
	RunID string `json:"run_id,omitempty"`
}

// POST /api/v1/internal/usage/charge   (X-Bridge-Secret required)
//
// Atomic check-and-record. Returns {allowed, deny_reason?, today, limits, reset_at}.
// On allowed=true && dry_run=false, writes a usage_events row.
func InternalUsageCharge(c *gin.Context) {
	var body internalChargeBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !allowRunWrite(c, body.UserSub) || !runChargeAllowed(c, body) {
		return
	}
	if row := runCredentialOf(c); row != nil {
		body.App, body.RunID = row.App, row.ID
	}
	res, err := common.CheckAndCharge(common.DB, common.ChargeReq{
		UserSub:               body.UserSub,
		Kind:                  body.Kind,
		Endpoint:              body.Endpoint,
		Model:                 body.Model,
		InputTokens:           body.InputTokens,
		OutputTokens:          body.OutputTokens,
		CacheReadTokens:       body.CacheReadTokens,
		CacheCreationTokens:   body.CacheCreationTokens,
		CacheCreation1hTokens: body.CacheCreation1hTokens,
		Count:                 body.Count,
		CostCents:             body.CostCents,
		DryRun:                body.DryRun,
		RecordOnly:            body.RecordOnly,
		Meta:                  body.Meta,
		App:                   fleetClip(body.App, 128),
		RunID:                 fleetClip(body.RunID, 64),
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "charge: "+err.Error())
		return
	}
	if !body.DryRun {
		invalidateBudgetVerdict(body.UserSub, body.App)
	}
	// Return 200 regardless of allowed — the caller branches on res.allowed.
	// For the claude pool, piggyback the user's recording preference so the
	// proxy can skip shipping a transcript blob when the user opted out.
	if body.Kind == "claude_proxy" {
		// Window resets ride along so claude-proxy can rewrite the
		// anthropic-ratelimit-unified-* response headers with the CALLER's pool
		// budget. Without these the proxy would have to forward the pooled
		// ACCOUNT's reset, which belongs to a shared credential and tells the
		// user nothing about their own ceiling. Note `reset_at` above is the
		// daily counter roll, NOT these fixed pool windows — different clocks.
		// res.FiveHourReset/SevenDayReset already come straight out of
		// CheckAndCharge (backed by the anchor CheckAndCharge itself just
		// committed) — forwarding them here, rather than recomputing via a
		// second independent query, is what guarantees the allow/pct numbers
		// and the reset instant can never disagree.
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "ok",
			"data": gin.H{
				"allowed": res.Allowed, "deny_reason": res.DenyReason,
				"today": res.Today, "limits": res.Limits, "reset_at": res.ResetAt,
				"five_hour_pct": res.FiveHourPct, "seven_day_pct": res.SevenDayPct,
				"five_hour_reset": res.FiveHourReset, "seven_day_reset": res.SevenDayReset,
				"recording": recordingEnabled(body.UserSub),
				// Per-admin Opus cap (claude-proxy refuses Opus when opus_exhausted).
				// This map is built field by field, so new ChargeRes fields must be
				// added HERE too — omitting them silently disabled the Opus cap in prod.
				"opus_five_hour_used": res.OpusFiveHourUsed, "opus_seven_day_used": res.OpusSevenDayUsed,
				"opus_five_hour_limit": res.OpusFiveHourLimit, "opus_seven_day_limit": res.OpusSevenDayLimit,
				"opus_exhausted": res.OpusExhausted, "opus_window": res.OpusWindow, "opus_reset": res.OpusReset,
			},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok", "data": res,
	})
}
