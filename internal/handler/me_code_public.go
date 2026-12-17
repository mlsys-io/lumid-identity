package handler

// Read-only, REDACTED view of lum.id/code for every signed-in user.
//
// /code used to be admin-only. It is now open to anyone logged in, but a normal
// user must not learn: the pooled Claude accounts' emails/labels/pools, any
// error text from the probes, the OpenRouter/Vast balances, the direct Claude
// API keys, or the per-user/key tables. Hiding those in the SPA is not enough —
// the /admin/* routes behind them stay RequireAdmin — so this file serves only
// what a normal user is shown, from fields it whitelists one by one.
//
//	GET /api/v1/me/code/quota         pooled accounts as "Account N": % used + reset times
//	GET /api/v1/me/code/model-usage   throughput series (source=claude only)
//	GET /api/v1/me/code/token-totals  all-time / 30d token totals (aggregate)

import (
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// publicQuotaAccount is the whole of what a non-admin sees of one account.
// No email, label, pool, error text, limits or bench/revoke reasons.
type publicQuotaAccount struct {
	Name          string    `json:"name"`
	FiveHourPct   float64   `json:"five_hour_pct"`
	SevenDayPct   float64   `json:"seven_day_pct"`
	FiveHourReset time.Time `json:"five_hour_reset"`
	SevenDayReset time.Time `json:"seven_day_reset"`
	Severity      string    `json:"severity"`
	Stale         bool      `json:"stale"`
}

const publicQuotaTTL = 30 * time.Second

var (
	publicQuotaMu   sync.Mutex
	publicQuotaAt   time.Time
	publicQuotaData []publicQuotaAccount
)

// redactQuota names accounts by position in a stable order (pool, email) — the
// email is used only to sort and never leaves this function.
func redactQuota(in []quotaResult) []publicQuotaAccount {
	sorted := append([]quotaResult(nil), in...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].PoolID != sorted[j].PoolID {
			return sorted[i].PoolID < sorted[j].PoolID
		}
		return sorted[i].Email < sorted[j].Email
	})
	out := make([]publicQuotaAccount, 0, len(sorted))
	for i, r := range sorted {
		out = append(out, publicQuotaAccount{
			Name:          "Account " + strconv.Itoa(i+1),
			FiveHourPct:   r.FiveHourPct,
			SevenDayPct:   r.SevenDayPct,
			FiveHourReset: r.FiveHourReset,
			SevenDayReset: r.SevenDayReset,
			Severity:      r.Severity,
			Stale:         r.Stale,
		})
	}
	return out
}

func MeCodeQuota(c *gin.Context) {
	if _, okk := currentUserID(c); !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	// Cached: the admin collector can fan out a live Anthropic probe per account,
	// which every signed-in user must not be able to trigger on demand.
	publicQuotaMu.Lock()
	defer publicQuotaMu.Unlock()
	if publicQuotaData == nil || time.Since(publicQuotaAt) > publicQuotaTTL {
		res, err := collectClaudeQuota()
		if err != nil {
			fail(c, http.StatusInternalServerError, 1500, "quota unavailable")
			return
		}
		publicQuotaData, publicQuotaAt = redactQuota(res), time.Now()
	}
	ok(c, "ok", gin.H{"accounts": publicQuotaData, "count": len(publicQuotaData)})
}

func MeCodeModelUsage(c *gin.Context) {
	if _, okk := currentUserID(c); !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	// The on-prem series is keyed by backend label; only the Claude pool is public.
	if src := c.DefaultQuery("source", "claude"); src != "claude" {
		fail(c, http.StatusForbidden, 1005, "admin required")
		return
	}
	AdminModelUsage(c)
}

func MeCodeTokenTotals(c *gin.Context) {
	if _, okk := currentUserID(c); !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	AdminTokenTotals(c)
}
