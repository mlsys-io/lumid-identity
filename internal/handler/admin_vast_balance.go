package handler

// GET /api/v1/admin/vast-balance — Vast.ai account credit for the /code dashboard (2026-11-29, operator:
// "lum.id/code shows vast credit balance, replaced the 'pooled accounts' tab").
//
// Vast is prepaid (billing_creditonly): instances stop when the credit runs out, so the operator needs the
// balance, what is burning right now, and how long that lasts. Reads the key FlowMesh's vast site already uses
// (secret flowmesh-vast-keys/VAST_API_KEY, injected into identity as VAST_API_KEY).
//
// SECURITY: same contract as openrouter-balance — the key never leaves the server; the client sees numbers only.
// Degrades to {available:false} when the key is unset or Vast fails, so the panel blanks instead of the page.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	vastAPIBase        = "https://console.vast.ai/api/v0"
	vastBalanceTTL     = 2 * time.Minute
	vastBalanceTimeout = 15 * time.Second
)

var (
	vastBalanceMu    sync.Mutex
	vastBalanceCache *vastBalanceCached
)

type vastBalanceCached struct {
	at   time.Time
	data vastBalancePayload
}

// vastBalancePayload is what the client sees. RunwayHours is credit / burn, nil when nothing is burning.
type vastBalancePayload struct {
	Available     bool     `json:"available"`
	CreditUsd     float64  `json:"credit_usd"`
	BurnUsdPerHr  float64  `json:"burn_usd_per_hour"`
	Running       int      `json:"running"`
	RunwayHours   *float64 `json:"runway_hours"`
	TotalSpendUsd float64  `json:"total_spend_usd"`
	Error         string   `json:"error,omitempty"`
}

type vastUser struct {
	Credit     float64 `json:"credit"`
	TotalSpend float64 `json:"total_spend"`
}

type vastInstances struct {
	Instances []struct {
		ActualStatus string  `json:"actual_status"`
		DphTotal     float64 `json:"dph_total"`
	} `json:"instances"`
}

// vastBillable: states in which an instance accrues its hourly price (a stopped one only pays storage).
func vastBillable(status string) bool {
	switch status {
	case "running", "loading", "created", "scheduling":
		return true
	}
	return false
}

// vastSummarize turns the two Vast answers into the payload. Pure, so it is tested without the network.
func vastSummarize(u vastUser, in vastInstances) vastBalancePayload {
	p := vastBalancePayload{Available: true, CreditUsd: u.Credit, TotalSpendUsd: -u.TotalSpend}
	if p.TotalSpendUsd < 0 { // Vast reports lifetime spend as a negative number; show it as spent
		p.TotalSpendUsd = -p.TotalSpendUsd
	}
	for _, i := range in.Instances {
		if vastBillable(i.ActualStatus) {
			p.Running++
			p.BurnUsdPerHr += i.DphTotal
		}
	}
	if p.BurnUsdPerHr > 0 {
		h := p.CreditUsd / p.BurnUsdPerHr
		p.RunwayHours = &h
	}
	return p
}

func vastGet(key, path string, into any) error {
	req, err := http.NewRequest(http.MethodGet, vastAPIBase+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := (&http.Client{Timeout: vastBalanceTimeout}).Do(req)
	if err != nil {
		return fmt.Errorf("vast unreachable")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vast HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("malformed vast response")
	}
	return nil
}

func AdminVastBalance(c *gin.Context) {
	vastBalanceMu.Lock()
	if vastBalanceCache != nil && time.Since(vastBalanceCache.at) < vastBalanceTTL {
		payload := vastBalanceCache.data
		vastBalanceMu.Unlock()
		c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": payload})
		return
	}
	vastBalanceMu.Unlock()

	var payload vastBalancePayload
	key := os.Getenv("VAST_API_KEY")
	var u vastUser
	var in vastInstances
	switch {
	case key == "":
		payload = vastBalancePayload{Error: "vast key not configured"}
	default:
		if err := vastGet(key, "/users/current/", &u); err != nil {
			payload = vastBalancePayload{Error: err.Error()}
		} else if err := vastGet(key, "/instances/", &in); err != nil {
			payload = vastSummarize(u, vastInstances{}) // the credit alone is still worth showing
			payload.Error = "running instances unknown: " + err.Error()
		} else {
			payload = vastSummarize(u, in)
		}
	}
	vastBalanceMu.Lock()
	vastBalanceCache = &vastBalanceCached{at: time.Now(), data: payload}
	vastBalanceMu.Unlock()
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": payload})
}
