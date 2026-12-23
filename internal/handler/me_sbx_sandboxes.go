package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// POST/GET/DELETE /api/v1/me/sbx/sandboxes[/:id] — Studio creates, lists and
// kills the signed-in user's sbx sandboxes (CPU, and GPU boxes on legacy
// GB10 / AMD-395 sites). Same hop as the admin roster (me_fleet_sbx_roster.go):
// identity calls the broker's MCP endpoint with the lum.id bridge headers
// (X-Bridge-Secret + the caller's sub and email); the caller's Authorization
// header is never forwarded. The broker applies its own per-account policy
// and answers typed errors, which are passed through as {code, detail}.
//
// Broker quirk: an MCP tool refusal is HTTP 200 with result.isError and the
// text "code: detail", so the HTTP status is recovered from the code
// (sbxStatusForCode); HTTP-level refusals are application/problem+json.
const (
	sbxMeCreateTimeout = 60 * time.Second
	sbxMeTimeout       = 10 * time.Second
	sbxMeMaxBody       = 4 << 20
	sbxMeMaxReqBody    = 64 << 10
)

var sbxMeIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// sbxMeFail answers a typed error: the usual {ret_code, message} plus the
// broker's code and detail for the UI.
func sbxMeFail(c *gin.Context, status int, code, detail string) {
	if detail == "" {
		detail = http.StatusText(status)
	}
	c.JSON(status, gin.H{"ret_code": 1000 + status, "message": detail, "code": code, "detail": detail})
}

// sbxStatusForCode maps a broker/sbx-api error code to an HTTP status.
func sbxStatusForCode(code string) int {
	switch code {
	case "unauthenticated":
		return http.StatusUnauthorized
	case "budget_exceeded", "insufficient_funds", "sandbox_frozen":
		return http.StatusPaymentRequired
	case "missing_scope", "not_allowlisted", "account_inactive", "class_not_allowed",
		"unsupported_on_legacy_site", "volume_not_allowed", "forbidden":
		return http.StatusForbidden
	case "not_found", "username_unknown":
		return http.StatusNotFound
	case "conflict", "idempotency_key_reused", "create_in_progress", "killed_during_create",
		"sandbox_not_live", "operation_in_progress", "hold_ended", "hold_mismatch":
		return http.StatusConflict
	case "rate_limited", "live_sandbox_cap", "burst_queue", "hold_quota", "handoff_quota":
		return http.StatusTooManyRequests
	case "kill_switch", "no_capacity", "node_unavailable", "site_unavailable",
		"sandboxes_unavailable", "unavailable", "renting_unavailable", "warming_up":
		return http.StatusServiceUnavailable
	case "site_refused", "sandbox_error", "internal":
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
}

func MeSbxSandboxCreate(c *gin.Context) {
	who, secret, ok := sbxMeGate(c)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, sbxMeMaxReqBody+1))
	if err != nil || len(raw) > sbxMeMaxReqBody {
		sbxMeFail(c, http.StatusBadRequest, "bad_request", "request body missing or too large")
		return
	}
	args := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil || args == nil {
			sbxMeFail(c, http.StatusBadRequest, "bad_request", "body must be a JSON object")
			return
		}
	}
	// The broker's field is timeout_s; accept the shorter spelling too.
	if v, has := args["timeout"]; has {
		if _, dup := args["timeout_s"]; !dup {
			args["timeout_s"] = v
		}
		delete(args, "timeout")
	}
	out, ok := sbxMeCall(c, secret, who, "sandbox_create", args, sbxMeCreateTimeout)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, out)
}

func MeSbxSandboxList(c *gin.Context) {
	who, secret, ok := sbxMeGate(c)
	if !ok {
		return
	}
	args := map[string]any{}
	if s := strings.TrimSpace(c.Query("state")); s != "" {
		if len(s) > 128 {
			sbxMeFail(c, http.StatusBadRequest, "bad_request", "state is too long")
			return
		}
		args["state"] = s
	}
	if s := strings.TrimSpace(c.Query("limit")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			sbxMeFail(c, http.StatusBadRequest, "bad_request", "limit must be 1-200")
			return
		}
		args["limit"] = n
	}
	if s := strings.TrimSpace(c.Query("cursor")); s != "" {
		if len(s) > 512 {
			sbxMeFail(c, http.StatusBadRequest, "bad_request", "cursor is too long")
			return
		}
		args["cursor"] = s
	}
	out, ok := sbxMeCall(c, secret, who, "sandbox_list", args, sbxMeTimeout)
	if !ok {
		return
	}
	// A list never carries access tokens; drop any that slip through.
	if items, _ := out["sandboxes"].([]any); items != nil {
		for _, it := range items {
			if m, isMap := it.(map[string]any); isMap {
				delete(m, "envd_access_token")
			}
		}
	}
	c.JSON(http.StatusOK, out)
}

func MeSbxSandboxKill(c *gin.Context) {
	who, secret, ok := sbxMeGate(c)
	if !ok {
		return
	}
	id := c.Param("id")
	if !sbxMeIDRe.MatchString(id) {
		sbxMeFail(c, http.StatusBadRequest, "bad_request", "invalid sandbox id")
		return
	}
	out, ok := sbxMeCall(c, secret, who, "sandbox_kill", map[string]any{"sandbox_id": id}, sbxMeTimeout)
	if !ok {
		return
	}
	delete(out, "envd_access_token")
	c.JSON(http.StatusOK, out)
}

// MeSbxHardware — GET /api/v1/me/sbx/hardware: the servers the caller's
// sandboxes may run on now (site, CPU model, GPU model, what is free), in the
// words a create accepts as site, server, cpu_model and gpu.model.
func MeSbxHardware(c *gin.Context) {
	who, secret, ok := sbxMeGate(c)
	if !ok {
		return
	}
	out, ok := sbxMeCall(c, secret, who, "sandbox_hardware", map[string]any{}, sbxMeTimeout)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, out)
}

// sbxMeGate resolves the caller and the bridge secret (401 / 503).
func sbxMeGate(c *gin.Context) (sbxRosterCaller, string, bool) {
	who, authed := sbxRosterCallerFn(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return who, "", false
	}
	secret := strings.TrimSpace(os.Getenv("SBX_LUMID_BRIDGE_SECRET"))
	if secret == "" {
		fail(c, http.StatusServiceUnavailable, 1503, "sandboxes are not set up here yet")
		return who, "", false
	}
	return who, secret, true
}

// sbxMeCall runs one MCP tool as the caller. On failure it has already
// written the error response and returns ok=false.
func sbxMeCall(c *gin.Context, secret string, who sbxRosterCaller, tool string, args map[string]any, timeout time.Duration) (map[string]any, bool) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	base := strings.TrimRight(envStr("SBX_BROKER_URL", sbxRosterDefaultBase), "/")
	ctx, cancel := context.WithTimeout(ginReqCtx(c), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/mcp", bytes.NewReader(body))
	if err != nil {
		sbxMeFail(c, http.StatusBadGateway, "sandboxes_unavailable", "sandboxes are unavailable right now")
		return nil, false
	}
	req.Header.Set("X-Bridge-Secret", secret)
	req.Header.Set("X-Lumid-Sub", who.Sub)
	req.Header.Set("X-Lumid-Email", who.Email)
	if who.Verified {
		req.Header.Set("X-Lumid-Email-Verified", "true")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[sbx-me] broker unavailable (%s): %v", tool, err) // url.Error: no headers
		}
		sbxMeFail(c, http.StatusBadGateway, "sandboxes_unavailable",
			"the sandbox service did not answer; if you were creating, list before creating again")
		return nil, false
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, sbxMeMaxBody))
	if err != nil {
		sbxMeFail(c, http.StatusBadGateway, "sandboxes_unavailable", "the sandbox service's answer was cut off")
		return nil, false
	}
	if resp.StatusCode != http.StatusOK {
		var p struct{ Code, Detail string }
		_ = json.Unmarshal(raw, &p)
		status := resp.StatusCode
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			// Our bridge credentials, not the user's session: do not make the
			// UI think the user is signed out.
			log.Printf("[sbx-me] broker refused the bridge (%s): %d %s", tool, status, p.Code)
			sbxMeFail(c, http.StatusBadGateway, "sandboxes_unavailable", "sandboxes are unavailable right now")
			return nil, false
		}
		if p.Code == "" {
			p.Code = "sandboxes_unavailable"
		}
		sbxMeFail(c, status, p.Code, p.Detail)
		return nil, false
	}
	var rpc struct {
		Result struct {
			IsError           bool             `json:"isError"`
			StructuredContent map[string]any   `json:"structuredContent"`
			Content           []map[string]any `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpc); err != nil {
		sbxMeFail(c, http.StatusBadGateway, "sandbox_error", "the sandbox service's answer was not understood")
		return nil, false
	}
	if rpc.Error != nil {
		sbxMeFail(c, http.StatusBadGateway, "sandbox_error", rpc.Error.Message)
		return nil, false
	}
	if rpc.Result.IsError {
		text := ""
		if len(rpc.Result.Content) > 0 {
			text, _ = rpc.Result.Content[0]["text"].(string)
		}
		code, detail := "refused", strings.TrimSpace(text) // no code: a plain refusal, 400
		if i := strings.Index(text, ": "); i > 0 && i < 64 && !strings.ContainsAny(text[:i], " \t\n") {
			code, detail = text[:i], strings.TrimSpace(text[i+2:])
		}
		sbxMeFail(c, sbxStatusForCode(code), code, detail)
		return nil, false
	}
	if rpc.Result.StructuredContent == nil {
		sbxMeFail(c, http.StatusBadGateway, "sandbox_error", "the sandbox service's answer was empty")
		return nil, false
	}
	return rpc.Result.StructuredContent, true
}
