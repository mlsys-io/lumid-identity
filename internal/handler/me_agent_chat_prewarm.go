package handler

// POST /api/v1/me/agent/chat/prewarm — the browser focuses the chat composer;
// we ask the sandbox gateway to resume the user's PAUSED sandbox while they type,
// so the first turn after idle does not pay the resume (0.7-1.4 s).
//
// Best effort and invisible: it ALWAYS answers 204 at once and never an error.
// The lane check and the gateway call run in a goroutine with a detached 3 s
// context. Only callers whose chat resolves to the Claude Code lane trigger a
// gateway call; whether the user is on the sandbox (sbx) path is the gateway's
// decision (it answers "skipped" for a user it does not route to a sandbox, and
// never creates one). Auth is the chat stream route's (the /me group).
//
// Per-user throttle 60 s (in memory). CHAT_PREWARM=0 turns the whole thing off.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const chatPrewarmThrottle = 60 * time.Second

var (
	chatPrewarmMu   sync.Mutex
	chatPrewarmSeen = map[string]time.Time{}

	// Seams for tests.
	chatPrewarmLane = func(userID, role, model string) bool {
		pa := statusQuoPoolAccess
		if userID != "" {
			pol := claudePolicyFor(userID, nil)
			pa = poolAccess{Onprem: pol.Onprem, Openrouter: pol.Openrouter, Fable: pol.Fable}
		}
		p, _, anyOpen := resolveProviderForCaller(model, role, pa)
		if !anyOpen {
			return false
		}
		return isClaudeCodeProvider(codeOnlyProvider(p, role, pa))
	}
	chatPrewarmGateway = callGatewayPrewarm
)

func chatPrewarmEnabled() bool { return os.Getenv("CHAT_PREWARM") != "0" }

func chatPrewarmAllow(userID string, now time.Time) bool {
	chatPrewarmMu.Lock()
	defer chatPrewarmMu.Unlock()
	if t, ok := chatPrewarmSeen[userID]; ok && now.Sub(t) < chatPrewarmThrottle {
		return false
	}
	if len(chatPrewarmSeen) > 4096 {
		for k, t := range chatPrewarmSeen {
			if now.Sub(t) >= chatPrewarmThrottle {
				delete(chatPrewarmSeen, k)
			}
		}
	}
	chatPrewarmSeen[userID] = now
	return true
}

// callGatewayPrewarm: POST {gateway}/claude/prewarm, same bridge auth as the stream call.
func callGatewayPrewarm(ctx context.Context, userID string) error {
	reqBody := map[string]any{"user_id": userID}
	if tp := chatToolProfile(); tp != "" {
		reqBody["tool_profile"] = tp
	}
	b, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, claudeSandboxURL()+"/claude/prewarm", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return nil
}

func MeAgentChatPrewarm(c *gin.Context) {
	userID, ok := currentUserID(c)
	if ok && userID != "" && chatPrewarmEnabled() && chatPrewarmAllow(userID, time.Now()) {
		var body struct {
			Model string `json:"model"`
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
		_ = c.ShouldBindJSON(&body) // optional; an empty or bad body is fine
		role := currentUserRole(c)
		laneFn, gwFn := chatPrewarmLane, chatPrewarmGateway
		go func(userID, role, model string) {
			defer func() { _ = recover() }()
			if !laneFn(userID, role, model) {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = gwFn(ctx, userID)
		}(userID, role, body.Model)
	}
	c.Status(http.StatusNoContent)
}
