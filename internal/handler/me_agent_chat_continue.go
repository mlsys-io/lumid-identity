package handler

// "Continue in terminal" for the chat lane (docs/architecture/CLAUDE-CODE.md
// sections 7 and 11; plan section E).
//
//   POST /api/v1/me/agent/chat/:thread/continue-in-terminal  {"app":"<slug>"}
//
// Asks the claude-sandbox gateway to commit + push the thread's working copy
// to branch cc/<thread> (gateway POST /claude/repo-export, bridge auth) using a
// short-lived xp:git-only PAT minted for this one call. The sandbox's fields
// are passed through unchanged: {ok, branch, sha, committed, pushed, error}.
//
// The stream path (me_agent_claude_code.go) carries repo_ref = chat:<thread>
// so the next browser turn moves the working copy to that same branch.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	continuePATTTL  = 10 * time.Minute
	continueTimeout = 100 * time.Second // sandbox allows 2 x 45 s of git
)

var (
	continueInFlight sync.Map // userID+"/"+thread -> struct{}

	// Seams for tests.
	// mcp (not claude:proxy) is what claude-proxy's gateway needs for the /xp git route; xp:git is what xpcloud needs.
	continueMintPAT = func(userID string) (string, error) {
		exp := time.Now().Add(continuePATTTL)
		tok, _, err := mintPATForUser(userID, "continue in terminal (auto)", []string{"mcp", "xp:git"}, &exp, claudeSandboxSource)
		return tok, err
	}
	continueGateway = callGatewayRepoExport
)

type continueReq struct {
	UserID         string `json:"user_id"`
	AnthropicToken string `json:"anthropic_token"`
	App            string `json:"app"`
	Thread         string `json:"thread"`
}

// callGatewayRepoExport returns the gateway's HTTP status and body.
func callGatewayRepoExport(ctx context.Context, q continueReq) (int, []byte, error) {
	b, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, claudeSandboxURL()+"/claude/repo-export", bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, raw, nil
}

type continueResp struct {
	OK        bool   `json:"ok"`
	Branch    string `json:"branch"`
	SHA       string `json:"sha"`
	Committed bool   `json:"committed"`
	Pushed    bool   `json:"pushed"`
	Error     string `json:"error"`
}

func continueFail(c *gin.Context, code int, msg string) {
	c.JSON(code, continueResp{Error: msg})
}

// MeAgentChatContinueInTerminal — POST /me/agent/chat/:thread/continue-in-terminal
func MeAgentChatContinueInTerminal(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok || userID == "" {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	thread := c.Param("thread")
	if !refThreadRe.MatchString(thread) {
		continueFail(c, http.StatusNotFound, "thread not found")
		return
	}
	var body struct {
		App string `json:"app"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	_ = c.ShouldBindJSON(&body)
	if !refSlugRe.MatchString(body.App) {
		continueFail(c, http.StatusBadRequest, "bad app")
		return
	}
	rec, err := chatStoreGet(userID, thread)
	if err != nil || rec == nil {
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			continueFail(c, http.StatusBadGateway, "thread lookup failed")
			return
		}
		continueFail(c, http.StatusNotFound, "thread not found")
		return
	}
	if rec.App != "" && rec.App != body.App {
		continueFail(c, http.StatusBadRequest, "app does not match this thread")
		return
	}

	key := userID + "/" + thread
	if _, busy := continueInFlight.LoadOrStore(key, struct{}{}); busy {
		c.Header("Retry-After", "5")
		continueFail(c, http.StatusTooManyRequests, "an export of this thread is already running")
		return
	}
	defer continueInFlight.Delete(key)

	pat, err := continueMintPAT(userID)
	if err != nil {
		continueFail(c, http.StatusBadGateway, "credential mint failed")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), continueTimeout)
	defer cancel()
	code, raw, err := continueGateway(ctx, continueReq{UserID: userID, AnthropicToken: pat, App: body.App, Thread: thread})
	if err != nil {
		continueFail(c, http.StatusBadGateway, "sandbox unreachable")
		return
	}
	if code == http.StatusNotFound {
		// The route is missing: the site holding this chat's sandbox runs an older sandbox image
		// (an on-prem overflow site, say), and nothing is wrong with the chat or its files.
		continueFail(c, http.StatusBadGateway, continueOldSandboxMsg)
		return
	}
	var out continueResp
	if json.Unmarshal(raw, &out) != nil {
		msg := "sandbox returned an unreadable answer"
		if code != http.StatusOK {
			msg = "sandbox returned HTTP " + http.StatusText(code)
		}
		continueFail(c, http.StatusBadGateway, msg)
		return
	}
	if code != http.StatusOK || !out.OK {
		if out.Error == "" {
			out.Error = "export failed"
		}
		c.JSON(http.StatusBadGateway, out)
		return
	}
	c.JSON(http.StatusOK, out)
}

// continueOldSandboxMsg is what the dialog shows when the sandbox has no repo-export route.
const continueOldSandboxMsg = "this chat's sandbox runs on a site that can't hand over its files yet (it has an older sandbox image). Nothing is lost; start a new chat to get a current sandbox, or try again once the site is updated"

// ── stream: what the sandbox needs to sync the working copy ─────────────────

type repoRefCtxKey struct{}

func withRepoRef(ctx context.Context, ref string) context.Context {
	if ref == "" {
		return ctx
	}
	return context.WithValue(ctx, repoRefCtxKey{}, ref)
}

func repoRefFrom(ctx context.Context) string {
	s, _ := ctx.Value(repoRefCtxKey{}).(string)
	return s
}

// chatOwnedRepoReadable: the caller owns an xp.io repo for this app slug.
// Seam for tests.
var chatOwnedRepoReadable = func(userID, app string) bool {
	_, ownerSub, _, ok := (liveRefSource{}).Repo(userID, app)
	return ok && ownerSub == userID
}

// chatRepoRef returns "chat:<thread>" when this turn is in a saved thread of
// the caller that is grounded on the same app the caller owns on xp.io, else
// "" (the sandbox then falls back to app:<xpio_repo>, the app's main branch).
// A chat ref is owner-only in refs/resolve, hence the ownership requirement.
func chatRepoRef(userID, thread, xpioRepo string) string {
	if xpioRepo == "" || !refSlugRe.MatchString(xpioRepo) || !refThreadRe.MatchString(thread) {
		return ""
	}
	rec, err := chatStoreGet(userID, thread)
	if err != nil || rec == nil || rec.App != xpioRepo {
		return ""
	}
	if !chatOwnedRepoReadable(userID, xpioRepo) {
		return ""
	}
	return "chat:" + thread
}
