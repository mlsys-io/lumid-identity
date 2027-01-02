package handler

// A chat that goes on in a terminal (docs/architecture/CLAUDE-CODE.md section 12.12).
//
//	GET /me/chats/:id/session       PAT with mcp: what there is to take along
//	GET /me/chats/:id/session/part  PAT with mcp: one piece of it
//	PUT /me/chats/:id/session       PAT with mcp: where the chat went on
//
// The conversation is Claude Code's own file in the person's chat sandbox, not the
// copy rebuilt from recorded turns (claude_session_export.go), which misses what
// Claude Code needs to go on exactly as before. A fixed script packs it there, with
// the memory and nothing else; it runs through /sandbox/bash, which every sandbox
// image has, and always in the caller's own sandbox. What comes back was written in
// a place the person's commands can change, so it is checked here and in the plugin.

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	chatPartPieces = 9 // pieces of 72 KB to one answer: under 700 KB, and the sandbox's own output limit is 100 KB
	chatPackMax    = 10_000_000
)

//go:embed me_chat_session.py
var chatSessionScript string

var (
	chatPackShaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// chatSandboxRun runs the script in sub's chat sandbox. A var so tests can stand in.
	chatSandboxRun = func(ctx context.Context, sub, command string) (map[string]any, bool) {
		return bashViaSandboxBroker(ctx, sub, command, 60)
	}
)

// chatSession is where a chat went on: in a terminal on Machine, as the session Ref ("" = it is none).
type chatSession struct {
	Ref     string `json:"ref"`
	Machine string `json:"machine"`
	At      string `json:"at"`
}

// chatPackFacts is the script's answer.
type chatPackFacts struct {
	Busy  bool `json:"busy"`
	Gone  bool `json:"gone"`
	Big   bool `json:"big"`
	Stale bool `json:"stale"`

	Size      int64    `json:"size"`
	Packed    int64    `json:"packed"`
	SHA256    string   `json:"sha256"`
	Workspace string   `json:"workspace"`
	Loose     []string `json:"loose"`
	LooseMore int      `json:"loose_more"`

	Data string `json:"data"`
	Next int64  `json:"next"`
}

func registerChatSessionRoutes(v1 *gin.RouterGroup) {
	g := v1.Group("/me/chats/:id/session", meRateLimitWith("rl:me:", rateLimitN(), terminalRedisWait),
		func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	g.GET("", MeChatSessionLook)
	g.GET("/part", MeChatSessionPart)
	g.PUT("", MeChatSessionSet)
}

// chatForTerminal answers when it refuses.
func chatForTerminal(c *gin.Context) (string, *chatRecord, bool) {
	sub, allowed := terminalCaller(c, callersPATOnly)
	if !allowed {
		return "", nil, false
	}
	id := c.Param("id")
	if !chatIDRe.MatchString(id) {
		fail(c, http.StatusNotFound, 1404, "no such chat")
		return "", nil, false
	}
	rec, err := chatStoreGet(sub, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, 1404, "no such chat")
		return "", nil, false
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "the chat can't be read right now; try again")
		return "", nil, false
	}
	return sub, rec, true
}

// askChatSandbox runs one step of the script. args are ids, slugs and numbers that were checked: none needs quoting.
func askChatSandbox(ctx context.Context, sub string, args ...string) (chatPackFacts, bool) {
	var f chatPackFacts
	out, ran := chatSandboxRun(ctx, sub, "python3 -I - "+strings.Join(args, " ")+" <<'LUMID-CHAT-END'\n"+chatSessionScript+"\nLUMID-CHAT-END\n")
	if !ran {
		return f, false
	}
	text, _ := out["output"].(string)
	for _, line := range strings.Split(text, "\n") {
		if rest, is := strings.CutPrefix(line, "LUMID-CHAT "); is {
			return f, json.Unmarshal([]byte(rest), &f) == nil
		}
	}
	return f, false
}

func failChatSandbox(c *gin.Context) {
	c.Header("Retry-After", "10")
	fail(c, http.StatusServiceUnavailable, 1503, "the chat's sandbox does not answer right now; try again")
}

// MeChatSessionLook — GET /me/chats/:id/session
func MeChatSessionLook(c *gin.Context) {
	sub, rec, ok := chatForTerminal(c)
	if !ok {
		return
	}
	if !claudeSessionIDOK(rec.ClaudeSessionID) {
		fail(c, http.StatusConflict, 1409, "nothing was said to Claude Code in this chat yet")
		return
	}
	app := ""
	if refSlugRe.MatchString(rec.App) && chatOwnedRepoReadable(sub, rec.App) {
		app = rec.App
	}
	name := app
	if name == "" {
		name = "-"
	}
	f, answered := askChatSandbox(c.Request.Context(), sub, "look", rec.ClaudeSessionID, name)
	switch {
	case !answered:
		failChatSandbox(c)
	case f.Busy:
		fail(c, http.StatusConflict, 1409, "Claude is working in this chat. Wait until it is done, or stop it there")
	case f.Gone:
		fail(c, http.StatusGone, 1410, "the conversation is not in the chat's sandbox any more")
	case f.Big:
		fail(c, http.StatusRequestEntityTooLarge, 1413, "the conversation is too long to take along")
	case !chatPackShaRe.MatchString(f.SHA256) || f.Packed <= 0 || f.Packed > chatPackMax || !absPathOK(f.Workspace):
		failChatSandbox(c)
	default:
		loose := make([]string, 0, 5)
		for _, n := range f.Loose {
			if n = cleanLabel(n, 80); n != "" && len(loose) < 5 {
				loose = append(loose, n)
			}
		}
		c.JSON(http.StatusOK, gin.H{"session_id": rec.ClaudeSessionID, "title": cleanLabel(rec.Title, 120), "app": app,
			"size": f.Size, "packed": f.Packed, "sha256": f.SHA256, "workspace": f.Workspace, "loose": loose, "loose_more": f.LooseMore})
	}
}

// MeChatSessionPart — GET /me/chats/:id/session/part?sha256=&at=
func MeChatSessionPart(c *gin.Context) {
	sub, rec, ok := chatForTerminal(c)
	if !ok {
		return
	}
	sha := c.Query("sha256")
	at, err := strconv.ParseInt(c.Query("at"), 10, 64)
	if err != nil || at < 0 || at > chatPackMax || !chatPackShaRe.MatchString(sha) || !claudeSessionIDOK(rec.ClaudeSessionID) {
		fail(c, http.StatusBadRequest, 1400, "sha256 and at are needed, as the first call gave them")
		return
	}
	var data []byte
	for i := 0; i < chatPartPieces; i++ {
		f, answered := askChatSandbox(c.Request.Context(), sub, "part", rec.ClaudeSessionID, sha, fmt.Sprint(at))
		if f.Stale {
			fail(c, http.StatusConflict, 1409, "there is a newer copy; start again")
			return
		}
		piece, err := base64.StdEncoding.DecodeString(f.Data)
		if !answered || err != nil || (f.Next != 0 && f.Next != at+int64(len(piece))) {
			failChatSandbox(c)
			return
		}
		data = append(data, piece...)
		if at = f.Next; at == 0 {
			break
		}
	}
	c.JSON(http.StatusOK, gin.H{"data": base64.StdEncoding.EncodeToString(data), "next": at})
}

// MeChatSessionSet — PUT /me/chats/:id/session
func MeChatSessionSet(c *gin.Context) {
	sub, rec, ok := chatForTerminal(c)
	if !ok {
		return
	}
	var b struct {
		Ref     string `json:"ref"`
		Machine string `json:"machine"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "send {ref, machine}")
		return
	}
	if b.Ref != "" {
		p, err := parseRef(b.Ref)
		if err != nil || p.Kind != "experiment" {
			fail(c, http.StatusBadRequest, 1400, `ref must be "experiment:<app>/<id>" or empty`)
			return
		}
		mine, err := heartbeatRefOK(c.Request.Context(), sub, p)
		if err != nil {
			failTerminalStore(c)
			return
		}
		if !mine {
			fail(c, http.StatusNotFound, 1404, "no such session")
			return
		}
		b.Ref = p.canonical()
	}
	v := chatSession{Ref: b.Ref, Machine: cleanLabel(b.Machine, 100), At: time.Now().UTC().Format(time.RFC3339)}
	if len(v.Ref) > 250 || chatStoreSession(sub, rec.ID, v) != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "that could not be saved; try again")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
