package handler

// Persistent chat history — every conversation is one file under
//   ~/.tenants/<userID>/.chats/<id>.json
//
// The frontend POSTs the full transcript at the end of each turn,
// so the file is always up-to-date with the in-memory session. List
// + get + delete are read paths for the sidebar.
//
// Title is inferred from the first user message (first 60 chars,
// single line). created_at and updated_at are managed server-side
// on write.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	chatsKeep       = 200       // soft cap; oldest pruned in background after save
	chatMaxBytes    = 2_000_000 // 2 MB per chat file (cap on transcript size)
	chatTitleMaxLen = 60
)

var chatIDRe = regexp.MustCompile(`^chat-[a-f0-9]{16}$`)

// chatRecord — what we serialize on disk. Messages are intentionally
// JSON-as-is (whatever the frontend sends) so we don't have to keep
// the wire format in lockstep with the message type as it evolves.
type chatRecord struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// TitleSummary marks Title as a generated summary rather than the
	// truncated first user message. It is what stops the summary being
	// regenerated on every save AND stops inferTitle overwriting it — see
	// me_agent_chat_title.go.
	TitleSummary bool   `json:"title_summary,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
	// Messages is a free-form array of objects matching the frontend
	// Message type — {role, content, tools?, thinking?, ...}.
	Messages []map[string]any `json:"messages"`
	// Model + mode last used — surfaces in the sidebar as small chips
	// so the user knows what backed the thread.
	Model string `json:"model,omitempty"`
	Mode  string `json:"mode,omitempty"`
	// Claude CLI session backing this thread (claude-code providers).
	// Restored on thread load so --resume continuity survives reloads.
	ClaudeSessionID string `json:"claude_session_id,omitempty"`
	// App this conversation is grounded on (Studio workspace app slug), so the
	// session picker can group/switch by app and re-open the right workspace.
	// Empty = a general (non-app) chat from the home.
	App string `json:"app,omitempty"`
	// StrategyID grounds this thread on ONE strategy inside that app, so a
	// user's threads about different strategies stay separable. Set from the
	// surface's per-row "Discuss" (ActionDef.ask_select emits a
	// StudioSelection{kind:"strategy",id,label}).
	//
	// Without this the per-strategy Sessions table cannot filter: the renderer
	// deliberately returns NOTHING for an unsupported strategy_id rather than
	// showing every thread for the app, because attributing another
	// strategy's conversation to this one is worse than an empty table.
	StrategyID string `json:"strategy_id,omitempty"`
	// Session: where the chat went on, told by the plugin (me_chat_session.go).
	Session *chatSession `json:"session,omitempty"`
}

func chatsDir(userID string) string {
	return filepath.Join(tenantRoot(userID), ".chats")
}

func chatPath(userID, id string) string {
	return filepath.Join(chatsDir(userID), id+".json")
}

func newChatID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("chat-%016x", time.Now().UnixNano())
	}
	return "chat-" + hex.EncodeToString(b)
}

func inferTitle(msgs []map[string]any) string {
	for _, m := range msgs {
		role, _ := m["role"].(string)
		if role != "user" {
			continue
		}
		content, _ := m["content"].(string)
		// Strip the buildSelectionPreamble prefix if present —
		// "On page X — selection: Y\n\n<actual question>"
		if idx := strings.Index(content, "\n\n"); idx >= 0 && idx < 200 {
			content = content[idx+2:]
		}
		// Single-line, capped.
		content = strings.TrimSpace(strings.ReplaceAll(content, "\n", " "))
		if content == "" {
			continue
		}
		if len([]rune(content)) > chatTitleMaxLen {
			content = string([]rune(content)[:chatTitleMaxLen]) + "…"
		}
		return content
	}
	return "Untitled chat"
}

// MeChatsList — GET /api/v1/me/chats — sidebar source.
// Returns id, title, model, mode, message count, created/updated.
// Content + tool calls are NOT included to keep the response small.
func MeChatsList(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	recs, err := chatStoreList(userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "list chats: "+err.Error())
		return
	}
	type listRow struct {
		ID         string `json:"id"`
		Title      string `json:"title"`
		Model      string `json:"model,omitempty"`
		Mode       string `json:"mode,omitempty"`
		App        string `json:"app,omitempty"`
		StrategyID string `json:"strategy_id,omitempty"`
		MsgCount   int    `json:"msg_count"`
		CreatedAt  string `json:"created_at"`
		UpdatedAt  string `json:"updated_at"`

		Session *chatSession `json:"session,omitempty"`
	}
	rows := make([]listRow, 0, len(recs))
	for _, r := range recs {
		rows = append(rows, listRow{
			ID: r.ID, Title: r.Title, Model: r.Model, Mode: r.Mode, App: r.App,
			StrategyID: r.StrategyID,
			MsgCount:   len(r.Messages), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			Session: r.Session,
		})
	}
	// Newest-updated first. chatStoreList already orders by updated_at, but any
	// legacy files merged in on this pod land at the end, so re-sort.
	sort.Slice(rows, func(i, j int) bool { return rows[i].UpdatedAt > rows[j].UpdatedAt })
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": gin.H{"chats": rows}})
}

// MeChatGet — GET /api/v1/me/chats/:id — full transcript.
func MeChatGet(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	if !chatIDRe.MatchString(id) {
		fail(c, http.StatusBadRequest, 1400, "invalid chat id")
		return
	}
	rec, err := chatStoreGet(userID, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		fail(c, http.StatusNotFound, 1404, "not found")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read: "+err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": chatWithMode(c, userID, rec)})
}

// MeChatSave — POST /api/v1/me/chats — upsert.
// Body: {id?, messages: [...], model?, mode?}
// If id is empty or missing → server mints a new one.
// If id is provided but file doesn't exist → 404. (Keeps the
// frontend honest: never POST a stale localStorage id.)
func MeChatSave(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body struct {
		ID              string           `json:"id"`
		Messages        []map[string]any `json:"messages"`
		Model           string           `json:"model"`
		Mode            string           `json:"mode"`
		ClaudeSessionID string           `json:"claude_session_id"`
		App             string           `json:"app"`
		StrategyID      string           `json:"strategy_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if len(body.Messages) == 0 {
		fail(c, http.StatusBadRequest, 1400, "messages required")
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	var rec chatRecord
	isNew := false
	if body.ID == "" {
		isNew = true
		rec = chatRecord{
			ID:        newChatID(),
			CreatedAt: now,
		}
	} else {
		if !chatIDRe.MatchString(body.ID) {
			fail(c, http.StatusBadRequest, 1400, "invalid chat id")
			return
		}
		// Load existing to preserve CreatedAt.
		existing, err := chatStoreGet(userID, body.ID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			fail(c, http.StatusNotFound, 1404, "chat not found — omit id to create a new one")
			return
		}
		if err != nil {
			fail(c, http.StatusInternalServerError, 1500, "read: "+err.Error())
			return
		}
		rec = *existing
	}

	rec.Messages = body.Messages
	rec.Model = body.Model
	rec.Mode = body.Mode
	if body.ClaudeSessionID != "" {
		rec.ClaudeSessionID = body.ClaudeSessionID
	}
	// App grounding — set on create; on update keep the existing value unless a
	// non-empty app is sent (a thread shouldn't silently lose its app binding).
	// Same guard as App: a later save that omits the field must not silently
	// unground a thread that was opened from a strategy row.
	if body.StrategyID != "" {
		rec.StrategyID = body.StrategyID
	}
	if body.App != "" {
		rec.App = body.App
	}
	// Only re-derive the truncated title while the thread has no generated
	// summary — otherwise every save would undo the summary.
	if !rec.TitleSummary {
		// Disambiguated on save: an app whose threads all open with the same
		// templated prompt otherwise fills the rail with identical rows.
		rec.Title = disambiguateChatTitle(userID, rec.ID, inferTitle(body.Messages))
	}
	rec.UpdatedAt = now

	buf, err := json.Marshal(rec)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "marshal: "+err.Error())
		return
	}
	if len(buf) > chatMaxBytes {
		fail(c, http.StatusRequestEntityTooLarge, 1413, fmt.Sprintf("chat exceeds %d bytes — split into a new thread", chatMaxBytes))
		return
	}
	// Still held: an in-flight title rewrite does its own read-modify-write, and
	// the lock is what stops it interleaving and dropping this transcript. It is
	// per-pod, which was fine when storage was per-pod too — the DB upsert is
	// atomic, so the remaining window is only the read-modify-write in the title
	// path, and that races on one pod exactly as before.
	chatFileMu.Lock()
	werr := chatStoreSave(userID, &rec)
	chatFileMu.Unlock()
	if werr != nil {
		fail(c, http.StatusInternalServerError, 1500, "write: "+werr.Error())
		return
	}

	if isNew {
		go chatStorePrune(userID, chatsKeep)
	}
	// Fire-and-forget: replaces the truncated title with a generated summary
	// once the thread has a reply to summarize. No-op if it already has one.
	if !rec.TitleSummary {
		maybeSummarizeChatTitle(userID, rec.ID, rec.Messages)
	}

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0,
		"message":  "ok",
		"data": gin.H{
			"id":         rec.ID,
			"title":      rec.Title,
			"created_at": rec.CreatedAt,
			"updated_at": rec.UpdatedAt,
		},
	})
}

// MeChatDelete — DELETE /api/v1/me/chats/:id
func MeChatDelete(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	if !chatIDRe.MatchString(id) {
		fail(c, http.StatusBadRequest, 1400, "invalid chat id")
		return
	}
	// The Claude Code lane pushes a chat's work to branch cc/<thread> of the app's repo; read where
	// before the row goes, drop the branch after it has.
	branchApp := chatApp(userID, id)
	n, err := chatStoreDelete(userID, id)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "remove: "+err.Error())
		return
	}
	if n > 0 && branchApp != "" {
		scheduleChatBranchCleanup(userID, branchApp, id)
	}
	// Deleting nothing is not success.
	//
	// The store has always been scoped (`WHERE id = ? AND user_sub = ?`), so
	// another user's chat was never at risk — but GORM does not error on zero
	// rows, and this returned 200 {"id": …} either way. A caller deleting an id
	// they do not own was told it worked.
	//
	// That cost real attention: qa-sentinel's chat_isolation probe reads
	// "DELETE returned 200" as proof of a cross-tenant leak and has filed a
	// recurring BLOCKER — "Cross-tenant chat DELETE succeeded (isolation
	// leak)" — every sweep. The isolation was fine; the response was lying, and
	// a permanently-red probe for a non-bug is how a real one gets ignored.
	//
	// 404, not 403, matching the convention the compute-job routes set: a 403
	// would confirm the chat exists to someone with no business knowing.
	if n == 0 {
		fail(c, http.StatusNotFound, 1404, "no such chat for this user")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": gin.H{"id": id}})
}
