package handler

// GET /api/v1/me/claude-sessions/:conv/export
//
// The chat lane's "Continue in terminal" command block does
//   curl -H "Authorization: Bearer $LUMID_PAT" .../claude-sessions/<id>/export \
//     > ~/.claude/projects/<encoded cwd>/<id>.jsonl && claude --resume <id>
// :conv is the Claude CLI session id (refs/resolve's session_id), which is the
// x-claude-code-session-id the sandbox's CLI sends to claude-proxy, so it is the
// session_id column of the recorded turns.
//
// The sandbox's own .jsonl is not reachable from identity, so the transcript is
// REBUILT from the recorded API turns: the main conversation's message deltas in
// order, plus the last turn's response. Owner-only; anything else is 404.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

var sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)

// patScopeOK: a session bearer is unrestricted; a PAT must carry one of want.
func patScopeOK(c *gin.Context, want ...string) bool {
	tok := bearerToken(c)
	if !strings.HasPrefix(tok, "lm_pat_") && !strings.HasPrefix(tok, "rm_pat_") {
		return true
	}
	row, ok := lookupPAT(tok)
	if !ok {
		return false
	}
	for _, s := range strings.Fields(row.Scopes) {
		if s == "*" {
			return true
		}
		for _, w := range want {
			if s == w {
				return true
			}
		}
	}
	return false
}

// MeClaudeSessionExport — GET /me/claude-sessions/:conv/export
func MeClaudeSessionExport(c *gin.Context) {
	uid, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	if !patScopeOK(c, "mcp", "xp:git") {
		fail(c, http.StatusForbidden, 1403, "token needs scope mcp or xp:git")
		return
	}
	id := c.Param("conv")
	notFound := func() { fail(c, http.StatusNotFound, 1404, "session not found") }
	if !sessionIDRe.MatchString(id) {
		notFound()
		return
	}
	// Owner join: session_id is client-supplied, so the recorded session row's
	// user_sub is what proves ownership.
	var convs []struct {
		ConvKey string
		N       int
	}
	common.DB.Table("claude_session_turns AS t").
		Select("t.conv_key AS conv_key, COUNT(*) AS n").
		Joins("JOIN claude_sessions AS s ON s.conv_key = t.conv_key").
		Where("t.session_id = ? AND s.user_sub = ?", id, uid).
		Group("t.conv_key").Order("n DESC").Limit(1).Scan(&convs)
	if len(convs) == 0 {
		notFound()
		return
	}
	var turns []models.ClaudeSessionTurn
	common.DB.Where("conv_key = ? AND session_id = ?", convs[0].ConvKey, id).
		Order("turn_index ASC").Find(&turns)

	c.Header("Content-Type", "application/x-ndjson")
	c.Header("Content-Disposition", `attachment; filename="`+id+`.jsonl"`)
	c.Status(http.StatusOK)

	cwd := c.Query("cwd")
	parent := ""
	emit := func(msg json.RawMessage, ts time.Time) {
		var m struct {
			Role string `json:"role"`
		}
		if json.Unmarshal(msg, &m) != nil || (m.Role != "user" && m.Role != "assistant") {
			return
		}
		u := uuid.NewString()
		line := map[string]any{
			"parentUuid": nilIfEmpty(parent), "isSidechain": false, "userType": "external",
			"sessionId": id, "type": m.Role, "message": msg, "uuid": u,
			"timestamp": ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		if cwd != "" {
			line["cwd"] = cwd
		}
		b, _ := json.Marshal(line)
		c.Writer.Write(append(b, '\n'))
		parent = u
	}
	for i, t := range turns {
		var msgsRaw, respRaw []byte
		if t.BlobKey != "" && common.Blobs != nil {
			_, msgsRaw, respRaw = getTurnBlobs(t.BlobKey)
		} else {
			msgsRaw, respRaw = gunzipBytes(t.NewMessagesGz), gunzipBytes(t.ResponseGz)
		}
		var delta []json.RawMessage
		_ = json.Unmarshal(msgsRaw, &delta)
		for _, m := range delta {
			emit(m, t.Ts)
		}
		// Earlier responses come back as the next call's assistant message;
		// only the last turn's response is not yet in any delta.
		if i == len(turns)-1 {
			if m := assistantFromResponse(respRaw); m != nil {
				emit(m, t.Ts)
			}
		}
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// assistantFromResponse turns a recorded response (assembled JSON object, or a
// JSON string holding raw SSE) into an assistant message; nil when unusable.
func assistantFromResponse(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var obj struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(raw, &obj) == nil && len(obj.Content) > 0 {
		b, _ := json.Marshal(map[string]any{"role": "assistant", "content": obj.Content})
		return b
	}
	var sse string
	if json.Unmarshal(raw, &sse) != nil {
		return nil
	}
	type blk struct {
		m   map[string]any
		buf strings.Builder
	}
	var blocks []*blk
	for _, ln := range strings.Split(sse, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "data:") {
			continue
		}
		var ev struct {
			Type         string         `json:"type"`
			Index        int            `json:"index"`
			ContentBlock map[string]any `json:"content_block"`
			Delta        struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(ln[5:])), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "content_block_start":
			for len(blocks) <= ev.Index {
				blocks = append(blocks, nil)
			}
			blocks[ev.Index] = &blk{m: ev.ContentBlock}
		case "content_block_delta":
			if ev.Index < len(blocks) && blocks[ev.Index] != nil {
				blocks[ev.Index].buf.WriteString(ev.Delta.Text + ev.Delta.PartialJSON)
			}
		}
	}
	var content []map[string]any
	for _, b := range blocks {
		if b == nil {
			continue
		}
		switch b.m["type"] {
		case "text":
			b.m["text"] = b.buf.String()
		case "tool_use":
			var in any = map[string]any{}
			if s := b.buf.String(); s != "" {
				if json.Unmarshal([]byte(s), &in) != nil {
					in = map[string]any{}
				}
			}
			b.m["input"] = in
		default:
			continue // thinking blocks etc. are not replayed
		}
		content = append(content, b.m)
	}
	if len(content) == 0 {
		return nil
	}
	out, _ := json.Marshal(map[string]any{"role": "assistant", "content": content})
	return out
}
