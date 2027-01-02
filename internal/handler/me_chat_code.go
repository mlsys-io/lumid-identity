package handler

// The chat behaves like Claude Code: Claude asks before it acts, takes a message and pictures while it works,
// and keeps a mode per chat (the other half is
// deploy_infra k8s-lift/claude-sandbox/app/chat_host.go).
//
// One switch, CHAT_CLAUDE_CODE: unset = nobody, "admin" = admins, "all" = everyone. A turn takes this path only
// when the switch covers the person, the browser says that it can show questions (`asks: true`), the person is
// signed in there, and the turn has a stream_id. A turn without `asks` runs exactly as before: codeChatFrom(ctx) is
// nil and nothing in the old path looks any further. One with `asks` that cannot ask is refused: the page would say
// "Manual" while everything runs.
//
// Who decides what:
//   - The sandbox holds the questions. It answers each one once, ends it after 30 minutes with a no, and runs the
//     command it has shown: no command ever travels from the browser back to it.
//   - Identity proves who answers: the owner's signed-in browser, for the turn that runs now. Chat and sandbox
//     tokens are refused, so what runs in the sandbox cannot answer itself.
//   - How much runs without a question is the person's word only: the choice sent with the turn, and their answers.
//     The CLI may tell a stricter mode, never a looser one.
//   - Rules and mode belong to the Claude session of the chat. The sandbox names the rule, never the browser, and
//     checks it again when the next turn brings it back.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	codeChatBodyBytes   = 8 << 20 // pictures; the front door takes no more
	codeChatTurnMax     = 60 * time.Minute
	codeChatLongest     = 150 * time.Minute // 60 min of work, 60 min of waiting for the person, and a slow start
	codeChatKeep        = 30 * 24 * time.Hour
	codeChatMaxRules    = 50
	codeChatSearchLimit = 150 // the brake of me_agent_claude_code.go; the person sees and steers this one
	codeChatMaxImages   = 5
	codeChatMaxImage    = 5 << 20
)

func codeChatOn(role string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CHAT_CLAUDE_CODE"))) {
	case "all":
		return true
	case "admin":
		return roleRank(role) >= 1
	}
	return false
}

// chatBodyLimit: only a person the switch covers may send pictures of this size.
func chatBodyLimit(c *gin.Context) int64 {
	if os.Getenv("CHAT_CLAUDE_CODE") != "" && codeChatOn(currentUserRole(c)) {
		return codeChatBodyBytes
	}
	return chatStreamMaxBodyBytes
}

// ── mode and rules of a chat ────────────────────────────────────────────────

func codeChatMode(m string) string {
	switch m {
	case "ask", "accept_edits", "plan", "bypass":
		return m
	}
	return ""
}

// codeChatModeOfCLI: the CLI's words → ours.
func codeChatModeOfCLI(m string) string {
	return map[string]string{"default": "ask", "acceptEdits": "accept_edits", "plan": "plan", "bypassPermissions": "bypass"}[m]
}

func codeChatModeKey(userID, session string) string {
	return "chatcode:" + userID + ":" + session + ":mode"
}
func codeChatRulesKey(userID, session string) string {
	return "chatcode:" + userID + ":" + session + ":rules"
}
func codeChatTurnKey(streamID string) string { return "chatcode:turn:" + streamID }

// How much a model can hold. codeChatWindowKey: as the CLI's `result` says. codeChatLimitKey: as /context says, and
// that one wins: 2.1.358 says 1M for Sonnet 5.6 in `result`, and works with 400k. One /context of anybody is enough.
func codeChatWindowKey(model string) string { return "chatcode:window:" + model }
func codeChatLimitKey(model string) string  { return "chatcode:limit:" + model }

func codeChatRedis(do func(ctx context.Context)) {
	if common.Redis == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	do(ctx)
}

func codeChatGetMode(userID, session string) (mode string) {
	if session == "" {
		return ""
	}
	codeChatRedis(func(ctx context.Context) {
		mode = codeChatMode(common.Redis.Get(ctx, codeChatModeKey(userID, session)).Val())
	})
	return mode
}

func codeChatSetMode(userID, session, mode string) {
	if session == "" || codeChatMode(mode) == "" {
		return
	}
	codeChatRedis(func(ctx context.Context) {
		_ = common.Redis.Set(ctx, codeChatModeKey(userID, session), mode, codeChatKeep).Err()
	})
}

func codeChatRules(userID, session string) (rules []string) {
	codeChatRedis(func(ctx context.Context) {
		rules = common.Redis.SMembers(ctx, codeChatRulesKey(userID, session)).Val()
	})
	return rules
}

func codeChatAddRule(userID, session, rule string) {
	codeChatRedis(func(ctx context.Context) {
		key := codeChatRulesKey(userID, session)
		if common.Redis.SCard(ctx, key).Val() >= codeChatMaxRules {
			return // asked again next time; the answer given now stands
		}
		if err := common.Redis.SAdd(ctx, key, rule).Err(); err == nil {
			_ = common.Redis.Expire(ctx, key, codeChatKeep).Err()
		}
	})
}

// ── one turn ────────────────────────────────────────────────────────────────

// codeChat is one turn that can ask. Used by the turn's own goroutine only.
type codeChat struct {
	userID   string
	streamID string
	vision   bool
	admin    bool

	requested string // mode; "" until begin when the browser did not name one
	mode      string
	session   string
	model     string // the one that answers, as the API names it
	windowFor string // the chosen model, for the window
	window    int
	limited   bool // window is what /context said
	used      int  // tokens of the step that runs now, without what it writes
	parents   map[string]string
	open      map[string]bool
}

// codeChatTurn is what an answer or a message needs to know about the turn, for any replica.
type codeChatTurn struct {
	TurnID  string `json:"turn_id"`
	UserID  string `json:"user_id"`
	Session string `json:"session"`
	Vision  bool   `json:"vision"`
}

const cannotAskWords = "Claude cannot ask you here right now, so nothing was run. Reload the page: it then works without questions, as before."

// newCodeChat says whether this turn can ask. nil and "" = it runs as before. Words = it must not run: somebody
// wants to be asked and we could not do that.
func newCodeChat(c *gin.Context, userID, role string, body *meAgentChatBody, sink *chatStreamSink) (*codeChat, int, string) {
	if !body.Asks {
		return nil, 0, ""
	}
	if !codeChatOn(role) {
		return nil, http.StatusConflict, cannotAskWords
	}
	web, err := isWebSession(bearerToken(c), userID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, "could not check your sign-in right now; try again"
	}
	if !web {
		return nil, http.StatusConflict, "Only your signed-in browser can answer Claude's questions. Send this without `asks`."
	}
	if sink == nil {
		return nil, http.StatusServiceUnavailable, "Claude could not start, because its questions could not reach you. Try again."
	}
	return &codeChat{userID: userID, streamID: sink.id, admin: roleRank(role) >= 1, requested: codeChatMode(body.PermissionMode),
		parents: map[string]string{}, open: map[string]bool{}}, 0, ""
}

// failCannotAsk: 409 with code "cannot_ask" = it will not work here; 503 = try again.
func failCannotAsk(c *gin.Context, status int, words string) {
	if status == http.StatusConflict {
		c.JSON(status, gin.H{"code": "cannot_ask", "message": words})
		return
	}
	fail(c, status, status*10, words)
}

// useModel refuses pictures that this model cannot see, or that are none, before anything runs.
func (cc *codeChat) useModel(p llmProvider, msgs []chatMessage) string {
	cc.vision, cc.windowFor = codeVision(p), p.upstreamModel
	imgs := []codeImage{}
	for i, m := range msgs {
		for _, a := range m.Attachments {
			if a.Kind == "image" && i == len(msgs)-1 {
				imgs = append(imgs, codeImage{Name: a.Name, Mime: a.Mime, Data: a.DataB64})
			}
		}
	}
	return checkCodeImages(imgs, cc.vision)
}

// codeVision: can this model see pictures inside Claude Code? Only Claude can: for every other model claude-proxy
// puts "[image omitted]" in place of a picture (its oaicompat.go), also for Qwen, which could see it. That is why
// this is not the registry's supportsVision, which speaks of the model itself.
func codeVision(p llmProvider) bool {
	switch p.id {
	case "claude-code-sonnet", "claude-code-opus", "claude-code-fable":
		return true
	}
	return false
}

type codeImage struct {
	Name string `json:"name,omitempty"`
	Mime string `json:"mime"`
	Data string `json:"data_b64"`
}

func checkCodeImages(imgs []codeImage, vision bool) string {
	switch {
	case len(imgs) == 0:
		return ""
	case !vision:
		return "This model cannot see pictures. Choose another model, or send the message without the picture."
	case len(imgs) > codeChatMaxImages:
		return fmt.Sprintf("At most %d pictures in one message.", codeChatMaxImages)
	}
	for _, im := range imgs {
		if base64.StdEncoding.DecodedLen(len(im.Data)) > codeChatMaxImage+3 {
			return "A picture is larger than 5 MB."
		}
		switch im.Mime {
		case "image/png", "image/jpeg", "image/gif", "image/webp":
		default:
			return "Only PNG, JPEG, GIF and WebP pictures work here."
		}
	}
	return ""
}

type codeChatCtxKey struct{}

func withCodeChat(ctx context.Context, cc *codeChat) context.Context {
	if cc == nil {
		return ctx
	}
	return context.WithValue(ctx, codeChatCtxKey{}, cc)
}

func codeChatFrom(ctx context.Context) *codeChat {
	cc, _ := ctx.Value(codeChatCtxKey{}).(*codeChat)
	return cc
}

// fill adds to the sandbox's request what a turn that can ask needs.
func (cc *codeChat) fill(req map[string]any, messages []chatMessage, session string) {
	cc.session = session
	if cc.requested == "" {
		cc.requested = codeChatGetMode(cc.userID, session)
	}
	if cc.requested == "" {
		cc.requested = "ask"
	}
	cc.mode = cc.requested
	codeChatSetMode(cc.userID, session, cc.requested)
	req["interactive"] = true
	req["permission_mode"] = cc.requested
	if rules := codeChatRules(cc.userID, session); len(rules) > 0 {
		req["allow_rules"] = rules
	}
	if cc.admin {
		req["turn_limit_sec"] = int(codeChatTurnMax / time.Second)
	}
	req["messages"] = codeChatMessages(messages)
	codeChatRedis(func(ctx context.Context) {
		if cc.window, _ = common.Redis.Get(ctx, codeChatLimitKey(cc.windowFor)).Int(); cc.window > 0 {
			cc.limited = true
			return
		}
		cc.window, _ = common.Redis.Get(ctx, codeChatWindowKey(cc.windowFor)).Int()
	})
}

// codeChatMessages is proxyMessages with the pictures of the last message as pictures.
func codeChatMessages(msgs []chatMessage) []map[string]any {
	plain := make([]chatMessage, len(msgs))
	imgs := []codeImage{}
	for i, m := range msgs {
		var rest []chatAttachment
		for _, a := range m.Attachments {
			if a.Kind != "image" {
				rest = append(rest, a)
			} else if i == len(msgs)-1 {
				imgs = append(imgs, codeImage{Mime: a.Mime, Data: a.DataB64})
			}
		}
		m.Attachments = rest
		plain[i] = m
	}
	out := proxyMessages(plain)
	if len(imgs) > 0 {
		out[len(out)-1]["images"] = imgs
	}
	return out
}

// begin: the sandbox has started the turn. From here on answers and messages can reach it.
func (cc *codeChat) begin(turnID, runMode string, emit func(map[string]any) bool) bool {
	codeChatRedis(func(ctx context.Context) {
		b, _ := json.Marshal(codeChatTurn{TurnID: turnID, UserID: cc.userID, Session: cc.session, Vision: cc.vision})
		if err := common.Redis.Set(ctx, codeChatTurnKey(cc.streamID), b, codeChatLongest+10*time.Minute).Err(); err != nil {
			log.Printf("code chat turn %s: cannot be answered: %v", turnID, err)
		}
	})
	if codeChatMode(runMode) == "" {
		runMode = "bypass" // a sandbox from before the modes: it asks nothing
	}
	if codeChatRank[runMode] > codeChatRank[cc.requested] { // ending here stops it, before Claude has done anything
		log.Printf("code chat turn %s: asked for %s, sandbox runs %s; stopped", turnID, cc.requested, runMode)
		emit(map[string]any{"type": "error", "code": "cannot_ask", "message": "Your sandbox is from before Claude could ask, so this turn was stopped. Try again later, or choose “Do not ask” to go on without questions."})
		return false
	}
	cc.mode = runMode
	return emit(map[string]any{"type": "permission_mode", "mode": runMode, "requested": cc.requested})
}

// end closes what is still open on the screen and makes late answers find nothing.
func (cc *codeChat) end(emit func(map[string]any) bool) {
	codeChatRedis(func(ctx context.Context) { _ = common.Redis.Del(ctx, codeChatTurnKey(cc.streamID)).Err() })
	for id := range cc.open {
		emit(map[string]any{"type": "ask_done", "ask_id": id, "answer": "deny", "by": "stopped"})
	}
	cc.open = map[string]bool{}
}

// codeChatRuns: is this stream a turn that can ask, and not over yet?
func codeChatRuns(streamID string) (yes bool) {
	codeChatRedis(func(ctx context.Context) { yes = common.Redis.Exists(ctx, codeChatTurnKey(streamID)).Val() > 0 })
	return yes
}

// codeChatLost: a live turn writes at least a ping every 15 seconds. Silence means that the replica which ran it is
// gone, and with it the turn. Without this the chat would look busy for as long as a turn may wait.
func codeChatLost(streamID string, lastEvent time.Time) bool {
	if time.Since(lastEvent) < codeChatSilence || !codeChatRuns(streamID) {
		return false
	}
	codeChatRedis(func(ctx context.Context) { _ = common.Redis.Del(ctx, codeChatTurnKey(streamID)).Err() })
	return true
}

var codeChatSilence = time.Minute

// codeChatQuiet is the follower's ping for such a turn: how long the turn itself has said nothing. The browser shows
// it long before the turn is given up; a plain ping would only say that the follower is well.
func codeChatQuiet(lastEvent time.Time) string {
	return fmt.Sprintf("data: {\"type\":\"ping\",\"quiet_s\":%d}\n\n", int(time.Since(lastEvent).Seconds()))
}

const codeChatLostFrame = `{"type":"error","message":"The connection to Claude was lost, so this turn ended. What was done so far is kept. Send a message to go on."}`

// codeChatRank: how much runs without a question.
var codeChatRank = map[string]int{"plan": 0, "ask": 1, "accept_edits": 2, "bypass": 3}

// setMode: chosen = the person's own answer made it so. Everything else may only make it stricter: what the CLI says
// could have been written by a command it ran.
func (cc *codeChat) setMode(mode string, chosen bool, t *claudeTranslator) bool {
	if mode == "" || mode == cc.mode {
		return true
	}
	if !chosen && codeChatRank[mode] > codeChatRank[cc.mode] {
		log.Printf("code chat %s: mode %s was not chosen by the person; ignored", cc.streamID, mode)
		return true
	}
	cc.mode = mode
	codeChatSetMode(cc.userID, cc.session, mode)
	return t.emit(map[string]any{"type": "permission_mode", "mode": mode})
}

// handle sees every event of the sandbox first. done = the old path must not see it.
func (cc *codeChat) handle(t *claudeTranslator, ev map[string]any) (done, ok bool) {
	parent, _ := ev["parent_tool_use_id"].(string)
	msg, _ := ev["message"].(map[string]any)
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	switch str(ev, "type") {
	case "lumid_wait":
		return true, true
	case "lumid_steered":
		return true, t.emit(map[string]any{"type": "steered", "text": ev["text"]})
	case "lumid_ask":
		cc.open[str(ev, "ask_id")] = true
		out := map[string]any{"type": "ask"}
		for _, k := range []string{"ask_id", "turn_id", "tool_use_id", "kind", "tool", "input", "rules", "expires_at"} {
			out[k] = ev[k]
		}
		for _, k := range []string{"description", "reason"} {
			if str(ev, k) != "" {
				out[k] = ev[k]
			}
		}
		if n := intField(ev, "places"); n > 0 {
			out["places"] = n
		}
		return true, t.send(out, cc.parents[str(ev, "tool_use_id")])
	case "lumid_ask_done":
		delete(cc.open, str(ev, "ask_id"))
		out := map[string]any{"type": "ask_done", "ask_id": ev["ask_id"], "answer": ev["answer"], "by": ev["by"]}
		if str(ev, "rule_id") != "" {
			out["rule_id"] = ev["rule_id"]
		}
		if !t.emit(out) {
			return true, false
		}
		if ev["by"] != "you" {
			return true, true
		}
		return true, cc.setMode(codeChatMode(str(ev, "mode")), true, t)

	case "assistant":
		if u, _ := ev["context_usage"].(map[string]any); intField(u, "raw_max_tokens") > 0 { // the answer of /context
			cc.window, cc.limited = intField(u, "raw_max_tokens"), true
			codeChatRedis(func(ctx context.Context) {
				_ = common.Redis.Set(ctx, codeChatLimitKey(cc.windowFor), cc.window, codeChatKeep).Err()
			})
			if n := intField(u, "total_tokens"); n > 0 && !cc.context(t, n) {
				return true, false
			}
		}
		content, _ := msg["content"].([]any)
		for _, raw := range content {
			b, _ := raw.(map[string]any)
			if parent != "" && str(b, "type") == "tool_use" {
				cc.parents[str(b, "id")] = parent
			}
		}

	case "stream_event":
		if parent != "" {
			break
		}
		inner, _ := ev["event"].(map[string]any)
		switch str(inner, "type") {
		case "message_start":
			m, _ := inner["message"].(map[string]any)
			cc.model = str(m, "model")
			u, _ := m["usage"].(map[string]any)
			cc.used = promptTokens(u)
		case "message_delta":
			u, _ := inner["usage"].(map[string]any)
			if n := promptTokens(u); n > 0 { // some models say it only at the end
				cc.used = n
			}
			if cc.used > 0 {
				return true, cc.context(t, cc.used+intField(u, "output_tokens"))
			}
		}

	case "result":
		// /context, /usage and the like answer with one whole message that is never streamed, and say it again
		// here. Taken from here: 2.1.276 also repeats an old one of them after /compact.
		if words := str(ev, "result"); str(ev, "local_command") != "" && words != "" && ev["is_error"] != true {
			if !t.emit(map[string]any{"type": "text", "delta": words}) {
				return true, false
			}
		}
		if w := windowOf(ev["modelUsage"], cc.model); w > 0 && w != cc.window && !cc.limited {
			cc.window = w
			codeChatRedis(func(ctx context.Context) {
				_ = common.Redis.Set(ctx, codeChatWindowKey(cc.windowFor), w, codeChatKeep).Err()
			})
			if cc.used > 0 && !cc.context(t, cc.used) {
				return true, false
			}
		}

	case "system":
		switch str(ev, "subtype") {
		case "init":
			ev["permissionMode"] = cc.mode
			ev["slash_commands"] = chatCommands(ev["slash_commands"], ev["terminal_slash_commands"])
			ev["skills"] = chatCommands(ev["skills"], ev["terminal_slash_commands"])
		case "status":
			if !cc.setMode(codeChatModeOfCLI(str(ev, "permissionMode")), false, t) {
				return true, false
			}
			if ev["status"] == nil {
				return true, true
			}
		case "compact_boundary":
			m, _ := ev["compact_metadata"].(map[string]any)
			if m == nil {
				break
			}
			if !t.emit(map[string]any{"type": "compaction", "trigger": m["trigger"], "pre": m["pre_tokens"], "post": m["post_tokens"]}) {
				return true, false
			}
			if n := intField(m, "post_tokens"); n > 0 {
				cc.used = n
				return true, cc.context(t, n)
			}
			return true, true
		}
	}
	return false, true
}

func (cc *codeChat) context(t *claudeTranslator, tokens int) bool {
	cc.used = tokens
	out := map[string]any{"type": "context", "tokens": tokens}
	if cc.window > 0 {
		out["window"] = cc.window
	}
	return t.emit(out)
}

func promptTokens(u map[string]any) int {
	return intField(u, "input_tokens") + intField(u, "cache_read_input_tokens") + intField(u, "cache_creation_input_tokens")
}

// windowOf: modelUsage has one entry per model of the turn; small jobs may have used another one.
func windowOf(usage any, model string) int {
	all, _ := usage.(map[string]any)
	m, _ := all[model].(map[string]any)
	if m == nil && len(all) == 1 {
		for _, v := range all {
			m, _ = v.(map[string]any)
		}
	}
	return intField(m, "contextWindow")
}

// notInChat: commands that Studio has itself, or that set up a terminal or this computer's Claude Code.
var notInChat = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`clear model resume plan agents auto-mode-setup autocompact color config effort
		fast fewer-permission-prompts focus goal heapdump insights keybindings-help list-agents login logout loop mcp
		output-style plugin-authoring recap reload-plugins reload-skills rename team-onboarding update-config
		workflow-launch-exec`) {
		m[w] = true
	}
	return m
}()

func chatCommands(all, terminal any) []string {
	skip := map[string]bool{}
	list, _ := terminal.([]any)
	for _, x := range list {
		s, _ := x.(string)
		skip[s] = true
	}
	out := []string{}
	list, _ = all.([]any)
	for _, x := range list {
		if s, _ := x.(string); s != "" && !skip[s] && !notInChat[s] && !strings.HasPrefix(s, "_") {
			out = append(out, s)
		}
	}
	return out
}

// busyFrame says which chat of the person is still working.
func (cc *codeChat) busyFrame(body io.Reader) map[string]any {
	var in struct {
		Busy struct {
			Session string `json:"session_id"`
			Why     string `json:"why"`
		} `json:"busy"`
	}
	_ = json.NewDecoder(io.LimitReader(body, 1<<16)).Decode(&in)
	out := map[string]any{"type": "error", "code": "busy"}
	name := "Another chat of yours"
	if in.Busy.Session != "" && common.DB != nil {
		var row models.MeChat
		res := common.DB.Select("id", "title").Where("user_sub = ? AND claude_session_id = ?", cc.userID, in.Busy.Session).
			Order("updated_at desc").Limit(1).Find(&row)
		if res.Error == nil && res.RowsAffected == 1 {
			out["chat_id"], out["title"] = row.ID, row.Title
			if row.Title != "" {
				name = "Your chat “" + row.Title + "”"
			}
		}
	}
	switch in.Busy.Why {
	case "same_chat":
		out["message"] = "This chat is still working. Wait until it is done, or stop it first."
	case "same_code":
		out["message"] = name + " is working on the same app. Wait until it is done, or stop it first."
	default:
		out["message"] = name + " is still working, and there is no room for one more now. Wait until it is done, or stop it first."
	}
	return out
}

// ── answers and messages ────────────────────────────────────────────────────

// codeChatCaller: the owner's signed-in browser, and the turn that runs under this stream now.
func codeChatCaller(c *gin.Context, turnID string) (*codeChatTurn, bool) {
	userID, ok := terminalCaller(c, callersBrowserOnly)
	if !ok {
		return nil, false
	}
	id := c.Param("thread") // the stream_id; the wildcard has the name its neighbour gave it
	owner, found := chatStreamOwner(c, id)
	if !found || owner != userID {
		fail(c, http.StatusNotFound, 1404, "no such turn")
		return nil, false
	}
	var turn codeChatTurn
	codeChatRedis(func(ctx context.Context) {
		b, _ := common.Redis.Get(ctx, codeChatTurnKey(id)).Bytes()
		_ = json.Unmarshal(b, &turn)
	})
	if turn.TurnID == "" || turn.TurnID != turnID || turn.UserID != userID {
		turnOver(c)
		return nil, false
	}
	return &turn, true
}

func turnOver(c *gin.Context) {
	c.JSON(http.StatusConflict, gin.H{"code": "over", "message": "Claude has already finished this turn."})
}

func codeChatBody(c *gin.Context, limit int64, into any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	if err := c.ShouldBindJSON(into); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return false
	}
	return true
}

type codeChatReply struct {
	State string `json:"state"`
	Code  string `json:"code"`
	Rule  string `json:"rule"`
	Mode  string `json:"mode"`
	Error string `json:"error"`
}

// codeChatControl speaks to the running turn. The sandbox checks the owner once more.
func codeChatControl(c *gin.Context, turn *codeChatTurn, body map[string]any) (int, codeChatReply, bool) {
	var out codeChatReply
	body["turn_id"], body["user_id"] = turn.TurnID, turn.UserID
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, claudeSandboxURL()+"/claude/control", bytes.NewReader(b))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
		var resp *http.Response
		if resp, err = http.DefaultClient.Do(req); err == nil {
			defer resp.Body.Close()
			_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out)
			if resp.StatusCode == http.StatusForbidden {
				fail(c, http.StatusNotFound, 1404, "no such turn")
				return 0, out, false
			}
			if resp.StatusCode < 500 {
				return resp.StatusCode, out, true
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
	}
	log.Printf("code chat turn %s: control: %v", turn.TurnID, err)
	fail(c, http.StatusBadGateway, 1502, "Claude could not be reached right now; try again")
	return 0, out, false
}

// MeAgentChatAnswer — POST /me/agent/chat/:stream_id/answer.
func MeAgentChatAnswer(c *gin.Context) {
	var in struct {
		TurnID  string            `json:"turn_id"`
		AskID   string            `json:"ask_id"`
		Answer  string            `json:"answer"`
		RuleID  string            `json:"rule_id"`
		Answers map[string]string `json:"answers"`
		Message string            `json:"message"`
	}
	if !codeChatBody(c, 256<<10, &in) {
		return
	}
	turn, ok := codeChatCaller(c, in.TurnID)
	if !ok {
		return
	}
	if in.AskID == "" || (in.Answer != "allow" && in.Answer != "allow_rule" && in.Answer != "deny") {
		fail(c, http.StatusBadRequest, 1400, "ask_id and answer (allow, allow_rule or deny) required")
		return
	}
	code, out, ok := codeChatControl(c, turn, map[string]any{"action": "answer", "ask_id": in.AskID, "answer": in.Answer,
		"rule_id": in.RuleID, "answers": in.Answers, "message": in.Message})
	switch {
	case !ok:
	case code == http.StatusOK && out.State == "live":
		if out.Rule != "" {
			codeChatAddRule(turn.UserID, turn.Session, out.Rule)
		}
		res := gin.H{"ok": true}
		if m := codeChatMode(out.Mode); m != "" {
			codeChatSetMode(turn.UserID, turn.Session, m)
			res["mode"] = m
		}
		c.JSON(http.StatusOK, res)
	case code == http.StatusConflict && out.Code == "answered":
		c.JSON(http.StatusConflict, gin.H{"code": "answered", "message": "This question is already answered."})
	case code == http.StatusOK || code == http.StatusConflict:
		turnOver(c)
	default:
		fail(c, http.StatusBadRequest, 1400, "this answer does not fit the question")
	}
}

// MeAgentChatSteer — POST /me/agent/chat/:stream_id/steer: a message for Claude while it works.
func MeAgentChatSteer(c *gin.Context) {
	var in struct {
		TurnID string      `json:"turn_id"`
		Text   string      `json:"text"`
		Images []codeImage `json:"images"`
	}
	if !codeChatBody(c, chatBodyLimit(c), &in) {
		return
	}
	turn, ok := codeChatCaller(c, in.TurnID)
	if !ok {
		return
	}
	if (strings.TrimSpace(in.Text) == "" && len(in.Images) == 0) || len(in.Text) > chatMaxMessageBytes {
		fail(c, http.StatusBadRequest, 1400, "a message needs a text or a picture, and at most 256 KiB of text")
		return
	}
	if words := checkCodeImages(in.Images, turn.Vision); words != "" {
		fail(c, http.StatusBadRequest, 1400, words)
		return
	}
	body := map[string]any{"action": "message", "text": in.Text}
	if len(in.Images) > 0 {
		body["images"] = in.Images
	}
	code, out, ok := codeChatControl(c, turn, body)
	switch {
	case !ok:
	case code == http.StatusOK && out.State == "live":
		c.JSON(http.StatusOK, gin.H{"ok": true})
	case code == http.StatusOK || code == http.StatusConflict:
		turnOver(c)
	default:
		fail(c, http.StatusBadRequest, 1400, "Claude could not take this message")
	}
}

// ── what Studio reads ───────────────────────────────────────────────────────

// chatWithMode adds the chat's mode to what GET /me/chats/:id returns.
func chatWithMode(c *gin.Context, userID string, rec *chatRecord) any {
	if os.Getenv("CHAT_CLAUDE_CODE") == "" || rec.ClaudeSessionID == "" || !codeChatOn(currentUserRole(c)) {
		return rec
	}
	return struct {
		*chatRecord
		PermissionMode string `json:"permission_mode,omitempty"`
	}{rec, codeChatGetMode(userID, rec.ClaudeSessionID)}
}
