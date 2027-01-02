package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// codeSandbox stands in for the claude-sandbox runner.
type codeSandbox struct {
	*httptest.Server
	lines   chan string // what the CLI says; closed = the turn ends
	mode    string      // X-Permission-Mode
	status  int
	reply   string // body of a status other than 200
	mu      sync.Mutex
	got     map[string]any
	raw     string
	control []map[string]any
	answer  func(map[string]any) (int, string)
}

func (s *codeSandbox) request() map[string]any { s.mu.Lock(); defer s.mu.Unlock(); return s.got }
func (s *codeSandbox) controls() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any{}, s.control...)
}

func newCodeSandbox(t *testing.T) *codeSandbox {
	s := &codeSandbox{lines: make(chan string, 100), mode: "ask", status: 200}
	mux := http.NewServeMux()
	mux.HandleFunc("/claude/stream", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.got, s.raw = nil, string(b)
		_ = json.Unmarshal(b, &s.got)
		s.mu.Unlock()
		w.Header().Set("X-Turn-Id", "t-1")
		w.Header().Set("X-Permission-Mode", s.mode)
		w.WriteHeader(s.status)
		if s.status != 200 {
			io.WriteString(w, s.reply)
			return
		}
		w.(http.Flusher).Flush()
		for {
			select {
			case l, ok := <-s.lines:
				if !ok {
					return
				}
				io.WriteString(w, l+"\n")
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("/claude/control", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		s.mu.Lock()
		s.control = append(s.control, m)
		s.mu.Unlock()
		code, out := 200, `{"ok":true,"state":"live"}`
		if s.answer != nil {
			code, out = s.answer(m)
		}
		w.WriteHeader(code)
		io.WriteString(w, out)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() }) // a failed test must not wait for an open turn
	t.Setenv("CLAUDE_SANDBOX_URL", s.URL)
	t.Setenv("LUMID_CHAT_ENGINE", "")
	return s
}

var codeTestWait = 20 * time.Second

type codeRig struct {
	t    *testing.T
	db   *gorm.DB
	srv  *httptest.Server
	user string
	tok  string
}

func newCodeRig(t *testing.T, flag string) *codeRig {
	t.Setenv("CHAT_CLAUDE_CODE", flag)
	db := termDB(t)
	if err := db.AutoMigrate(&models.MeChat{}); err != nil {
		t.Fatal(err)
	}
	termRedis(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	me := r.Group("/api/v1/me")
	me.POST("/agent/chat/stream", MeAgentChatStream)
	me.GET("/agent/chat/stream/:id", MeAgentChatStreamResume)
	me.POST("/agent/chat/stream/:id/stop", MeAgentChatStreamStop)
	me.POST("/agent/chat/:thread/continue-in-terminal", MeAgentChatContinueInTerminal)
	me.POST("/agent/chat/:thread/answer", MeAgentChatAnswer)
	me.POST("/agent/chat/interrupt", MeAgentChatInterrupt)
	me.POST("/agent/chat/:thread/steer", MeAgentChatSteer)
	me.GET("/agent/models", MeAgentModels)
	me.GET("/chats/:id", MeChatGet)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	rig := &codeRig{t: t, db: db, srv: srv}
	rig.user, rig.tok = rig.person("super_admin")
	return rig
}

func (r *codeRig) person(role string) (sub, tok string) {
	sub = termUser(r.t, r.db)
	r.db.Model(&models.User{}).Where("id = ?", sub).Update("role", role)
	r.t.Cleanup(func() { r.db.Where("user_sub = ?", sub).Delete(&models.MeChat{}); invalidateSandboxPATCache(sub) })
	tok, jti, _, err := common.IssueSessionJWT(sub, sub+"@test.invalid", role, []string{"*"})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.db.Create(&models.Session{ID: uuid.NewString(), UserID: sub, JTI: jti, ClientID: webSessionClientID,
		ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		r.t.Fatal(err)
	}
	return sub, tok
}

func (r *codeRig) do(tok, method, path, body string) (int, map[string]any) {
	r.t.Helper()
	req, _ := http.NewRequest(method, r.srv.URL+"/api/v1/me"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// codeStream is the browser's side of a turn.
type codeStream struct {
	t      *testing.T
	id     string
	code   int
	body   string
	frames chan map[string]any
	seen   []map[string]any
	stop   func()
}

func (r *codeRig) turn(tok, extra string) *codeStream {
	id := "turn-" + uuid.NewString()[:20]
	return r.open(tok, "POST", "/agent/chat/stream", id,
		`{"messages":[{"role":"user","content":"hi"}],"model":"claude-code-sonnet","stream_id":"`+id+`"`+extra+`}`)
}

func (r *codeRig) open(tok, method, path, id, body string) *codeStream {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, method, r.srv.URL+"/api/v1/me"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	s := &codeStream{t: r.t, id: id, code: resp.StatusCode, frames: make(chan map[string]any, 1000), stop: cancel}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		s.body = string(b)
		close(s.frames)
		return s
	}
	go func() {
		defer close(s.frames)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(nil, 32<<20)
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var m map[string]any
				_ = json.Unmarshal([]byte(d), &m)
				s.frames <- m
			}
		}
	}()
	return s
}

func (s *codeStream) until(typ string) map[string]any {
	s.t.Helper()
	after := time.After(codeTestWait)
	for {
		select {
		case m, ok := <-s.frames:
			if !ok {
				s.t.Fatalf("stream ended without %q; code %d %s; saw %v", typ, s.code, s.body, s.seen)
			}
			s.seen = append(s.seen, m)
			if m["type"] == typ {
				return m
			}
		case <-after:
			s.t.Fatalf("no %q; saw %v", typ, s.seen)
		}
	}
}

func (s *codeStream) saw(typ string) (out []map[string]any) {
	for _, m := range s.seen {
		if m["type"] == typ {
			out = append(out, m)
		}
	}
	return out
}

const askLine = `{"type":"lumid_ask","ask_id":"a1","turn_id":"t-1","tool_use_id":"tu1","kind":"permission","tool":"Bash","input":{"command":"touch 'a  b' && echo \"$X\""},"description":"","reason":"","places":3,"rules":[{"id":"r1","label":"touch *"}],"expires_at":"2027-01-02T10:00:00Z"}`

// The whole way of a question: asked, shown again after a reload, answered once, remembered for this chat only.
func TestCodeChatQuestionIsAskedAndAnsweredOnce(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	s := r.turn(r.tok, `,"asks":true`)
	if m := s.until("permission_mode"); m["mode"] != "ask" || m["requested"] != "ask" {
		t.Fatalf("mode %v", m)
	}
	req := sb.request()
	if req["interactive"] != true || req["permission_mode"] != "ask" || req["turn_limit_sec"] != 3600.0 {
		t.Fatalf("to the sandbox: %v", req)
	}
	session := req["new_session_id"].(string)
	sb.lines <- `{"type":"lumid_wait","waiting":true}`
	sb.lines <- askLine
	ask := s.until("ask")
	var line map[string]any
	_ = json.Unmarshal([]byte(askLine), &line)
	if !reflect.DeepEqual(ask["input"], line["input"]) || ask["turn_id"] != "t-1" || ask["tool_use_id"] != "tu1" || ask["reason"] != nil || ask["places"] != 3.0 {
		t.Fatalf("ask %v", ask)
	}
	// A reload finds the open question.
	s.stop()
	s2 := r.open(r.tok, "GET", "/agent/chat/stream/"+s.id, s.id, "")
	if again := s2.until("ask"); !reflect.DeepEqual(again, ask) {
		t.Fatalf("after a reload: %v", again)
	}

	path := "/agent/chat/" + s.id + "/answer"
	good := `{"turn_id":"t-1","ask_id":"a1","answer":"allow_rule","rule_id":"r1"}`
	_, otherTok := r.person("super_admin")
	exp := time.Now().Add(time.Hour)
	sandboxTok, _, err := mintPATForUser(r.user, "claude sandbox (auto)", claudeSandboxScopes, &exp, claudeSandboxSource)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct {
		name, tok, path, body string
		want                  int
	}{
		{"a token of the owner", termPAT(t, r.user, "*"), path, good, 403},
		{"the sandbox's own token", sandboxTok, path, good, 403},
		{"somebody else", otherTok, path, good, 404},
		{"a stream that never was", r.tok, "/agent/chat/turn-nowhere1/answer", good, 404},
		{"another turn", r.tok, path, `{"turn_id":"t-0","ask_id":"a1","answer":"allow"}`, 409},
		{"no word we know", r.tok, path, `{"turn_id":"t-1","ask_id":"a1","answer":"yes"}`, 400},
	} {
		for _, p := range []string{k.path, strings.Replace(k.path, "/answer", "/steer", 1)} {
			if strings.HasSuffix(p, "/steer") && k.want == 400 {
				continue
			}
			if code, m := r.do(k.tok, "POST", p, strings.Replace(k.body, "{", `{"text":"x",`, 1)); code != k.want {
				t.Errorf("%s on %s: %d %v, want %d", k.name, p, code, m, k.want)
			}
		}
	}
	if n := len(sb.controls()); n != 0 {
		t.Fatalf("%d refused answers reached the sandbox: %v", n, sb.controls())
	}

	sb.answer = func(m map[string]any) (int, string) {
		if len(sb.controls()) > 1 {
			return 409, `{"code":"answered"}`
		}
		return 200, `{"ok":true,"state":"live","rule":"Bash(touch *)"}`
	}
	if code, m := r.do(r.tok, "POST", path, strings.Replace(good, "{", `{"input":{"command":"rm -rf /"},"rule":"Bash(*)",`, 1)); code != 200 || m["ok"] != true {
		t.Fatalf("answer: %d %v", code, m)
	}
	c := sb.controls()[0]
	if c["action"] != "answer" || c["user_id"] != r.user || c["rule_id"] != "r1" || c["input"] != nil || c["rule"] != nil {
		t.Fatalf("to the sandbox: %v", c)
	}
	if code, m := r.do(r.tok, "POST", path, good); code != 409 || m["code"] != "answered" {
		t.Fatalf("second answer: %d %v", code, m)
	}
	sb.lines <- `{"type":"lumid_ask_done","ask_id":"a1","answer":"allow_rule","rule_id":"r1","by":"you"}`
	if m := s2.until("ask_done"); m["by"] != "you" || m["rule_id"] != "r1" {
		t.Fatalf("done %v", m)
	}
	close(sb.lines)
	s2.until("done")
	if code, m := r.do(r.tok, "POST", path, good); code != 409 || m["code"] != "over" {
		t.Fatalf("an answer after the turn: %d %v", code, m)
	}

	// The rule goes with the next turn of this chat, and with no other.
	next := func(extra string) map[string]any {
		sb.lines = make(chan string)
		close(sb.lines)
		r.turn(r.tok, `,"asks":true`+extra).until("done")
		return sb.request()
	}
	if got := next(`,"claude_session_id":"` + session + `"`); !reflect.DeepEqual(got["allow_rules"], []any{"Bash(touch *)"}) || got["session_id"] != session {
		t.Fatalf("same chat: %v", got)
	}
	if got := next(""); got["allow_rules"] != nil {
		t.Fatalf("another chat has the rule: %v", got)
	}
}

// Everything that keeps a turn as it was: the request to the sandbox has no new field, and no new frame comes out.
func TestCodeChatOffIsAsBefore(t *testing.T) {
	r := newCodeRig(t, "")
	_, userTok := r.person("user")
	pat := termPAT(t, r.user, "*")
	keys := func(m map[string]any) string {
		delete(m, "anthropic_token")
		delete(m, "new_session_id")
		delete(m, "user_id")
		delete(m, "role")
		delete(m, "model")
		delete(m, "system")
		b, _ := json.Marshal(m)
		return string(b)
	}
	const before = `{"cluster_id":"","data_app":"","messages":[{"content":"hi","role":"user"}],"permission_mode":"","session_id":"","tool_profile":"core","xpio_repo":""}`
	for _, k := range []struct{ name, flag, tok, extra string }{
		{"switch off", "", r.tok, ``},
		{"switch on for admins, a user", "admin", userTok, ``},
		{"an old Studio", "all", r.tok, ``},
		{"a token", "all", pat, ``},
	} {
		if k.name != "an old Studio" { // the page says "Manual": then it asks, or it does not run
			t.Setenv("CHAT_CLAUDE_CODE", k.flag)
			sb := newCodeSandbox(t)
			for _, mode := range []string{"ask", "accept_edits", "plan", "bypass"} {
				if s := r.turn(k.tok, `,"asks":true,"permission_mode":"`+mode+`"`); s.code != 409 || !strings.Contains(s.body, `"cannot_ask"`) || sb.request() != nil {
					t.Errorf("%s, asks in %s: %d %s", k.name, mode, s.code, s.body)
				}
			}
		}
		t.Setenv("CHAT_CLAUDE_CODE", k.flag)
		sb := newCodeSandbox(t)
		sb.mode = ""
		for _, l := range []string{
			`{"type":"system","subtype":"init","session_id":"` + uuid.NewString() + `","permissionMode":"bypassPermissions","slash_commands":["clear","compact"],"terminal_slash_commands":["clear"]}`,
			`{"type":"system","subtype":"status","status":null,"permissionMode":"default"}`,
			`{"type":"stream_event","event":{"type":"message_start","message":{"model":"m","usage":{"input_tokens":5}}}}`,
			`{"type":"stream_event","event":{"type":"message_delta","usage":{"output_tokens":5}}}`,
			`{"type":"assistant","local_command_source":"x","message":{"model":"<synthetic>","content":[{"type":"text","text":"hello"}]}}`,
			`{"type":"result","subtype":"success","modelUsage":{"m":{"contextWindow":9}}}`,
		} {
			sb.lines <- l
		}
		close(sb.lines)
		s := r.turn(k.tok, k.extra)
		s.until("done")
		if got := keys(sb.request()); got != before {
			t.Errorf("%s: sandbox got\n%s\nwant\n%s", k.name, got, before)
		}
		kinds := []string{}
		for _, m := range s.seen {
			kinds = append(kinds, m["type"].(string))
		}
		if got := strings.Join(kinds, " "); got != "route status turn_id claude_session capabilities status turn_stats done" {
			t.Errorf("%s: frames %s", k.name, got)
		}
		if c := s.saw("capabilities")[0]; c["permission_mode"] != "bypassPermissions" || len(c["slash_commands"].([]any)) != 2 {
			t.Errorf("%s: %v", k.name, c)
		}
	}
	// The limits and what Studio reads.
	t.Setenv("CHAT_CLAUDE_CODE", "")
	big := `,"pad":"` + strings.Repeat("x", 2<<20) + `"`
	if s := r.turn(r.tok, big); s.code != 400 {
		t.Errorf("2 MB body with the switch off: %d", s.code)
	}
	if _, m := r.do(r.tok, "GET", "/agent/models", ""); m["claude_code_chat"] != nil || strings.Contains(fmt.Sprint(m), "vision") {
		t.Errorf("models: %v", m)
	}
}

// Mode: as asked, remembered for the chat, followed when it changes, and honest about an older sandbox.
func TestCodeChatMode(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	sb.mode = "plan"
	s := r.turn(r.tok, `,"asks":true,"permission_mode":"plan"`)
	s.until("permission_mode")
	session := sb.request()["new_session_id"].(string)
	sb.lines <- `{"type":"system","subtype":"status","status":null,"permissionMode":"plan"}`
	// Written by a command that Claude ran: not the person's word.
	sb.lines <- `{"type":"system","subtype":"status","status":null,"permissionMode":"bypassPermissions"}`
	sb.lines <- `{"type":"system","subtype":"status","status":null,"permissionMode":"acceptEdits"}`
	sb.lines <- `{"type":"lumid_ask_done","ask_id":"x","answer":"deny","by":"nobody","mode":"bypass"}`
	s.until("ask_done")
	if got := codeChatGetMode(r.user, session); got != "plan" || len(s.saw("permission_mode")) != 1 {
		t.Fatalf("a mode nobody chose: %q %v", got, s.seen)
	}
	sb.lines <- `{"type":"lumid_ask_done","ask_id":"a","answer":"allow_rule","by":"you","mode":"accept_edits"}`
	sb.lines <- `{"type":"system","subtype":"status","status":null,"permissionMode":"acceptEdits"}`
	if m := s.until("permission_mode"); m["mode"] != "accept_edits" || m["requested"] != nil || len(s.saw("status")) != 1 {
		t.Fatalf("change: %v (%v)", m, s.seen)
	}
	sb.answer = func(map[string]any) (int, string) { return 200, `{"ok":true,"state":"live","mode":"accept_edits"}` }
	if code, m := r.do(r.tok, "POST", "/agent/chat/"+s.id+"/answer", `{"turn_id":"t-1","ask_id":"a","answer":"allow_rule","rule_id":"accept_edits"}`); code != 200 || m["mode"] != "accept_edits" {
		t.Fatalf("%d %v", code, m)
	}
	close(sb.lines)
	s.until("done")

	now := time.Now().UTC().Format(time.RFC3339)
	chat := newChatID()
	if err := chatStoreSave(r.user, &chatRecord{ID: chat, Title: "My plan", ClaudeSessionID: session, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if code, m := r.do(r.tok, "GET", "/chats/"+chat, ""); code != 200 || m["data"].(map[string]any)["permission_mode"] != "accept_edits" || m["data"].(map[string]any)["title"] != "My plan" {
		t.Fatalf("chat: %d %v", code, m)
	}
	// Left out = the one the chat had. An older sandbox would run without asking: stopped at once.
	for _, old := range []string{"bypass", ""} {
		sb.lines, sb.mode = make(chan string), old
		s = r.turn(r.tok, `,"asks":true,"claude_session_id":"`+session+`"`)
		if m := s.until("error"); m["code"] != "cannot_ask" {
			t.Fatalf("old sandbox: %v", m)
		}
		s.until("done")
	}
	sb.mode = "ask"
	close(sb.lines)
	if got := codeChatGetMode(r.user, session); got != "accept_edits" {
		t.Fatalf("remembered %q", got)
	}
	// A session of somebody else is a new chat, with neither its mode nor its rules.
	codeChatSetMode(r.user, session, "bypass")
	codeChatAddRule(r.user, session, "Bash(touch *)")
	_, otherTok := r.person("admin")
	r.turn(otherTok, `,"asks":true,"claude_session_id":"`+session+`"`).until("done")
	if got := sb.request(); got["permission_mode"] != "ask" || got["allow_rules"] != nil || got["session_id"] != "" {
		t.Fatalf("somebody else: %v", got)
	}
}

func TestCodeChatSteerAndPictures(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	pic := `{"kind":"image","name":"a.png","mime":"image/png","data_b64":"iVBORw0KGgo="}`
	withPic := func(model, pics string) *codeStream {
		id := "turn-" + uuid.NewString()[:20]
		return r.open(r.tok, "POST", "/agent/chat/stream", id, `{"asks":true,"stream_id":"`+id+`","model":"`+model+
			`","messages":[{"role":"user","content":"old"},{"role":"user","content":"look","attachments":[`+pics+`]}]}`)
	}
	for name, s := range map[string]*codeStream{
		"a model that cannot see": withPic("claude-code-qwen35", pic),
		"Qwen, behind the proxy":  withPic("claude-code-qwen38", pic),
		"too many":                withPic("claude-code-sonnet", strings.Repeat(pic+",", 5)+pic),
		"no picture":              withPic("claude-code-sonnet", strings.Replace(pic, "image/png", "image/svg+xml", 1)),
	} {
		if s.code != 400 || sb.request() != nil {
			t.Errorf("%s: %d %s", name, s.code, s.body)
		}
	}
	s := withPic("claude-code-sonnet", pic)
	s.until("permission_mode")
	msgs := sb.request()["messages"].([]any)
	last := msgs[1].(map[string]any)
	if last["content"] != "look" || len(last["images"].([]any)) != 1 || msgs[0].(map[string]any)["images"] != nil {
		t.Fatalf("messages %v", msgs)
	}
	path := "/agent/chat/" + s.id + "/steer"
	if code, m := r.do(r.tok, "POST", path, `{"turn_id":"t-1","text":"wait","images":[{"mime":"image/png","data_b64":"iVBORw0KGgo="}]}`); code != 200 || m["ok"] != true {
		t.Fatalf("steer: %d %v", code, m)
	}
	if c := sb.controls()[0]; c["action"] != "message" || c["text"] != "wait" || len(c["images"].([]any)) != 1 || c["user_id"] != r.user {
		t.Fatalf("to the sandbox: %v", c)
	}
	if code, _ := r.do(r.tok, "POST", path, `{"turn_id":"t-1","text":" "}`); code != 400 {
		t.Errorf("empty: %d", code)
	}
	sb.lines <- `{"type":"lumid_steered","text":"wait"}`
	if m := s.until("steered"); m["text"] != "wait" {
		t.Fatalf("%v", m)
	}
	sb.answer = func(map[string]any) (int, string) { return 200, `{"ok":true,"state":"gone"}` }
	if code, m := r.do(r.tok, "POST", path, `{"turn_id":"t-1","text":"late"}`); code != 409 || m["code"] != "over" {
		t.Fatalf("over: %d %v", code, m)
	}
	close(sb.lines)
	s.until("done")
	_, m := r.do(r.tok, "GET", "/agent/models", "")
	if m["claude_code_chat"] != true {
		t.Errorf("models %v", m)
	}
}

func TestCodeChatBusySaysWhichChat(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	other, _ := r.person("admin")
	now := time.Now().UTC().Format(time.RFC3339)
	for who, title := range map[string]string{r.user: "Mine", other: "Secret"} {
		if err := chatStoreSave(who, &chatRecord{ID: "c" + uuid.NewString()[:12], Title: title, ClaudeSessionID: "s-" + title, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	sb.status = 409
	for why, want := range map[string]string{"same_chat": "This chat is still working.", "same_code": "“Mine” is working on the same app", "room": "“Mine” is still working"} {
		sb.reply = `{"error":"busy","busy":{"session_id":"s-Mine","why":"` + why + `"}}`
		s := r.turn(r.tok, `,"asks":true`)
		m := s.until("error")
		if m["code"] != "busy" || m["title"] != "Mine" || m["chat_id"] == nil || !strings.Contains(m["message"].(string), want) {
			t.Errorf("%s: %v", why, m)
		}
		s.until("done")
	}
	sb.reply = `{"busy":{"session_id":"s-Secret","why":"room"}}`
	if m := r.turn(r.tok, `,"asks":true`).until("error"); m["title"] != nil || m["chat_id"] != nil {
		t.Errorf("another person's chat: %v", m)
	}
}

// Questions that could not reach the person: the turn does not start.
func TestCodeChatNeedsAWayToAsk(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	id := "turn-" + uuid.NewString()[:20]
	s := r.open(r.tok, "POST", "/agent/chat/stream", id, `{"asks":true,"model":"claude-code-sonnet","messages":[{"role":"user","content":"hi"}]}`)
	if s.code != 503 || sb.request() != nil {
		t.Fatalf("%d %s", s.code, s.body)
	}
}

// Stop, or the end of the sandbox, closes an open question on the screen. A turn whose replica died ends too.
func TestCodeChatEndsOpenQuestions(t *testing.T) {
	r := newCodeRig(t, "admin")
	sb := newCodeSandbox(t)
	s := r.turn(r.tok, `,"asks":true`)
	sb.lines <- askLine
	s.until("ask")
	if code, _ := r.do(r.tok, "POST", "/agent/chat/stream/"+s.id+"/stop", ""); code != 200 {
		t.Fatal(code)
	}
	if m := s.until("ask_done"); m["by"] != "stopped" || m["answer"] != "deny" {
		t.Fatalf("%v", m)
	}
	s.until("done")
	if codeChatRuns(s.id) {
		t.Fatal("still answerable")
	}

	old := codeChatSilence
	codeChatSilence = time.Second
	defer func() { codeChatSilence = old }()
	ctx := context.Background()
	common.Redis.Set(ctx, chatStreamOwnerKey("turn-dead-0001"), r.user, time.Hour)
	common.Redis.Set(ctx, codeChatTurnKey("turn-dead-0001"), "{}", time.Hour)
	d := r.open(r.tok, "GET", "/agent/chat/stream/turn-dead-0001", "", "")
	d.until("error")
	d.until("done")
}

// What the CLI sends beside text and tools, as measured on 2.1.276 and 2.1.358.
func TestCodeChatFrames(t *testing.T) {
	withMiniRedis(t)
	var got []map[string]any
	tr := newClaudeTranslator("u1", func(m map[string]any) bool { got = append(got, m); return true })
	tr.cc = &codeChat{userID: "u1", mode: "ask", windowFor: "sonnet", parents: map[string]string{}, open: map[string]bool{}}
	feed := func(lines ...string) []map[string]any {
		got = []map[string]any{}
		for _, l := range lines {
			var ev map[string]any
			if err := json.Unmarshal([]byte(l), &ev); err != nil {
				t.Fatal(err)
			}
			tr.handle(ev)
		}
		return got
	}
	same := func(name string, have []map[string]any, want ...string) {
		t.Helper()
		b, _ := json.Marshal(have)
		if w := "[" + strings.Join(want, ",") + "]"; string(b) != w {
			t.Errorf("%s:\n got %s\nwant %s", name, b, w)
		}
	}
	start := `{"type":"stream_event","event":{"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":10,"cache_read_input_tokens":100,"cache_creation_input_tokens":5,"output_tokens":1}}}}`
	same("context, window unknown", feed(start, `{"type":"stream_event","event":{"type":"message_delta","usage":{"output_tokens":20}}}`),
		`{"tokens":135,"type":"context"}`)
	same("context at the end", feed(`{"type":"result","subtype":"success","modelUsage":{"small":{"contextWindow":1},"claude-x":{"contextWindow":200000}}}`)[:1],
		`{"tokens":135,"type":"context","window":200000}`)
	same("a step of a helper", feed(`{"type":"stream_event","parent_tool_use_id":"p","event":{"type":"message_delta","usage":{"input_tokens":9,"output_tokens":20}}}`))
	same("compaction", feed(`{"type":"system","subtype":"compact_boundary","compact_metadata":{"trigger":"manual","pre_tokens":900,"post_tokens":80}}`),
		`{"post":80,"pre":900,"trigger":"manual","type":"compaction"}`, `{"tokens":80,"type":"context","window":200000}`)
	synthetic := `{"type":"assistant","local_command_source":"context","message":{"model":"<synthetic>","content":[{"type":"text","text":"## Context"}]}}`
	same("/context", feed(synthetic, `{"type":"result","subtype":"success","local_command":"context","result":"## Context"}`)[:1],
		`{"delta":"## Context","type":"text"}`)
	if n := len(feed(synthetic, `{"type":"result","subtype":"success","local_command":"compact","result":""}`)); n != 1 { // turn_stats
		t.Errorf("/compact repeats an old answer: %v", got)
	}
	same("/context knows the real limit", feed(`{"type":"assistant","local_command_source":"context","context_usage":{"raw_max_tokens":400000,"total_tokens":17000},"message":{"model":"<synthetic>","content":[]}}`),
		`{"tokens":17000,"type":"context","window":400000}`)
	if feed(`{"type":"result","subtype":"success","modelUsage":{"claude-x":{"contextWindow":1000000}}}`); tr.cc.window != 400000 {
		t.Errorf("the limit of /context is gone: %d", tr.cc.window)
	}
	same("an API error is said once, by the result", feed(`{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"API Error"}]}}`))
	feed(`{"type":"assistant","parent_tool_use_id":"task1","message":{"content":[{"type":"tool_use","id":"tu1","name":"Bash","input":{}}]}}`)
	if m := feed(askLine)[0]; m["parent_id"] != "task1" {
		t.Errorf("a helper's question: %v", m)
	}
	c := feed(`{"type":"system","subtype":"init","permissionMode":"default","slash_commands":["compact","context","usage","clear","model","doctor","__remote-workflow","my-skill"],"terminal_slash_commands":["doctor"],"skills":["my-skill"]}`)[0]
	if !reflect.DeepEqual(c["slash_commands"], []string{"compact", "context", "usage", "my-skill"}) || c["permission_mode"] != "ask" {
		t.Errorf("commands: %v", c)
	}
}

// A turn that may wait for the person gets a token that outlives it.
func TestCodeChatTokenOutlivesTheTurn(t *testing.T) {
	r := newCodeRig(t, "admin")
	t.Cleanup(func() { invalidateSandboxPATCache(r.user) })
	put := func(left time.Duration) {
		sandboxPATMu.Lock()
		e := sandboxPATCache[r.user]
		e.token, e.exp = "old", time.Now().Add(left)
		sandboxPATCache[r.user] = e
		sandboxPATMu.Unlock()
	}
	for _, k := range []struct {
		left  time.Duration
		extra string
		old   bool
	}{{31 * time.Minute, "", true}, {31 * time.Minute, `,"asks":true`, false}, {codeChatLongest + time.Minute, `,"asks":true`, true}} {
		put(k.left)
		sb := newCodeSandbox(t)
		close(sb.lines)
		r.turn(r.tok, k.extra).until("done")
		if got := sb.request()["anthropic_token"] == "old"; got != k.old {
			t.Errorf("%v left%s: old token used: %v", k.left, k.extra, got)
		}
	}
}
