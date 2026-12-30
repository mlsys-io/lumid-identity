package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func contTestRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// The same sibling shapes router.go registers: static + wildcard under /agent/chat.
	r.POST("/api/v1/me/agent/chat/stream", func(c *gin.Context) { c.Status(299) })
	r.POST("/api/v1/me/agent/chat/prewarm", MeAgentChatPrewarm)
	r.POST("/api/v1/me/agent/chat/:thread/continue-in-terminal", MeAgentChatContinueInTerminal)
	r.GET("/api/v1/me/claude-sessions/:conv", MeClaudeSessionDetail)
	r.GET("/api/v1/me/claude-sessions/:conv/export", MeClaudeSessionExport)
	return r
}

func contDo(r *gin.Engine, method, path, tok, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

type fakeGW struct {
	mu     sync.Mutex
	got    map[string]any
	secret string
	status int
	reply  string
	block  chan struct{}
}

func (f *fakeGW) start(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/claude/repo-export" {
			w.WriteHeader(404)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.got = map[string]any{}
		_ = json.Unmarshal(raw, &f.got)
		f.secret = r.Header.Get("X-Bridge-Secret")
		f.mu.Unlock()
		if f.block != nil {
			<-f.block
		}
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.reply))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLAUDE_SANDBOX_URL", srv.URL)
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "bridge-s")
}

func contSetup(t *testing.T) (owner, other string) {
	t.Helper()
	db := setupClaudePoolTestDB(t)
	owner = claudePoolTestUser(t, db, "cco")
	other = claudePoolTestUser(t, db, "ccx")
	t.Cleanup(func() {
		db.Where("user_id IN ?", []string{owner, other}).Delete(&models.Token{})
		db.Where("user_sub IN ?", []string{owner, other}).Delete(&models.MeChat{})
		db.Where("user_sub IN ?", []string{owner, other}).Delete(&models.ClaudeSession{})
	})
	if err := chatStoreSave(owner, &chatRecord{ID: "th_1", App: "demo", Title: "t",
		CreatedAt: time.Now().UTC().Format(time.RFC3339), UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	return
}

func TestContinueInTerminalPassesSandboxFieldsThrough(t *testing.T) {
	owner, _ := contSetup(t)
	gw := &fakeGW{status: 200, reply: `{"ok":true,"branch":"cc/th_1","sha":"abc123","committed":true,"pushed":true}`}
	gw.start(t)
	r := contTestRouter()
	tok := queueTestToken(t, owner)

	w := contDo(r, "POST", "/api/v1/me/agent/chat/th_1/continue-in-terminal", tok, `{"app":"demo"}`)
	if w.Code != 200 {
		t.Fatalf("code %d %s", w.Code, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["ok"] != true || out["branch"] != "cc/th_1" || out["sha"] != "abc123" || out["committed"] != true || out["pushed"] != true {
		t.Fatalf("body %v", out)
	}
	if gw.secret != "bridge-s" || gw.got["user_id"] != owner || gw.got["app"] != "demo" || gw.got["thread"] != "th_1" {
		t.Fatalf("gateway saw %v secret=%q", gw.got, gw.secret)
	}
	pat, _ := gw.got["anthropic_token"].(string)
	if !strings.HasPrefix(pat, "lm_pat_") {
		t.Fatalf("no PAT handed to sandbox: %q", pat)
	}
	row, ok := lookupPAT(pat)
	if !ok || row.Scopes != "mcp xp:git" || row.UserID != owner || row.ExpiresAt == nil ||
		time.Until(*row.ExpiresAt) > 11*time.Minute || row.Source != claudeSandboxSource {
		t.Fatalf("PAT row %+v ok=%v", row, ok)
	}
}

func TestContinueInTerminalErrors(t *testing.T) {
	owner, other := contSetup(t)
	gw := &fakeGW{status: 200, reply: `{"ok":false,"committed":true,"pushed":false,"branch":"cc/th_1","error":"push failed: denied"}`}
	gw.start(t)
	r := contTestRouter()
	p := "/api/v1/me/agent/chat/th_1/continue-in-terminal"

	if w := contDo(r, "POST", p, queueTestToken(t, other), `{"app":"demo"}`); w.Code != 404 {
		t.Errorf("other user's thread: %d", w.Code)
	}
	if w := contDo(r, "POST", "/api/v1/me/agent/chat/nope/continue-in-terminal", queueTestToken(t, owner), `{"app":"demo"}`); w.Code != 404 {
		t.Errorf("unknown thread: %d", w.Code)
	}
	for _, b := range []string{`{}`, `{"app":"../x"}`, `{"app":"Bad App"}`, `not json`} {
		if w := contDo(r, "POST", p, queueTestToken(t, owner), b); w.Code != 400 {
			t.Errorf("body %s: %d", b, w.Code)
		}
	}
	if w := contDo(r, "POST", p, queueTestToken(t, owner), `{"app":"other-app"}`); w.Code != 400 {
		t.Errorf("app mismatch: %d", w.Code)
	}
	if w := contDo(r, "POST", p, "garbage", `{"app":"demo"}`); w.Code != 401 {
		t.Errorf("no auth: %d", w.Code)
	}
	w := contDo(r, "POST", p, queueTestToken(t, owner), `{"app":"demo"}`)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 502 || out["error"] != "push failed: denied" || out["committed"] != true {
		t.Errorf("sandbox error: %d %v", w.Code, out)
	}
	gw.status, gw.reply = 500, `{"error":"no working copy for this app in the sandbox"}`
	w = contDo(r, "POST", p, queueTestToken(t, owner), `{"app":"demo"}`)
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 502 || out["error"] != "no working copy for this app in the sandbox" {
		t.Errorf("sandbox 500: %d %v", w.Code, out)
	}
	gw.status, gw.reply = 404, "404 page not found"
	w = contDo(r, "POST", p, queueTestToken(t, owner), `{"app":"demo"}`)
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 502 || out["error"] != continueOldSandboxMsg {
		t.Errorf("sandbox 404: %d %v", w.Code, out)
	}
}

func TestContinueInTerminalOneInFlightPerThread(t *testing.T) {
	owner, _ := contSetup(t)
	gw := &fakeGW{status: 200, reply: `{"ok":true,"branch":"cc/th_1","pushed":true}`, block: make(chan struct{})}
	gw.start(t)
	r := contTestRouter()
	tok := queueTestToken(t, owner)
	p := "/api/v1/me/agent/chat/th_1/continue-in-terminal"
	done := make(chan int)
	go func() { done <- contDo(r, "POST", p, tok, `{"app":"demo"}`).Code }()
	for i := 0; i < 200; i++ {
		gw.mu.Lock()
		started := gw.got != nil
		gw.mu.Unlock()
		if started {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w := contDo(r, "POST", p, tok, `{"app":"demo"}`); w.Code != 429 {
		t.Errorf("second in flight: %d", w.Code)
	}
	close(gw.block)
	if c := <-done; c != 200 {
		t.Errorf("first: %d", c)
	}
	if w := contDo(r, "POST", p, tok, `{"app":"demo"}`); w.Code != 200 {
		t.Errorf("after release: %d", w.Code)
	}
}

func TestStreamCarriesRepoRefAndSandboxPATHasGit(t *testing.T) {
	owner, other := contSetup(t)
	prev := chatOwnedRepoReadable
	t.Cleanup(func() { chatOwnedRepoReadable = prev })
	chatOwnedRepoReadable = func(u, app string) bool { return app == "demo" }

	if got := chatRepoRef(owner, "th_1", "demo"); got != "chat:th_1" {
		t.Errorf("grounded owner chat: %q", got)
	}
	for name, got := range map[string]string{
		"other user's thread": chatRepoRef(other, "th_1", "demo"),
		"app mismatch":        chatRepoRef(owner, "th_1", "different"),
		"no thread":           chatRepoRef(owner, "", "demo"),
		"unsaved thread":      chatRepoRef(owner, "th_new", "demo"),
		"no app":              chatRepoRef(owner, "th_1", ""),
	} {
		if got != "" {
			t.Errorf("%s: want empty, got %q", name, got)
		}
	}
	chatOwnedRepoReadable = func(string, string) bool { return false }
	if got := chatRepoRef(owner, "th_1", "demo"); got != "" {
		t.Errorf("not-owned repo: %q", got)
	}

	// The stream request body to the sandbox.
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	t.Setenv("CLAUDE_SANDBOX_URL", srv.URL)
	send := func(ctx context.Context) {
		body = nil
		_ = streamClaudeCodeViaProxy(ctx, nil, owner, "user", nil, "", "sonnet", "",
			struct{ XpioRepo, ClusterID, DataApp string }{"demo", "", ""}, "", func(map[string]any) bool { return true })
	}
	send(withRepoRef(context.Background(), "chat:th_1"))
	if body["repo_ref"] != "chat:th_1" || body["xpio_repo"] != "demo" {
		t.Errorf("repo_ref/xpio_repo: %v / %v", body["repo_ref"], body["xpio_repo"])
	}
	pat, _ := body["anthropic_token"].(string)
	if row, ok := lookupPAT(pat); !ok || !strings.Contains(" "+row.Scopes+" ", " xp:git ") {
		t.Errorf("turn PAT scopes: %+v ok=%v", row, ok)
	}
	send(context.Background())
	if _, has := body["repo_ref"]; has {
		t.Errorf("repo_ref must be absent when not grounded on an owned app: %v", body["repo_ref"])
	}
	invalidateSandboxPATCache(owner)
}

func TestSessionExport(t *testing.T) {
	owner, other := contSetup(t)
	db := common.DB
	const sid = "11111111-2222-3333-4444-555555555555"
	conv := "convkey" + owner[len(owner)-8:]
	mk := func(idx int, delta, resp string) models.ClaudeSessionTurn {
		return models.ClaudeSessionTurn{ConvKey: conv, TurnIndex: idx, Ts: time.Now().UTC(), SessionID: sid,
			NewMessagesGz: gzipBytes([]byte(delta)), ResponseGz: gzipBytes([]byte(resp))}
	}
	if err := db.Create(&models.ClaudeSession{ConvKey: conv, UserSub: owner, TurnCount: 2, FirstTs: time.Now(), LastTs: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	sse := "event: x\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done \"}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"it\"}}\n\n"
	sseJSON, _ := json.Marshal(sse)
	turns := []models.ClaudeSessionTurn{
		mk(0, `[{"role":"user","content":"hi"}]`, `{"role":"assistant","content":[{"type":"text","text":"ignored, replayed in next delta"}]}`),
		mk(1, `[{"role":"assistant","content":[{"type":"text","text":"hello"}]},{"role":"user","content":"fix it"}]`, string(sseJSON)),
	}
	if err := db.Create(&turns).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Where("conv_key = ?", conv).Delete(&models.ClaudeSessionTurn{}) })

	r := contTestRouter()
	p := "/api/v1/me/claude-sessions/" + sid + "/export"
	w := contDo(r, "GET", p+"?cwd=/work/demo", queueTestToken(t, owner), "")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Content-Type"))
	}
	var lines []map[string]any
	sc := bufio.NewScanner(w.Body)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad line %q", sc.Text())
		}
		lines = append(lines, m)
	}
	if len(lines) != 4 {
		t.Fatalf("want 4 lines, got %d: %s", len(lines), w.Body)
	}
	if lines[0]["parentUuid"] != nil || lines[1]["parentUuid"] != lines[0]["uuid"] ||
		lines[3]["type"] != "assistant" || lines[0]["sessionId"] != sid || lines[0]["cwd"] != "/work/demo" {
		t.Errorf("chain wrong: %v", lines)
	}
	last, _ := json.Marshal(lines[3]["message"])
	if !strings.Contains(string(last), `"text":"done it"`) {
		t.Errorf("assembled SSE response: %s", last)
	}

	// Other users: 404, never 403, same body as a nonexistent id.
	wo := contDo(r, "GET", p, queueTestToken(t, other), "")
	wn := contDo(r, "GET", "/api/v1/me/claude-sessions/99999999-0000-0000-0000-000000000000/export", queueTestToken(t, other), "")
	if wo.Code != 404 || wn.Code != 404 || wo.Body.String() != wn.Body.String() {
		t.Errorf("other user: %d %s vs %d %s", wo.Code, wo.Body, wn.Code, wn.Body)
	}
	if w := contDo(r, "GET", p, "garbage", ""); w.Code != 401 {
		t.Errorf("no auth: %d", w.Code)
	}

	// PAT scopes: mcp and xp:git pass; an unrelated scope is refused.
	for scope, want := range map[string]int{"mcp": 200, "xp:git": 200, "mcp xp:git": 200, "lqt:strategy": 403} {
		tok, _, err := mintPATForUser(owner, "t", strings.Fields(scope), nil, "native")
		if err != nil {
			t.Fatal(err)
		}
		if w := contDo(r, "GET", p, tok, ""); w.Code != want {
			t.Errorf("PAT scope %q: %d want %d", scope, w.Code, want)
		}
	}
	// A PAT of another user holding mcp still cannot read it.
	tok, _, _ := mintPATForUser(other, "t", []string{"mcp"}, nil, "native")
	if w := contDo(r, "GET", p, tok, ""); w.Code != 404 {
		t.Errorf("other PAT: %d", w.Code)
	}
}

type fakeRefsPushed struct {
	fakeRefs
	pushed bool
}

func (f fakeRefsPushed) BranchPushed(slug, branch string) bool {
	return f.pushed && branch == "cc/th_1"
}

func TestRefsResolveChatPushedField(t *testing.T) {
	base := fakeRefs{ownerSub: "u1", chatApp: "demo"}
	p, _ := parseRef("chat:th_1")
	for _, pushed := range []bool{false, true} {
		r, err := resolveRefWith(fakeRefsPushed{base, pushed}, "u1", p)
		if err != nil || r.Pushed == nil || *r.Pushed != pushed {
			t.Fatalf("pushed=%v: %+v %v", pushed, r, err)
		}
		if r.Checkout.Kind != "branch" || r.Checkout.Value != "cc/th_1" || r.SessionID == nil || *r.SessionID != "sess-1" {
			t.Errorf("contract shape changed: %+v", r)
		}
	}
	// A source that cannot tell leaves the field out of the JSON entirely.
	r, _ := resolveRefWith(base, "u1", p)
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), `"pushed"`) {
		t.Errorf("pushed present without a source: %s", b)
	}
}
