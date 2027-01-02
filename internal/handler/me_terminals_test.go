package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// termRedis: miniredis, or a real server when TEST_REDIS_ADDR is set (the Lua
// scripts are worth running on both). Every test uses fresh subs, so nothing clashes.
func termRedis(t *testing.T) {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		withMiniRedis(t)
		return
	}
	old := common.Redis
	common.Redis = redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { common.Redis.Close(); common.Redis = old })
}

func termRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	v1 := r.Group("/api/v1")
	registerTerminalRoutes(v1)
	v1.GET("/me/runs/stream", MeRunsStream)
	return r
}

// stubRefs: every app but "ghost" is the caller's.
func stubRefs(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	old := terminalRefResolve
	terminalRefResolve = func(sub string, p parsedRef) error {
		n.Add(1)
		if p.App == "ghost" {
			return refNotInstalledError{"ghost"}
		}
		return nil
	}
	t.Cleanup(func() { terminalRefResolve = old })
	return &n
}

func termSub() string { return "t-" + uuid.NewString()[:30] }

type termResp struct {
	code int
	raw  string
	m    map[string]any
}

func termCall(r http.Handler, tok, method, path, body string) termResp {
	req := httptest.NewRequest(method, "/api/v1/me"+path, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := termResp{code: w.Code, raw: w.Body.String()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.m)
	return out
}

func beat(id, extra string) string {
	return `{"terminal_id":"` + id + `","name":"n","machine":"m","project_dir":"/p","claude_session_id":"` + notesSID +
		`","state":"idle","plugin_version":"0.1.0"` + extra + `}`
}

// termDB gives real token rows; skips without TEST_MYSQL_DSN.
func termDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := runCredDB(t)
	if err := db.AutoMigrate(&models.Session{}, &models.Token{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func termUser(t *testing.T, db *gorm.DB) string {
	t.Helper()
	sub := runCredUser(t, db, "tm", "active")
	t.Cleanup(func() {
		db.Where("user_id = ?", sub).Delete(&models.Session{})
		db.Where("user_id = ?", sub).Delete(&models.Token{})
	})
	return sub
}

func termPAT(t *testing.T, sub string, scopes ...string) string {
	t.Helper()
	tok, _, err := mintPATForUser(sub, "test", scopes, nil, "native")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// browserTok is what a login leaves behind: the JWT and its sessions row.
func browserTok(t *testing.T, db *gorm.DB, sub, clientID string) string {
	t.Helper()
	tok, jti, _, err := common.IssueSessionJWT(sub, sub+"@test.invalid", "user", []string{"lumid:profile:read"})
	if err != nil {
		t.Fatal(err)
	}
	if clientID != "" {
		if err := db.Create(&models.Session{ID: uuid.NewString(), UserID: sub, JTI: jti, ClientID: clientID,
			ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
	}
	return tok
}

// Who may call what, for every kind of token lum.id issues.
func TestTerminalTokenKinds(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := termRouter()
	sub := termUser(t, db)
	must := func(tok, _ string, _ time.Time, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	row := func(jti, client string, revoked bool, exp time.Duration, owner string) {
		s := models.Session{ID: uuid.NewString(), UserID: owner, JTI: jti, ClientID: client, ExpiresAt: time.Now().Add(exp)}
		if revoked {
			now := time.Now()
			s.RevokedAt = &now
		}
		if err := db.Create(&s).Error; err != nil {
			t.Fatal(err)
		}
	}
	withRow := func(scopes []string, client string, revoked bool, exp time.Duration, owner string) string {
		tok, jti, _, err := common.IssueSessionJWT(sub, "e", "user", scopes)
		if err != nil {
			t.Fatal(err)
		}
		row(jti, client, revoked, exp, owner)
		return tok
	}
	runTok := must(common.IssueBridgeJWTWithClaims(sub, "e", "user", "lumid-ecosystem", nil, time.Minute, common.RunClaims{App: "a", RunID: "r"}))
	bridge := func(aud string) string {
		return must(common.IssueBridgeJWT(sub, "e", "user", aud, nil, time.Minute))
	}
	idTok, _, err := common.IssueIDToken(sub, "e", "n", "user", "runmesh-broker", true)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	sandboxTok, _, err := mintPATForUser(sub, "claude sandbox (auto)", claudeSandboxScopes, &exp, claudeSandboxSource)
	if err != nil {
		t.Fatal(err)
	}
	revokedPAT := termPAT(t, sub, "mcp")
	db.Model(&models.Token{}).Where("user_id = ? AND scopes = ?", sub, "mcp").Update("revoked_at", time.Now())
	denied := withRow([]string{"lumid:profile:read"}, webSessionClientID, false, time.Hour, sub)
	dc, _ := common.VerifyJWT(denied)
	common.RevokeSessionJTI(context.Background(), dc.ID, time.Hour)

	// both: the PAT-or-browser routes; open: browser only; ack: PAT only.
	for _, k := range []struct {
		name             string
		tok              string
		both, open, ack_ int
	}{
		{"browser login", browserTok(t, db, sub, webSessionClientID), 200, 404, 403},
		{"admin browser login", withRow([]string{"*"}, webSessionClientID, false, time.Hour, sub), 200, 404, 403},
		{"PAT with mcp", termPAT(t, sub, "mcp", "xp:git"), 200, 403, 404},
		{"PAT with *", termPAT(t, sub, "*"), 200, 403, 404},
		{"PAT without mcp", termPAT(t, sub, "xp:git", "lumid:write"), 403, 403, 403},
		{"PAT with a scope that only starts with mcp", termPAT(t, sub, "mcp:other"), 403, 403, 403},
		{"chat sandbox token", sandboxTok, 403, 403, 403},
		{"revoked PAT", revokedPAT, 401, 401, 401},
		{"unknown PAT", "lm_pat_live_" + strings.Repeat("a", 64), 401, 401, 401},
		{"OAuth access token", withRow([]string{"openid", "email"}, "oauth2-proxy", false, time.Hour, sub), 403, 403, 403},
		{"OAuth client that took the login's name", withRow([]string{"openid"}, webSessionClientID, false, time.Hour, sub), 403, 403, 403},
		{"JWT with no sessions row", browserTok(t, db, sub, ""), 403, 403, 403},
		{"login row of another user", withRow(nil, webSessionClientID, false, time.Hour, "someone"), 403, 403, 403},
		{"login revoked in the database", withRow(nil, webSessionClientID, true, time.Hour, sub), 403, 403, 403},
		{"login revoked in Redis", denied, 401, 401, 401},
		{"login row expired", withRow(nil, webSessionClientID, false, -time.Minute, sub), 403, 403, 403},
		{"tenant run bearer", runTok, 403, 403, 403},
		{"internal mint, general audience", bridge("lumid-ecosystem"), 403, 403, 403},
		{"internal mint, identity audience", bridge("lumid-identity"), 403, 403, 403},
		{"internal mint, lumid audience", bridge("lumid"), 403, 403, 403},
		{"runmesh bearer", bridge("runmesh"), 401, 401, 401},
		{"flowmesh bearer", bridge("flowmesh"), 401, 401, 401},
		{"OIDC id token", idTok, 401, 401, 401},
		{"run credential", runCredPrefix + "abc", 401, 401, 401},
		{"a kind added later", "lm_new_live_abc", 401, 401, 401},
		{"nothing", "", 401, 401, 401},
	} {
		id := uuid.NewString()
		check := func(what string, got termResp, want int) {
			t.Helper()
			if got.code != want {
				t.Errorf("%s, %s: %d, want %d (%s)", k.name, what, got.code, want, got.raw)
			}
		}
		// open and ack name a terminal that is not there: past the token check they say 404.
		check("open", termCall(r, k.tok, "POST", "/terminals/"+id+"/open", `{"ref":"app:demo"}`), k.open)
		check("ack", termCall(r, k.tok, "POST", "/terminals/"+id+"/requests/"+id, `{"status":"done"}`), k.ack_)
		check("heartbeat", termCall(r, k.tok, "POST", "/terminals/heartbeat", beat(id, "")), k.both)
		check("list", termCall(r, k.tok, "GET", "/terminals", ""), k.both)
		check("work", termCall(r, k.tok, "GET", "/apps/demo/work", ""), k.both)
		check("repos", termCall(r, k.tok, "GET", "/apps/demo/repos", ""), k.both)
		put := k.ack_ // PAT only, as the answer to a request
		if put == 404 {
			put = 200
		}
		check("put repos", termCall(r, k.tok, "PUT", "/apps/demo/repos", `{"repos":{}}`), put)
		check("delete", termCall(r, k.tok, "DELETE", "/terminals/"+id, ""), k.both)
	}

	// The same rules when the credential comes in the cookie.
	cookie := func(tok string) int {
		req := httptest.NewRequest("POST", "/api/v1/me/terminals/"+uuid.NewString()+"/open", strings.NewReader(`{"ref":"app:demo"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "lm_session", Value: tok})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if got := cookie(browserTok(t, db, sub, webSessionClientID)); got != 404 {
		t.Errorf("login in the cookie: %d", got)
	}
	if got := cookie(termPAT(t, sub, "mcp")); got != 403 {
		t.Errorf("PAT in the cookie: %d", got)
	}
	// A form post from another page cannot use the cookie.
	req := httptest.NewRequest("POST", "/api/v1/me/terminals/"+uuid.NewString()+"/open", strings.NewReader(`{"ref":"app:demo"}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer "+browserTok(t, db, sub, webSessionClientID))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain open: %d", w.Code)
	}
}

func wantFrame(t *testing.T, ch <-chan []byte, want map[string]any) map[string]any {
	t.Helper()
	got := recvFrame(t, ch)
	for k, v := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(v) {
			t.Fatalf("frame %v, want %s=%v", got, k, v)
		}
	}
	return got
}

// One terminal's life, and that a second user sees none of it.
func TestTerminalLifecycle(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	refs := stubRefs(t)
	r := termRouter()
	a, b := termUser(t, db), termUser(t, db)
	patA, webA, patB, webB := termPAT(t, a, "mcp"), browserTok(t, db, a, webSessionClientID), termPAT(t, b, "mcp"), browserTok(t, db, b, webSessionClientID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mine, theirs := subscribeMeStream(ctx, a), subscribeMeStream(ctx, b)
	time.Sleep(100 * time.Millisecond)

	id := uuid.NewString()
	work := `,"ref":"study:demo/e1","work":{"prs":[{"repo":"o/r","number":5,"state":"OPEN","checks":"passing","url":"https://github.com/o/r/pull/5"},{"repo":"o/r","number":6,"state":"open","checks":"??","url":"javascript:alert(1)"}],"preview_url":null,"as_of":"2026-12-20T10:00:00Z"}`
	hb := termCall(r, patA, "POST", "/terminals/heartbeat", beat(strings.ToUpper(id), work))
	if hb.raw != `{"next_poll_sec":20,"request":null}` {
		t.Fatalf("first heartbeat: %d %s", hb.code, hb.raw)
	}
	f := wantFrame(t, mine, map[string]any{"type": "terminal", "gone": false})
	if term := f["terminal"].(map[string]any); term["terminal_id"] != id || term["ref"] != "experiment:demo/e1" || term["state"] != "idle" {
		t.Errorf("terminal frame: %v", f)
	}
	wantFrame(t, mine, map[string]any{"type": "work", "app": "demo", "experiment": "e1"})

	// The same again: no frames, and no second look at the ref.
	termCall(r, patA, "POST", "/terminals/heartbeat", beat(id, work))
	noFrame(t, mine)
	if refs.Load() != 1 {
		t.Errorf("ref looked up %d times", refs.Load())
	}
	if got := termCall(r, webA, "GET", "/apps/demo/work", ""); got.raw != `{"work":{"e1":{"prs":[{"repo":"o/r","number":5,"state":"open","checks":"passing","url":"https://github.com/o/r/pull/5"},{"repo":"o/r","number":6,"state":"open","checks":"none","url":""}],"preview_url":null,"as_of":"2026-12-20T10:00:00Z"}}}` {
		t.Errorf("work: %s", got.raw)
	}
	list := termCall(r, webA, "GET", "/terminals", "")
	if ts, _ := list.m["terminals"].([]any); list.code != 200 || len(ts) != 1 {
		t.Fatalf("list: %s", list.raw)
	}

	// Another user: nothing to see, nothing to touch.
	if got := termCall(r, webB, "GET", "/terminals", ""); got.raw != `{"terminals":[]}` {
		t.Errorf("B lists %s", got.raw)
	}
	if got := termCall(r, webB, "GET", "/apps/demo/work", ""); got.raw != `{"work":{}}` {
		t.Errorf("B work %s", got.raw)
	}
	if got := termCall(r, webB, "POST", "/terminals/"+id+"/open", `{"ref":"app:demo"}`); got.code != 404 {
		t.Errorf("B open %d", got.code)
	}
	if got := termCall(r, patB, "DELETE", "/terminals/"+id, ""); got.code != 404 {
		t.Errorf("B delete %d", got.code)
	}

	// Bad refs never become a request.
	for body, want := range map[string]int{`{"ref":""}`: 400, `{"ref":"rm -rf /"}`: 400, `{"ref":"app:ghost"}`: 404, `nope`: 400,
		`{"ref":"app:` + strings.Repeat("a", 9000) + `"}`: 413} {
		if got := termCall(r, webA, "POST", "/terminals/"+id+"/open", body); got.code != want {
			t.Errorf("open %.30s: %d, want %d", body, got.code, want)
		}
	}
	open := func(ref string) string {
		t.Helper()
		got := termCall(r, webA, "POST", "/terminals/"+id+"/open", `{"ref":"`+ref+`","prompt":"do it"}`)
		rid, _ := got.m["request_id"].(string)
		if got.code != 200 || rid == "" {
			t.Fatalf("open: %d %s", got.code, got.raw)
		}
		return rid
	}
	r1 := open("study:demo/e2")
	// Delivered on every heartbeat until it is answered, and it is only an id and a ref.
	for i := 0; i < 2; i++ {
		got := termCall(r, patA, "POST", "/terminals/heartbeat", beat(id, work))
		if got.raw != `{"next_poll_sec":20,"request":{"id":"`+r1+`","ref":"experiment:demo/e2"}}` {
			t.Fatalf("delivery %d: %s", i, got.raw)
		}
	}
	// A newer one replaces it, and says so.
	r2 := open("app:demo")
	wantFrame(t, mine, map[string]any{"type": "terminal_request", "terminal_id": id, "request_id": r1, "status": "cancelled"})
	if got := termCall(r, patB, "POST", "/terminals/"+id+"/requests/"+r2, `{"status":"done"}`); got.code != 404 {
		t.Errorf("B answers A's request: %d", got.code)
	}
	if got := termCall(r, patA, "POST", "/terminals/"+id+"/requests/"+r2, `{"status":"sure"}`); got.code != 400 {
		t.Errorf("bad status: %d", got.code)
	}
	if got := termCall(r, patA, "POST", "/terminals/"+id+"/requests/"+r2, `{"status":"refused","reason":"busy\u001b[31m"}`); got.raw != `{"status":"refused"}` {
		t.Errorf("answer: %d %s", got.code, got.raw)
	}
	wantFrame(t, mine, map[string]any{"type": "terminal_request", "request_id": r2, "status": "refused", "reason": "busy[31m"})
	// A repeat is fine, changes nothing and sends nothing; so is a late answer to the replaced one.
	if got := termCall(r, patA, "POST", "/terminals/"+id+"/requests/"+r2, `{"status":"done"}`); got.raw != `{"status":"refused"}` {
		t.Errorf("repeat: %d %s", got.code, got.raw)
	}
	if got := termCall(r, patA, "POST", "/terminals/"+id+"/requests/"+r1, `{"status":"done"}`); got.raw != `{"status":"cancelled"}` {
		t.Errorf("late: %d %s", got.code, got.raw)
	}
	if got := termCall(r, patA, "POST", "/terminals/"+id+"/requests/"+uuid.NewString(), `{"status":"done"}`); got.code != 404 {
		t.Errorf("unknown request: %d", got.code)
	}
	noFrame(t, mine)
	if got := termCall(r, patA, "POST", "/terminals/heartbeat", beat(id, work)); got.raw != `{"next_poll_sec":20,"request":null}` {
		t.Errorf("after the answer: %s", got.raw)
	}

	// A ref the user may not name is dropped; the terminal stays, and its work is not stored.
	termCall(r, patA, "POST", "/terminals/heartbeat", beat(id, strings.Replace(work, "demo/e1", "ghost/e1", 1)))
	if f := wantFrame(t, mine, map[string]any{"type": "terminal", "gone": false}); f["terminal"].(map[string]any)["ref"] != "" {
		t.Errorf("foreign ref stored: %v", f)
	}
	if got := termCall(r, webA, "GET", "/apps/ghost/work", ""); got.raw != `{"work":{}}` {
		t.Errorf("ghost work: %s", got.raw)
	}

	// Exit: gone, the waiting request is cancelled, the work stays.
	r3 := open("app:demo")
	if got := termCall(r, patA, "DELETE", "/terminals/"+id, ""); got.code != 200 {
		t.Errorf("delete: %d", got.code)
	}
	wantFrame(t, mine, map[string]any{"type": "terminal", "gone": true})
	wantFrame(t, mine, map[string]any{"type": "terminal_request", "request_id": r3, "status": "cancelled"})
	if got := termCall(r, webA, "GET", "/terminals", ""); got.raw != `{"terminals":[]}` {
		t.Errorf("after exit: %s", got.raw)
	}
	if got := termCall(r, webA, "GET", "/apps/demo/work", ""); !strings.Contains(got.raw, `"e1"`) {
		t.Errorf("work lost at exit: %s", got.raw)
	}
	noFrame(t, theirs)
}

func TestHeartbeatValidation(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := termRouter()
	tok := termPAT(t, termUser(t, db), "mcp")
	id := uuid.NewString()
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"minimal":        {`{"terminal_id":"` + id + `","state":"waiting"}`, 200},
		"nulls":          {`{"terminal_id":"` + id + `","state":"busy","ref":null,"work":null,"claude_session_id":null}`, 200},
		"not JSON":       {`x`, 400},
		"empty":          {``, 400},
		"no id":          {`{"state":"idle"}`, 400},
		"id with braces": {`{"terminal_id":"{` + id + `}","state":"idle"}`, 400},
		"bad state":      {`{"terminal_id":"` + id + `","state":"asleep"}`, 400},
		"bad ref":        {beat(id, `,"ref":"a b"`), 400},
		"bad folder":     {`{"terminal_id":"` + id + `","state":"idle","project_dir":"/a\n/b"}`, 400},
		"bad session":    {`{"terminal_id":"` + id + `","state":"idle","claude_session_id":"$(x)"}`, 400},
		"bad as_of":      {beat(id, `,"ref":"demo","work":{"as_of":"yesterday"}`), 400},
		"over 8 KB":      {beat(id, `,"x":"`+strings.Repeat("a", 9000)+`"`), 413},
	} {
		if got := termCall(r, tok, "POST", "/terminals/heartbeat", c.body); got.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, got.code, got.raw, c.code)
		}
	}
	got := termCall(r, tok, "POST", "/terminals/heartbeat", `{"terminal_id":"`+id+`","state":"idle","name":"`+strings.Repeat("é", 500)+`\u202e\u0000"}`)
	ts := termCall(r, tok, "GET", "/terminals", "").m["terminals"].([]any)
	if name := ts[0].(map[string]any)["name"].(string); got.code != 200 || len([]rune(name)) != 128 {
		t.Errorf("long name: %d, %d characters", got.code, len([]rune(name)))
	}
}

// One MySQL read per PAT heartbeat, all of it auth.
func TestHeartbeatQueryCost(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := termRouter()
	sub := termUser(t, db)
	pat, web := termPAT(t, sub, "mcp"), browserTok(t, db, sub, webSessionClientID)
	var n atomic.Int32
	count := func(*gorm.DB) { n.Add(1) }
	const name = "terminals:count"
	_ = db.Callback().Query().After("gorm:query").Register(name, count)
	_ = db.Callback().Raw().After("gorm:raw").Register(name, count)
	_ = db.Callback().Row().After("gorm:row").Register(name, count)
	_ = db.Callback().Update().After("gorm:update").Register(name, count)
	_ = db.Callback().Create().After("gorm:create").Register(name, count)
	for who, tok := range map[string]string{"PAT": pat, "browser": web} {
		id := uuid.NewString()
		for i := 0; i < 3; i++ {
			n.Store(0)
			got := termCall(r, tok, "POST", "/terminals/heartbeat", beat(id, `,"ref":"experiment:demo/e1","work":{"prs":[]}`))
			if got.code != 200 || n.Load() != 1 {
				t.Errorf("%s heartbeat %d: %d, %d statements, want 1", who, i, got.code, n.Load())
			}
		}
	}
}

// Redis refusing connections, and Redis accepting and never answering.
func TestTerminalsWithoutRedis(t *testing.T) {
	db := termDB(t)
	stubRefs(t)
	r := termRouter()
	sub := termUser(t, db)
	pat, web := termPAT(t, sub, "mcp"), browserTok(t, db, sub, webSessionClientID)
	hung, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hung.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closed.Close()
	old := common.Redis
	t.Cleanup(func() { common.Redis = old })
	id := uuid.NewString()
	for name, cl := range map[string]*redis.Client{"none": nil,
		"refused": redis.NewClient(&redis.Options{Addr: closed.Addr().String()}),
		"hung":    redis.NewClient(&redis.Options{Addr: hung.Addr().String()})} {
		common.Redis = cl
		for _, c := range []struct{ tok, method, path, body string }{
			{pat, "POST", "/terminals/heartbeat", beat(id, `,"ref":"app:demo"`)},
			{pat, "GET", "/terminals", ""},
			{web, "GET", "/terminals", ""},
			{web, "POST", "/terminals/" + id + "/open", `{"ref":"app:demo"}`},
			{pat, "POST", "/terminals/" + id + "/requests/" + id, `{"status":"done"}`},
			{pat, "DELETE", "/terminals/" + id, ""},
			{pat, "GET", "/apps/demo/work", ""},
			{pat, "GET", "/apps/demo/repos", ""},
			{pat, "PUT", "/apps/demo/repos", `{"repos":{}}`},
		} {
			start := time.Now()
			got := termCall(r, c.tok, c.method, c.path, c.body)
			d := time.Since(start)
			if got.code != 503 || !strings.Contains(got.raw, "not available right now") || d > 3500*time.Millisecond {
				t.Errorf("%s: %s %s: %d %s after %v", name, c.method, c.path, got.code, got.raw, d)
			}
		}
		// The stream helper gives up quietly too.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		keepStreamPresence(ctx, sub)
	}
}

// next_poll_sec drops to 3 while the user has a stream open.
func TestNextPollFollowsOpenStream(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	t.Setenv("LUMID_OPERATOR_HOME", t.TempDir())
	t.Setenv("N8N_BASE_URL", "http://192.0.2.1:5678")
	t.Setenv("ME_RUNS_N8N_TIMEOUT_MS", "200")
	common.ResetN8nBreaker()
	t.Cleanup(common.ResetN8nBreaker)
	a, b := termUser(t, db), termUser(t, db)
	patA, patB := termPAT(t, a, "mcp"), termPAT(t, b, "mcp")
	srv := httptest.NewServer(termRouter())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/me/runs/stream", nil)
	req.Header.Set("Authorization", "Bearer "+browserTok(t, db, a, webSessionClientID))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	frames := make(chan []byte, 64)
	open := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			l := sc.Text()
			if strings.HasPrefix(l, ": connected") {
				close(open)
			}
			if d, isData := strings.CutPrefix(l, "data: "); isData && strings.Contains(d, `"terminal"`) {
				frames <- []byte(d)
			}
		}
	}()
	select {
	case <-open:
	case <-time.After(15 * time.Second):
		t.Fatal("stream did not open")
	}
	time.Sleep(150 * time.Millisecond)

	// Nothing but the marker in Redis tells a heartbeat about the stream, so it does
	// not matter which replica holds it.
	other := termRouter()
	id := uuid.NewString()
	if got := termCall(other, patA, "POST", "/terminals/heartbeat", beat(id, "")); got.m["next_poll_sec"] != 3.0 {
		t.Errorf("with a stream open: %s", got.raw)
	}
	if got := termCall(other, patB, "POST", "/terminals/heartbeat", beat(uuid.NewString(), "")); got.m["next_poll_sec"] != 20.0 {
		t.Errorf("another user's stream counted: %s", got.raw)
	}
	wantFrame(t, frames, map[string]any{"type": "terminal", "gone": false})
}

func TestStreamPresenceExpiresAndReportsTimedOut(t *testing.T) {
	termRedis(t)
	oldE, oldT := streamPresenceEvery, streamPresenceTTL
	streamPresenceEvery, streamPresenceTTL = 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { streamPresenceEvery, streamPresenceTTL = oldE, oldT })
	bg := context.Background()
	sub := termSub()
	rec := terminalRec{TerminalID: uuid.NewString(), State: "idle"}
	if _, err := storeHeartbeat(bg, sub, rec, time.Now().Add(-terminalTTL-time.Second)); err != nil {
		t.Fatal(err)
	}
	subCtx, stop := context.WithCancel(bg)
	defer stop()
	ch := subscribeMeStream(subCtx, sub)
	time.Sleep(100 * time.Millisecond)
	// Two streams at once: the timed-out terminal is reported once.
	ctx, cancel := context.WithCancel(bg)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); keepStreamPresence(ctx, sub) }()
	}
	f := wantFrame(t, ch, map[string]any{"type": "terminal", "gone": true})
	if f["terminal"].(map[string]any)["terminal_id"] != rec.TerminalID {
		t.Errorf("gone frame: %v", f)
	}
	noFrame(t, ch)
	if hb, err := storeHeartbeat(bg, sub, rec, time.Now()); err != nil || !hb.StreamOpen || !hb.Changed {
		t.Errorf("open stream not seen: %+v %v", hb, err)
	}
	cancel()
	wg.Wait()
	ttl, _ := common.Redis.PTTL(bg, streamOpenKey(sub)).Result()
	if ttl <= 0 || ttl > streamPresenceTTL {
		t.Errorf("marker would stay for %v", ttl)
	}
}

// The clock decides, not the key's own expiry: a terminal is gone after 150 s.
func TestTerminalTimesOut(t *testing.T) {
	termRedis(t)
	bg, now, sub := context.Background(), time.Now(), termSub()
	old, live := terminalRec{TerminalID: uuid.NewString()}, terminalRec{TerminalID: uuid.NewString()}
	_, _ = storeHeartbeat(bg, sub, old, now)
	if l, _ := listTerminals(bg, sub, now.Add(terminalTTL-time.Second)); len(l) != 1 {
		t.Errorf("gone too early")
	}
	later := now.Add(terminalTTL)
	if l, _ := listTerminals(bg, sub, later); len(l) != 0 {
		t.Errorf("still listed: %v", l)
	}
	if _, found, _ := storeRequest(bg, sub, old.TerminalID, terminalRequest{"r", "app:x"}, later); found {
		t.Error("request stored for a dead terminal")
	}
	if _, _, found, _ := deleteTerminal(bg, sub, old.TerminalID, later); found {
		t.Error("deleted a dead terminal")
	}
	hb, err := storeHeartbeat(bg, sub, live, later)
	if err != nil || len(hb.Gone) != 1 || hb.Gone[0] != old.TerminalID {
		t.Errorf("not reported: %+v %v", hb, err)
	}
	// One that comes back is new again.
	if hb, _ = storeHeartbeat(bg, sub, old, later); len(hb.Gone) != 0 {
		t.Errorf("reported twice: %+v", hb)
	}
}

// Many heartbeats at the same moment: the limit holds exactly, nobody else's
// terminals count, and those already in keep working.
func TestTerminalLimitUnderConcurrency(t *testing.T) {
	termRedis(t)
	bg, now, sub := context.Background(), time.Now(), termSub()
	var in, full atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 120; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := storeHeartbeat(bg, sub, terminalRec{TerminalID: uuid.NewString()}, now); {
			case err == nil:
				in.Add(1)
			case errors.Is(err, errTerminalsFull):
				full.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if in.Load() != terminalMaxPerUser || full.Load() != 120-terminalMaxPerUser {
		t.Fatalf("%d in, %d refused", in.Load(), full.Load())
	}
	l, _ := listTerminals(bg, sub, now)
	if _, err := storeHeartbeat(bg, sub, l[0], now); err != nil {
		t.Errorf("a known terminal refused: %v", err)
	}
	if _, err := storeHeartbeat(bg, termSub(), l[0], now); err != nil {
		t.Errorf("another user refused: %v", err)
	}
}

// Requests, heartbeats and answers all at once: a request is never lost before it
// is answered, and exactly one answer settles it.
func TestRequestDeliveryUnderConcurrency(t *testing.T) {
	termRedis(t)
	bg, sub := context.Background(), termSub()
	rec := terminalRec{TerminalID: uuid.NewString()}
	_, _ = storeHeartbeat(bg, sub, rec, time.Now())
	for round := 0; round < 20; round++ {
		req := terminalRequest{uuid.NewString(), "app:demo"}
		if _, found, err := storeRequest(bg, sub, rec.TerminalID, req, time.Now()); !found || err != nil {
			t.Fatal(found, err)
		}
		var firsts, seen atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				hb, err := storeHeartbeat(bg, sub, rec, time.Now())
				if err != nil {
					t.Error(err)
				}
				if hb.Request != nil {
					if *hb.Request != req {
						t.Errorf("wrong request %+v", hb.Request)
					}
					seen.Add(1)
				}
				final, first, err := finishRequest(bg, sub, rec.TerminalID, req.ID, "done")
				if err != nil || final != "done" {
					t.Errorf("answer: %q %v", final, err)
				}
				if first {
					firsts.Add(1)
				}
			}()
		}
		wg.Wait()
		if seen.Load() == 0 || firsts.Load() != 1 {
			t.Fatalf("round %d: seen %d, settled %d", round, seen.Load(), firsts.Load())
		}
	}
	// Two presses at once leave exactly one waiting; the other is marked cancelled.
	var wg sync.WaitGroup
	var ids sync.Map
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := uuid.NewString()
			ids.Store(id, true)
			_, _, _ = storeRequest(bg, sub, rec.TerminalID, terminalRequest{id, "app:demo"}, time.Now())
		}()
	}
	wg.Wait()
	settled, cancelled := 0, 0
	ids.Range(func(k, _ any) bool {
		final, first, _ := finishRequest(bg, sub, rec.TerminalID, k.(string), "done")
		if first {
			settled++
		} else if final == "cancelled" {
			cancelled++
		}
		return true
	})
	if settled != 1 || cancelled != 9 {
		t.Errorf("settled %d, cancelled %d", settled, cancelled)
	}
}

func TestWorkStore(t *testing.T) {
	termRedis(t)
	bg, now, sub := context.Background(), time.Now(), termSub()
	w := func(n int) workStatus { return workStatus{PRs: []workPR{{Repo: "r", Number: n}}} }
	put := func(exp string, n int, asOf, at time.Time) bool {
		t.Helper()
		changed, err := storeWork(bg, sub, "demo", exp, w(n), asOf, at)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	if !put("e1", 1, now, now) || put("e1", 1, now, now) {
		t.Error("a repeat is not a change")
	}
	if put("e1", 9, now.Add(-time.Minute), now) {
		t.Error("an older report won")
	}
	if l, _ := listWork(bg, sub, "demo", now); l["e1"].PRs[0].Number != 1 {
		t.Errorf("work: %+v", l)
	}
	// At the same moment: the newest as_of wins whatever the order.
	var wg sync.WaitGroup
	for i := 1; i <= 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = storeWork(bg, sub, "demo", "e2", w(i), now.Add(time.Duration(i)*time.Second), now)
		}()
	}
	wg.Wait()
	if l, _ := listWork(bg, sub, "demo", now); l["e2"].PRs[0].Number != 30 {
		t.Errorf("race: %+v", l["e2"])
	}
	// 30 days after its last report, each on its own.
	put("e3", 3, now.Add(20*24*time.Hour), now.Add(20*24*time.Hour))
	if l, _ := listWork(bg, sub, "demo", now.Add(31*24*time.Hour)); len(l) != 1 || l["e3"].PRs == nil {
		t.Errorf("after 31 days: %+v", l)
	}
	// Bounded: the oldest reports make room.
	for i := 0; i < workMaxPerApp+5; i++ {
		put(fmt.Sprintf("x%d", i), 1, now, now.Add(time.Duration(21*24)*time.Hour+time.Duration(i)*time.Second))
	}
	l, _ := listWork(bg, sub, "demo", now.Add(22*24*time.Hour))
	if _, kept := l["x4"]; len(l) != workMaxPerApp || kept {
		t.Errorf("%d kept, x4 %v", len(l), kept)
	}
	if other, _ := listWork(bg, termSub(), "demo", now); len(other) != 0 {
		t.Error("another user's work")
	}
}

func TestWorkCleanFutureClock(t *testing.T) {
	now := time.Now()
	w := workStatus{AsOf: now.Add(48 * time.Hour).Format(time.RFC3339)}
	if at, msg := w.clean(now); msg != "" || !at.Equal(now) || w.PRs == nil {
		t.Errorf("%v %q %+v", at, msg, w)
	}
}

// A slow lookup: the heartbeat answers without the ref, and has it next time.
func TestSlowRefCheck(t *testing.T) {
	termRedis(t)
	old, oldWait := terminalRefResolve, terminalRefWait
	t.Cleanup(func() { terminalRefResolve, terminalRefWait = old, oldWait })
	terminalRefWait = 30 * time.Millisecond
	release := make(chan struct{})
	var n atomic.Int32
	terminalRefResolve = func(string, parsedRef) error { n.Add(1); <-release; return errRefNoRepo }
	sub, p := termSub(), parsedRef{Kind: "experiment", App: "demo", Experiment: "e"}
	for i := 0; i < 3; i++ {
		if okRef, err := heartbeatRefOK(context.Background(), sub, p); okRef || err != nil {
			t.Fatal(okRef, err)
		}
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if okRef, _ := heartbeatRefOK(context.Background(), sub, p); okRef { // an app only in Studio is still the caller's
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("never allowed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n.Load() != 1 {
		t.Errorf("looked up %d times", n.Load())
	}
}

// 50 terminals share one PAT and check every 3 s; that must fit, and must not use
// up the token's ordinary allowance.
func TestHeartbeatHasItsOwnLimit(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	r := termRouter()
	tok := termPAT(t, termUser(t, db), "mcp")
	id := uuid.NewString()
	for i := 0; i < 1000; i++ {
		if got := termCall(r, tok, "POST", "/terminals/heartbeat", beat(id, "")); got.code != 200 {
			t.Fatalf("heartbeat %d: %d", i, got.code)
		}
	}
	if got := termCall(r, tok, "GET", "/terminals", ""); got.code != 200 {
		t.Errorf("list after 1000 heartbeats: %d", got.code)
	}
}
