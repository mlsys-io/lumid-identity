package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func guideRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/guides/:app/:guide", MeGuideGet)
	r.PUT("/api/v1/me/guides/:app/:guide/steps/:step", MeGuideStepPut)
	r.GET("/api/v1/me/runs/stream", MeRunsStream)
	return r
}

type guideResp struct {
	code    int
	message string
	steps   map[string]guideStepState
}

func guideCall(t *testing.T, r http.Handler, tok, method, path, body string) guideResp {
	t.Helper()
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var env struct {
		Message string `json:"message"`
		Data    struct {
			Steps map[string]guideStepState `json:"steps"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	return guideResp{w.Code, env.Message, env.Data.Steps}
}

// Validation and auth answer before any DB work, in words.
func TestGuideValidation(t *testing.T) {
	old := common.DB
	common.DB = nil
	t.Cleanup(func() { common.DB = old })
	r := guideRouter()
	tok := testBearer(t, "u-guide-val")
	for _, tc := range []struct {
		name, method, path, body string
		code                     int
		msg                      string
	}{
		{"no bearer", "GET", "/api/v1/me/guides/onboarding/lumid-101", "", 401, "not authenticated"},
		{"bad app", "GET", "/api/v1/me/guides/-x/lumid-101", "", 400, "app must be"},
		{"app dotdot", "GET", "/api/v1/me/guides/a..b/lumid-101", "", 400, "app must be"},
		{"upper guide", "GET", "/api/v1/me/guides/onboarding/Lumid", "", 400, "guide must be"},
		{"long guide", "GET", "/api/v1/me/guides/onboarding/" + strings.Repeat("a", 65), "", 400, "guide must be"},
		{"bad step", "PUT", "/api/v1/me/guides/onboarding/lumid-101/steps/a.b", `{"done":true}`, 400, "step must be"},
		{"no db", "GET", "/api/v1/me/guides/onboarding/lumid-101", "", 503, "not available"},
		{"no db put", "PUT", "/api/v1/me/guides/onboarding/lumid-101/steps/install", `{"done":true}`, 503, "not available"},
	} {
		tk := tok
		if tc.name == "no bearer" {
			tk = ""
		}
		got := guideCall(t, r, tk, tc.method, tc.path, tc.body)
		if got.code != tc.code || !strings.Contains(got.message, tc.msg) {
			t.Errorf("%s: %d %q, want %d %q", tc.name, got.code, got.message, tc.code, tc.msg)
		}
	}
}

func setupGuideDB(t *testing.T) {
	t.Helper()
	db := setupClaudePoolTestDB(t) // skips without TEST_MYSQL_DSN; runs AutoMigrate (AllTables)
	t.Cleanup(func() { db.Where("user_sub LIKE ?", "u-guide-%").Delete(&models.MeGuideProgress{}) })
	db.Where("user_sub LIKE ?", "u-guide-%").Delete(&models.MeGuideProgress{})
}

// GET/PUT round trip: tick, repeat tick keeps the first done_at/via, untick,
// body and via checks, ownership by sub, and the per-guide cap.
func TestGuideProgressStore(t *testing.T) {
	setupGuideDB(t)
	r := guideRouter()
	a, b := "u-guide-a", "u-guide-b"
	ta, tb := testBearer(t, a), testBearer(t, b)
	const base = "/api/v1/me/guides/onboarding/lumid-101"

	if got := guideCall(t, r, ta, "GET", base, ""); got.code != 200 || got.steps == nil || len(got.steps) != 0 {
		t.Fatalf("empty guide: %+v", got)
	}
	got := guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":true,"via":"cli"}`)
	if got.code != 200 || got.steps["install"].Via != "cli" || got.steps["install"].DoneAt == "" {
		t.Fatalf("tick: %+v", got)
	}
	first := got.steps["install"].DoneAt
	if _, err := time.Parse(time.RFC3339, first); err != nil {
		t.Errorf("done_at %q: %v", first, err)
	}
	// Default via is "ui".
	got = guideCall(t, r, ta, "PUT", base+"/steps/run_first", `{"done":true}`)
	if got.code != 200 || got.steps["run_first"].Via != "ui" || len(got.steps) != 2 {
		t.Fatalf("default via: %+v", got)
	}
	// A repeat tick changes nothing.
	time.Sleep(1100 * time.Millisecond)
	got = guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":true,"via":"auto"}`)
	if got.code != 200 || got.steps["install"] != (guideStepState{first, "cli"}) {
		t.Errorf("repeat tick: %+v", got.steps["install"])
	}
	// Body and via checks.
	for _, body := range []string{`{}`, `{"done":"yes"}`, `not json`} {
		if got := guideCall(t, r, ta, "PUT", base+"/steps/install", body); got.code != 400 || !strings.Contains(got.message, `"done": true`) {
			t.Errorf("body %s: %+v", body, got)
		}
	}
	if got := guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":true,"via":"browser"}`); got.code != 400 || !strings.Contains(got.message, "via must be") {
		t.Errorf("bad via: %+v", got)
	}

	// Ownership: B sees none of A's steps, and B's tick and untick touch only B.
	if got := guideCall(t, r, tb, "GET", base, ""); got.code != 200 || len(got.steps) != 0 {
		t.Errorf("B sees A's progress: %+v", got)
	}
	if got := guideCall(t, r, tb, "PUT", base+"/steps/install", `{"done":false}`); got.code != 200 || len(got.steps) != 0 {
		t.Errorf("B untick: %+v", got)
	}
	if got := guideCall(t, r, tb, "PUT", base+"/steps/other", `{"done":true}`); got.code != 200 || len(got.steps) != 1 {
		t.Errorf("B tick: %+v", got)
	}
	if got := guideCall(t, r, ta, "GET", base, ""); len(got.steps) != 2 || got.steps["other"].DoneAt != "" {
		t.Errorf("A after B: %+v", got.steps)
	}
	// Another guide and another app are separate.
	if got := guideCall(t, r, ta, "GET", "/api/v1/me/guides/onboarding/other-guide", ""); len(got.steps) != 0 {
		t.Errorf("other guide: %+v", got.steps)
	}
	if got := guideCall(t, r, ta, "GET", "/api/v1/me/guides/other-app/lumid-101", ""); len(got.steps) != 0 {
		t.Errorf("other app: %+v", got.steps)
	}

	// Untick removes it.
	got = guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":false}`)
	if got.code != 200 || len(got.steps) != 1 || got.steps["install"].DoneAt != "" {
		t.Errorf("untick: %+v", got)
	}

	// The cap: a full guide refuses a NEW step in words; an existing one still re-ticks.
	rows := make([]models.MeGuideProgress, 0, guideMaxSteps)
	now := time.Now()
	for i := 0; i < guideMaxSteps; i++ {
		rows = append(rows, models.MeGuideProgress{UserSub: a, App: "onboarding", Guide: "big", Step: fmt.Sprintf("s%d", i), DoneAt: now, Via: "ui"})
	}
	if err := common.DB.CreateInBatches(rows, 100).Error; err != nil {
		t.Fatal(err)
	}
	if got := guideCall(t, r, ta, "PUT", "/api/v1/me/guides/onboarding/big/steps/one-more", `{"done":true}`); got.code != 409 || !strings.Contains(got.message, "untick some") {
		t.Errorf("cap: %+v", got)
	}
	if got := guideCall(t, r, ta, "PUT", "/api/v1/me/guides/onboarding/big/steps/s0", `{"done":true}`); got.code != 200 || len(got.steps) != guideMaxSteps {
		t.Errorf("re-tick at cap: code=%d n=%d", got.code, len(got.steps))
	}
}

// recvFrame waits for one frame on ch.
func recvFrame(t *testing.T, ch <-chan []byte) map[string]any {
	t.Helper()
	select {
	case f := <-ch:
		var m map[string]any
		if err := json.Unmarshal(f, &m); err != nil {
			t.Fatalf("frame %q: %v", f, err)
		}
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no frame")
	}
	return nil
}

func noFrame(t *testing.T, ch <-chan []byte) {
	t.Helper()
	select {
	case f := <-ch:
		t.Errorf("unexpected frame %s", f)
	case <-time.After(300 * time.Millisecond):
	}
}

func wantGuideFrame(t *testing.T, m map[string]any, step string, done bool, via string) {
	t.Helper()
	want := map[string]any{"type": "guide", "app": "onboarding", "guide": "lumid-101", "step": step, "done": done,
		"via": via}
	if fmt.Sprint(m) != fmt.Sprint(want) {
		t.Errorf("frame = %v, want %v", m, want)
	}
}

// A change publishes one guide frame to the owner's streams only — over Redis
// when there is one (the other replica's streams), on this pod when not — and
// a tick that changes nothing publishes nothing.
func TestGuideTickPublishesFrame(t *testing.T) {
	setupGuideDB(t)
	r := guideRouter()
	a, b := "u-guide-sa", "u-guide-sb"
	ta := testBearer(t, a)
	const base = "/api/v1/me/guides/onboarding/lumid-101"

	for _, mode := range []string{"local", "redis"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "redis" {
				withMiniRedis(t)
			} else {
				old := common.Redis
				common.Redis = nil
				t.Cleanup(func() { common.Redis = old })
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mine, theirs := subscribeMeStream(ctx, a), subscribeMeStream(ctx, b)
			if mode == "redis" {
				time.Sleep(100 * time.Millisecond) // let SUBSCRIBE land before the publish
			}
			guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":true}`)
			wantGuideFrame(t, recvFrame(t, mine), "install", true, "ui")
			guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":true}`) // no change
			noFrame(t, mine)
			guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":false}`)
			wantGuideFrame(t, recvFrame(t, mine), "install", false, "ui")
			guideCall(t, r, ta, "PUT", base+"/steps/install", `{"done":false}`) // no change
			noFrame(t, mine)
			// A Claude Code tick says so, so an open rail does not offer to undo it as the person's own.
			guideCall(t, r, ta, "PUT", base+"/steps/check-setup", `{"done":true,"via":"cli"}`)
			wantGuideFrame(t, recvFrame(t, mine), "check-setup", true, "cli")
			guideCall(t, r, ta, "PUT", base+"/steps/check-setup", `{"done":false,"via":"cli"}`)
			wantGuideFrame(t, recvFrame(t, mine), "check-setup", false, "cli")
			noFrame(t, theirs)
		})
	}
}

// End to end: the frame arrives on GET /me/runs/stream as an SSE data line.
func TestGuideFrameOnRunsStream(t *testing.T) {
	setupGuideDB(t)
	withMiniRedis(t)
	t.Setenv("LUMID_OPERATOR_HOME", t.TempDir())
	t.Setenv("N8N_BASE_URL", "http://192.0.2.1:5678")
	t.Setenv("ME_RUNS_N8N_TIMEOUT_MS", "200")
	common.ResetN8nBreaker()
	t.Cleanup(common.ResetN8nBreaker)
	a := "u-guide-st"
	ta := testBearer(t, a)
	srv := httptest.NewServer(guideRouter())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/me/runs/stream", nil)
	req.Header.Set("Authorization", "Bearer "+ta)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	// Wait for the stream to open (its subscriptions are made before this line).
	for l := range lines {
		if strings.HasPrefix(l, ": connected") {
			break
		}
	}
	time.Sleep(150 * time.Millisecond)
	if got := guideCall(t, guideRouter(), ta, "PUT", "/api/v1/me/guides/onboarding/lumid-101/steps/install", `{"done":true,"via":"cli"}`); got.code != 200 {
		t.Fatalf("tick: %+v", got)
	}
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatal("stream closed before the guide frame")
			}
			if !strings.HasPrefix(l, "data: ") || !strings.Contains(l, `"type":"guide"`) {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(l, "data: ")), &m); err != nil {
				t.Fatal(err)
			}
			wantGuideFrame(t, m, "install", true, "cli") // ticked from Claude Code, and the frame says so
			return
		case <-ctx.Done():
			t.Fatal("no guide frame on /me/runs/stream")
		}
	}
}

// An uninstall forgets the app's guide ticks (every guide of that app, nothing
// else): 12-20, a reset account opened the guide with "Make your own copy"
// ticked "done in Claude Code" from a fork that had since been deleted.
func TestUninstallClearsTheAppsGuideProgress(t *testing.T) {
	setupGuideDB(t)
	db := common.DB
	u, other := "u-guide-uninst", "u-guide-other"
	t.Cleanup(func() { db.Where("user_sub IN ?", []string{u, other}).Delete(&models.MeAppIntent{}) })
	now := time.Now()
	for _, r := range []models.MeGuideProgress{
		{UserSub: u, App: "onboarding", Guide: "lumid-101", Step: "own-copy", Via: "cli", DoneAt: now},
		{UserSub: u, App: "onboarding", Guide: "lumid-101", Step: "install", Via: "auto", DoneAt: now},
		{UserSub: u, App: "onboarding", Guide: "extra", Step: "a", Via: "ui", DoneAt: now},
		{UserSub: u, App: "other-app", Guide: "lumid-101", Step: "own-copy", Via: "ui", DoneAt: now},
		{UserSub: other, App: "onboarding", Guide: "lumid-101", Step: "own-copy", Via: "ui", DoneAt: now},
	} {
		r := r
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := insertIntent("uninstall", u, map[string]any{"app": "onboarding"}); err != nil {
		t.Fatal(err)
	}
	left := func(user, app string) int64 {
		var n int64
		db.Model(&models.MeGuideProgress{}).Where("user_sub = ? AND app = ?", user, app).Count(&n)
		return n
	}
	if n := left(u, "onboarding"); n != 0 {
		t.Errorf("%d onboarding ticks left after uninstall", n)
	}
	if left(u, "other-app") != 1 || left(other, "onboarding") != 1 {
		t.Error("an uninstall cleared ticks of another app or another person")
	}
	// Any other intent leaves the ticks alone.
	if _, err := insertIntent("sync_install", u, map[string]any{"app": "other-app"}); err != nil {
		t.Fatal(err)
	}
	if left(u, "other-app") != 1 {
		t.Error("a non-uninstall intent cleared ticks")
	}
}
