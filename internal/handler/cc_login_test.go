package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func cclRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerCCLoginRoutes(r.Group("/api/v1"))
	return r
}

func cclCall(r http.Handler, method, path, tok, origin, kind, body string) termResp {
	req := httptest.NewRequest(method, "/api/v1/identity/claude-code/login"+path, strings.NewReader(body))
	if tok != "" {
		req.AddCookie(&http.Cookie{Name: "lm_session", Value: tok})
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("Content-Type", kind)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := termResp{code: w.Code, raw: w.Body.String()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.m)
	return out
}

const (
	cclJSON = "application/json"
	cclHome = "https://lum.id"
)

func (r termResp) data(k string) string {
	d, _ := r.m["data"].(map[string]any)
	s, _ := d[k].(string)
	return s
}

func cclStart(t *testing.T, r http.Handler, machine string) (device, code string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"machine": machine})
	got := cclCall(r, "POST", "/start", "", "", cclJSON, string(b))
	device, code = got.data("device_code"), got.data("user_code")
	if got.code != 200 || !ccLoginDeviceRe.MatchString(device) || !ccLoginCodeRe.MatchString(code) {
		t.Fatalf("start: %d %s", got.code, got.raw)
	}
	if want := cclHome + "/studio/account/connect/claude-code?code=" + code; got.data("verify_url") != want {
		t.Fatalf("verify_url %q", got.data("verify_url"))
	}
	return device, code
}

func cclPoll(r http.Handler, device string) termResp {
	return cclCall(r, "POST", "/poll", "", "", cclJSON, `{"device_code":"`+device+`"}`)
}

func TestCCLoginTerminalSideWithoutAnAnswer(t *testing.T) {
	mr := withMiniRedis(t)
	r := cclRouter()
	device, code := cclStart(t, r, "box\u202e\x07")
	for range 3 {
		if got := cclPoll(r, device); got.code != 200 || got.data("state") != "pending" || got.data("token") != "" {
			t.Fatalf("poll: %d %s", got.code, got.raw)
		}
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, device) {
			t.Fatalf("the device code itself is stored: %s", k)
		}
	}
	if m := mr.HGet(ccLoginDevKey(ccLoginHash(device)), "machine"); m != "box" {
		t.Fatalf("machine %q", m)
	}
	// The short code is on a screen: it must not collect the token.
	if got := cclPoll(r, code); got.code != 400 {
		t.Fatalf("poll with the short code: %d", got.code)
	}
	if got := cclPoll(r, strings.Repeat("0", 64)); got.code != 404 {
		t.Fatalf("poll with an unknown device: %d", got.code)
	}
	// Nobody who is not signed in sees or answers it.
	if got := cclCall(r, "GET", "/"+code, "", "", cclJSON, ""); got.code != 401 {
		t.Fatalf("show without sign-in: %d", got.code)
	}
	if got := cclCall(r, "POST", "/"+code, "", cclHome, cclJSON, `{"approve":true}`); got.code != 401 {
		t.Fatalf("approve without sign-in: %d", got.code)
	}
	mr.FastForward(ccLoginTTL)
	if got := cclPoll(r, device); got.code != 404 {
		t.Fatalf("poll after ten minutes: %d", got.code)
	}
}

func TestCCLoginRedisDown(t *testing.T) {
	old := common.Redis
	common.Redis = nil
	t.Cleanup(func() { common.Redis = old })
	if got := cclCall(cclRouter(), "POST", "/start", "", "", cclJSON, `{"machine":"m"}`); got.code != 503 {
		t.Fatalf("start: %d", got.code)
	}
}

func TestCCLoginApprove(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	r := cclRouter()
	sub := termUser(t, db)
	web := browserTok(t, db, sub, webSessionClientID)
	device, code := cclStart(t, r, "laptop")

	got := cclCall(r, "GET", "/"+strings.ToLower(code), web, "", cclJSON, "")
	if got.code != 200 || got.data("machine") != "laptop" || got.data("state") != "pending" {
		t.Fatalf("show: %d %s", got.code, got.raw)
	}

	yes := `{"approve":true}`
	pat := termPAT(t, sub, "*")
	for name, c := range map[string]struct{ tok, origin, kind, body string }{
		"another website":             {web, "https://evil.example", cclJSON, yes},
		"another of our sites":        {web, "https://xp.io", cclJSON, yes},
		"no origin":                   {web, "", cclJSON, yes},
		"a plain form":                {web, cclHome, "text/plain", yes},
		"a token, even an admin's":    {pat, cclHome, cclJSON, yes},
		"a login that is not the web": {browserTok(t, db, sub, "other"), cclHome, cclJSON, yes},
	} {
		if got := cclCall(r, "POST", "/"+code, c.tok, c.origin, c.kind, c.body); got.code != 403 {
			t.Errorf("%s: %d %s", name, got.code, got.raw)
		}
	}
	if got := cclCall(r, "POST", "/"+code, web, cclHome, cclJSON, `{}`); got.code != 400 {
		t.Errorf("no answer in the body: %d", got.code)
	}
	if got := cclPoll(r, device); got.data("state") != "pending" {
		t.Fatalf("after the refused ones: %s", got.raw)
	}

	if got := cclCall(r, "POST", "/"+code, web, cclHome, cclJSON, yes); got.code != 200 {
		t.Fatalf("approve: %d %s", got.code, got.raw)
	}
	// Nobody changes the answer, or who it was given by, afterwards.
	other := termUser(t, db)
	if got := cclCall(r, "POST", "/"+code, browserTok(t, db, other, webSessionClientID), cclHome, cclJSON, yes); got.code != 404 {
		t.Fatalf("second answer: %d", got.code)
	}

	got = cclPoll(r, device)
	tok := got.data("token")
	row, valid := lookupPAT(tok)
	if got.code != 200 || !valid || row.UserID != sub || row.Scopes != "mcp xp:git" || row.Source != claudeCodePATSource ||
		row.ExpiresAt == nil || row.Name != "Claude Code, laptop" {
		t.Fatalf("token: %d valid=%v row=%+v", got.code, valid, row)
	}
	if got := cclPoll(r, device); got.code != 404 || got.data("token") != "" {
		t.Fatalf("second poll: %d", got.code)
	}
	if got := cclCall(r, "GET", "/"+code, web, "", cclJSON, ""); got.code != 404 {
		t.Fatalf("show after use: %d", got.code)
	}
}

func TestCCLoginRefusedAndSuspended(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	r := cclRouter()
	sub := termUser(t, db)
	web := browserTok(t, db, sub, webSessionClientID)

	device, code := cclStart(t, r, "m")
	if got := cclCall(r, "POST", "/"+code, web, cclHome, cclJSON, `{"approve":false}`); got.code != 200 {
		t.Fatalf("refuse: %d %s", got.code, got.raw)
	}
	if got := cclPoll(r, device); got.data("state") != "denied" || got.data("token") != "" {
		t.Fatalf("poll after refuse: %s", got.raw)
	}

	// Suspended between Approve and collecting: no token.
	device, code = cclStart(t, r, "m")
	if got := cclCall(r, "POST", "/"+code, web, cclHome, cclJSON, `{"approve":true}`); got.code != 200 {
		t.Fatalf("approve: %d %s", got.code, got.raw)
	}
	if err := db.Model(&models.User{}).Where("id = ?", sub).Update("status", "suspended").Error; err != nil {
		t.Fatal(err)
	}
	if got := cclPoll(r, device); got.code != 403 || got.data("token") != "" {
		t.Fatalf("suspended: %d %s", got.code, got.raw)
	}
}

// The real router: the front nginx passes on /api/v1/identity/ and answers most other paths itself.
func TestCCLoginIsRegisteredUnderIdentity(t *testing.T) {
	withMiniRedis(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	Register(r)
	if got := cclCall(r, "POST", "/start", "", "", cclJSON, `{"machine":"m"}`); got.code != 200 || got.data("user_code") == "" {
		t.Fatalf("start: %d %s", got.code, got.raw)
	}
}
