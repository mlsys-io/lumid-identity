package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/models"
)

func creditsSetup(t *testing.T, who sbxRosterCaller, authed bool, h http.HandlerFunc) (*gin.Engine, *int32) {
	t.Helper()
	_, hits := rosterSetup(t, who, authed, h)
	old := userCreditTargetFn
	userCreditTargetFn = func(email string) (models.User, error) {
		if email != "bo@x.io" {
			return models.User{}, gorm.ErrRecordNotFound
		}
		return models.User{ID: "u-bo", Email: "bo@x.io", EmailVerified: true}, nil
	}
	t.Cleanup(func() { userCreditTargetFn = old })
	r := gin.New()
	r.GET("/credits", AdminUserCredits)
	r.POST("/credits/:email/grant", AdminUserCreditGrant)
	return r, hits
}

func creditsDo(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller-token")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

var creditsSuper = sbxRosterCaller{Sub: "u-s", Email: "s@x.io", Role: "super_admin", Verified: true, Admin: true}

const creditsBody = `{"amount_usd":25,"note":" class ","idempotency_key":"click-0001"}`

func TestUserCreditsRoles(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"accounts":[]}`)) }
	user := sbxRosterCaller{Sub: "u-2", Email: "b@x.io", Role: "user"}
	for _, c := range []struct {
		name        string
		who         sbxRosterCaller
		authed      bool
		list, grant int
		wantHits    int32
	}{
		{"signed out", sbxRosterCaller{}, false, 401, 401, 0},
		{"user", user, true, 403, 403, 0},
		{"admin reads only", rosterAdmin, true, 200, 403, 1},
	} {
		r, hits := creditsSetup(t, c.who, c.authed, ok)
		if w := creditsDo(r, "GET", "/credits", ""); w.Code != c.list {
			t.Errorf("%s: list %d", c.name, w.Code)
		}
		if w := creditsDo(r, "POST", "/credits/bo@x.io/grant", creditsBody); w.Code != c.grant {
			t.Errorf("%s: grant %d", c.name, w.Code)
		}
		if *hits != c.wantHits {
			t.Errorf("%s: broker called %d times", c.name, *hits)
		}
	}
}

func TestUserCreditGrant(t *testing.T) {
	var got map[string]any
	var hdr http.Header
	answer, code := `{"available_usd":75}`, 201
	r, hits := creditsSetup(t, creditsSuper, true, func(w http.ResponseWriter, req *http.Request) {
		hdr = req.Header.Clone()
		b, _ := io.ReadAll(req.Body)
		got = nil
		json.Unmarshal(b, &got)
		w.WriteHeader(code)
		w.Write([]byte(answer))
	})
	w := creditsDo(r, "POST", "/credits/bo@x.io/grant", creditsBody)
	if w.Code != 201 || w.Body.String() != answer {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	if got["sub"] != "u-bo" || got["email"] != "bo@x.io" || got["email_verified"] != true || got["amount_usd"] != 25.0 || got["note"] != "class" || got["idempotency_key"] != "click-0001" {
		t.Errorf("sent %v", got)
	}
	if hdr.Get("Authorization") != "" || hdr.Get("X-Bridge-Secret") != rosterTestSecret || hdr.Get("X-Lumid-Role") != "super_admin" || hdr.Get("X-Lumid-Email") != "s@x.io" {
		t.Errorf("headers %v", hdr)
	}
	before := *hits
	for _, bad := range []string{`{`, `{"amount_usd":0,"idempotency_key":"click-0002"}`, `{"amount_usd":-1,"idempotency_key":"click-0002"}`,
		`{"amount_usd":1000.5,"idempotency_key":"click-0002"}`, `{"amount_usd":5}`, `{"amount_usd":5,"idempotency_key":"a b"}`,
		`{"amount_usd":5,"idempotency_key":"click-0002","note":"` + strings.Repeat("x", 201) + `"}`} {
		if w := creditsDo(r, "POST", "/credits/bo@x.io/grant", bad); w.Code != 400 {
			t.Errorf("%.60s: %d", bad, w.Code)
		}
	}
	if w := creditsDo(r, "POST", "/credits/nobody@x.io/grant", creditsBody); w.Code != 404 {
		t.Errorf("unknown person: %d", w.Code)
	}
	if *hits != before {
		t.Errorf("a refused request reached the broker")
	}
	for _, c := range []struct {
		code   int
		answer string
		want   int
	}{{409, `{"code":"duplicate"}`, 409}, {400, `{"code":"invalid_amount","detail":"no"}`, 400}, {401, `{}`, 502}, {403, `{}`, 502}, {500, `oops`, 502}} {
		code, answer = c.code, c.answer
		if w := creditsDo(r, "POST", "/credits/bo@x.io/grant", creditsBody); w.Code != c.want {
			t.Errorf("broker %d: %d, want %d", c.code, w.Code, c.want)
		}
	}
}
