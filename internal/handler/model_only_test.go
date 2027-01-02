package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

func TestIsModelOnly(t *testing.T) {
	for scopes, want := range map[string]bool{
		"claude:model": true, " claude:model  claude-pool:rsi": true, "claude-pool:rsi": false, "": false,
		"claude:proxy": false, "claude:model mcp": false, "*": false, "claude:model:x": false,
	} {
		if got := isModelOnly(scopes); got != want {
			t.Errorf("%q: %v", scopes, got)
		}
	}
}

// A token with claude:model is nobody at lum.id, and gets the same model policy as one
// with claude:proxy.
func TestModelOnlyToken(t *testing.T) {
	db := setupClaudePoolTestDB(t)
	const pool = "cptest-model-only"
	db.Exec(`INSERT IGNORE INTO claude_pools (id, name, mode, allow_onprem, allow_openrouter, allow_fable)
	         VALUES (?, 'M', 'distributed', FALSE, TRUE, TRUE)`, pool)
	cleanupClaudePool(t, db, pool)
	sub := claudePoolTestUser(t, db, "modelonly")
	db.Exec(`INSERT IGNORE INTO claude_pool_members (pool_id, user_sub, is_primary, added_at) VALUES (?, ?, TRUE, NOW())`, pool, sub)
	db.Model(&models.User{}).Where("id = ?", sub).Update("role", "admin")
	t.Cleanup(func() { db.Where("user_id = ?", sub).Delete(&models.Token{}) })

	verdict := func(scope string) (string, IntrospectResponse) {
		tok, _, err := mintPATForUser(sub, "test", []string{scope}, nil, "native")
		if err != nil {
			t.Fatal(err)
		}
		return tok, enrichClaudePolicy(*introspectNative(tok))
	}
	person := func(tok string) bool {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Request.Header.Set("Authorization", "Bearer "+tok)
		_, ok := currentUserID(c)
		return ok
	}
	model, m := verdict("claude:model")
	proxy, p := verdict("claude:proxy")
	if !m.Active || m.Sub != sub || m.Role != p.Role || m.ClaudePoolID != pool || p.ClaudePoolID != pool ||
		m.AllowOnprem != p.AllowOnprem || m.AllowOpenrouter != p.AllowOpenrouter || m.AllowFable != p.AllowFable || m.AllowOnprem || !m.AllowFable {
		t.Fatalf("policy:\n%+v\n%+v", m, p)
	}
	if m.Scope != "claude:model" {
		t.Fatalf("an admin's model token got more: %q", m.Scope)
	}
	if person(model) || !person(proxy) {
		t.Fatal("claude:model is taken as the person")
	}

	// Somebody who used Claude only through such a token is in the table of Claude users.
	if err := db.Where("user_id = ? AND scopes = ?", sub, "claude:proxy").Delete(&models.Token{}).Error; err != nil {
		t.Fatal(err)
	}
	db.Model(&models.Token{}).Where("user_id = ?", sub).Update("last_used_at", time.Now().UTC())
	d, err := claudeUserUsageCompute()
	if err != nil {
		t.Fatal(err)
	}
	var u models.User
	db.First(&u, "id = ?", sub)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.JSON(200, d)
	if !strings.Contains(rec.Body.String(), `"`+u.Email+`"`) {
		t.Fatal("not among the Claude users")
	}
}

// Only claude-proxy, which says what the token is for and holds the bridge secret, is
// told that a claude:model token is good: on both routes, in either order, cached or not.
func TestModelOnlyTokenIntrospection(t *testing.T) {
	db := setupClaudePoolTestDB(t)
	testKeys(t)
	sub := claudePoolTestUser(t, db, "modelonlyintro")
	db.Model(&models.User{}).Where("id = ?", sub).Update("role", "super_admin")
	t.Cleanup(func() { db.Where("user_id = ?", sub).Delete(&models.Token{}) })
	r := gin.New()
	r.POST("/oauth/introspect", Introspect)
	r.POST("/api/v1/identity/introspect", Introspect)
	mint := func(scopes ...string) string {
		tok, _, err := mintPATForUser(sub, "test", scopes, nil, "native")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	const secret = "test-bridge"
	ask := func(path, tok, use, sent string) string {
		body := map[string]string{"token": tok, "some_new_field": "x"}
		if use != "" {
			body["use"] = use
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if sent != "" {
			req.Header.Set("X-Bridge-Secret", sent)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	yes := func(what, got string) {
		t.Helper()
		if !strings.Contains(got, `"active":true`) || !strings.Contains(got, sub) {
			t.Errorf("%s: %s", what, got)
		}
	}
	no := func(what, got string) {
		t.Helper()
		if !strings.Contains(got, `"active":false`) || !strings.Contains(got, `"reason":"model only"`) || strings.Contains(got, sub) || strings.Contains(got, "@") {
			t.Errorf("%s: %s", what, got)
		}
	}
	for _, ttl := range []string{"45", "0"} {
		for _, path := range []string{"/oauth/introspect", "/api/v1/identity/introspect"} {
			t.Run(ttl+path, func(t *testing.T) {
				t.Setenv("INTROSPECT_CACHE_TTL_SEC", ttl)
				t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", secret)
				others := func(tok string) {
					t.Helper()
					no("nothing", ask(path, tok, "", ""))
					no("secret alone", ask(path, tok, "", secret))
					no("field alone", ask(path, tok, "model", ""))
					no("wrong secret", ask(path, tok, "model", "nope"))
					no("another use", ask(path, tok, "data", secret))
				}
				proxyFirst := mint("claude:model", "claude-pool:x")
				yes("proxy", ask(path, proxyFirst, "model", secret))
				others(proxyFirst)
				othersFirst := mint("claude:model")
				others(othersFirst)
				yes("proxy after the others", ask(path, othersFirst, "model", secret))
				if sameAgain := ask(path, othersFirst, "model", secret); sameAgain != ask(path, othersFirst, "model", secret) {
					t.Error("the proxy's answer changes")
				}
				for _, scope := range []string{"claude:proxy", "mcp", "*"} {
					tok := mint(scope)
					yes(scope, ask(path, tok, "", ""))
					yes(scope+" to the proxy", ask(path, tok, "model", secret))
				}
				t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "")
				no("no secret set up", ask(path, othersFirst, "model", ""))
				no("no secret set up, one sent", ask(path, othersFirst, "model", secret))
			})
		}
	}
}

// Every other door that turns a token into a person: a super_admin's claude:model token
// gets what no token at all would get.
func TestModelOnlyTokenIsNobodyAtTheDoors(t *testing.T) {
	db := setupClaudePoolTestDB(t)
	testKeys(t)
	sub := claudePoolTestUser(t, db, "modelonlydoors")
	db.Model(&models.User{}).Where("id = ?", sub).Update("role", "super_admin")
	client := models.OAuthClient{ClientID: "test-model-only", RedirectURIs: "https://example.test/cb"}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Where("user_id = ?", sub).Delete(&models.Token{})
		db.Where("client_id = ?", client.ClientID).Delete(&models.OAuthClient{})
	})
	model, _, err := mintPATForUser(sub, "test", []string{"claude:model"}, nil, "native")
	if err != nil {
		t.Fatal(err)
	}
	proxy, _, err := mintPATForUser(sub, "test", []string{"claude:proxy"}, nil, "native")
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	Register(r)
	r.GET("/test/admin", RequireAdmin(), func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/test/super", RequireSuperAdmin(), func(c *gin.Context) { c.Status(http.StatusOK) })
	call := func(method, path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	for _, d := range []struct {
		method, path string
		proxyToo     bool // these take a claude:proxy token
	}{
		{"GET", "/api/v1/user", true},
		{"GET", "/api/v1/auth-check", true},
		{"GET", "/api/v1/auth-check/admin", true},
		{"GET", "/test/admin", true},
		{"GET", "/test/super", true},
		{"GET", "/api/v1/identity/personal-access-tokens", true},
		{"POST", "/api/v1/identity/personal-access-tokens", false},
		{"GET", "/api/v1/session-bearer", false},
		{"GET", "/api/v1/session-bearer?audience=lqt", false},
		{"GET", "/oauth/userinfo", false},
		{"POST", "/api/v1/oauth/google/connect/init", false},
		{"POST", "/api/v1/run-credential/refresh", false},
		{"POST", "/api/v1/internal/mint-user-token", false},
	} {
		if got := call(d.method, d.path, model); got.Code < 400 || strings.Contains(got.Body.String(), sub) {
			t.Errorf("%s %s let it in: %d %s", d.method, d.path, got.Code, got.Body)
		}
		if got := call(d.method, d.path, proxy); d.proxyToo && got.Code != http.StatusOK {
			t.Errorf("%s %s refused claude:proxy: %d %s", d.method, d.path, got.Code, got.Body)
		}
	}
	call("GET", "/oauth/authorize?response_type=code&client_id=test-model-only&redirect_uri=https%3A%2F%2Fexample.test%2Fcb&scope=openid&code_challenge=x&code_challenge_method=S256", model)
	var codes int64
	db.Model(&models.OAuthCode{}).Where("user_id = ?", sub).Count(&codes)
	if codes != 0 {
		t.Error("a sign-in code for another site")
	}
}
