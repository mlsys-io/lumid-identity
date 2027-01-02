package handler

import (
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
