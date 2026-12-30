package handler

//	TEST_MYSQL_DSN='root:pw@tcp(127.0.0.1:3306)/test?parseTime=true' go test ./internal/handler -run SandboxRole

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func sandboxRoleRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/identity/sandbox-role", RequireSandboxRoleSecret(), SandboxRole)
	return r
}

func postSandboxRole(r *gin.Engine, secret, email string) (int, map[string]any) {
	body, _ := json.Marshal(map[string]string{"email": email})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identity/sandbox-role", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Sandbox-Role-Secret", secret)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// The gate needs no DB: it must refuse before any lookup.
func TestSandboxRoleSecretGate(t *testing.T) {
	r := sandboxRoleRouter()
	t.Setenv("SANDBOX_ROLE_SECRET", "")
	if code, _ := postSandboxRole(r, "anything", "a@b.c"); code != http.StatusServiceUnavailable {
		t.Fatalf("unset secret: want 503, got %d", code)
	}
	t.Setenv("SANDBOX_ROLE_SECRET", "s3cret")
	if code, _ := postSandboxRole(r, "", "a@b.c"); code != http.StatusUnauthorized {
		t.Fatalf("no header: want 401, got %d", code)
	}
	if code, _ := postSandboxRole(r, "wrong", "a@b.c"); code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: want 401, got %d", code)
	}
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "bridge")
	if code, _ := postSandboxRole(r, "bridge", "a@b.c"); code != http.StatusUnauthorized {
		t.Fatalf("bridge secret must not open it: got %d", code)
	}
}

func TestSandboxRoleLookup(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	if err := db.AutoMigrate(&models.User{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	common.DB = db
	db.Exec("DELETE FROM users WHERE email LIKE '%@sbxrole.test'")
	for _, u := range []models.User{
		{ID: "sbxrole-1", Email: "Admin@SbxRole.test", Role: "admin", Status: "active"},
		{ID: "sbxrole-2", Email: "user@sbxrole.test", Role: "user", Status: "active"},
		{ID: "sbxrole-3", Email: "gone@sbxrole.test", Role: "admin", Status: "suspended"},
	} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatalf("seed %s: %v", u.Email, err)
		}
	}
	t.Cleanup(func() { db.Exec("DELETE FROM users WHERE email LIKE '%@sbxrole.test'") })
	t.Setenv("SANDBOX_ROLE_SECRET", "s3cret")
	r := sandboxRoleRouter()
	cases := []struct {
		email, role string
		exists      bool
	}{
		{"admin@sbxrole.test", "admin", true},    // case-insensitive
		{"  ADMIN@sbxrole.test ", "admin", true}, // trimmed
		{"user@sbxrole.test", "user", true},
		{"gone@sbxrole.test", "", true}, // suspended admin: no tier
		{"nobody@sbxrole.test", "", false},
	}
	for _, tc := range cases {
		code, out := postSandboxRole(r, "s3cret", tc.email)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d %v", tc.email, code, out)
		}
		d, _ := out["data"].(map[string]any)
		if d["role"] != tc.role || d["exists"] != tc.exists {
			t.Fatalf("%s: got %v, want role=%q exists=%v", tc.email, d, tc.role, tc.exists)
		}
		if len(d) != 3 {
			t.Fatalf("%s: response must carry only exists/role/status, got %v", tc.email, d)
		}
	}
	if code, _ := postSandboxRole(r, "s3cret", ""); code != http.StatusBadRequest {
		t.Fatalf("empty email: want 400, got %d", code)
	}
}
