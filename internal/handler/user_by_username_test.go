package handler

//	TEST_MYSQL_DSN='root:pw@tcp(127.0.0.1:3306)/test?parseTime=true' go test ./internal/handler -run UserByUsername

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func userByUsernameRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/identity/user-by-username", RequireUserLookupSecret(), UserByUsername)
	return r
}

func postUserByUsernameRaw(r *gin.Engine, secret, raw string) (int, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identity/user-by-username", bytes.NewReader([]byte(raw)))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-User-Lookup-Secret", secret)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func postUserByUsername(r *gin.Engine, secret, name string) (int, map[string]any) {
	b, _ := json.Marshal(map[string]string{"username": name})
	return postUserByUsernameRaw(r, secret, string(b))
}

func TestUserByUsernameSecretGate(t *testing.T) {
	r := userByUsernameRouter()
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "")
	if code, _ := postUserByUsername(r, "anything", "alice"); code != http.StatusServiceUnavailable {
		t.Fatalf("unset secret: want 503, got %d", code)
	}
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	if code, _ := postUserByUsername(r, "", "alice"); code != http.StatusUnauthorized {
		t.Fatalf("no header: want 401, got %d", code)
	}
	if code, _ := postUserByUsername(r, "wrong", "alice"); code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: want 401, got %d", code)
	}
	if code, _ := postUserByUsername(r, "s3cre", "alice"); code != http.StatusUnauthorized {
		t.Fatalf("prefix of secret: want 401, got %d", code)
	}
	t.Setenv("SSH_KEY_OWNER_SECRET", "own")
	t.Setenv("SANDBOX_ROLE_SECRET", "role")
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "bridge")
	for _, other := range []string{"own", "role", "bridge"} {
		if code, _ := postUserByUsername(r, other, "alice"); code != http.StatusUnauthorized {
			t.Fatalf("%s secret must not open it: got %d", other, code)
		}
	}
}

// The gate must compare with crypto/subtle, not ==.
func TestUserByUsernameConstantTimeCompare(t *testing.T) {
	src, err := os.ReadFile("user_by_username.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "subtle.ConstantTimeCompare") {
		t.Fatal("secret must be compared with subtle.ConstantTimeCompare")
	}
}

// Hostile or oversized input is refused before any DB access (common.DB is nil here: a lookup would panic).
func TestUserByUsernameHostileInput(t *testing.T) {
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	saved := common.DB
	common.DB = nil
	t.Cleanup(func() { common.DB = saved })
	r := userByUsernameRouter()
	for _, name := range []string{
		"", "a", "Alice", "al ice", "alice\n", "al'ice", "alice%", "../etc", "al\x00ice", "1alice", "-alice",
		"alice' OR '1'='1", strings.Repeat("a", 33), strings.Repeat("a", 65), strings.Repeat("a", 500),
	} {
		if code, _ := postUserByUsername(r, "s3cret", name); code != http.StatusBadRequest {
			t.Fatalf("username %.20q: want 400, got %d", name, code)
		}
	}
	for _, raw := range []string{"", "not json", `{"username": 5}`, `{}`, `{"username":"` + strings.Repeat("a", 4000) + `"}`} {
		code, out := postUserByUsernameRaw(r, "s3cret", raw)
		if code != http.StatusBadRequest {
			t.Fatalf("body %.20q: want 400, got %d", raw, code)
		}
		if b, _ := json.Marshal(out); strings.Contains(string(b), "not json") {
			t.Fatalf("error must not echo the body: %s", b)
		}
	}
}

// A failed query is 503, never "exists": false. Nothing listens on port 1.
func TestUserByUsernameDBError(t *testing.T) {
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	db, err := gorm.Open(mysql.New(mysql.Config{
		DSN: "u:p@tcp(127.0.0.1:1)/x?timeout=1s", SkipInitializeWithVersion: true,
	}), &gorm.Config{DisableAutomaticPing: true})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	saved := common.DB
	common.DB = db
	t.Cleanup(func() { common.DB = saved })
	code, out := postUserByUsername(userByUsernameRouter(), "s3cret", "alice")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("db down: want 503, got %d %v", code, out)
	}
	if d, _ := out["data"].(map[string]any); d["exists"] == false {
		t.Fatalf("db failure must not read as exists=false: %v", out)
	}
}

func TestUserByUsernameLookup(t *testing.T) {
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
	clean := func() { db.Exec("DELETE FROM users WHERE email LIKE '%@ubu.test'") }
	clean()
	t.Cleanup(clean)
	for _, u := range []models.User{
		{ID: "ubu-1", Email: "alice@ubu.test", EmailVerified: true, Role: "user", Status: "active", Username: ptrStr("ubualice")},
		{ID: "ubu-2", Email: "bob@ubu.test", Role: "user", Status: "suspended", Username: ptrStr("ububob")},
		{ID: "ubu-3", Email: "none@ubu.test", Role: "user", Status: "active"},
	} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	r := userByUsernameRouter()
	cases := []struct {
		name, id, email, status string
		verified, exists        bool
	}{
		{"ubualice", "ubu-1", "alice@ubu.test", "active", true, true},
		{"ububob", "ubu-2", "bob@ubu.test", "suspended", false, true}, // caller refuses on status
		{"ubunobody", "", "", "", false, false},
	}
	for _, tc := range cases {
		code, out := postUserByUsername(r, "s3cret", tc.name)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d %v", tc.name, code, out)
		}
		d, _ := out["data"].(map[string]any)
		if d["exists"] != tc.exists {
			t.Fatalf("%s: got %v", tc.name, d)
		}
		if !tc.exists {
			if len(d) != 1 {
				t.Fatalf("%s: unknown must carry only exists:false, got %v", tc.name, d)
			}
			continue
		}
		if d["user_id"] != tc.id || d["email"] != tc.email || d["email_verified"] != tc.verified ||
			d["username"] != tc.name || d["status"] != tc.status || len(d) != 6 {
			t.Fatalf("%s: got %v", tc.name, d)
		}
	}
}
