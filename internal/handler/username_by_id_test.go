package handler

//	TEST_MYSQL_DSN='root:pw@tcp(127.0.0.1:3306)/test?parseTime=true' go test ./internal/handler -run UsernameByID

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

const (
	ubiID     = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	ubiIDBare = "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d"
)

func usernameByIDRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/identity/username-by-id", RequireUserLookupSecret(), UsernameByID)
	return r
}

func postUsernameByIDRaw(r *gin.Engine, secret, raw string) (int, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identity/username-by-id", bytes.NewReader([]byte(raw)))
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

func postUsernameByID(r *gin.Engine, secret, id string) (int, map[string]any) {
	b, _ := json.Marshal(map[string]string{"user_id": id})
	return postUsernameByIDRaw(r, secret, string(b))
}

// Same gate as user-by-username, and no other service secret opens it.
func TestUsernameByIDSecretGate(t *testing.T) {
	r := usernameByIDRouter()
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "")
	if code, _ := postUsernameByID(r, "anything", ubiID); code != http.StatusServiceUnavailable {
		t.Fatalf("unset secret: want 503, got %d", code)
	}
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	for _, bad := range []string{"", "wrong", "s3cre"} {
		if code, _ := postUsernameByID(r, bad, ubiID); code != http.StatusUnauthorized {
			t.Fatalf("secret %q: want 401, got %d", bad, code)
		}
	}
	t.Setenv("SSH_KEY_OWNER_SECRET", "own")
	t.Setenv("SANDBOX_ROLE_SECRET", "role")
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "bridge")
	for _, other := range []string{"own", "role", "bridge"} {
		if code, _ := postUsernameByID(r, other, ubiID); code != http.StatusUnauthorized {
			t.Fatalf("%s secret must not open it: got %d", other, code)
		}
	}
}

// Non-UUID and oversized input is refused before any DB access (common.DB is nil: a lookup would panic).
func TestUsernameByIDHostileInput(t *testing.T) {
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	saved := common.DB
	common.DB = nil
	t.Cleanup(func() { common.DB = saved })
	r := usernameByIDRouter()
	for _, id := range []string{
		"", "a", "alice", ubiID + "0", ubiID[:35], strings.Repeat("g", 32), strings.Repeat("a", 500),
		"{" + ubiID + "}", "urn:uuid:" + ubiID, ubiID[:35] + "'", "' OR '1'='1' --" + strings.Repeat("a", 22),
		"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4\n",
	} {
		if code, _ := postUsernameByID(r, "s3cret", id); code != http.StatusBadRequest {
			t.Fatalf("user_id %.40q: want 400, got %d", id, code)
		}
	}
	for _, raw := range []string{"", "not json", `{"user_id": 5}`, `{}`, `{"user_id":"` + strings.Repeat("a", 4000) + `"}`} {
		code, out := postUsernameByIDRaw(r, "s3cret", raw)
		if code != http.StatusBadRequest {
			t.Fatalf("body %.20q: want 400, got %d", raw, code)
		}
		if b, _ := json.Marshal(out); strings.Contains(string(b), "not json") {
			t.Fatalf("error must not echo the body: %s", b)
		}
	}
}

// A failed query is 503, never a 404. Nothing listens on port 1.
func TestUsernameByIDDBError(t *testing.T) {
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
	if code, out := postUsernameByID(usernameByIDRouter(), "s3cret", ubiID); code != http.StatusServiceUnavailable {
		t.Fatalf("db down: want 503, got %d %v", code, out)
	}
}

func TestUsernameByIDLookup(t *testing.T) {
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
	clean := func() { db.Exec("DELETE FROM users WHERE email LIKE '%@ubi.test'") }
	clean()
	t.Cleanup(clean)
	ids := map[string]string{
		"active":    ubiID,
		"suspended": "1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
		"nameless":  "2a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
	}
	for _, u := range []models.User{
		{ID: ids["active"], Email: "a@ubi.test", Role: "user", Status: "active", Username: ptrStr("ubialice")},
		{ID: ids["suspended"], Email: "b@ubi.test", Role: "user", Status: "suspended", Username: ptrStr("ubibob")},
		{ID: ids["nameless"], Email: "c@ubi.test", Role: "user", Status: "active"},
	} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	t.Setenv("LUMID_USER_LOOKUP_SECRET", "s3cret")
	r := usernameByIDRouter()
	for _, id := range []string{ubiID, ubiIDBare, strings.ToUpper(ubiID)} {
		code, out := postUsernameByID(r, "s3cret", id)
		d, _ := out["data"].(map[string]any)
		if code != http.StatusOK || d["username"] != "ubialice" || len(d) != 1 {
			t.Fatalf("%s: got %d %v (want only the username)", id, code, out)
		}
	}
	for name, id := range map[string]string{
		"suspended": ids["suspended"], "nameless": ids["nameless"], "unknown": "3a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
	} {
		code, out := postUsernameByID(r, "s3cret", id)
		if code != http.StatusNotFound || out["data"] != nil {
			t.Fatalf("%s: want a bare 404, got %d %v", name, code, out)
		}
	}
}
