package handler

//	TEST_MYSQL_DSN='root:pw@tcp(127.0.0.1:3306)/test?parseTime=true' go test ./internal/handler -run SSHKeyOwner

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

func sshKeyOwnerRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/identity/ssh-key-owner", RequireSSHKeyOwnerSecret(), SSHKeyOwner)
	return r
}

func postSSHKeyOwner(r *gin.Engine, secret, fp string) (int, map[string]any) {
	body, _ := json.Marshal(map[string]string{"fingerprint": fp})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identity/ssh-key-owner", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Ssh-Key-Owner-Secret", secret)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

const fpA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ" // 43 chars

func TestNormalizeFingerprint(t *testing.T) {
	for in, want := range map[string]string{
		"SHA256:" + fpA:          fpA,
		"  SHA256:" + fpA + "= ": fpA, // trimmed, padding dropped
		fpA:                      fpA,
		"":                       "",
		"SHA256:short":           "",
		"SHA256:" + fpA + "xx":   "",
		"MD5:aa:bb:cc":           "",
		strings.Repeat("!", 43):  "",
	} {
		if got := normalizeFingerprint(in); got != want {
			t.Fatalf("normalizeFingerprint(%q) = %q, want %q", in, got, want)
		}
	}
}

// The gate needs no DB: it must refuse before any lookup, and no other service's secret may open it.
func TestSSHKeyOwnerSecretGate(t *testing.T) {
	r := sshKeyOwnerRouter()
	t.Setenv("SSH_KEY_OWNER_SECRET", "")
	if code, _ := postSSHKeyOwner(r, "anything", fpA); code != http.StatusServiceUnavailable {
		t.Fatalf("unset secret: want 503, got %d", code)
	}
	t.Setenv("SSH_KEY_OWNER_SECRET", "s3cret")
	if code, _ := postSSHKeyOwner(r, "", fpA); code != http.StatusUnauthorized {
		t.Fatalf("no header: want 401, got %d", code)
	}
	if code, _ := postSSHKeyOwner(r, "wrong", fpA); code != http.StatusUnauthorized {
		t.Fatalf("wrong secret: want 401, got %d", code)
	}
	t.Setenv("SANDBOX_ROLE_SECRET", "role")
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "bridge")
	for _, other := range []string{"role", "bridge"} {
		if code, _ := postSSHKeyOwner(r, other, fpA); code != http.StatusUnauthorized {
			t.Fatalf("%s secret must not open it: got %d", other, code)
		}
	}
	if code, _ := postSSHKeyOwner(r, "s3cret", "nonsense"); code != http.StatusBadRequest {
		t.Fatalf("bad fingerprint: want 400, got %d", code)
	}
}

func TestSSHKeyOwnerLookup(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	if err := db.AutoMigrate(&models.User{}, &models.SSHKey{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	common.DB = db
	clean := func() {
		db.Exec("DELETE FROM ssh_keys WHERE user_id LIKE 'keyowner-%'")
		db.Exec("DELETE FROM users WHERE email LIKE '%@keyowner.test'")
	}
	clean()
	t.Cleanup(clean)
	fpOK := strings.Repeat("A", 43)
	fpSusp := strings.Repeat("B", 43)
	fpOrphan := strings.Repeat("C", 43)
	for _, u := range []models.User{
		{ID: "keyowner-1", Email: "admin@keyowner.test", Role: "admin", Status: "active", Username: ptrStr("keyadmin")},
		{ID: "keyowner-2", Email: "gone@keyowner.test", Role: "admin", Status: "suspended"},
	} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	for _, k := range []models.SSHKey{
		{UserID: "keyowner-1", Title: "a", PublicKey: "ssh-ed25519 AAAA", Fingerprint: fpOK, KeyType: "ssh-ed25519"},
		{UserID: "keyowner-2", Title: "b", PublicKey: "ssh-ed25519 BBBB", Fingerprint: fpSusp, KeyType: "ssh-ed25519"},
		{UserID: "keyowner-9", Title: "c", PublicKey: "ssh-ed25519 CCCC", Fingerprint: fpOrphan, KeyType: "ssh-ed25519"}, // user row gone
	} {
		if err := db.Create(&k).Error; err != nil {
			t.Fatalf("seed key: %v", err)
		}
	}
	t.Setenv("SSH_KEY_OWNER_SECRET", "s3cret")
	r := sshKeyOwnerRouter()
	cases := []struct {
		fp, email, role, username string
		exists                    bool
	}{
		{"SHA256:" + fpOK, "admin@keyowner.test", "admin", "keyadmin", true},
		{fpOK, "admin@keyowner.test", "admin", "keyadmin", true},
		{"SHA256:" + fpSusp, "gone@keyowner.test", "", "", true}, // suspended admin: no tier
		{"SHA256:" + fpOrphan, "", "", "", false},                // key without a user: not allowed
		{"SHA256:" + strings.Repeat("Z", 43), "", "", "", false}, // unknown key
	}
	for _, tc := range cases {
		code, out := postSSHKeyOwner(r, "s3cret", tc.fp)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d %v", tc.fp, code, out)
		}
		d, _ := out["data"].(map[string]any)
		if d["exists"] != tc.exists || d["email"] != tc.email || d["role"] != tc.role || d["username"] != tc.username {
			t.Fatalf("%s: got %v, want exists=%v email=%q role=%q username=%q", tc.fp, d, tc.exists, tc.email, tc.role, tc.username)
		}
		if len(d) != 6 {
			t.Fatalf("%s: response must carry only exists/user_id/email/username/role/status, got %v", tc.fp, d)
		}
	}
}

func ptrStr(s string) *string { return &s }
