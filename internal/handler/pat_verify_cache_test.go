package handler

import (
	"crypto/sha256"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func resetPATVerifyCache(t *testing.T) {
	t.Helper()
	patVerifyMu.Lock()
	patVerifyMap = map[[32]byte]patVerifyEntry{}
	patVerifyMu.Unlock()
	prev := patVerifyNow
	t.Cleanup(func() { patVerifyNow = prev })
}

func argonRow(t *testing.T, id, tok string) models.Token {
	t.Helper()
	h, err := argon2idHash(tok)
	if err != nil {
		t.Fatal(err)
	}
	return models.Token{ID: id, Hash: h, HashAlg: "argon2id", LookupKey: patLookupKey(tok)}
}

const testPAT = "lm_pat_live_0123456789abcdef0123456789abcdef0123456789abcdef01234567"

func TestMatchArgonRowSkipsKDFOnRepeat(t *testing.T) {
	resetPATVerifyCache(t)
	rows := []models.Token{argonRow(t, "r1", testPAT)}

	row, ok, kdf := matchArgonRow(testPAT, rows)
	if !ok || row.ID != "r1" || !kdf {
		t.Fatalf("first verify = (%v, %v, kdf=%v), want r1, ok, kdf ran", row, ok, kdf)
	}
	// A fresh DB read of the same row: verified from the cache, no KDF.
	again := []models.Token{rows[0]}
	row, ok, kdf = matchArgonRow(testPAT, again)
	if !ok || row.ID != "r1" || kdf {
		t.Fatalf("repeat verify = (%v, %v, kdf=%v), want r1, ok, no kdf", row, ok, kdf)
	}
	if row != &again[0] {
		t.Fatal("a cache hit must hand back the FRESHLY READ row, not a remembered one")
	}
}

// The cache remembers only that the cleartext matches a hash; whether the
// token is usable is read off the live row every time.
func TestMatchArgonRowRevocationIsReadFromTheLiveRow(t *testing.T) {
	resetPATVerifyCache(t)
	r := argonRow(t, "r1", testPAT)
	if _, ok, _ := matchArgonRow(testPAT, []models.Token{r}); !ok {
		t.Fatal("setup: verify failed")
	}
	now := time.Now()
	revoked := r
	revoked.RevokedAt = &now
	row, ok, kdf := matchArgonRow(testPAT, []models.Token{revoked})
	if !ok || kdf {
		t.Fatalf("cached match = (%v, kdf=%v)", ok, kdf)
	}
	if patRowUsable(row, now) {
		t.Fatal("a revoked row must not be usable even when its KDF result is cached")
	}
	expired := r
	past := now.Add(-time.Second)
	expired.ExpiresAt = &past
	row, _, _ = matchArgonRow(testPAT, []models.Token{expired})
	if patRowUsable(row, now) {
		t.Fatal("an expired row must not be usable even when its KDF result is cached")
	}
}

func TestMatchArgonRowRowGoneOrRehashed(t *testing.T) {
	resetPATVerifyCache(t)
	r := argonRow(t, "r1", testPAT)
	if _, ok, _ := matchArgonRow(testPAT, []models.Token{r}); !ok {
		t.Fatal("setup: verify failed")
	}
	// Row deleted: nothing to match, cache cannot conjure it.
	if _, ok, _ := matchArgonRow(testPAT, nil); ok {
		t.Fatal("matched with no rows")
	}
	// Same id, different stored hash (not our cleartext): cache must not vouch.
	other := argonRow(t, "r1", testPAT[:len(testPAT)-1]+"8")
	if _, ok, kdf := matchArgonRow(testPAT, []models.Token{other}); ok || !kdf {
		t.Fatalf("re-hashed row: ok=%v kdf=%v, want rejected after a real KDF", ok, kdf)
	}
}

func TestMatchArgonRowWrongTokenNeverCached(t *testing.T) {
	resetPATVerifyCache(t)
	rows := []models.Token{argonRow(t, "r1", testPAT)}
	wrong := testPAT[:len(testPAT)-1] + "8" // same lookup key, wrong secret
	for i := 0; i < 2; i++ {
		if _, ok, kdf := matchArgonRow(wrong, rows); ok || !kdf {
			t.Fatalf("attempt %d: wrong token ok=%v kdf=%v, want rejected with full KDF", i, ok, kdf)
		}
	}
}

func TestMatchArgonRowTTL(t *testing.T) {
	resetPATVerifyCache(t)
	rows := []models.Token{argonRow(t, "r1", testPAT)}
	base := time.Now()
	patVerifyNow = func() time.Time { return base }
	matchArgonRow(testPAT, rows)
	patVerifyNow = func() time.Time { return base.Add(patVerifyTTL + time.Second) }
	if _, ok, kdf := matchArgonRow(testPAT, rows); !ok || !kdf {
		t.Fatalf("after TTL: ok=%v kdf=%v, want a fresh KDF", ok, kdf)
	}
}

func TestPATFingerprintIsKeyedNotPlainHash(t *testing.T) {
	fp := patFingerprint(testPAT)
	if fp == patFingerprint(testPAT+"x") {
		t.Fatal("fingerprint collision")
	}
	if fp == sha256.Sum256([]byte(testPAT)) {
		t.Fatal("fingerprint is the plain SHA-256 a legacy tokens row stores; it must be keyed")
	}
}

// ── per-request memo ────────────────────────────────────────────────────────

func reqCtx(bearer string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/api/v1/user", nil)
	if bearer != "" {
		c.Request.Header.Set("Authorization", "Bearer "+bearer)
	}
	return c
}

func TestCurrentUserIDMemoizedPerRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevDB := common.DB
	common.DB = nil // any DB access would panic: proves the memo answered
	t.Cleanup(func() { common.DB = prevDB })

	c := reqCtx(testPAT)
	aud := audKey(common.IdentityAudiences)
	storeAuthMemo(c, authMemo{tok: patFingerprint(testPAT), aud: aud, uid: "u-1", ok: true, kind: "pat"})
	if uid, ok := currentUserID(c); !ok || uid != "u-1" {
		t.Fatalf("memo not used: (%q, %v)", uid, ok)
	}
	if uid, ok := currentUserRoleUID(c); !ok || uid != "u-1" {
		t.Fatalf("second resolution: (%q, %v)", uid, ok)
	}

	// A different bearer on the same context must not reuse it.
	c.Request.Header.Set("Authorization", "Bearer not-a-token")
	if uid, ok := currentUserID(c); ok || uid != "" {
		t.Fatalf("memo leaked across bearers: (%q, %v)", uid, ok)
	}
	if kind := authKindOf(c); kind != "none" {
		t.Fatalf("kind = %q, want none", kind)
	}
}

func TestCurrentUserIDMemoKeyedByAudience(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c := reqCtx("not-a-token")
	storeAuthMemo(c, authMemo{tok: patFingerprint("not-a-token"), aud: "other-aud", uid: "u-1", ok: true})
	if _, ok := currentUserID(c); ok {
		t.Fatal("a memo stored for another audience set answered an identity-audience check")
	}
}

// currentUserRoleUID mirrors what currentUserRole/poolAccessFor do first.
func currentUserRoleUID(c *gin.Context) (string, bool) { return currentUserID(c) }

// ── end to end against MySQL (TEST_MYSQL_DSN) ───────────────────────────────

func TestLookupPATRevokeTakesEffectNextRequest(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set — skipping PAT verify-cache integration test")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	if err := db.AutoMigrate(&models.User{}, &models.Token{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	prevDB := common.DB
	common.DB = db
	t.Cleanup(func() { common.DB = prevDB })
	resetPATVerifyCache(t)

	uid := "00000000-0000-0000-0000-00000pvcache"
	db.Where("id = ?", uid).Delete(&models.User{})
	if err := db.Create(&models.User{ID: uid, Email: "pvcache@example.invalid", Role: "user", Status: "active"}).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() {
		db.Where("user_id = ?", uid).Delete(&models.Token{})
		db.Where("id = ?", uid).Delete(&models.User{})
	})
	tok, row, err := mintPATForUser(uid, "pvcache", []string{"lumid:read"}, nil, "native")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if _, ok, kdf := lookupPATKDF(tok); !ok || !kdf {
		t.Fatalf("first lookup ok=%v kdf=%v, want ok with KDF", ok, kdf)
	}
	if got, ok, kdf := lookupPATKDF(tok); !ok || kdf || got.UserID != uid {
		t.Fatalf("second lookup ok=%v kdf=%v, want ok without KDF", ok, kdf)
	}
	now := time.Now()
	if err := db.Model(&models.Token{}).Where("id = ?", row.ID).Update("revoked_at", now).Error; err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := lookupPATKDF(tok); ok {
		t.Fatal("revoked PAT still authenticated on the next lookup")
	}
	if r := introspectNative(tok); r.Active {
		t.Fatal("revoked PAT still active at introspect")
	}
}

// go test ./internal/handler -run x -bench MatchArgonRow -benchmem
// Dev box (GOMAXPROCS=1, i.e. close to a 500m-limited pod): kdf ≈ 77 ms and
// 64 MiB per op; cached ≈ 1 µs.
func BenchmarkMatchArgonRow(b *testing.B) {
	h, _ := argon2idHash(testPAT)
	rows := []models.Token{{ID: "r1", Hash: h, HashAlg: "argon2id"}}
	b.Run("kdf", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			patVerifyMu.Lock()
			patVerifyMap = map[[32]byte]patVerifyEntry{}
			patVerifyMu.Unlock()
			matchArgonRow(testPAT, rows)
		}
	})
	b.Run("cached", func(b *testing.B) {
		matchArgonRow(testPAT, rows)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matchArgonRow(testPAT, rows)
		}
	})
}
