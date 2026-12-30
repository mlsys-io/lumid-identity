package handler

// Claude-in-sandbox link (plan 0.15 layer 4): claude-proxy forwards the
// X-Lumid-Sandbox header as the transcript's sandbox_id; identity stamps it on
// the turn and the session (session = last NON-EMPTY writer) and filters the
// session lists by it.
//
// The pure checks always run. The write/list round trip needs MySQL:
//
//	TEST_MYSQL_DSN='root:pw@tcp(127.0.0.1:3306)/test?parseTime=true' \
//	  go test ./internal/handler -run SandboxLink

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

func TestSandboxLinkCleanSandboxID(t *testing.T) {
	for in, want := range map[string]string{
		"abcd1234":              "abcd1234",
		" sbx0123456789 ":       "sbx0123456789",
		strings.Repeat("z", 40): strings.Repeat("z", 40),
		strings.Repeat("z", 41): "",
		"abc1234":               "",
		"ABCD1234":              "",
		"abcd_1234":             "",
		"abcd1234' OR '1'='1":   "",
		"":                      "",
	} {
		if got := derefStr(cleanSandboxID(in)); got != want {
			t.Errorf("cleanSandboxID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSandboxLinkColumnsOnBothRows(t *testing.T) {
	for _, v := range []interface{}{models.ClaudeSession{}, models.ClaudeSessionTurn{}} {
		tag, ok := reflectGormTag(v, "SandboxID")
		if !ok {
			t.Fatalf("%T has no SandboxID", v)
		}
		for _, part := range []string{"column:sandbox_id", "size:40", "index"} {
			if !strings.Contains(tag, part) {
				t.Errorf("%T SandboxID tag %q lacks %q", v, tag, part)
			}
		}
		if strings.Contains(tag, "not null") {
			t.Errorf("%T SandboxID must be nullable: %q", v, tag)
		}
	}
}

func TestSandboxLinkSessionCardJSON(t *testing.T) {
	b, _ := json.Marshal(sessionCard{ConvKey: "k", SandboxID: "sbx0123456789"})
	if !strings.Contains(string(b), `"sandbox_id":"sbx0123456789"`) {
		t.Fatalf("sandbox_id absent from the card: %s", b)
	}
	b, _ = json.Marshal(sessionCard{ConvKey: "k"})
	if strings.Contains(string(b), "sandbox_id") {
		t.Fatalf("a session never seen in a sandbox claimed one: %s", b)
	}
}

// ── MySQL round trip ────────────────────────────────────────────────────────

func setupSandboxLinkDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set — skipping sandbox-link integration test")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	if err := db.AutoMigrate(&models.ClaudeSessionTurn{}, &models.ClaudeSession{},
		&models.ClaudeRecordingPref{}, &models.ClaudeQuotaToken{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	oldDB, oldBlobs := common.DB, common.Blobs
	common.DB, common.Blobs = db, nil
	t.Cleanup(func() { common.DB, common.Blobs = oldDB, oldBlobs })
	return db
}

func postSandboxTurn(t *testing.T, sub, firstMsg string, nMsgs int, sandboxID string) string {
	t.Helper()
	msgs := []map[string]string{{"role": "user", "content": firstMsg}}
	for len(msgs) < nMsgs {
		msgs = append(msgs, map[string]string{"role": "assistant", "content": "ok"},
			map[string]string{"role": "user", "content": "more"})
	}
	reqJSON, _ := json.Marshal(map[string]interface{}{"model": "claude-sonnet-5", "messages": msgs})
	body := map[string]interface{}{
		"user_sub": sub, "endpoint": "/v1/messages",
		"request": json.RawMessage(reqJSON), "response": json.RawMessage(`{"id":"m"}`),
	}
	if sandboxID != "" {
		body["sandbox_id"] = sandboxID
	}
	raw, _ := json.Marshal(body)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/t", InternalClaudeTranscript)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/t", bytes.NewReader(raw)))
	if w.Code != http.StatusOK {
		t.Fatalf("transcript post %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		Data struct {
			ConvKey string `json:"conv_key"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Data.ConvKey
}

func listSessionsFor(t *testing.T, sub, query string) (int, []sessionCard) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/s", func(c *gin.Context) { listSessions(c, sub) })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/s"+query, nil))
	var out struct {
		Data struct {
			Sessions []sessionCard `json:"sessions"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.Data.Sessions
}

func TestSandboxLinkRoundTrip(t *testing.T) {
	db := setupSandboxLinkDB(t)
	const subA, subB = "sbxlink-test-user-a", "sbxlink-test-user-b"
	const sbx = "sbxlinktest0001"
	t.Cleanup(func() {
		db.Where("user_sub IN ?", []string{subA, subB}).Delete(&models.ClaudeSession{})
	})

	// Turn 0 from the sandbox, turn 1 WITHOUT the header (e.g. a side call):
	// the session keeps the link, the turn records its own truth.
	conv := postSandboxTurn(t, subA, "sbxlink hello", 1, sbx)
	t.Cleanup(func() { db.Where("conv_key = ?", conv).Delete(&models.ClaudeSessionTurn{}) })
	if again := postSandboxTurn(t, subA, "sbxlink hello", 3, ""); again != conv {
		t.Fatalf("second turn landed on conv %q, want %q", again, conv)
	}
	// A malformed id is dropped, not stored and not a failed turn.
	convBad := postSandboxTurn(t, subA, "sbxlink malformed", 1, "NOT-valid!")
	t.Cleanup(func() { db.Where("conv_key = ?", convBad).Delete(&models.ClaudeSessionTurn{}) })
	// Another user claiming the same sandbox id.
	convB := postSandboxTurn(t, subB, "sbxlink other user", 1, sbx)
	t.Cleanup(func() { db.Where("conv_key = ?", convB).Delete(&models.ClaudeSessionTurn{}) })

	var turns []models.ClaudeSessionTurn
	db.Where("conv_key = ?", conv).Order("turn_index").Find(&turns)
	if len(turns) != 2 || derefStr(turns[0].SandboxID) != sbx || turns[1].SandboxID != nil {
		t.Fatalf("turn sandbox ids wrong: %d turns, %q / %v", len(turns),
			derefStr(turns[0].SandboxID), turns[len(turns)-1].SandboxID)
	}
	var sess models.ClaudeSession
	db.Where("conv_key = ?", conv).First(&sess)
	if derefStr(sess.SandboxID) != sbx {
		t.Fatalf("session sandbox_id = %q, want %q (last NON-EMPTY writer)", derefStr(sess.SandboxID), sbx)
	}
	var bad models.ClaudeSession
	db.Where("conv_key = ?", convBad).First(&bad)
	if bad.SandboxID != nil {
		t.Fatalf("malformed sandbox id was stored: %q", *bad.SandboxID)
	}

	// /me filter: owner-scoped, so user A never sees B's session tagged with the same id.
	code, cards := listSessionsFor(t, subA, "?sandbox_id="+sbx)
	if code != http.StatusOK || len(cards) != 1 || cards[0].ConvKey != conv || cards[0].SandboxID != sbx {
		t.Fatalf("me filter: code %d cards %+v", code, cards)
	}
	// Admin (unscoped) filter sees both users' sessions for the sandbox.
	_, all := listSessionsFor(t, "", "?sandbox_id="+sbx)
	seen := map[string]bool{}
	for _, c := range all {
		seen[c.ConvKey] = true
	}
	if !seen[conv] || !seen[convB] || seen[convBad] {
		t.Fatalf("admin filter: got %v", seen)
	}
	// Unfiltered list still returns the untagged session.
	_, mine := listSessionsFor(t, subA, "")
	if len(mine) != 2 {
		t.Fatalf("unfiltered /me list = %d sessions, want 2", len(mine))
	}
	if code, _ := listSessionsFor(t, subA, "?sandbox_id=NOT-valid%27"); code != http.StatusBadRequest {
		t.Fatalf("malformed filter: code %d, want 400", code)
	}
}
