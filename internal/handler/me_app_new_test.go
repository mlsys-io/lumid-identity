package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func newAppRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/me/apps/new", MeAppNew)
	r.POST("/me/apps/:app/publish", MeAppPublish)
	return r
}

func newAppDo(t *testing.T, r *gin.Engine, path, body, tok string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestNewAppQueuesACreateAndRefusesBadNamesAndDuplicates(t *testing.T) {
	db := setupIntentDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}); err != nil {
		t.Fatal(err)
	}
	const sub = "u-newapp-1"
	db.Where("user_sub = ?", sub).Delete(&models.MeAppSpec{})
	tok := queueTestToken(t, sub)
	r := newAppRouter()

	for _, bad := range []string{"Trace Lab", "ab", "-trace", "trace-", "1trace"} {
		if code, _ := newAppDo(t, r, "/me/apps/new", `{"name":"`+bad+`"}`, tok); code != http.StatusBadRequest {
			t.Errorf("%q: want 400, got %d", bad, code)
		}
	}
	code, out := newAppDo(t, r, "/me/apps/new", `{"name":"trace-lab","title":"Trace Lab","summary":"Which batch size wins?"}`, tok)
	if code != http.StatusAccepted {
		t.Fatalf("create: %d %v", code, out)
	}
	var row models.MeAppIntent
	if err := common.DB.Where("user_sub = ? AND action = ?", sub, "new_app").First(&row).Error; err != nil {
		t.Fatalf("no new_app intent: %v", err)
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(row.Payload), &p)
	if p["as"] != "trace-lab" || p["name"] != "trace-lab" || p["title"] != "Trace Lab" || p["kind"] != "autoresearch" {
		t.Errorf("payload: %v", p)
	}
	// While it is being created it is a card ("installing"); done, it is ready
	// and a second create of the same name is refused.
	cards := pendingInstallCards(sub, map[string]bool{})
	if len(cards) != 1 || cards[0].name != "trace-lab" || cards[0].status != "installing" {
		t.Fatalf("cards while creating: %+v", cards)
	}
	now := time.Now()
	common.DB.Model(&row).Updates(map[string]any{"status": "done", "result": `{"ok":true,"data":{"ok":true,"app":"trace-lab"}}`, "completed_at": &now})
	if code, _ := newAppDo(t, r, "/me/apps/new", `{"name":"trace-lab"}`, tok); code != http.StatusConflict {
		t.Errorf("duplicate: want 409, got %d", code)
	}
}

func TestNewAppForgetsTheBranchHeadsOfADeletedOneByThatName(t *testing.T) {
	db := setupIntentDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}, &models.XpioAppHead{}); err != nil {
		t.Fatal(err)
	}
	const sub, other = "u-newapp-heads", "u-newapp-other"
	clean := func() { db.Where("owner_sub IN ?", []string{sub, other}).Delete(&models.XpioAppHead{}) }
	clean()
	t.Cleanup(clean)
	for _, h := range [][3]string{{sub, "again", "refs/heads/main"}, {sub, "again", "refs/tags/v0.1.0"},
		{sub, "another", "refs/heads/main"}, {other, "again", "refs/heads/main"}} {
		if err := db.Create(&models.XpioAppHead{Repo: h[0] + "/" + h[1], Ref: h[2], App: h[1], OwnerSub: h[0],
			HeadSha: "abc", PushedAt: time.Now().Add(-24 * time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if code, out := newAppDo(t, newAppRouter(), "/me/apps/new", `{"name":"again"}`, queueTestToken(t, sub)); code != http.StatusAccepted {
		t.Fatalf("create: %d %v", code, out)
	}
	var left []models.XpioAppHead
	db.Where("owner_sub IN ?", []string{sub, other}).Find(&left)
	got := map[string]bool{}
	for _, h := range left {
		got[h.Repo+" "+h.Ref] = true
	}
	if len(got) != 3 || got[sub+"/again refs/heads/main"] {
		t.Errorf("only the old main of this person's app should go, left: %v", got)
	}
}

func TestAFailedCreateLeavesNoCard(t *testing.T) {
	rows := []models.MeAppIntent{{Action: "new_app", Status: "failed", Payload: `{"as":"nope-app"}`, Result: `{"ok":false,"error":"x"}`, CreatedAt: time.Now()}}
	if cards := cardsFromIntents(rows, map[string]bool{}); len(cards) != 0 {
		t.Errorf("a failed create made a card: %+v", cards)
	}
	// ...but a failed create over an app installed earlier keeps that app.
	rows = append(rows, models.MeAppIntent{Action: "install", Status: "done", Payload: `{"slug":"o/nope-app","as":"nope-app"}`, Result: `{"ok":true}`, CreatedAt: time.Now().Add(-time.Hour)})
	if cards := cardsFromIntents(rows, map[string]bool{}); len(cards) != 1 || cards[0].status != "ready" {
		t.Errorf("earlier install lost: %+v", cards)
	}
}

func TestPublishFindsTheAppFromTheEchoedSpecAndChecksVisibility(t *testing.T) {
	db := setupIntentDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}); err != nil {
		t.Fatal(err)
	}
	testKeys(t)
	sub := claudePoolTestUser(t, db, "pub") // publish mints an xpcloud bearer for a real user
	db.Where("user_sub = ?", sub).Delete(&models.MeAppSpec{})
	tok := queueTestToken(t, sub)
	r := newAppRouter()
	// Not in the account: 404 (and no intent).
	if code, _ := newAppDo(t, r, "/me/apps/trace-lab/publish", `{}`, tok); code != http.StatusNotFound {
		t.Fatalf("missing app: want 404, got %d", code)
	}
	// The scheduler echoed its spec: it is installed, though not on this disk.
	if err := upsertStoredAppSpec(sub, "trace-lab", "name: trace-lab\nworkflows: []\n", ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := newAppDo(t, r, "/me/apps/trace-lab/publish", `{"visibility":"everyone"}`, tok); code != http.StatusBadRequest {
		t.Errorf("bad visibility: want 400, got %d", code)
	}
	code, out := newAppDo(t, r, "/me/apps/trace-lab/publish", `{"visibility":"public","summary":"  Which batch size wins?  "}`, tok)
	if code != http.StatusAccepted {
		t.Fatalf("publish: %d %v", code, out)
	}
	{
		var row models.MeAppIntent
		if err := common.DB.Where("user_sub = ? AND action = ?", sub, "publish_app").First(&row).Error; err != nil {
			t.Fatalf("no publish intent: %v", err)
		}
		var p map[string]any
		_ = json.Unmarshal([]byte(row.Payload), &p)
		if p["visibility"] != "public" || p["summary"] != "Which batch size wins?" {
			t.Errorf("payload: %v", p)
		}
	}
}

// A removed app's stored spec (me_app_specs is never deleted) must not keep its
// name taken: found 2026-12-15 when a removed app could not be created again.
func TestARemovedAppFreesItsName(t *testing.T) {
	db := setupIntentDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}); err != nil {
		t.Fatal(err)
	}
	const sub = "u-newapp-removed"
	db.Where("user_sub = ?", sub).Delete(&models.MeAppSpec{})
	db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{})
	specAt := time.Now().Add(-2 * time.Hour)
	db.Create(&models.MeAppSpec{UserSub: sub, App: "gone-lab", SpecYAML: "id: gone-lab\n", UIFiles: "{}", UpdatedAt: specAt})
	if !tenantHasApp(sub, "gone-lab") {
		t.Fatal("a stored spec with no remove should still count as installed")
	}
	removed := time.Now().Add(-time.Hour)
	db.Create(&models.MeAppIntent{UserSub: sub, Action: "uninstall", Status: "done", Payload: `{"app":"gone-lab"}`, CreatedAt: removed, CompletedAt: &removed})
	if tenantHasApp(sub, "gone-lab") {
		t.Fatal("a removed app's stored spec still blocks its name")
	}
	tok := queueTestToken(t, sub)
	if code, out := newAppDo(t, newAppRouter(), "/me/apps/new", `{"name":"gone-lab"}`, tok); code != http.StatusAccepted {
		t.Fatalf("re-create after remove: %d %v", code, out)
	}
	// A spec echoed after the remove (re-installed) counts again.
	db.Model(&models.MeAppSpec{}).Where("user_sub = ? AND app = ?", sub, "gone-lab").Update("updated_at", time.Now())
	if !tenantHasApp(sub, "gone-lab") {
		t.Fatal("a spec newer than the remove should count")
	}
}
