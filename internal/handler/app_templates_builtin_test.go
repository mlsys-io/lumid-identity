package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// A template that ships with LumidOS is listed without any published app, and
// is queued by its id, which is how the scheduler makes its own starters.
func TestBuiltinTemplateIsListedAndQueuedByItsID(t *testing.T) {
	db := setupIntentDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}); err != nil {
		t.Fatal(err)
	}
	prev := publishedTemplates
	t.Cleanup(func() { publishedTemplates = prev })
	publishedTemplates = func() ([]publishedTemplate, gin.H) { return nil, gin.H{} }
	const sub = "u-builtin-tpl"
	db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{})
	db.Where("user_sub = ?", sub).Delete(&models.MeAppSpec{})
	tok := queueTestToken(t, sub)
	r := newAppRouter()
	r.GET("/me/app-templates", MeAppTemplates)

	req := httptest.NewRequest(http.MethodGet, "/me/app-templates", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var got struct {
		Data struct {
			Templates []map[string]any `json:"templates"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Data.Templates) != 1 {
		t.Fatalf("list: %v %s", err, w.Body)
	}
	one := got.Data.Templates[0]
	if one["app"] != "lumid" || one["owner"] != "" || one["id"] != "workspace" || one["private_repo"] != true {
		t.Errorf("listed as %v", one)
	}

	for _, bad := range []string{
		`{"title":"W","template":{"app":"lumid","id":"nope"}}`,
		`{"title":"W","template":{"app":"lumid","owner":"someone","id":"workspace"}}`,
		`{"title":"W","template":{"app":"lumid","id":"workspace"},"fields":{"kind":"agent"}}`,
	} {
		if code, _ := newAppDo(t, r, "/me/apps/new", bad, tok); code != http.StatusNotFound && code != http.StatusBadRequest {
			t.Errorf("%s: want a refusal, got %d", bad, code)
		}
	}
	code, out := newAppDo(t, r, "/me/apps/new",
		`{"name":"workspace","title":"My work","template":{"app":"lumid","id":"workspace"},"fields":{"title":"My work"}}`, tok)
	if code != http.StatusAccepted {
		t.Fatalf("create: %d %v", code, out)
	}
	var row models.MeAppIntent
	if err := common.DB.Where("user_sub = ? AND action = ?", sub, "new_app").First(&row).Error; err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(row.Payload), &p)
	if p["template"] != "workspace" || p["kind"] != "autoresearch" || p["title"] != "My work" || p["name"] != "workspace" || p["summary"] == "" {
		t.Errorf("payload: %v", p)
	}
	if _, has := p["fields"]; has {
		t.Errorf("a built-in template takes no fields: %v", p)
	}
}

// Every built-in entry obeys the rules a published one is checked against.
func TestBuiltinTemplatesAreValidEntries(t *testing.T) {
	for _, b := range builtinTemplates {
		ts, err := specTemplates(map[string]any{"templates": []any{b.Declared}})
		if err != nil || len(ts) != 1 || ts[0].ID != b.ID || len(ts[0].Fields) != len(b.Fields) || builtinSummary[b.ID] == "" {
			t.Errorf("%s: %v %+v", b.ID, err, ts)
		}
	}
}
