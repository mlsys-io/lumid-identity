package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// A fork of an app the person installed tells the scheduler which repo it copies (fork_of), so the
// scheduler can switch that install to the fork in place instead of failing "already installed" (12-20).
func TestForkInstallIntentNamesTheRepoItCopies(t *testing.T) {
	_, pat, _ := fleetTestSetup(t)
	sub := subOf(t, pat)
	var forked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fork") {
			forked = r.URL.Path
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("XPCLOUD_URL", srv.URL)
	installed := models.MeAppIntent{
		ID: "it-fork-src-" + sub[:8], UserSub: sub, Action: "install", Status: "done",
		Payload: `{"slug":"pub-x/demo"}`,
	}
	if err := common.DB.Create(&installed).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { common.DB.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{}) })

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/me/apps/:app/fork", MeAppFork)
	w := fleetServe(t, r, http.MethodPost, "/api/v1/me/apps/demo/fork", "{}", pat)
	if w.Code != http.StatusAccepted {
		t.Fatalf("fork = %d %s", w.Code, w.Body.String())
	}
	if forked != "/api/v1/repos/pub-x/demo/fork" {
		t.Fatalf("forked %q, want the installed repo pub-x/demo", forked)
	}
	var env struct {
		Data struct {
			IntentID string `json:"intent_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	var row models.MeAppIntent
	if err := common.DB.Where("id = ?", env.Data.IntentID).First(&row).Error; err != nil {
		t.Fatalf("intent %q: %v", env.Data.IntentID, err)
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(row.Payload), &p)
	if row.Action != "install" || p["slug"] != sub+"/demo" || p["as"] != "demo" || p["fork_of"] != "pub-x/demo" {
		t.Fatalf("install intent = %s %v", row.Action, p)
	}
	// Edits made before the copy are carried into it as the person's commit: the scheduler
	// needs their name and email to author it.
	if n, _ := p["user_name"].(string); n == "" {
		t.Errorf("no commit author in the install intent: %v", p)
	}
	if e, _ := p["user_email"].(string); !strings.Contains(e, "@") {
		t.Errorf("no commit email in the install intent: %v", p)
	}
	if _, has := p["bearer"]; has {
		t.Error("the bearer must never ride in the payload")
	}
}
