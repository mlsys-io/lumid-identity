package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

// An app's guide (guide/<id>.yaml) is readable through GET /me/apps/:app/files
// — Studio's guide rail and LumidOS guide_get read it there — but nothing else
// under guide/, no traversal, and PUT /config still cannot write one.
func TestGuideFileReadableNotWritable(t *testing.T) {
	for rel, want := range map[string]bool{
		"guide/lumid-101.yaml": true,
		"guide/lumid-101.yml":  true,
		"guide/../x.yaml":      false,
		"guide/a/b.yaml":       false,
		"guide/x.md":           false,
		"guide/.yaml":          false,
		"guides/x.yaml":        false,
	} {
		if got := appFileReadable(rel); got != want {
			t.Errorf("appFileReadable(%q) = %v, want %v", rel, got, want)
		}
		if workflowDefFileRe.MatchString(rel) {
			t.Errorf("PUT /config would write %q", rel)
		}
	}
	if !appFileReadable("workflows/a.yaml") || !appFileReadable("notes/a.md") {
		t.Error("definition files must stay readable")
	}
}

func TestMeAppFileServesGuide(t *testing.T) {
	gin.SetMode(gin.TestMode)
	old := common.DB
	common.DB = nil // no overlay rows: read the install on disk
	t.Cleanup(func() { common.DB = old })
	home := t.TempDir()
	t.Setenv("LUMID_OPERATOR_HOME", home)
	user := "u-guide-file"
	dir := filepath.Join(home, ".tenants", user, ".xp", "apps", "onboarding")
	if err := os.MkdirAll(filepath.Join(dir, "guide"), 0o755); err != nil {
		t.Fatal(err)
	}
	const guide = "id: lumid-101\ntitle: Your first AI scientist\nchapters: []\n"
	if err := os.WriteFile(filepath.Join(dir, "guide", "lumid-101.yaml"), []byte(guide), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte("secret: no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tok := testBearer(t, user)
	r := gin.New()
	r.GET("/api/v1/me/apps/:app/files", MeAppFile)
	get := func(rel string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me/apps/onboarding/files?path="+url.QueryEscape(rel), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	code, body := get("guide/lumid-101.yaml")
	if code != 200 {
		t.Fatalf("guide: %d %s", code, body)
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &env)
	if env.Data["content"] != guide || env.Data["path"] != "guide/lumid-101.yaml" {
		t.Errorf("guide content not served: %s", body)
	}
	for _, rel := range []string{"guide/../x.yaml", "guide/a/b.yaml"} {
		if code, body := get(rel); code != 400 {
			t.Errorf("%s: %d %s, want 400", rel, code, body)
		}
	}
}
