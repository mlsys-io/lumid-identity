package handler

import (
	"os"
	"strings"
	"testing"
	"time"

	"lumid_identity/models"
)

func TestVersionNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"0.10.6", "0.10.8", true}, {"0.10.8", "0.10.6", false}, {"0.10.6", "0.10.6", false},
		{"0.9.9", "0.10.0", true}, {"1.2", "1.2.1", true}, {"v0.4.1", "0.4.2", true},
		{"0.10.6", "0.10.x", false}, {"", "1.0.0", false},
	} {
		if got := versionNewer(tc.a, tc.b); got != tc.want {
			t.Errorf("versionNewer(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

func TestInstallServicesProblem(t *testing.T) {
	ok := map[string]installServiceSetup{"backtest": {Setup: map[string]any{"symbol": "BTCUSD"}}}
	if why := installServicesProblem(ok); why != "" {
		t.Fatalf("good: %q", why)
	}
	for words, sv := range map[string]map[string]installServiceSetup{
		"not a service name": {"Back Test": {Setup: map[string]any{}}},
		"setup is a mapping": {"backtest": {}},
		"at most 8 KiB":      {"backtest": {Setup: map[string]any{"x": strings.Repeat("a", 9000)}}},
	} {
		if why := installServicesProblem(sv); !strings.Contains(why, words) {
			t.Errorf("%v: %q, want %q", sv, why, words)
		}
	}
}

func TestSpecServiceUsesResolvesTheCatalog(t *testing.T) {
	withCatalog(t, serviceSeeds)
	prev := moduleSpecSource
	t.Cleanup(func() { moduleSpecSource = prev })
	moduleSpecSource = func(sub, owner, app string) ([]byte, bool) { return nil, false }
	uses := specServiceUses("me", []byte(`
services:
  backtest: {use: quant-research.backtest, setup: {strategy: {fill_model: conservative}}}
  mystery: {use: nobody-app.thing}
`))
	if len(uses) != 2 {
		t.Fatalf("uses = %v", uses)
	}
	bt, mys := uses[0], uses[1]
	if bt["alias"] != "backtest" || bt["service_id"] != "quant-research.backtest" || bt["title"] != "Backtest" ||
		bt["offered_by_app"] != "quant-research" || bt["inputs"] == nil || bt["default_setup"] == nil {
		t.Fatalf("backtest = %v", bt)
	}
	if st := bt["setup"].(map[string]any)["strategy"].(map[string]any); st["fill_model"] != "conservative" {
		t.Fatalf("setup = %v", bt["setup"])
	}
	if _, has := mys["service_id"]; has || mys["use"] != "nobody-app.thing" {
		t.Fatalf("unknown use = %v", mys)
	}
	if len(specServiceUses("me", []byte("::not yaml"))) != 0 {
		t.Error("bad yaml gave uses")
	}
}

func TestAppUpdatesOnlyForNewerRepos(t *testing.T) {
	if os.Getenv("TEST_MYSQL_DSN") == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db := setupClaudePoolTestDB(t)
	sub := "upd-user-0001"
	clean := func() {
		db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{})
		db.Where("user_sub = ?", sub).Delete(&models.MeAppSpec{})
	}
	clean()
	t.Cleanup(clean)
	now := time.Now()
	for i, p := range []string{
		`{"slug":"pub-owner/quant-research"}`,
		`{"slug":"pub-owner/mlsys-research","as":"my-mlsys"}`,
		`{"slug":"` + sub + `/mine"}`,
		`{"slug":"pub-owner/same"}`,
	} {
		db.Create(&models.MeAppIntent{ID: "upd-intent-000" + string(rune('a'+i)), Action: "install", UserSub: sub,
			Payload: p, Status: "done", CreatedAt: now.Add(time.Duration(i) * time.Second)})
	}
	for name, v := range map[string]string{"quant-research": "0.10.6", "my-mlsys": "0.8.7", "mine": "0.1.0", "same": "1.0.0"} {
		db.Create(&models.MeAppSpec{UserSub: sub, App: name, SpecYAML: "name: " + name + "\nversion: " + v + "\n",
			UIFiles: "{}", UpdatedAt: now})
	}
	prev := publishedVersionOf
	t.Cleanup(func() { publishedVersionOf = prev })
	publishedVersionOf = func(_, slug string) string {
		return map[string]string{"pub-owner/quant-research": "0.10.8", "pub-owner/mlsys-research": "0.8.7",
			sub + "/mine": "9.9.9", "pub-owner/same": "1.0.0"}[slug]
	}
	ups := appUpdatesFor(sub, []string{"quant-research", "my-mlsys", "mine", "same", "never-installed"})
	// Newer published versions say so, your own app's included; equal or unreadable ones say nothing.
	if len(ups) != 2 || ups["quant-research"] == nil || ups["quant-research"].From != "0.10.6" ||
		ups["quant-research"].To != "0.10.8" || ups["quant-research"].Slug != "pub-owner/quant-research" {
		t.Fatalf("updates = %+v", ups)
	}
	if m := ups["mine"]; m == nil || m.From != "0.1.0" || m.To != "9.9.9" || m.Slug != sub+"/mine" {
		t.Fatalf("own app: updates = %+v", ups)
	}
}
