package handler

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func TestExecutorModuleEntries(t *testing.T) {
	m, err := parseModuleEntry(map[string]any{"id": "backtest", "title": "Backtest", "executor": "lqt-backtest",
		"setup":   map[string]any{"strategy": map[string]any{"fill_model": "conservative"}},
		"supply":  map[string]any{"capacity": 2, "per_user": map[string]any{"running": 1, "daily": 20}},
		"metrics": []any{map[string]any{"name": "pnl", "better": "higher"}}, "public": true})
	if err != nil || m.Executor != "lqt-backtest" || m.Inputs["strategy"] == "" || len(m.Metrics) != 1 ||
		*m.Supply.Capacity != 2 || *m.Supply.Daily != 20 || !m.Public {
		t.Fatalf("parsed = %+v %v", m, err)
	}
	for words, e := range map[string]map[string]any{
		"not one Lumid runs":       {"id": "x", "executor": "rm-rf"},
		"no image or run":          {"id": "x", "executor": "lqt-backtest", "image": "a@sha256:" + strings.Repeat("0", 64)},
		"setup.colour is not":      {"id": "x", "executor": "lqt-backtest", "setup": map[string]any{"colour": 1}},
		"takes no input":           {"id": "x", "executor": "mlsys-sandbox", "inputs": map[string]any{"prompt": "?"}},
		"supply.per_user.weekly":   {"id": "x", "executor": "lqt-backtest", "supply": map[string]any{"per_user": map[string]any{"weekly": 1}}},
		"capacity must be a whole": {"id": "x", "executor": "lqt-backtest", "supply": map[string]any{"capacity": 65}},
		"supply is a mapping":      {"id": "x", "executor": "lqt-backtest", "supply": 3},
		"setup is a mapping":       {"id": "x", "executor": "lqt-backtest", "setup": "fast"},
	} {
		if _, err := parseModuleEntry(e); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%v: err = %v, want %q", e, err, words)
		}
	}
}

func TestSpecServicesAliasesAreModulesForSteps(t *testing.T) {
	doc := func(src string) map[string]any {
		var d map[string]any
		if err := yaml.Unmarshal([]byte(src), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	good := `
services:
  backtest: {use: quant-research.backtest, setup: {strategy: {fill_model: conservative}}}
workflows:
  - id: kol_propose
    steps: {python: propose.py}
    feedback: [{module: backtest, metrics: [pnl]}]
`
	if err := specModulesError(doc(good)); err != nil {
		t.Fatalf("good spec: %v", err)
	}
	for words, src := range map[string]string{
		"is not part of a service use": "services: {bt: {use: quant-research.backtest, supply: 3}}",
		"names no service":             "services: {bt: {use: backtest}}",
		"same name":                    "modules: [{id: bt, executor: lqt-backtest}]\nservices: {bt: {use: quant-research.backtest}}",
		"short slug":                   "services: {Back Test: {use: quant-research.backtest}}",
	} {
		if err := specModulesError(doc(src)); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%q: err = %v, want %q", src, err, words)
		}
	}
	if err := specModulesError(doc("workflows: [{id: w, feedback: [{module: nope}]}]")); err == nil {
		t.Error("an undeclared module name passed")
	}
	if err := specModulesError(doc("services: {lb: {use: lqt-backtest}}")); err != nil {
		t.Errorf("a bare instrument use: %v", err)
	}
}

func TestOffersRegisterOnPublishAndLiveEditsWin(t *testing.T) {
	if os.Getenv("TEST_MYSQL_DSN") == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db := setupClaudePoolTestDB(t)
	if err := EnsureServiceCatalog(db); err != nil {
		t.Fatal(err)
	}
	admin, bob := "offer-admin-0001", "offer-bob-0002"
	reset := func() {
		db.Model(&models.ServiceCatalog{}).Where("id = ?", "quant-research.backtest").
			Updates(map[string]any{"owner_sub": "", "edited": false})
		db.Where("owner_sub = ?", bob).Delete(&models.ServiceCatalog{})
		_ = EnsureServiceCatalog(db)
	}
	reset()
	t.Cleanup(reset)
	offer := appOffer{ID: "backtest", Title: "Backtest", About: "Replays recorded tape.", Executor: "lqt-backtest",
		Setup:  map[string]any{"symbol": "BTCUSD"},
		Supply: map[string]any{"capacity": 3, "per_user": map[string]any{"running": 1, "daily": 25}}}

	// Only Lumid's apps offer a built-in executor.
	res, err := registerOffers(db, bob, "my-quant", []appOffer{offer}, false)
	if err != nil || len(res.Registered) != 0 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "only Lumid's own apps") {
		t.Fatalf("non-admin executor offer = %+v %v", res, err)
	}
	// The admin's publish claims the executor's one line.
	res, err = registerOffers(db, admin, "quant-research", []appOffer{offer}, true)
	if err != nil || len(res.Registered) != 1 || res.Registered[0] != "quant-research.backtest" {
		t.Fatalf("admin offer = %+v %v", res, err)
	}
	var row models.ServiceCatalog
	db.First(&row, "id = ?", "quant-research.backtest")
	if row.OwnerSub != admin || row.Capacity != 3 || row.PerUserDaily != 25 || row.DefaultSetup != `{"symbol":"BTCUSD"}` ||
		row.About != "Replays recorded tape." || !strings.Contains(row.Aliases, "lqt-backtest") {
		t.Fatalf("row = %+v", row)
	}
	// Boot seeding keeps the published words once claimed.
	_ = EnsureServiceCatalog(db)
	var again models.ServiceCatalog
	db.First(&again, "id = ?", "quant-research.backtest")
	if again.About != "Replays recorded tape." || again.Aliases != row.Aliases {
		t.Fatalf("seed overwrote a claimed row: %+v", again)
	}
	// A live edit wins over the next publish.
	db.Model(&models.ServiceCatalog{}).Where("id = ?", "quant-research.backtest").Updates(map[string]any{"capacity": 1, "edited": true})
	offer.Supply = map[string]any{"capacity": 5}
	res, _ = registerOffers(db, admin, "quant-research", []appOffer{offer}, true)
	var kept models.ServiceCatalog
	db.First(&kept, "id = ?", "quant-research.backtest")
	if len(res.Kept) != 1 || kept.Capacity != 1 {
		t.Fatalf("edit lost: %+v cap %d", res, kept.Capacity)
	}
	// An image module with a supply gets its own line, named by its owner.
	res, err = registerOffers(db, bob, "trace-lab", []appOffer{{ID: "prompt_stats", Title: "Prompt stats",
		Supply: map[string]any{"capacity": 2}}}, false)
	if err != nil || len(res.Registered) != 1 || res.Registered[0] != bob+"/trace-lab.prompt_stats" {
		t.Fatalf("image offer = %+v %v", res, err)
	}
	if s, ok := serviceByID(bob + "/trace-lab.prompt_stats"); !ok || s.Capacity != 2 || s.OwnerSub != bob ||
		!serviceCanManage(bob, s) {
		t.Fatalf("own line = %+v %v", s, ok)
	}
	// Someone else can't take a line that's already owned.
	res, _ = registerOffers(db, "offer-eve-0003", "quant-research", []appOffer{offer}, true)
	if len(res.Registered) != 0 || !strings.Contains(strings.Join(res.Notes, " "), "another app's owner") {
		t.Fatalf("takeover = %+v", res)
	}
	_ = common.DB
}
