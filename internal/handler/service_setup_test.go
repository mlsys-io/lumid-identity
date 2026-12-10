package handler

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"lumid_identity/models"
)

func withCatalog(t *testing.T, rows []models.ServiceCatalog) {
	t.Helper()
	serviceCatalogCache.mu.Lock()
	prev, prevAt := serviceCatalogCache.rows, serviceCatalogCache.at
	serviceCatalogCache.rows, serviceCatalogCache.at = rows, t0.AddDate(100, 0, 0) // never stale in the test
	serviceCatalogCache.mu.Unlock()
	t.Cleanup(func() {
		serviceCatalogCache.mu.Lock()
		serviceCatalogCache.rows, serviceCatalogCache.at = prev, prevAt
		serviceCatalogCache.mu.Unlock()
	})
}

// The offering app's name for a service reaches the built-in executor; old
// instrument names keep working; the line switch doesn't change what a name is.
func TestOfferedNamesRouteToTheirExecutor(t *testing.T) {
	withCatalog(t, serviceSeeds)
	t.Setenv("SERVICE_LINE", "off")
	for name, want := range map[string]string{
		"quant-research.backtest":               "lqt-backtest",
		"a3f48236-ffe9/quant-research.backtest": "lqt-backtest",
		"lqt-backtest":                          "lqt-backtest",
		"mlsys-research.sandbox":                "mlsys-sandbox",
		"owner/mlsys-research.simulator":        "mlsys-simulator",
	} {
		inst, ok := executorFor(name)
		if !ok || inst.Name != want {
			t.Errorf("%s → %q %v, want %s", name, inst.Name, ok, want)
		}
	}
	for _, name := range []string{"quant-research.forward", "x-quant-research.backtest", "fleet", "llm"} {
		if _, ok := executorFor(name); ok {
			t.Errorf("%s routed to an executor", name)
		}
	}
	// An owner's own line wins over a seed alias ending the same way.
	own := models.ServiceCatalog{ID: "0bob/mlsys-research.simulate", Tier: "app", Executor: "module"}
	withCatalog(t, append([]models.ServiceCatalog{own}, serviceSeeds...))
	if s, _ := catalogFor("0bob/mlsys-research.simulate"); s.ID != own.ID {
		t.Errorf("own line lost to %s", s.ID)
	}
	if s, _ := catalogFor("a3f4/mlsys-research.simulate"); s.ID != "mlsys-research.simulator" {
		t.Errorf("seed alias = %s", s.ID)
	}
	if _, ok := serviceFor("lqt-backtest"); ok {
		t.Error("serviceFor ignored SERVICE_LINE=off")
	}
}

// Real inputs, filled gaps: only what the caller left out, only names the
// service takes, and inside an object only its missing keys.
func TestSetupFillsOnlyWhatTheCallerLeftOut(t *testing.T) {
	accepted := measureRegistry["lqt-backtest"].Inputs
	setup := decodeSetup(`{"strategy":{"fill_model":"conservative","window_secs":86400},"symbol":"BTCUSD","colour":"red"}`)
	in := map[string]any{"strategy": map[string]any{"program": "p", "window_secs": json.Number("3600")}}
	filled := fillSetup(in, setup, accepted)
	if !reflect.DeepEqual(filled, []string{"strategy.fill_model", "symbol"}) {
		t.Fatalf("filled = %v", filled)
	}
	st := in["strategy"].(map[string]any)
	if st["window_secs"] != json.Number("3600") || st["fill_model"] != "conservative" || in["symbol"] != "BTCUSD" {
		t.Fatalf("inputs = %v", in)
	}
	if _, ok := in["colour"]; ok {
		t.Error("filled a name the service doesn't take")
	}
	// A caller that passes everything is untouched.
	full := map[string]any{"strategy": map[string]any{"fill_model": "AtLimitOrMid", "window_secs": 1}, "symbol": "ETHUSD"}
	if got := fillSetup(full, setup, accepted); got != nil || full["symbol"] != "ETHUSD" ||
		full["strategy"].(map[string]any)["fill_model"] != "AtLimitOrMid" {
		t.Fatalf("full caller changed: %v %v", got, full)
	}
	if decodeSetup("{}") != nil || decodeSetup("") != nil || decodeSetup("[1]") != nil {
		t.Error("empty / non-object setup decoded")
	}
}

// The seeds' setups are real inputs of their executor (or none).
func TestSeedSetupsAreRealInputs(t *testing.T) {
	for _, s := range serviceSeeds {
		if s.Tier != "app" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(s.DefaultSetup), &obj); err != nil {
			t.Fatalf("%s: %v", s.ID, err)
		}
		if why := setupProblem(s, obj); why != "" {
			t.Errorf("%s: %s", s.ID, why)
		}
	}
}

func TestServicePatchRefusesASetupTheServiceDoesntTake(t *testing.T) {
	s := models.ServiceCatalog{ID: "quant-research.backtest", Tier: "app", Title: "Backtest", Executor: "lqt-backtest"}
	_, why := servicePatch(s, nil, nil, nil, nil, nil, nil, json.RawMessage(`{"window":"the tape","symbol":"X"}`))
	if !strings.Contains(why, "Backtest's inputs (name, strategy, symbol); not window") {
		t.Fatalf("why = %q", why)
	}
	if upd, why := servicePatch(s, nil, nil, nil, nil, nil, nil, json.RawMessage(`{"symbol":"BTCUSD"}`)); why != "" ||
		upd["default_setup"] != `{"symbol":"BTCUSD"}` {
		t.Fatalf("real input refused: %v %q", upd, why)
	}
}
