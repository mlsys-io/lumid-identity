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

// Simulate as an executor offer: a module on mlsys-simulator taking the design
// inputs with setup {image, job: design} validates, and the catalog's default
// setup fills image and job before plan(), so the caller passes only a design.
func TestSimulateOfferOnTheDesignJob(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "")
	img := "ghcr.io/mlsys-io/hello-mlsys-agent@sha256:3c9bbf55f6d9a69b929d3bfa6b614f9b60afa9c01ca604e5195e207305eedb46"
	m, err := parseModuleEntry(moduleEntry(t, `id: simulate
title: Simulate a design
executor: mlsys-simulator
setup: {image: "`+img+`", job: design}
inputs: {task: the exercise, base: the template, overrides: decision -> value, workload: the workload, profile: the GPU, seed: the seed}
metrics:
- {name: goodput_tok_s, better: higher}
knobs:
- {name: serving.max_concurrency, in: overrides, values: [4, 8]}
share: everyone
public: true
`))
	if err != nil {
		t.Fatalf("executor module refused: %v", err)
	}
	if m.Executor != "mlsys-simulator" || m.Setup["job"] != "design" || len(m.Inputs) != 6 {
		t.Fatalf("module = %+v", m)
	}
	if why := setupProblem(models.ServiceCatalog{Title: "Simulator", Executor: "mlsys-simulator"}, m.Setup); why != "" {
		t.Fatalf("setup refused: %s", why)
	}

	rows := []models.ServiceCatalog{}
	for _, s := range serviceSeeds {
		if s.ID == "mlsys-research.simulator" {
			s.DefaultSetup = `{"image":"` + img + `","job":"design"}`
		}
		rows = append(rows, s)
	}
	withCatalog(t, rows)
	inst := measureRegistry["mlsys-simulator"]
	in := map[string]any{"task": "9.2", "overrides": map[string]any{"serving.max_concurrency": json.Number("16")}}
	s, ok := catalogFor(inst.Name)
	if !ok {
		t.Fatal("no catalog row for mlsys-simulator")
	}
	if filled := fillSetup(in, decodeSetup(s.DefaultSetup), inst.Inputs); !reflect.DeepEqual(filled, []string{"image", "job"}) {
		t.Fatalf("filled = %v", filled)
	}
	p, err := inst.plan(in)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if p.material["job"] != "design" || p.label != "v0.1.6" || !strings.Contains(p.workflow, "mlab.service import design") {
		t.Fatalf("plan = %+v", p)
	}
}
