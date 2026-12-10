package handler

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"lumid_identity/models"
)

// A service's default setup (service_catalog.default_setup) is written in the
// service's OWN input names — the inputs its executor takes (measureRegistry
// Inputs) — and fills only what a caller left out (operator decision
// 2026-12-10, "real inputs, filled gaps"): a caller that passes everything
// measures exactly as before, and a setup change reaches only the callers
// that rely on it. It is applied before plan(), so the cache key includes it.

// catalogFor: the app service a name belongs to — its id, or one of its
// aliases, bare or as "<owner>/<name>". Unlike serviceFor it ignores the
// SERVICE_LINE switch: the catalog says what a service is, the switch only
// whether it keeps a line.
func catalogFor(name string) (models.ServiceCatalog, bool) {
	rows := serviceCatalog()
	// An exact id first: an owner's own line ("<sub>/<app>.<id>") is never
	// taken by another row's alias that happens to end the same way.
	for _, s := range rows {
		if s.Tier == "app" && name == s.ID {
			return s, true
		}
	}
	for _, s := range rows {
		if s.Tier == "app" && (strings.HasSuffix(name, "/"+s.ID) || aliasMatches(s.Aliases, name)) {
			return s, true
		}
	}
	return models.ServiceCatalog{}, false
}

// executorFor: the built-in instrument behind a catalog name such as
// "quant-research.backtest" or "<owner>/quant-research.backtest" — the
// offering app's name for a service its executor runs.
func executorFor(name string) (measureInstrument, bool) {
	s, ok := catalogFor(name)
	if !ok {
		return measureInstrument{}, false
	}
	inst, ok := measureRegistry[s.Executor]
	return inst, ok
}

// decodeSetup reads a stored setup, numbers kept as json.Number (as a
// request's inputs are), or nil.
func decodeSetup(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" {
		return nil
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	if dec.Decode(&obj) != nil {
		return nil
	}
	return obj
}

// fillSetup puts the setup's values into inputs where the caller left them
// out. Top-level names must be inputs the service takes (`accepted`; nil =
// any); inside an object both sides have (e.g. strategy), missing keys are
// filled the same way. Returns the names it filled, sorted.
func fillSetup(inputs map[string]any, setup map[string]any, accepted map[string]string) []string {
	var filled []string
	for k, v := range setup {
		if accepted != nil {
			if _, ok := accepted[k]; !ok {
				continue
			}
		}
		cur, has := inputs[k]
		if !has || cur == nil {
			inputs[k] = v
			filled = append(filled, k)
			continue
		}
		cm, curIsMap := cur.(map[string]any)
		sm, setIsMap := v.(map[string]any)
		if curIsMap && setIsMap {
			for _, sub := range fillSetup(cm, sm, nil) {
				filled = append(filled, k+"."+sub)
			}
		}
	}
	sort.Strings(filled)
	return filled
}

// setupProblem: why a setup can't be a service's default, or "". Its names
// must be inputs the service's executor takes.
func setupProblem(s models.ServiceCatalog, setup map[string]any) string {
	inst, ok := measureRegistry[s.Executor]
	if !ok || len(inst.Inputs) == 0 {
		return ""
	}
	var unknown []string
	for k := range setup {
		if _, ok := inst.Inputs[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return ""
	}
	sort.Strings(unknown)
	names := make([]string, 0, len(inst.Inputs))
	for k := range inst.Inputs {
		names = append(names, k)
	}
	sort.Strings(names)
	return "the default setup may set only " + s.Title + "'s inputs (" + strings.Join(names, ", ") +
		"); not " + strings.Join(unknown, ", ")
}
