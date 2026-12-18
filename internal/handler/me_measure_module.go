package handler

// App compute modules (round 10, 2026-11-28).
//
// An app declares small CPU-only compute — a small ML model, a data-processing
// step — in its spec, and lum.id's central measurement service runs it with
// hard limits:
//
//	modules:
//	- id: prompt_stats
//	  title: Prompt length statistics
//	  about: Token-length histogram and percentiles of a request trace.
//	  image: ghcr.io/<org>/<repo>@sha256:<64 hex>   # pinned; a tag alone is refused
//	  run: python -m mymod.job                     # ONE JSON object on stdin → ONE on stdout
//	  inputs: {trace: "rows of {prompt_tokens, output_tokens}"}
//	  limits: {cpu: 1, memory: 2Gi, timeout_s: 120}
//	  share: everyone                              # everyone | you (default you)
//	  public: false                                # true: any lum.id user's app may call it
//
// The instrument name is "<app>.<id>" for the caller's own install of app, and
// "<owner>/<app>.<id>" for a public module of someone else's published app.
// Either way the module runs AS THE CALLER (their fleet credential, their
// budget), never with the publisher's rights.
//
// What identity enforces: the pinned digest, the clamped limits (cpu ≤ 2,
// memory ≤ 4Gi, timeout ≤ 600 s — written into the FlowMesh task, whose worker
// applies them as cgroup limits and a wall-clock kill), inputs ≤ 256 KiB,
// output ≤ 1 MiB (the wrapper stops reading past it; identity re-checks at
// settle), no GPU request, network none, visibility. The content key is the
// image digest, the run command and the canonical inputs — not the name — so
// the same computation reached by two names is measured once.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

const (
	moduleMaxCPU       = 2
	moduleMaxMemoryMi  = 4096
	moduleMinMemoryMi  = 64
	moduleMaxTimeoutS  = 600
	moduleDefCPU       = 1
	moduleDefMemoryMi  = 1024
	moduleDefTimeoutS  = 120
	moduleMaxOutBytes  = 1 << 20
	moduleMaxCodeBytes = 256 << 10 // FlowMesh's python code limit
	// The task's own wall clock outlives the wrapper's, so a module that runs
	// over its limit is reported by the wrapper, in words, not by a kill.
	moduleTimeoutGraceS = 30
)

var (
	moduleIDRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	moduleImageRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)
	moduleAppRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	moduleOwnerRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	moduleMemoryRe = regexp.MustCompile(`^\s*([0-9]+)\s*([KkMmGgTt][Ii]?[Bb]?)?\s*$`)
)

type moduleLimits struct {
	CPU      int `json:"cpu"`
	MemoryMi int `json:"memory_mi"`
	TimeoutS int `json:"timeout_s"`
}

func (l moduleLimits) memory() string { return strconv.Itoa(l.MemoryMi) + "Mi" }

// appModule is one validated `modules:` entry.
type appModule struct {
	ID     string
	Title  string
	About  string
	Image  string
	Run    string
	Inputs map[string]string
	Limits moduleLimits
	Share  string // everyone | you
	Public bool
	// Metrics: what the module reports (its top-level numbers), declared so a
	// workflow that measures with it can fill its Feedback without guessing
	// (2026-12-06, Studio "Measure with a service"). Optional; words only.
	Metrics []moduleMetric
	// Knobs: the settings worth comparing, in words, so an experiment's form
	// offers "Max concurrency: 4 · 8 · 16" instead of raw input names and JSON
	// (2026-12-06, operator on New experiment: "still too complex, not user
	// friendly"). Optional; words and suggested values only — nothing here is
	// enforced at run time (the module still validates its own inputs).
	Knobs []moduleKnob
	// StepsBefore: the app's other modules a workflow usually runs, in order,
	// before this one measures it — so Studio can offer "Add these steps"
	// in one click instead of three picks and a wiring table (operator
	// 2026-12-07: "step 3 too complex"). Optional; module ids of the same app,
	// words only — nothing runs them unless a workflow adds them as steps.
	StepsBefore []string
	// Executor: a built-in runner that measures it instead of an image
	// (lqt-backtest, mlsys-simulator, mlsys-sandbox) — an app OFFERING a
	// platform-run service (2026-12-10, Phase 2). Empty for an image module.
	Executor string
	// Setup: the offer's default setup, in its own input names (fills what a
	// caller leaves out, service_setup.go). Supply: its line's starting
	// supply; the owner's or operator's live edits win over a republish.
	Setup  map[string]any
	Supply *moduleSupply
	// Command: an app-command service (round 12, C6): a path in the app's own
	// bundle (`commands/evaluate.py`, optionally `:fn` or ` fn`) that the home
	// scheduler runs from the OFFERING app's install, as the caller. Only an
	// app an admin published may offer one (me_measure_command.go). Empty for
	// an image module or an executor offer.
	Command string
	// AppVersion: the declaring spec's `version:` (or a hash of the spec when it
	// has none). An app-command result is keyed on it.
	AppVersion string
	// Notes: what the platform changed (a clamped limit), in words.
	Notes []string
}

// moduleSupply is a module's declared `supply:` (every number optional).
type moduleSupply struct {
	Capacity, Running, Daily, Line *int
}

// offerableExecutors: the built-in runners an app may offer a service on.
var offerableExecutors = []string{"lqt-backtest", "mlsys-simulator", "mlsys-sandbox"}

func isOfferableExecutor(name string) bool {
	for _, e := range offerableExecutors {
		if e == name {
			return true
		}
	}
	return false
}

// parseModuleSupply reads `supply: {capacity, per_user: {running, daily, line}}`.
func parseModuleSupply(id string, v any) (*moduleSupply, error) {
	m := asMap(v)
	if m == nil {
		return nil, fmt.Errorf("module %s: supply is a mapping {capacity, per_user: {running, daily, line}}", id)
	}
	num := func(where string, x any, lo, hi int) (*int, error) {
		f, isNum := moduleNumber(x)
		if !isNum || f != math.Trunc(f) || int(f) < lo || int(f) > hi {
			return nil, fmt.Errorf("module %s: supply.%s must be a whole number from %d to %d", id, where, lo, hi)
		}
		n := int(f)
		return &n, nil
	}
	out := &moduleSupply{}
	var err error
	for k, x := range m {
		switch k {
		case "capacity":
			if out.Capacity, err = num("capacity", x, 0, 64); err != nil {
				return nil, err
			}
		// The C6 spelling (round 12): `running` is the line's capacity, and the
		// per-person limits sit at the top level.
		case "running":
			if out.Capacity, err = num("running", x, 0, 64); err != nil {
				return nil, err
			}
		case "per_person_running":
			if out.Running, err = num("per_person_running", x, 1, 64); err != nil {
				return nil, err
			}
		case "per_person_day":
			if out.Daily, err = num("per_person_day", x, 0, 10000); err != nil {
				return nil, err
			}
		case "per_person_line":
			if out.Line, err = num("per_person_line", x, 0, 1000); err != nil {
				return nil, err
			}
		case "per_user":
			pu := asMap(x)
			if pu == nil {
				return nil, fmt.Errorf("module %s: supply.per_user is a mapping {running, daily, line}", id)
			}
			for pk, px := range pu {
				switch pk {
				case "running":
					out.Running, err = num("per_user.running", px, 1, 64)
				case "daily":
					out.Daily, err = num("per_user.daily", px, 0, 10000)
				case "line":
					out.Line, err = num("per_user.line", px, 0, 1000)
				default:
					err = fmt.Errorf("module %s: supply.per_user.%s is not a limit (running, daily, line)", id, pk)
				}
				if err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("module %s: supply.%s is not part of a supply (capacity or running, "+
				"per_person_running, per_person_day, per_person_line, or per_user: {running, daily, line})", id, k)
		}
	}
	return out, nil
}

// moduleMetric is one declared number: its name and which way is better.
type moduleMetric struct {
	Name   string `json:"name"`
	Better string `json:"better"`
	About  string `json:"about,omitempty"`
}

var moduleMetricRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// moduleKnob is one setting a run of the module can vary. Without `in`, the
// knob IS an input (a version sets <name>: value). With `in`, it is a key
// inside an object input (a version sets <in>: {<name>: value}), e.g. the
// simulator's `overrides: {"serving.max_concurrency": 16}`.
type moduleKnob struct {
	Name   string `json:"name"`
	Title  string `json:"title"`
	In     string `json:"in,omitempty"`
	Values []any  `json:"values,omitempty"`
	About  string `json:"about,omitempty"`
	// What the knob accepts, declared so a form and the platform check it the
	// same way without reading prose: a number from Min to Max (either may be
	// absent), a whole number when Integer, only the listed Values when Strict.
	Min     *float64 `json:"min,omitempty"`
	Max     *float64 `json:"max,omitempty"`
	Integer *bool    `json:"integer,omitempty"`
	Strict  bool     `json:"strict,omitempty"`
}

var moduleKnobPathRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

const maxModuleKnobs, maxKnobValues = 24, 24

const maxModuleStepsBefore = 8

// parseModuleStepsBefore validates `steps_before:`: a short list of module ids
// (of the same app), each once, never the module itself.
func parseModuleStepsBefore(id string, v any) ([]string, error) {
	list := asList(v)
	if list == nil {
		return nil, fmt.Errorf("module %s: steps_before is a list of module ids", id)
	}
	if len(list) > maxModuleStepsBefore {
		return nil, fmt.Errorf("module %s: at most %d steps_before", id, maxModuleStepsBefore)
	}
	seen := map[string]bool{}
	out := []string{}
	for i, item := range list {
		s, isStr := item.(string)
		s = strings.TrimSpace(s)
		switch {
		case !isStr || !moduleIDRe.MatchString(s):
			return nil, fmt.Errorf("module %s: steps_before[%d] must be a module id", id, i)
		case s == id:
			return nil, fmt.Errorf("module %s: steps_before names the module itself", id)
		case seen[s]:
			return nil, fmt.Errorf("module %s: steps_before names %s twice", id, s)
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// parseModuleKnobs validates `knobs:`; inputs are the module's declared inputs.
func parseModuleKnobs(id string, v any, inputs map[string]string) ([]moduleKnob, error) {
	list := asList(v)
	if list == nil {
		return nil, fmt.Errorf("module %s: knobs is a list of {name, title, in?, values?}", id)
	}
	if len(list) > maxModuleKnobs {
		return nil, fmt.Errorf("module %s: at most %d knobs", id, maxModuleKnobs)
	}
	var out []moduleKnob
	seen := map[string]bool{}
	for i, item := range list {
		x, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("module %s: knobs[%d] is {name, title, in?, values?}", id, i)
		}
		k := moduleKnob{Name: strings.TrimSpace(specStr(x["name"])), Title: strings.TrimSpace(specStr(x["title"])),
			In: strings.TrimSpace(specStr(x["in"])), About: specStr(x["about"])}
		if !moduleKnobPathRe.MatchString(k.Name) {
			return nil, fmt.Errorf("module %s: knobs[%d]: name %q must be an input name or a dotted path", id, i, k.Name)
		}
		host := k.In
		if host == "" {
			host = k.Name
		}
		if len(inputs) > 0 {
			if _, declared := inputs[host]; !declared {
				return nil, fmt.Errorf("module %s: knob %s: %q is not one of its inputs", id, k.Name, host)
			}
		}
		if k.Title == "" {
			k.Title = k.Name
		}
		if raw, has := x["values"]; has && raw != nil {
			vals := asList(raw)
			if vals == nil || len(vals) > maxKnobValues {
				return nil, fmt.Errorf("module %s: knob %s: values is a list of at most %d plain values", id, k.Name, maxKnobValues)
			}
			for _, val := range vals {
				switch val.(type) {
				case string, bool, int, int64, float64, uint64:
				default:
					return nil, fmt.Errorf("module %s: knob %s: values are plain strings, numbers or true/false", id, k.Name)
				}
			}
			k.Values = vals
		}
		if err := parseKnobRule(id, &k, x); err != nil {
			return nil, err
		}
		key := k.In + "|" + k.Name
		if seen[key] {
			return nil, fmt.Errorf("module %s: knob %s is declared twice", id, k.Name)
		}
		seen[key] = true
		out = append(out, k)
	}
	return out, nil
}

// parseKnobRule reads `min`, `max`, `integer` and `strict` of one knob.
func parseKnobRule(id string, k *moduleKnob, x map[string]any) error {
	for _, f := range []struct {
		key string
		dst **float64
	}{{"min", &k.Min}, {"max", &k.Max}} {
		raw, has := x[f.key]
		if !has || raw == nil {
			continue
		}
		n, ok := moduleNumber(raw)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return fmt.Errorf("module %s: knob %s: %s is a number", id, k.Name, f.key)
		}
		*f.dst = &n
	}
	if k.Min != nil && k.Max != nil && *k.Min > *k.Max {
		return fmt.Errorf("module %s: knob %s: min is above max", id, k.Name)
	}
	if raw, has := x["integer"]; has && raw != nil {
		b, ok := raw.(bool)
		if !ok {
			return fmt.Errorf("module %s: knob %s: integer is true or false", id, k.Name)
		}
		k.Integer = &b
	}
	if raw, has := x["strict"]; has && raw != nil {
		b, ok := raw.(bool)
		if !ok {
			return fmt.Errorf("module %s: knob %s: strict is true or false", id, k.Name)
		}
		if b && len(k.Values) == 0 {
			return fmt.Errorf("module %s: knob %s: strict needs values (the only ones it takes)", id, k.Name)
		}
		k.Strict = b
	}
	return nil
}

// problem says in words why v is not a value of the knob, or "" when it is (or
// the knob declares nothing). The words match the form's (lib/form-checks.ts).
func (k moduleKnob) problem(v any) string {
	if k.Strict {
		text := strings.TrimSpace(fmt.Sprint(v))
		for _, ok := range k.Values {
			if fmt.Sprint(ok) == text {
				return ""
			}
		}
		parts := make([]string, len(k.Values))
		for i, ok := range k.Values {
			parts[i] = fmt.Sprint(ok)
		}
		return fmt.Sprintf("%s takes one of %s", k.Title, strings.Join(parts, ", "))
	}
	if k.Min == nil && k.Max == nil && k.Integer == nil {
		return ""
	}
	n, isNum := mlsysNumber(v)
	switch {
	case !isNum:
		return k.Title + " takes a number"
	case k.Min != nil && n < *k.Min, k.Max != nil && n > *k.Max:
		return k.Title + " must be " + knobSpan(k.Min, k.Max)
	case k.Integer != nil && *k.Integer && n != math.Trunc(n):
		return k.Title + " takes a whole number"
	}
	return ""
}

func knobSpan(lo, hi *float64) string {
	f := func(x float64) string { return strconv.FormatFloat(x, 'g', -1, 64) }
	switch {
	case lo != nil && hi != nil:
		return f(*lo) + " to " + f(*hi)
	case lo != nil:
		return "at least " + f(*lo)
	}
	return "at most " + f(*hi)
}

// checkKnobInputs refuses, before anything is queued, an input value a declared
// knob cannot take. A knob with `in` lives inside that object input (an object,
// or the JSON text of one); without it the knob is the input itself.
func checkKnobInputs(knobs []moduleKnob, inputs map[string]any) error {
	for _, k := range knobs {
		var v any
		var has bool
		if k.In == "" {
			v, has = inputs[k.Name]
		} else if obj := mlsysOverridesMap(inputs[k.In]); obj != nil {
			v, has = obj[k.Name]
		}
		if !has || v == nil || v == "" {
			continue
		}
		if msg := k.problem(v); msg != "" {
			return errors.New(msg)
		}
	}
	return nil
}

func (m appModule) digest() string { return m.Image[strings.Index(m.Image, "@")+1:] }

// parseModuleMemory reads "2Gi", "512Mi", "1G" (binary units, as FlowMesh
// reads them) or a bare byte count, in MiB rounded up.
func parseModuleMemory(v any) (int, error) {
	var bytes float64
	switch t := v.(type) {
	case int:
		bytes = float64(t)
	case int64:
		bytes = float64(t)
	case float64:
		bytes = t
	case string:
		m := moduleMemoryRe.FindStringSubmatch(t)
		if m == nil {
			return 0, fmt.Errorf("limits.memory %q is not a size (write e.g. 512Mi or 2Gi)", t)
		}
		n, _ := strconv.ParseFloat(m[1], 64)
		mult := 1.0
		switch strings.ToLower(m[2]) {
		case "k", "kb", "ki", "kib":
			mult = 1 << 10
		case "m", "mb", "mi", "mib":
			mult = 1 << 20
		case "g", "gb", "gi", "gib":
			mult = 1 << 30
		case "t", "tb", "ti", "tib":
			mult = 1 << 40
		}
		bytes = n * mult
	default:
		return 0, fmt.Errorf("limits.memory must be a size like 2Gi")
	}
	if bytes <= 0 {
		return 0, errors.New("limits.memory must be more than zero")
	}
	return int(math.Ceil(bytes / (1 << 20))), nil
}

func moduleNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

// clampModuleLimits applies the defaults and the platform's ceilings. A limit
// over the ceiling is clamped (and said so in Notes); one that is not a
// positive number is refused.
func clampModuleLimits(raw map[string]any) (moduleLimits, []string, error) {
	l := moduleLimits{CPU: moduleDefCPU, MemoryMi: moduleDefMemoryMi, TimeoutS: moduleDefTimeoutS}
	var notes []string
	if v, has := raw["cpu"]; has {
		f, isNum := moduleNumber(v)
		if !isNum || f <= 0 {
			return l, nil, errors.New("limits.cpu must be a positive number of cores")
		}
		l.CPU = int(math.Ceil(f))
		if l.CPU > moduleMaxCPU {
			notes = append(notes, fmt.Sprintf("asked for %v CPUs; a module gets at most %d", v, moduleMaxCPU))
			l.CPU = moduleMaxCPU
		}
	}
	if v, has := raw["memory"]; has {
		mi, err := parseModuleMemory(v)
		if err != nil {
			return l, nil, err
		}
		if mi > moduleMaxMemoryMi {
			notes = append(notes, fmt.Sprintf("asked for %v memory; a module gets at most 4Gi", v))
			mi = moduleMaxMemoryMi
		}
		l.MemoryMi = max(mi, moduleMinMemoryMi)
	}
	if v, has := raw["timeout_s"]; has {
		f, isNum := moduleNumber(v)
		if !isNum || f <= 0 {
			return l, nil, errors.New("limits.timeout_s must be a positive number of seconds")
		}
		l.TimeoutS = int(math.Ceil(f))
		if l.TimeoutS > moduleMaxTimeoutS {
			notes = append(notes, fmt.Sprintf("asked for %v s; a module runs at most %d s", v, moduleMaxTimeoutS))
			l.TimeoutS = moduleMaxTimeoutS
		}
	}
	for k := range raw {
		if k != "cpu" && k != "memory" && k != "timeout_s" {
			return l, nil, fmt.Errorf("limits.%s is not a module limit (cpu, memory, timeout_s; modules never get a GPU)", k)
		}
	}
	return l, notes, nil
}

// parseModuleEntry validates one `modules:` entry. Errors are in words and
// name the module.
func parseModuleEntry(e map[string]any) (appModule, error) {
	id := strings.TrimSpace(specStr(e["id"]))
	if !moduleIDRe.MatchString(id) {
		return appModule{}, fmt.Errorf("module %q: id must be a short slug (lowercase letters, digits, _ or -)", id)
	}
	m := appModule{ID: id, Title: specStr(e["title"]), About: specStr(e["about"]),
		Image: strings.TrimSpace(specStr(e["image"])), Run: strings.TrimSpace(specStr(e["run"])),
		Share: strings.TrimSpace(specStr(e["share"])), Inputs: map[string]string{},
		Executor: strings.TrimSpace(specStr(e["executor"])), Command: strings.TrimSpace(specStr(e["command"]))}
	if v, has := e["supply"]; has && v != nil {
		sup, err := parseModuleSupply(id, v)
		if err != nil {
			return m, err
		}
		m.Supply = sup
	}
	if v, has := e["setup"]; has && v != nil {
		st := asMap(v)
		if st == nil {
			return m, fmt.Errorf("module %s: setup is a mapping of the service's inputs", id)
		}
		m.Setup = st
	}
	if _, has := e["command"]; has || m.Executor == appCommandExecutor {
		return parseCommandModule(e, m)
	}
	if m.Executor != "" {
		return parseExecutorModule(e, m)
	}
	if m.Image == "" {
		return m, fmt.Errorf("module %s: image is required, pinned by digest (…@sha256:<64 hex>)", id)
	}
	if !moduleImageRe.MatchString(m.Image) {
		return m, fmt.Errorf("module %s: image %q is not pinned by digest; write it as <repo>@sha256:<64 hex> "+
			"(a tag can change under everyone who reuses its results)", id, m.Image)
	}
	if m.Run == "" {
		return m, fmt.Errorf("module %s: run is required (the command that reads ONE JSON object on stdin "+
			"and writes ONE on stdout)", id)
	}
	if len(m.Run) > 512 || strings.ContainsAny(m.Run, "\n\r\x00") {
		return m, fmt.Errorf("module %s: run must be one command line of at most 512 characters", id)
	}
	switch m.Share {
	case "":
		m.Share = "you"
	case "you", "everyone":
	default:
		return m, fmt.Errorf("module %s: share is everyone or you, not %q", id, m.Share)
	}
	if v, has := e["public"]; has && v != nil {
		b, isBool := v.(bool)
		if !isBool {
			return m, fmt.Errorf("module %s: public is true or false", id)
		}
		m.Public = b
	}
	if raw, has := e["inputs"]; has && raw != nil {
		in, isMap := raw.(map[string]any)
		if !isMap {
			return m, fmt.Errorf("module %s: inputs is a mapping of input name to words", id)
		}
		for k, v := range in {
			m.Inputs[k] = specStr(v)
		}
	}
	if v, has := e["metrics"]; has && v != nil {
		list := asList(v)
		if list == nil {
			return m, fmt.Errorf("module %s: metrics is a list of {name, better: higher|lower}", id)
		}
		seen := map[string]bool{}
		for i, item := range list {
			var mm moduleMetric
			switch x := item.(type) {
			case string:
				mm = moduleMetric{Name: strings.TrimSpace(x), Better: "higher"}
			case map[string]any:
				mm = moduleMetric{Name: strings.TrimSpace(specStr(x["name"])), Better: strings.TrimSpace(specStr(x["better"])),
					About: specStr(x["about"])}
			default:
				return m, fmt.Errorf("module %s: metrics[%d] is a name or {name, better}", id, i)
			}
			if mm.Better == "" {
				mm.Better = "higher"
			}
			if !moduleMetricRe.MatchString(mm.Name) {
				return m, fmt.Errorf("module %s: metric %q must be a lowercase name (letters, digits, _)", id, mm.Name)
			}
			if mm.Better != "higher" && mm.Better != "lower" {
				return m, fmt.Errorf("module %s: metric %s: better is higher or lower, not %q", id, mm.Name, mm.Better)
			}
			if seen[mm.Name] {
				return m, fmt.Errorf("module %s: metric %s is declared twice", id, mm.Name)
			}
			seen[mm.Name] = true
			m.Metrics = append(m.Metrics, mm)
		}
	}
	if v, has := e["knobs"]; has && v != nil {
		knobs, err := parseModuleKnobs(id, v, m.Inputs)
		if err != nil {
			return m, err
		}
		m.Knobs = knobs
	}
	if v, has := e["steps_before"]; has && v != nil {
		steps, err := parseModuleStepsBefore(id, v)
		if err != nil {
			return m, err
		}
		m.StepsBefore = steps
	}
	raw := map[string]any{}
	if v, has := e["limits"]; has && v != nil {
		lm, isMap := v.(map[string]any)
		if !isMap {
			return m, fmt.Errorf("module %s: limits is a mapping {cpu, memory, timeout_s}", id)
		}
		raw = lm
	}
	l, notes, err := clampModuleLimits(raw)
	if err != nil {
		return m, fmt.Errorf("module %s: %v", id, err)
	}
	m.Limits, m.Notes = l, notes
	return m, nil
}

// parseExecutorModule: an offer run by a built-in executor — no image, no
// run; its inputs are the executor's unless the entry words them itself, and
// its setup may set only those inputs.
func parseExecutorModule(e map[string]any, m appModule) (appModule, error) {
	id := m.ID
	if !isOfferableExecutor(m.Executor) {
		return m, fmt.Errorf("module %s: executor is one of %s, not %q", id,
			strings.Join(offerableExecutors, ", "), m.Executor)
	}
	if m.Image != "" || m.Run != "" {
		return m, fmt.Errorf("module %s: a service on an executor has no image or run (lum.id runs %s)", id, m.Executor)
	}
	base := measureRegistry[m.Executor]
	if raw, has := e["inputs"]; has && raw != nil {
		in := asMap(raw)
		if in == nil {
			return m, fmt.Errorf("module %s: inputs is a mapping of input name to words", id)
		}
		for k, v := range in {
			if _, ok := base.Inputs[k]; !ok {
				return m, fmt.Errorf("module %s: %s takes no input %q", id, m.Executor, k)
			}
			m.Inputs[k] = specStr(v)
		}
	}
	if len(m.Inputs) == 0 {
		for k, v := range base.Inputs {
			m.Inputs[k] = v
		}
	}
	for k := range m.Setup {
		if _, ok := base.Inputs[k]; !ok {
			return m, fmt.Errorf("module %s: setup.%s is not an input of %s", id, k, m.Executor)
		}
	}
	switch m.Share {
	case "", "everyone", "you":
	default:
		return m, fmt.Errorf("module %s: share is everyone or you, not %q", id, m.Share)
	}
	if v, has := e["public"]; has && v != nil {
		b, isBool := v.(bool)
		if !isBool {
			return m, fmt.Errorf("module %s: public is true or false", id)
		}
		m.Public = b
	}
	// Metrics, knobs and steps_before read as for an image module.
	probe := map[string]any{"id": id, "image": "x@sha256:" + strings.Repeat("0", 64), "run": "x"}
	for _, k := range []string{"metrics", "knobs", "steps_before"} {
		if v, has := e[k]; has {
			probe[k] = v
		}
	}
	if raw, has := e["inputs"]; has {
		probe["inputs"] = raw
	} else {
		in := map[string]any{}
		for k, v := range m.Inputs {
			in[k] = v
		}
		probe["inputs"] = in
	}
	pm, err := parseModuleEntry(probe)
	if err != nil {
		return m, err
	}
	m.Metrics, m.Knobs, m.StepsBefore = pm.Metrics, pm.Knobs, pm.StepsBefore
	return m, nil
}

// specServiceAliases reads the spec's `services:` — the services this app
// USES, by a short name: `alias: {use: <app>.<module> | <owner>/<app>.<module>
// | <instrument>, setup?: {...}}`. A step's `module:` may name an alias
// (LumidOS spec_v2 mirrors this). Aliases may not shadow the app's modules.
func specServiceAliases(doc map[string]any, moduleIDs map[string]bool) (map[string]string, error) {
	raw, has := doc["services"]
	if !has || raw == nil {
		return nil, nil
	}
	m := asMap(raw)
	if m == nil {
		return nil, errors.New("services is a mapping of a short name to {use, setup}")
	}
	out := map[string]string{}
	for alias, v := range m {
		if !moduleIDRe.MatchString(alias) {
			return nil, fmt.Errorf("service %q: its name must be a short slug (lowercase letters, digits, _ or -)", alias)
		}
		if moduleIDs[alias] {
			return nil, fmt.Errorf("service %s: a module of this app has the same name", alias)
		}
		e := asMap(v)
		if e == nil {
			return nil, fmt.Errorf("service %s: write it as {use: <app>.<service>, setup: {...}}", alias)
		}
		for k := range e {
			if k != "use" && k != "setup" {
				return nil, fmt.Errorf("service %s: %s is not part of a service use (use, setup)", alias, k)
			}
		}
		use := strings.TrimSpace(specStr(e["use"]))
		if _, _, _, isModule := parseModuleName(use); !isModule {
			if !isOfferableExecutor(use) { // LumidOS spec_v2 accepts the same bare names
				return nil, fmt.Errorf("service %s: use %q names no service (write <app>.<service>)", alias, use)
			}
		}
		if st, has := e["setup"]; has && st != nil && asMap(st) == nil {
			return nil, fmt.Errorf("service %s: setup is a mapping of the service's inputs", alias)
		}
		out[alias] = use
	}
	return out, nil
}

// specModuleEntries is the spec's raw `modules:` list (entries that are not
// mappings are kept as nil so their position can be named).
func specModuleEntries(doc map[string]any) []map[string]any {
	var out []map[string]any
	for _, e := range asList(doc["modules"]) {
		out = append(out, asMap(e))
	}
	return out
}

// specModulesError is the save-time check: every module valid, ids unique,
// and every workflow's steps.module naming a declared one.
func specModulesError(doc map[string]any) error {
	if raw, has := doc["modules"]; has && raw != nil && asList(raw) == nil {
		return errors.New("modules must be a list")
	}
	ids := map[string]bool{}
	for i, e := range specModuleEntries(doc) {
		if e == nil {
			return fmt.Errorf("modules[%d] must be a mapping", i)
		}
		m, err := parseModuleEntry(e)
		if err != nil {
			return err
		}
		if ids[m.ID] {
			return fmt.Errorf("module %s is declared twice", m.ID)
		}
		ids[m.ID] = true
	}
	aliases, err := specServiceAliases(doc, ids)
	if err != nil {
		return err
	}
	for a := range aliases {
		ids[a] = true // a step may measure with a service it uses, by its short name
	}
	for _, key := range []string{"workflows", "loops"} {
		for _, w := range asList(doc[key]) {
			wm := asMap(w)
			steps := asMap(wm["steps"])
			raw, has := steps["module"]
			if !has {
				continue
			}
			wid := specStr(wm["id"])
			if wid == "" {
				wid = specStr(wm["name"])
			}
			mod := strings.TrimSpace(specStr(raw))
			if strings.Contains(mod, "/") {
				// An owner-qualified public module: resolved at run time.
				continue
			}
			if !ids[mod] {
				return fmt.Errorf("workflow %q: steps.module %q is not a module of this app", wid, mod)
			}
			for _, other := range []string{"python", "dag", "skills", "workflows"} {
				if _, also := steps[other]; also {
					return fmt.Errorf("workflow %q: steps.module cannot be combined with steps.%s", wid, other)
				}
			}
			if in, has := steps["inputs"]; has && in != nil && asMap(in) == nil {
				return fmt.Errorf("workflow %q: steps.inputs is a mapping", wid)
			}
		}
	}
	// Measure steps of a chain name a service the same way steps.module does
	// (LumidOS spec_v2.modules_errors mirrors this).
	for _, key := range []string{"workflows", "loops"} {
		for _, w := range asList(doc[key]) {
			wm := asMap(w)
			wid := specStr(wm["id"])
			if wid == "" {
				wid = specStr(wm["name"])
			}
			seen := map[string]bool{}
			for i, s := range asList(asMap(wm["steps"])["workflows"]) {
				st := asMap(s)
				if st == nil {
					continue
				}
				if _, has := st["module"]; !has {
					continue
				}
				mod := strings.TrimSpace(specStr(st["module"]))
				sid := strings.TrimSpace(specStr(st["id"]))
				if raw, has := st["id"]; has && raw != nil && !moduleStageIDRe.MatchString(specStr(raw)) {
					return fmt.Errorf("workflow %q: step %d's id %q must be a short slug", wid, i+1, specStr(raw))
				}
				if sid == "" {
					sid = moduleStageID(mod)
				}
				switch {
				case mod == "":
					return fmt.Errorf("workflow %q: step %d measures with no service (module is empty)", wid, i+1)
				case !strings.Contains(mod, "/") && !ids[mod]:
					return fmt.Errorf("workflow %q: step %d measures with %q, which is not a module of this app", wid, i+1, mod)
				}
				if in, has := st["inputs"]; has && in != nil && asMap(in) == nil {
					return fmt.Errorf("workflow %q: step %d's inputs is a mapping", wid, i+1)
				}
				if seen[sid] {
					return fmt.Errorf("workflow %q: two measure steps are both called %q; give one an id", wid, sid)
				}
				seen[sid] = true
			}
			// A feedback step that MEASURES (feedback[].module): it runs after the
			// workflow's own steps (LumidOS spec_v2.feedback_measures mirrors this).
			// Its step name must not collide with a measure stage's or another one's.
			measures := false
			for i, f := range asList(wm["feedback"]) {
				fm := asMap(f)
				if fm == nil {
					continue
				}
				if _, has := fm["module"]; !has {
					continue
				}
				measures = true
				mod := strings.TrimSpace(specStr(fm["module"]))
				sid := strings.TrimSpace(specStr(fm["step"]))
				if sid == "" {
					sid = moduleStageID(mod)
				}
				switch {
				case mod == "":
					return fmt.Errorf("workflow %q: feedback %d measures with no service (module is empty)", wid, i+1)
				case !strings.Contains(mod, "/") && !ids[mod]:
					return fmt.Errorf("workflow %q: feedback %d measures with %q, which is not a module of this app", wid, i+1, mod)
				case !moduleStageIDRe.MatchString(sid):
					return fmt.Errorf("workflow %q: feedback %d's step %q must be a short slug", wid, i+1, sid)
				}
				if in, has := fm["inputs"]; has && in != nil && asMap(in) == nil {
					return fmt.Errorf("workflow %q: feedback %d's inputs is a mapping", wid, i+1)
				}
				if seen[sid] {
					return fmt.Errorf("workflow %q: two measurements are both called %q; give one a different step name", wid, sid)
				}
				seen[sid] = true
			}
			if measures {
				own := wid + "__steps"
				for _, x := range asList(doc[key]) {
					xm := asMap(x)
					if specStr(xm["id"]) == own || specStr(xm["name"]) == own {
						return fmt.Errorf("workflow %q: the name %q is kept for its steps", wid, own)
					}
				}
			}
		}
	}
	return nil
}

var moduleStageIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// specModules parses a spec's modules; the second value lists the entries
// that failed, by id (or position), with the reason.
func specModules(specYAML []byte) ([]appModule, map[string]string) {
	var doc map[string]any
	bad := map[string]string{}
	if yaml.Unmarshal(specYAML, &doc) != nil || doc == nil {
		return nil, bad
	}
	var out []appModule
	version := specAppVersion(doc, specYAML)
	for i, e := range specModuleEntries(doc) {
		m, err := parseModuleEntry(e)
		if err != nil {
			k := specStr(e["id"])
			if k == "" {
				k = "#" + strconv.Itoa(i+1)
			}
			bad[k] = err.Error()
			continue
		}
		m.AppVersion = version
		out = append(out, m)
	}
	return out, bad
}

// specAppVersion: the spec's `version:`, else "spec-" + the first 12 hex of the
// spec's sha256 (any edit is then a new version).
func specAppVersion(doc map[string]any, specYAML []byte) string {
	if v := strings.TrimSpace(specStr(doc["version"])); v != "" && len(v) <= 64 && !strings.ContainsAny(v, "\n\r") {
		return v
	}
	h := sha256.Sum256(specYAML)
	return "spec-" + hex.EncodeToString(h[:])[:12]
}

// moduleSpecSource reads the spec a module is declared in: the caller's own
// install of app (owner ""), or owner's published app. A var so tests need no
// xpcloud.
var moduleSpecSource = func(sub, owner, app string) ([]byte, bool) {
	if owner == "" {
		if row := storedAppSpec(sub, app); row != nil {
			return []byte(row.SpecYAML), true
		}
		return fetchRepoSpecYAML(sub, app)
	}
	for _, path := range []string{".xpcloud.yaml", "xpcloud.yaml"} {
		if b, ok := fetchRepoBlobAt(sub, owner+"/"+app, path); ok {
			return b, true
		}
	}
	return nil, false
}

// parseModuleName splits "<app>.<id>" or "<owner>/<app>.<id>". ok=false when
// the name has no module shape (it is then simply an unknown instrument).
func parseModuleName(name string) (owner, app, id string, ok bool) {
	rest := name
	if i := strings.Index(rest, "/"); i >= 0 {
		owner, rest = rest[:i], rest[i+1:]
		if !moduleOwnerRe.MatchString(owner) {
			return "", "", "", false
		}
	}
	dot := strings.LastIndex(rest, ".")
	if dot <= 0 {
		return "", "", "", false
	}
	app, id = rest[:dot], rest[dot+1:]
	if !moduleAppRe.MatchString(app) || !moduleIDRe.MatchString(id) {
		return "", "", "", false
	}
	return owner, app, id, true
}

// moduleRefusal is a refusal in words with the HTTP code it is answered with.
type moduleRefusal struct {
	code int
	why  string
}

// resolveModule finds the module a name refers to, as seen by sub calling
// from callerApp. isModule=false: not a module name at all.
func resolveModule(sub, name, callerApp string) (m appModule, app string, isModule bool, refusal *moduleRefusal) {
	owner, app, id, isModule := parseModuleName(name)
	if !isModule {
		return appModule{}, "", false, nil
	}
	if owner == sub {
		owner = ""
	}
	if owner != "" {
		// A public module the index holds is answered without a fetch. A miss
		// is not a refusal: the live read below decides, in the same words.
		if m, hit := publicModules.lookup(owner, app, id); hit {
			return m, app, true, nil
		}
	}
	spec, found := moduleSpecSource(sub, owner, app)
	if !found {
		if owner == "" {
			return appModule{}, app, true, &moduleRefusal{http.StatusNotFound,
				fmt.Sprintf("module %s: you have no app %q installed (a public module of another app is "+
					"named <owner>/<app>.<module>)", name, app)}
		}
		return appModule{}, app, true, &moduleRefusal{http.StatusNotFound,
			fmt.Sprintf("module %s: %s publishes no app %q", name, owner, app)}
	}
	mods, bad := specModules(spec)
	if why, isBad := bad[id]; isBad {
		return appModule{}, app, true, &moduleRefusal{http.StatusBadRequest, why}
	}
	for _, x := range mods {
		if x.ID != id {
			continue
		}
		if owner != "" && !x.Public {
			return appModule{}, app, true, &moduleRefusal{http.StatusForbidden,
				fmt.Sprintf("module %s is not public: only installs of %s may call it", name, app)}
		}
		if owner == "" && !x.Public && callerApp != "" && callerApp != app {
			return appModule{}, app, true, &moduleRefusal{http.StatusForbidden,
				fmt.Sprintf("module %s is not visible to the %s app: only %s may call it "+
					"(its author can set public: true)", name, callerApp, app)}
		}
		return x, app, true, nil
	}
	ids := make([]string, 0, len(mods))
	for _, x := range mods {
		ids = append(ids, x.ID)
	}
	sort.Strings(ids)
	have := "none"
	if len(ids) > 0 {
		have = strings.Join(ids, ", ")
	}
	return appModule{}, app, true, &moduleRefusal{http.StatusNotFound,
		fmt.Sprintf("module %s: app %s declares no module %q (its modules: %s)", name, app, id, have)}
}

// moduleInstrument is the measurement instrument a resolved module is.
func moduleInstrument(name string, m appModule) measureInstrument {
	share := "tenant"
	if m.Share == "everyone" {
		share = "global"
	}
	about := m.About
	if about == "" {
		about = m.Title
	}
	return measureInstrument{Name: fleetClip(name, 160), About: about, Share: share, Inputs: m.Inputs,
		executor: "module", keyAs: "module",
		plan:     func(in map[string]any) (measurePlan, error) { return modulePlan(name, m, in) },
		versions: func() []string { return []string{m.digest()} }}
}

// modulePlan: ONE FlowMesh python stage on the pinned image, running the
// fixed wrapper around the module's `run`.
func modulePlan(name string, m appModule, inputs map[string]any) (measurePlan, error) {
	if err := checkKnobInputs(m.Knobs, inputs); err != nil {
		return measurePlan{}, err
	}
	inJSON, err := canonicalJSON(inputs)
	if err != nil {
		return measurePlan{}, err
	}
	material := map[string]any{"run": m.Run, "inputs": inputs}
	key := measureKey("module", m.digest(), material)
	code := moduleWrapperCode(m.Run, inJSON, m.Limits.TimeoutS)
	if len(code) > moduleMaxCodeBytes {
		return measurePlan{}, fmt.Errorf("the inputs are too large for a module (%d KiB once packed into the job; "+
			"the limit is about %d KiB) — pass a dataset reference instead of the rows",
			len(code)>>10, (moduleMaxCodeBytes-len(moduleWrapperCode(m.Run, "{}", m.Limits.TimeoutS)))>>10)
	}
	graph := map[string]any{
		"apiVersion": "flowmesh/v1", "kind": "Workflow",
		"metadata": map[string]any{"name": "measure-" + key[:12], "annotations": map[string]any{
			"description": "module " + name + ", measured via /me/measure"}},
		"spec": map[string]any{"stages": []any{map[string]any{"name": "module", "spec": map[string]any{
			"taskType": "python", "entrypoint": "main", "image": m.Image,
			"timeoutSeconds": m.Limits.TimeoutS + moduleTimeoutGraceS, "network": "none", "code": code,
			"resources": map[string]any{"hardware": map[string]any{
				"cpu": m.Limits.CPU, "memory": m.Limits.memory()}}}}}},
	}
	wf, err := canonicalJSON(graph)
	if err != nil {
		return measurePlan{}, err
	}
	return measurePlan{version: m.digest(), label: m.ID, material: material, workflow: wf, site: "auto",
		name: fleetClip("measure module "+name, 128)}, nil
}

// pyRawLiteral renders s as an exact Python literal: a raw triple-quoted
// string when that is safe (no ”' inside, no trailing backslash or quote), else a
// regular quoted one.
func pyRawLiteral(s string) string {
	if !strings.Contains(s, "'''") && !strings.HasSuffix(s, `\`) && !strings.HasSuffix(s, "'") &&
		!strings.Contains(s, `\'`) {
		return "r'''" + s + "'''"
	}
	return pyStr(s)
}

// moduleWrapperCode is the fixed stage code: run the module with the inputs on
// stdin, read at most 1 MiB of stdout, parse ONE JSON object, return it. Every
// failure is an exception whose message says what went wrong, in words.
func moduleWrapperCode(run, inputsJSON string, timeoutS int) string {
	return "RUN = " + pyStr(run) + "\n" +
		"INPUTS = " + pyRawLiteral(inputsJSON) + "\n" +
		"TIMEOUT_S = " + strconv.Itoa(timeoutS) + "\n" +
		"MAX_OUT = " + strconv.Itoa(moduleMaxOutBytes) + "\n" + moduleWrapperBody
}

const moduleWrapperBody = `

class ModuleError(Exception):
    pass


def _no_constants(name):
    raise ValueError(name + " is not JSON")


def main():
    import json, shlex, shutil, subprocess, sys, tempfile, threading

    argv = shlex.split(RUN)
    if argv and argv[0] in ("python", "python3") and shutil.which(argv[0]) is None:
        argv[0] = sys.executable
    err = tempfile.TemporaryFile()
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    except OSError as e:
        raise ModuleError("the module's run command could not start: %s" % e) from None

    def feed():
        try:
            p.stdin.write(INPUTS.encode("utf-8"))
        except OSError:
            pass  # it stopped reading; its exit status says why
        finally:
            try:
                p.stdin.close()
            except OSError:
                pass

    stopped = []

    def stop(why):
        stopped.append(why)
        try:
            p.kill()
        except OSError:
            pass

    threading.Thread(target=feed, daemon=True).start()
    timer = threading.Timer(TIMEOUT_S, stop, ("timeout",))
    timer.daemon = True
    timer.start()
    out = bytearray()
    while True:
        chunk = p.stdout.read(65536)
        if not chunk:
            break
        out += chunk
        if len(out) > MAX_OUT:
            stop("size")
            break
    code = p.wait()
    timer.cancel()
    err.seek(0)
    tail = err.read()[-2000:].decode("utf-8", "replace").strip()
    if "timeout" in stopped:
        raise ModuleError("the module did not finish within its limit of %d s" % TIMEOUT_S)
    if "size" in stopped:
        raise ModuleError("the module wrote more than 1 MiB on stdout; a module's output is at most 1 MiB")
    if code != 0:
        if code == -9 or code == 137:
            raise ModuleError("the module was killed (most often by its memory limit)" + (": " + tail if tail else ""))
        raise ModuleError("the module exited with code %d" % code + (": " + tail if tail else ""))
    text = out.decode("utf-8", "replace").strip()
    if not text:
        raise ModuleError("the module wrote nothing on stdout; it must write ONE JSON object")
    try:
        value = json.loads(text, parse_constant=_no_constants)
    except ValueError as e:
        raise ModuleError("the module's stdout is not ONE JSON object (%s): %r" % (e, text[:200])) from None
    if not isinstance(value, dict):
        raise ModuleError("the module must write ONE JSON object on stdout, not a %s" % type(value).__name__)
    return {"output": value}
`

// moduleSettleValue unwraps a settled module stage's value and re-checks the
// output limit. why != "" is a failure in words.
func moduleSettleValue(value map[string]any) (map[string]any, string) {
	out, isMap := value["output"].(map[string]any)
	if !isMap {
		return nil, "the module stage returned no output object"
	}
	s, err := canonicalJSON(out)
	if err != nil {
		return nil, "the module's output could not be stored: " + err.Error()
	}
	if len(s) > moduleMaxOutBytes {
		return nil, fmt.Sprintf("the module's output is %d KiB; a module's output is at most 1 MiB", len(s)>>10)
	}
	return out, ""
}

// moduleFailureWords drops the task runner's prefix from a module's own error.
func moduleFailureWords(msg string) string {
	for _, p := range []string{"python task failed: ModuleError: ", "ModuleError: "} {
		if i := strings.Index(msg, p); i >= 0 {
			return strings.TrimSpace(msg[i+len(p):])
		}
	}
	return msg
}

// moduleListItem is one module as the instruments listing shows it.
func moduleListItem(name string, m appModule) gin.H {
	share := "tenant"
	if m.Share == "everyone" {
		share = "global"
	}
	item := gin.H{"name": name, "kind": "module", "title": m.Title, "about": m.About,
		"inputs": m.Inputs, "share": share, "public": m.Public, "image": m.Image, "digest": m.digest(),
		"run": m.Run, "versions": []string{m.digest()},
		"limits": gin.H{"cpu": m.Limits.CPU, "memory": m.Limits.memory(), "timeout_s": m.Limits.TimeoutS,
			"gpu": false, "network": "none", "max_output": "1 MiB", "max_inputs": "256 KiB"}}
	if m.Command != "" {
		// An app-command service: the offering app's own code, run by the home
		// scheduler as the caller. No image; its one limit is the wall clock.
		item["kind"], item["executor"], item["command"] = "service", appCommandExecutor, m.Command
		for _, k := range []string{"image", "digest", "run"} {
			delete(item, k)
		}
		item["versions"] = []string{m.AppVersion}
		item["limits"] = gin.H{"timeout_s": m.Limits.TimeoutS, "gpu": false, "max_inputs": "256 KiB",
			"max_output": "1 MiB (items up to 16 MiB)"}
	} else if m.Executor != "" {
		// Offered on a built-in executor: Lumid runs it, so no image or limits.
		base := measureRegistry[m.Executor]
		item["kind"], item["executor"], item["share"] = "service", m.Executor, base.Share
		for _, k := range []string{"image", "digest", "run", "limits"} {
			delete(item, k)
		}
		item["versions"] = base.versions()
		if m.Setup != nil {
			item["setup"] = m.Setup
		}
	}
	if len(m.Notes) > 0 {
		item["notes"] = m.Notes
	}
	if len(m.Metrics) > 0 {
		item["metrics"] = m.Metrics
	}
	if len(m.Knobs) > 0 {
		item["knobs"] = m.Knobs
	}
	if len(m.StepsBefore) > 0 {
		item["steps_before"] = m.StepsBefore
	}
	return item
}

// moduleListing: the modules of the caller's own install of app, for GET
// /me/measure/instruments?app=. nil when the caller has no such app. Public
// modules of other apps come from publicModuleListing (?public=1).
func moduleListing(sub, app string) []gin.H {
	if app == "" || !moduleAppRe.MatchString(app) {
		return nil
	}
	spec, found := moduleSpecSource(sub, "", app)
	if !found {
		return nil
	}
	mods, bad := specModules(spec)
	out := []gin.H{}
	for _, m := range mods {
		out = append(out, moduleListItem(app+"."+m.ID, m))
	}
	keys := make([]string, 0, len(bad))
	for k := range bad {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Listed so the author sees why it cannot run.
		out = append(out, gin.H{"name": app + "." + k, "kind": "module", "refused": bad[k]})
	}
	return out
}
