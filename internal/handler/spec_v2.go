package handler

// The simple app spec ("v2", 2026-11-25) → the legacy shape every reader in
// this package already parses (loops/schedule/engine/dispatch/arms/ui.nav).
//
// Research apps are written in ONE short scheme:
//
//	name / title / summary / version / icon
//	data:        [{id, source: "repo:<owner/name>" | "path:<dir>", version}]
//	compute:     {site, gpu}                    # app default
//	modules:     [{id, title, about, image (pinned digest), run, inputs, limits, share, public}]
//	workflows:   [{id, title, about, notes, run, steps: {python|dag|skills|workflows|module},
//	               inputs, data, compute, feedback, parent, node, helper}]
//	             feedback: [{step, metrics: [{name, target, better}], gate}]   # gate → engine.gates
//	nodes:       [{id, title, parent}]
//	experiments: [{id, workflow, question, hypothesis, metric: {name, better},
//	               data, baseline, done_when, min_samples, versions: [{id, about, inputs}]}]
//	pages:       [{id, title, file, hidden}]
//
// This is the Go twin of LumidOS sdk/apps/spec_v2.py — same rules, same
// fixture (testdata/spec_v2_mlsys.yaml, copied from LumidOS tests/fixtures).
// A spec with nothing to translate is returned BYTE-FOR-BYTE unchanged, so
// legacy apps take no risk from this.

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

var specV2SafeInput = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// readSpecAware is os.ReadFile, plus the v2 translation when the file is an
// app spec (.xpcloud.yaml / xpcloud.yaml). Any other file reads unchanged, so
// it is safe to use wherever a spec MIGHT be read. Never use it where the raw
// bytes matter (the config editor, base_sha checks, text patches).
func readSpecAware(path string) ([]byte, error) {
	switch filepath.Base(path) {
	case SpecDotfile, "xpcloud.yaml":
		return readSpecNormalisedCached(path)
	}
	return os.ReadFile(path)
}

// A big spec (Serving Lab: 522 KB) was read and normalised (parse, rewrite, marshal) by every one of the ~10 readers
// a request calls — /me/workflows, /me/apps, the queue and config views — each again on its own, ~0.5 s per app per
// request on a fast machine and seconds on a loaded node (2026-12-17, "serving lab app load slow"). The normalised
// bytes are kept per file (path, mtime, size); the short TTL covers the notes files the normaliser reads beside it.
// Callers get their own copy, so none can change another's.
const specNormTTL = 15 * time.Second
const specCacheMaxBytes = 8 << 20 // a pathological spec is not worth keeping

var specLoadLocks sync.Map // key -> *sync.Mutex

// lockSpecLoad serialises the (re)build of one cached spec read and returns its unlock.
func lockSpecLoad(key string) func() {
	mu, _ := specLoadLocks.LoadOrStore(key, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

type specNormKept struct {
	mod  time.Time
	size int64
	at   time.Time
	out  []byte
}

var (
	specNormMu    sync.Mutex
	specNormCache = map[string]specNormKept{}
)

func readSpecNormalisedCached(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	fresh := func() ([]byte, bool) {
		specNormMu.Lock()
		k, hit := specNormCache[path]
		specNormMu.Unlock()
		if hit && k.mod.Equal(st.ModTime()) && k.size == st.Size() && time.Since(k.at) < specNormTTL {
			return append([]byte(nil), k.out...), true
		}
		return nil, false
	}
	if out, ok := fresh(); ok {
		return out, nil
	}
	defer lockSpecLoad("norm:" + path)() // one normalise per file; parallel callers wait for it
	if out, ok := fresh(); ok {
		return out, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	out := normalizeSpecBytes(b, filepath.Dir(path))
	if len(out) <= specCacheMaxBytes {
		specNormMu.Lock()
		if len(specNormCache) >= 128 { // bounded: one entry per app file
			specNormCache = map[string]specNormKept{}
		}
		specNormCache[path] = specNormKept{mod: st.ModTime(), size: st.Size(), at: time.Now(), out: out}
		specNormMu.Unlock()
	}
	return append([]byte(nil), out...), nil
}

func isV2Workflow(w map[string]any) bool {
	if w == nil {
		return false
	}
	_, hasName := w["name"]
	_, hasID := w["id"]
	if hasName && !hasID {
		return false
	}
	for _, k := range []string{"id", "steps", "run", "about", "inputs", "helper"} {
		if _, ok := w[k]; ok {
			return true
		}
	}
	return false
}

func isV2Experiment(e map[string]any) bool {
	for _, k := range []string{"workflow", "versions", "question", "done_when"} {
		if _, ok := e[k]; ok {
			return true
		}
	}
	return false
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func specStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

// specNeedsV2 is the cheap gate: only specs that use a v2 key get rewritten.
func specNeedsV2(doc map[string]any) bool {
	if _, ok := doc["pages"]; ok {
		return true
	}
	if _, ok := doc["data"]; ok {
		if _, has := doc["datasets"]; !has {
			return true
		}
	}
	if _, ok := doc["title"]; ok {
		if _, has := doc["display_name"]; !has {
			return true
		}
	}
	for _, key := range []string{"workflows", "loops"} {
		for _, w := range asList(doc[key]) {
			if isV2Workflow(asMap(w)) {
				return true
			}
		}
	}
	for _, e := range asList(doc["experiments"]) {
		if m := asMap(e); m != nil && isV2Experiment(m) {
			return true
		}
	}
	for _, d := range asList(doc["datasets"]) {
		if m := asMap(d); m != nil {
			if _, ok := m["source"]; ok {
				return true
			}
		}
	}
	return false
}

// normalizeSpecBytes translates v2 keys; appDir (may be "") lets `notes:` be
// read into the loop description. On any failure it returns b unchanged.
func normalizeSpecBytes(b []byte, appDir string) []byte {
	// With no appDir it is a pure function of the bytes, and the …Bytes readers each call it again on bytes
	// readSpecAware already normalised: keep the result of a large input by its hash (a small one parses in
	// microseconds). The returned slice is shared and read-only — every caller only unmarshals it.
	if appDir == "" && len(b) >= normCacheMinBytes {
		key := sha256.Sum256(b)
		normHashMu.Lock()
		out, hit := normHashCache[key]
		normHashMu.Unlock()
		if hit {
			return out
		}
		out = normalizeSpecBytesUncached(b, appDir)
		if len(out) <= specCacheMaxBytes {
			normHashMu.Lock()
			if len(normHashCache) >= 32 {
				normHashCache = map[[32]byte][]byte{}
			}
			normHashCache[key] = out
			normHashMu.Unlock()
		}
		return out
	}
	return normalizeSpecBytesUncached(b, appDir)
}

const normCacheMinBytes = 16 << 10

var (
	normHashMu    sync.Mutex
	normHashCache = map[[32]byte][]byte{}
)

func normalizeSpecBytesUncached(b []byte, appDir string) []byte {
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil || doc == nil {
		return b
	}
	if !specNeedsV2(doc) {
		return b
	}
	out, err := yaml.Marshal(normalizeSpecDoc(doc, appDir))
	if err != nil {
		return b
	}
	return out
}

func readNotes(appDir string, rel any) string {
	r := specStr(rel)
	if appDir == "" || r == "" {
		return ""
	}
	root, err := filepath.Abs(appDir)
	if err != nil {
		return ""
	}
	p, err := filepath.Abs(filepath.Join(root, r))
	if err != nil || !strings.HasPrefix(p, root+string(os.PathSeparator)) {
		return "" // never read outside the bundle
	}
	nb, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	if len(nb) > 20000 {
		nb = nb[:20000]
	}
	return string(nb)
}

func jinjaDefault(v any) string {
	s := specStr(v)
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `\'`)
}

func engineForWorkflow(w, appCompute map[string]any, exps []string) map[string]any {
	steps := asMap(w["steps"])
	if steps == nil {
		return nil
	}
	compute := map[string]any{}
	for k, v := range appCompute {
		compute[k] = v
	}
	for k, v := range asMap(w["compute"]) {
		compute[k] = v
	}
	inputs := asMap(w["inputs"])
	var eng map[string]any
	if py := specStr(steps["python"]); py != "" {
		eng = map[string]any{"type": "command", "module": py}
		var args []any
		for _, k := range specV2SortedKeys(inputs) {
			if specV2SafeInput.MatchString(k) {
				args = append(args, fmt.Sprintf("--%s={{ args.%s | default('%s') }}", k, k, jinjaDefault(inputs[k])))
			}
		}
		if len(args) > 0 {
			eng["args"] = args
		}
		if s := specStr(compute["site"]); s != "" {
			eng["site"] = s
		}
	} else if dag := specStr(steps["dag"]); dag != "" {
		name := dag
		if strings.HasSuffix(dag, ".yaml") || strings.HasSuffix(dag, ".yml") {
			name = strings.TrimSuffix(filepath.Base(dag), filepath.Ext(dag))
		}
		eng = map[string]any{"type": "lumilake", "workflow": name}
		if len(inputs) > 0 {
			eng["inputs"] = inputs
		}
		if s := specStr(compute["site"]); s != "" {
			eng["site"] = s
		}
		if g := specStr(compute["gpu"]); g != "" {
			eng["hardware"] = map[string]any{"gpu_memory": g}
		}
	} else if mod := strings.TrimSpace(specStr(steps["module"])); mod != "" {
		// One app compute module (spec `modules:`), run centrally through
		// /me/measure by the LumidOS runner (sdk/apps/module_engine.py). The
		// workflow's inputs are defaults; steps.inputs win over them.
		eng = map[string]any{"type": "module", "module": mod}
		in := map[string]any{}
		for k, v := range inputs {
			in[k] = v
		}
		for k, v := range asMap(steps["inputs"]) {
			in[k] = v
		}
		if len(in) > 0 {
			eng["inputs"] = in
		}
	} else if stages, ok := chainStages(w); ok {
		// A composite workflow: other workflows of this app, run in order by
		// the LumidOS runner (_run_chain_engine). Each stage keeps its own
		// compute, so no site/hardware here.
		l := make([]any, len(stages))
		for i, st := range stages {
			l[i] = st
		}
		eng = map[string]any{"type": "chain", "stages": l}
		// The workflow's inputs are defaults for every step; a run's own win
		// (LumidOS spec_v2._engine_for, 2026-12-07: Workload → Hardware →
		// Compose → Simulate set task, workload and profile once).
		if len(inputs) > 0 {
			eng["inputs"] = inputs
		}
	} else {
		return nil
	}
	// Gates ride on the engine the runner reads: engine.gates, for a chain and
	// a single workflow alike (one shape; LumidOS spec_v2.py writes the same).
	if g := feedbackGates(w); len(g) > 0 {
		eng["gates"] = g
	}
	// The one step allowed to read held-out data (feedback[].holdout: true);
	// the runner gives it LUMID_HOLDOUT=1. A marking feedbackHoldoutError
	// refuses is never translated. Twin of LumidOS spec_v2.feedback_holdout.
	if h := feedbackHoldout(w); len(h) > 0 && feedbackHoldoutError(w) == nil {
		eng["holdout_step"] = h[0]
	}
	if len(exps) == 1 {
		eng["experiment"] = exps[0]
	} else if len(exps) > 1 {
		l := make([]any, len(exps))
		for i, e := range exps {
			l[i] = e
		}
		eng["experiment"] = l
	}
	return eng
}

func specV2SortedKeys(m map[string]any) []string {
	// yaml.v3 decodes mappings into Go maps (unordered); sort for stable args.
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func loopFromWorkflow(w, appCompute map[string]any, appDir string, expsByWf map[string][]string) map[string]any {
	out := map[string]any{}
	for k, v := range w {
		switch k {
		case "id", "about", "notes", "run", "steps", "inputs", "helper", "data":
		default:
			out[k] = v
		}
	}
	name := specStr(w["id"])
	if name == "" {
		name = specStr(w["name"])
	}
	out["name"] = name
	if t := specStr(w["title"]); t != "" {
		if _, ok := out["display_name"]; !ok {
			out["display_name"] = t
		}
	}
	var parts []string
	if a := strings.TrimSpace(specStr(w["about"])); a != "" {
		parts = append(parts, a)
	}
	if n := strings.TrimSpace(readNotes(appDir, w["notes"])); n != "" {
		parts = append(parts, n)
	}
	if len(parts) > 0 && specStr(out["description"]) == "" {
		out["description"] = strings.Join(parts, "\n\n")
	}
	if specStr(out["description"]) == "" {
		if stages, ok := chainStages(w); ok && len(stages) > 0 {
			out["description"] = chainSummary(stages)
		}
	}
	run, has := w["run"]
	if !has {
		run = w["schedule"]
	}
	if r := specStr(run); r == "" || r == "manual" || r == "@trigger" {
		out["schedule"] = "@trigger"
	} else {
		out["schedule"] = r
	}
	if _, ok := out["engine"].(map[string]any); !ok {
		if eng := engineForWorkflow(w, appCompute, expsByWf[name]); eng != nil {
			out["engine"] = eng
		}
	}
	if steps := asMap(w["steps"]); steps != nil {
		if sk := asList(steps["skills"]); len(sk) > 0 {
			if _, ok := out["skills"]; !ok {
				out["skills"] = sk
			}
		}
	}
	if d, ok := w["data"]; ok && d != nil {
		if _, has := out["datasets"]; !has {
			if l := asList(d); l != nil {
				out["datasets"] = l
			} else {
				out["datasets"] = []any{d}
			}
		}
	}
	if h, _ := w["helper"].(bool); h {
		out["role"] = "helper"
	}
	if _, has := out["metrics"]; !has {
		for _, st := range asList(w["feedback"]) {
			ms := asList(asMap(st)["metrics"])
			if len(ms) > 0 {
				if n := specStr(asMap(ms[0])["name"]); n != "" {
					out["metrics"] = map[string]any{"primary": n}
					break
				}
			}
		}
	}
	return out
}

func experimentFromV2(e map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range e {
		switch k {
		case "workflow", "question", "done_when", "versions", "data":
		default:
			out[k] = v
		}
	}
	if wf := specStr(e["workflow"]); wf != "" {
		if _, ok := out["loop"]; !ok {
			out["loop"] = wf
		}
		disp := map[string]any{}
		for k, v := range asMap(out["dispatch"]) {
			disp[k] = v
		}
		if _, ok := disp["loop"]; !ok {
			disp["loop"] = wf
		}
		out["dispatch"] = disp
	}
	if q := specStr(e["question"]); q != "" && specStr(out["description"]) == "" {
		out["description"] = q
	}
	if d := specStr(e["done_when"]); d != "" && specStr(out["success_criteria"]) == "" {
		out["success_criteria"] = d
	}
	if d := specStr(e["data"]); d != "" && specStr(out["dataset_id"]) == "" {
		out["dataset_id"] = d
	}
	if m := asMap(out["metric"]); m != nil {
		if bt, ok := m["better"]; ok {
			if _, has := m["higher_is_better"]; !has {
				nm := map[string]any{}
				for k, v := range m {
					if k != "better" {
						nm[k] = v
					}
				}
				nm["higher_is_better"] = strings.ToLower(specStr(bt)) != "lower"
				out["metric"] = nm
			}
		}
	}
	if b, ok := out["baseline"].(string); ok {
		out["baseline"] = map[string]any{"arm": b}
	}
	if vs := asList(e["versions"]); vs != nil {
		if _, has := out["arms"]; !has {
			var arms []any
			for _, v := range vs {
				vm := asMap(v)
				if vm == nil {
					continue
				}
				arm := map[string]any{"id": vm["id"]}
				if a := specStr(vm["about"]); a != "" {
					arm["description"] = a
				}
				for k, val := range asMap(vm["inputs"]) {
					if _, ok := arm[k]; !ok {
						arm[k] = val
					}
				}
				for k, val := range vm {
					if k == "id" || k == "about" || k == "inputs" {
						continue
					}
					if _, ok := arm[k]; !ok {
						arm[k] = val
					}
				}
				arms = append(arms, arm)
			}
			out["arms"] = arms
			if _, ok := out["kind"]; !ok {
				out["kind"] = "arms"
			}
		}
	}
	return out
}

func datasetFromV2(d any) any {
	m := asMap(d)
	if m == nil {
		return d
	}
	src, ok := m["source"]
	if !ok {
		return d
	}
	out := map[string]any{}
	for k, v := range m {
		if k != "source" {
			out[k] = v
		}
	}
	s := specStr(src)
	switch {
	case strings.HasPrefix(s, "repo:"):
		if _, ok := out["repo"]; !ok {
			out["repo"] = s[5:]
		}
	case strings.HasPrefix(s, "path:"):
		if _, ok := out["local_path"]; !ok {
			out["local_path"] = s[5:]
		}
	case strings.HasPrefix(s, "table:"):
		// A Data Warehouse table the app reads (services 4a): listed, never copied.
		if _, ok := out["table"]; !ok {
			out["table"] = strings.TrimSpace(s[6:])
		}
	default:
		if _, ok := out["repo"]; !ok {
			out["repo"] = s
		}
	}
	return out
}

func uiFromPages(pages []any, title string, icon any, ui map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range ui {
		out[k] = v
	}
	surfaces := map[string]any{}
	for k, v := range asMap(out["surfaces"]) {
		surfaces[k] = v
	}
	nav := append([]any{}, asList(out["nav"])...)
	have := map[string]bool{}
	for _, n := range nav {
		have[specStr(asMap(n)["surface"])] = true
	}
	for _, p := range pages {
		pm := asMap(p)
		id := specStr(pm["id"])
		if id == "" {
			continue
		}
		if f := specStr(pm["file"]); f != "" {
			if _, ok := surfaces[id]; !ok {
				surfaces[id] = f
			}
		}
		hidden, _ := pm["hidden"].(bool)
		if !hidden && !have[id] {
			label := specStr(pm["title"])
			if label == "" {
				label = id
			}
			nav = append(nav, map[string]any{"surface": id, "label": label})
			have[id] = true
		}
	}
	if len(surfaces) > 0 {
		out["surfaces"] = surfaces
	}
	if len(nav) > 0 {
		out["nav"] = nav
	}
	sb := map[string]any{}
	for k, v := range asMap(out["sidebar"]) {
		sb[k] = v
	}
	if title != "" {
		if _, ok := sb["label"]; !ok {
			sb["label"] = title
		}
	}
	if s := specStr(icon); s != "" {
		if _, ok := sb["icon"]; !ok {
			sb["icon"] = s
		}
	}
	if len(sb) > 0 {
		out["sidebar"] = sb
	}
	return out
}

// normalizeSpecDoc is the pure translation (old keys win where both exist).
func normalizeSpecDoc(doc map[string]any, appDir string) map[string]any {
	out := map[string]any{}
	for k, v := range doc {
		out[k] = v
	}
	if t := specStr(out["title"]); t != "" && specStr(out["display_name"]) == "" {
		out["display_name"] = t
	}
	if d := asList(out["data"]); d != nil {
		if _, has := out["datasets"]; !has {
			l := make([]any, len(d))
			for i, x := range d {
				l[i] = datasetFromV2(x)
			}
			out["datasets"] = l
		}
	} else if ds := asList(out["datasets"]); ds != nil {
		l := make([]any, len(ds))
		for i, x := range ds {
			l[i] = datasetFromV2(x)
		}
		out["datasets"] = l
	}
	appCompute := asMap(out["compute"])

	expsByWf := map[string][]string{}
	if exps := asList(out["experiments"]); exps != nil {
		nl := make([]any, len(exps))
		for i, e := range exps {
			em := asMap(e)
			if em != nil && specStr(em["id"]) != "" && specStr(em["workflow"]) != "" {
				wf := specStr(em["workflow"])
				expsByWf[wf] = append(expsByWf[wf], specStr(em["id"]))
			}
			if em != nil && isV2Experiment(em) {
				nl[i] = experimentFromV2(em)
			} else {
				nl[i] = e
			}
		}
		out["experiments"] = nl
	}

	if wfs := asList(out["workflows"]); wfs != nil {
		anyV2 := false
		for _, w := range wfs {
			if isV2Workflow(asMap(w)) {
				anyV2 = true
				break
			}
		}
		if anyV2 {
			loops := append([]any{}, asList(out["loops"])...)
			seen := map[string]bool{}
			for _, lp := range loops {
				seen[specStr(asMap(lp)["name"])] = true
			}
			var rest []any
			for _, w := range wfs {
				wm := asMap(w)
				if isV2Workflow(wm) {
					lp := loopFromWorkflow(wm, appCompute, appDir, expsByWf)
					n := specStr(lp["name"])
					if n != "" && !seen[n] {
						loops = append(loops, lp)
						seen[n] = true
					}
				} else {
					rest = append(rest, w)
				}
			}
			out["loops"] = loops
			if len(rest) > 0 {
				out["workflows"] = rest
			} else {
				delete(out, "workflows")
			}
		}
	}
	if loops := asList(out["loops"]); loops != nil {
		nl := make([]any, len(loops))
		for i, lp := range loops {
			if lm := asMap(lp); isV2Workflow(lm) {
				nl[i] = loopFromWorkflow(lm, appCompute, appDir, expsByWf)
			} else {
				nl[i] = lp
			}
		}
		out["loops"] = nl
	}
	if pages := asList(out["pages"]); pages != nil {
		out["ui"] = uiFromPages(pages, specStr(out["title"]), out["icon"], asMap(out["ui"]))
	}
	return out
}

// readAppSpecForParse is readAppSpecBytes (tenant overlay → disk → repo) with
// the v2 translation, for readers that PARSE the spec. Editors and base_sha
// checks keep calling readAppSpecBytes for the raw bytes.
func readAppSpecForParse(userID, app, appDir string) []byte {
	return normalizeSpecBytes(readAppSpecBytes(userID, app, appDir), appDir)
}

// fetchRepoSpecForParse is fetchRepoSpecYAML with the v2 translation.
func fetchRepoSpecForParse(userSub, app string) ([]byte, bool) {
	b, ok := fetchRepoSpecYAML(userSub, app)
	if !ok {
		return b, ok
	}
	return normalizeSpecBytes(b, ""), true
}

// feedbackGates reads a workflow's `feedback[].gate` pass rules as
// {<step>: "<expr>"}. `step` names the stage (a chain stage's workflow id) or,
// for a single workflow, one of its steps; an entry without `step` gates the
// workflow itself (keyed by its id). A gate is a safe_eval expression over that
// step's metrics — the evaluator success_criteria uses (LumidOS
// experiments.safe_eval_expr). Entries without a gate, or with an empty or
// non-string one, add nothing (specV2ChainError refuses the latter on save).
// Twin of LumidOS spec_v2.feedback_gates.
func feedbackGates(w map[string]any) map[string]any {
	out := map[string]any{}
	self := strings.TrimSpace(specStr(w["id"]))
	if self == "" {
		self = strings.TrimSpace(specStr(w["name"]))
	}
	for _, f := range asList(w["feedback"]) {
		fm := asMap(f)
		g, ok := fm["gate"].(string)
		if fm == nil || !ok || strings.TrimSpace(g) == "" {
			continue
		}
		step := strings.TrimSpace(specStr(fm["step"]))
		if step == "" {
			step = self
		}
		if _, dup := out[step]; step != "" && !dup {
			out[step] = strings.TrimSpace(g)
		}
	}
	return out
}

// feedbackHoldout lists the feedback steps marked `holdout: true`, in order.
func feedbackHoldout(w map[string]any) []string {
	self := strings.TrimSpace(specStr(w["id"]))
	if self == "" {
		self = strings.TrimSpace(specStr(w["name"]))
	}
	var out []string
	for _, f := range asList(w["feedback"]) {
		fm := asMap(f)
		if b, ok := fm["holdout"].(bool); fm == nil || !ok || !b {
			continue
		}
		step := strings.TrimSpace(specStr(fm["step"]))
		if step == "" {
			step = self
		}
		if step != "" && !slicesContains(out, step) {
			out = append(out, step)
		}
	}
	return out
}

func slicesContains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// feedbackHoldoutError: only one step may read held-out data, and it must be
// the last feedback step (the steps after it would choose with it). Twin of
// LumidOS spec_v2.holdout_error.
func feedbackHoldoutError(w map[string]any) error {
	marked := feedbackHoldout(w)
	if len(marked) == 0 {
		return nil
	}
	id := strings.TrimSpace(specStr(w["id"]))
	if id == "" {
		id = strings.TrimSpace(specStr(w["name"]))
	}
	if len(marked) > 1 {
		return fmt.Errorf("workflow %s: only one step may read held-out data (%s)", id, strings.Join(marked, ", "))
	}
	fb := asList(w["feedback"])
	last := id
	if len(fb) > 0 {
		if st := strings.TrimSpace(specStr(asMap(fb[len(fb)-1])["step"])); st != "" {
			last = st
		}
	}
	if marked[0] != last {
		return fmt.Errorf("workflow %s: %s reads held-out data but is not the last step; the steps after it would choose with it", id, marked[0])
	}
	return nil
}

// feedbackGateError names the first `feedback[].gate` that is present but not
// a non-empty string, or nil.
func feedbackGateError(id string, w map[string]any) error {
	for i, f := range asList(w["feedback"]) {
		fm := asMap(f)
		v, has := fm["gate"]
		if fm == nil || !has {
			continue
		}
		if g, ok := v.(string); !ok || strings.TrimSpace(g) == "" {
			step := specStr(fm["step"])
			if step == "" {
				step = fmt.Sprintf("#%d", i+1)
			}
			return fmt.Errorf("workflow %q: feedback step %s: gate must be an expression over its metrics, e.g. \"score >= 0.5\" (or leave gate out)", id, step)
		}
	}
	return nil
}

// chainStages reads a workflow's `steps.workflows` — its step graph — in the
// order written. Each item is a NODE whose form gives its type (2026-12-09,
// LumidOS spec_v2.chain_stages; spec_v2_steps.go has the rules):
//
//	<id> | {use: <id>, inputs?}       another workflow of this app
//	{module: <service>, id?, inputs?}  a service, measured through /me/measure
//	{op: {op: LLMChatOp, ...}, id}     one Lumilake op, run as a one-op graph
//	{python: <command>, id}            commands/<command>.py run(**inputs)
//	{dag: <file>, id}                  a whole drawn Lumilake graph
//
// Each becomes {"loop": <its id>, <kind field>} plus "inputs" when given, and
// needs / timeout_s / retries / on_failure only when written, so an old chain
// reads byte for byte as before. ok is false when the workflow has no
// `steps.workflows` key at all.
func chainStages(w map[string]any) ([]map[string]any, bool) {
	raw, ok := asMap(w["steps"])["workflows"]
	if !ok {
		return nil, false
	}
	var out []map[string]any
	for _, s := range asList(raw) {
		m := asMap(s)
		if m == nil {
			out = append(out, map[string]any{"loop": strings.TrimSpace(specStr(s))})
			continue
		}
		id := strings.TrimSpace(specStr(m["id"]))
		st := map[string]any{}
		switch stepNodeKind(m) {
		case "module":
			mod := strings.TrimSpace(specStr(m["module"]))
			if id == "" {
				id = moduleStageID(mod)
			}
			st["loop"], st["module"] = id, mod
		case "op":
			st["loop"] = id
			if op := asMap(m["op"]); op != nil {
				c := make(map[string]any, len(op))
				for k, v := range op {
					c[k] = v
				}
				st["op"] = c
			} else {
				st["op"] = m["op"]
			}
		case "python":
			st["loop"], st["python"] = id, strings.TrimSpace(specStr(m["python"]))
		case "dag":
			st["loop"], st["dag"] = id, stepDagName(m["dag"])
		default:
			st["loop"] = strings.TrimSpace(specStr(m["use"]))
		}
		if in := asMap(m["inputs"]); len(in) > 0 {
			st["inputs"] = in
		}
		for _, k := range stepNodeSettings {
			v, has := m[k]
			if !has || v == nil {
				continue
			}
			if l, isList := v.([]any); isList && k == "needs" {
				v = append([]any{}, l...)
			}
			st[k] = v
		}
		out = append(out, st)
	}
	return out, true
}

// moduleStageID: a measure stage's default id, the service's own short name
// ("owner/mlsys-research.simulate" → "simulate"; "trace_stats" as is).
func moduleStageID(module string) string {
	m := strings.TrimSpace(module)
	if i := strings.LastIndex(m, "/"); i >= 0 {
		m = m[i+1:]
	}
	if i := strings.LastIndex(m, "."); i >= 0 {
		m = m[i+1:]
	}
	return m
}

// chainSummary is the one-line description of a composite workflow, shown
// where a workflow has no about/notes: "Chain: backtest → forward_test".
func chainSummary(stages []map[string]any) string {
	ids := make([]string, len(stages))
	for i, st := range stages {
		ids[i] = specStr(st["loop"])
	}
	return "Chain: " + strings.Join(ids, " → ")
}

// specV2ChainError checks every composite workflow (`steps.workflows`) in a
// parsed spec against the app's own workflow ids, and every `feedback[].gate`
// is a non-empty string. It returns the first problem in words, or nil. Specs
// without a chain or a gate always pass, so this is safe to call on any spec
// before saving it. The runner re-checks at run time (a spec can
// arrive by app_push without passing through here).
func specV2ChainError(doc map[string]any) error {
	ids := map[string]bool{}
	var order []string
	chains := map[string][]string{}
	// measures[chain][i]: stage i is not another workflow (a service, an op, a
	// Python command or a drawn graph — checked by chainGraphErrors and
	// specModulesError instead).
	measures := map[string]map[int]bool{}
	var problems []error
	if err := specModulesError(doc); err != nil {
		problems = append(problems, err)
	}
	// Round 12 (C1): agents and New-app templates (LumidOS's spec check says the same).
	if err := specAgentsError(doc); err != nil {
		problems = append(problems, err)
	}
	if err := specTemplatesError(doc); err != nil {
		problems = append(problems, err)
	}
	for _, key := range []string{"workflows", "loops"} {
		for _, w := range asList(doc[key]) {
			wm := asMap(w)
			id := specStr(wm["id"])
			if id == "" {
				id = specStr(wm["name"])
			}
			if id == "" {
				continue
			}
			ids[id] = true
			if err := feedbackGateError(id, wm); err != nil {
				problems = append(problems, err)
			}
			if err := feedbackHoldoutError(wm); err != nil {
				problems = append(problems, err)
			}
			problems = append(problems, chainGraphErrors(wm)...)
			stages, ok := chainStages(wm)
			if !ok {
				// Already translated (loops[].engine), e.g. read via readSpecAware.
				if eng := asMap(wm["engine"]); specStr(eng["type"]) == "chain" {
					for _, st := range asList(eng["stages"]) {
						sm := asMap(st)
						c := map[string]any{"loop": strings.TrimSpace(specStr(sm["loop"])),
							"module": strings.TrimSpace(specStr(sm["module"]))}
						for _, k := range []string{"op", "python", "dag"} {
							if v, has := sm[k]; has {
								c[k] = v
							}
						}
						stages = append(stages, c)
					}
					ok = true
				}
			}
			if !ok {
				continue
			}
			if _, dup := chains[id]; dup {
				continue
			}
			steps := asMap(wm["steps"])
			for _, other := range []string{"python", "dag", "skills"} {
				if _, has := steps[other]; has {
					problems = append(problems, fmt.Errorf("workflow %q: steps.workflows cannot be combined with steps.%s — make it one of the steps in steps.workflows instead", id, other))
				}
			}
			if len(stages) == 0 {
				problems = append(problems, fmt.Errorf("workflow %q: steps.workflows lists no workflows to run", id))
			}
			order = append(order, id)
			l := make([]string, len(stages))
			for i, st := range stages {
				l[i] = specStr(st["loop"])
				_, op := st["op"]
				_, py := st["python"]
				_, dag := st["dag"]
				if specStr(st["module"]) != "" || op || py || dag {
					if measures[id] == nil {
						measures[id] = map[int]bool{}
					}
					measures[id][i] = true
				}
			}
			chains[id] = l
		}
	}
	if len(problems) > 0 {
		return problems[0]
	}
	for _, id := range order {
		for i, st := range chains[id] {
			if measures[id][i] {
				continue // a measure step names a service (checked in specModulesError)
			}
			switch {
			case st == "":
				return fmt.Errorf("workflow %q: stage %d names no workflow (write an id, or {use: <id>})", id, i+1)
			case st == id:
				return fmt.Errorf("workflow %q: stage %d runs the workflow itself", id, i+1)
			case !ids[st]:
				return fmt.Errorf("workflow %q: stage %d (%s) is not a workflow in this app", id, i+1, st)
			}
		}
	}
	// A cycle through other composites (a → b → a): depth-first over chains
	// only, since a plain workflow ends every path.
	const (
		unseen = iota
		active
		done
	)
	state := map[string]int{}
	var path []string
	var visit func(id string) error
	visit = func(id string) error {
		state[id] = active
		path = append(path, id)
		for i, st := range chains[id] {
			if measures[id][i] {
				continue // not another workflow, so not a way back
			}
			if _, isChain := chains[st]; !isChain {
				continue
			}
			switch state[st] {
			case active:
				start := 0
				for i, p := range path {
					if p == st {
						start = i
						break
					}
				}
				loop := append(append([]string{}, path[start:]...), st)
				return fmt.Errorf("workflow %q: its stages loop back to it (%s)", st, strings.Join(loop, " → "))
			case unseen:
				if err := visit(st); err != nil {
					return err
				}
			}
		}
		path = path[:len(path)-1]
		state[id] = done
		return nil
	}
	for _, id := range order {
		if state[id] == unseen {
			if err := visit(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// specV2ChainErrorBytes is specV2ChainError on raw YAML. Unparseable YAML is
// not its concern (callers check that first) and passes.
func specV2ChainErrorBytes(b []byte) error {
	var doc map[string]any
	if yaml.Unmarshal(b, &doc) != nil || doc == nil {
		return nil
	}
	return specV2ChainError(doc)
}
