// Experiments — read-only observability for the xpio `experiments[]`
// opinion (hypothesis × variants × dataset/casebook × metric).
//
//	GET /me/apps/:app/experiments              list (declaration ⊕ state)
//	GET /me/apps/:app/experiments/:id          detail (+series, +cases)
//	GET /me/apps/:app/experiments/:id/case/:caseId   per-case drill
//
// The runtime ledger (data/experiments/<id>/{results.jsonl,state.json}) is
// written by sdk/apps/experiments.py; we only read. `dims.case_id` rows
// power the casebook view: per-case score histories, not just run logs.
// NO synthetic data here (unlike me_cycle.go's demo-mint) — experiments
// show real results or honest emptiness.
package handler

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

const expResultsTailCap = 500

type expDecl struct {
	ID string `yaml:"id" json:"id"`
	// Title is the spec's own name for the experiment (`title:`); the UI prefers
	// it over the humanised id, which can't say whether serve_9_2 is 9.2.
	Title      string           `yaml:"title" json:"title,omitempty"`
	Hypothesis string           `yaml:"hypothesis" json:"hypothesis"`
	Kind       string           `yaml:"kind" json:"kind"`
	DatasetID  string           `yaml:"dataset_id" json:"dataset_id,omitempty"`
	Benchmark  string           `yaml:"benchmark_id" json:"benchmark_id,omitempty"`
	Metric     map[string]any   `yaml:"metric" json:"metric,omitempty"`
	Arms       []map[string]any `yaml:"arms" json:"arms,omitempty"`
	Baseline   any              `yaml:"baseline" json:"baseline,omitempty"`
	Criteria   string           `yaml:"success_criteria" json:"success_criteria,omitempty"`
	MinSamples int              `yaml:"min_samples" json:"min_samples,omitempty"`
	Status     string           `yaml:"status" json:"status,omitempty"`
	// Shared — measured once, centrally, for every install (an operator-scope
	// workflow such as the stock backtests). Its state is the one reported under
	// the operator sentinel, and tenant-run health warnings don't apply.
	Shared bool `yaml:"shared" json:"shared,omitempty"`
	// Cases/Description are WRITTEN into the spec by patch_experiment and were
	// never parsed back, so every read-then-rewrite verb (add_experiment_arm)
	// silently dropped them. For an experiment scoped by `cases` with no
	// `dataset_id` that is not even silent: the scheduler refuses a patch with
	// no scope, so adding an arm failed outright.
	Cases       []string `yaml:"cases" json:"cases,omitempty"`
	Description string   `yaml:"description" json:"description,omitempty"`
	// Dispatch — app-authored routing for "run this arm":
	//   loop: which attached loop a dispatch should use (defaults to the
	//         first attached loop; matters when several loops feed one
	//         experiment and only the batch one is self-sufficient);
	//   ask:  when present, the arm needs a SUBJECT the button cannot know
	//         (e.g. which strategy) — the UI hands dispatch to the chat rail
	//         with this question instead of firing a run that measures
	//         nothing. The surface shows; the chat acts.
	Dispatch map[string]any `yaml:"dispatch" json:"dispatch,omitempty"`
	// ForkedFrom — the id of the experiment this one was derived from, when the
	// spec says so. Optional and passed through verbatim: identity never infers
	// lineage, so an experiment whose spec omits it simply has no parent.
	ForkedFrom string `yaml:"forked_from" json:"forked_from,omitempty"`
}

// setForkedFrom adds `forked_from` to a list/detail row only when the spec
// declares it (omitempty semantics for a gin.H row).
func setForkedFrom(row gin.H, d *expDecl) {
	if f := strings.TrimSpace(d.ForkedFrom); f != "" {
		row["forked_from"] = f
	}
}

type expManifest struct {
	Experiments []expDecl `yaml:"experiments"`
	Loops       []struct {
		Name   string `yaml:"name"`
		Engine struct {
			Experiment expRef `yaml:"experiment"`
		} `yaml:"engine"`
		Steps []struct {
			Experiment expRef `yaml:"experiment"`
		} `yaml:"steps"`
		// The loop's OWN metric declaration. A command-engine loop commonly
		// names its primary metric here and attaches no experiment at all
		// (measured 2026-10-30, `qa_custom_analyze_20261030`:
		// `metrics: {primary: strategies_analyzed}` + `engine.experiment:` on
		// a study that was never published). The runner reads exactly this
		// key when it decides what to record as `primary_metric`, so it is
		// the authoritative name for anything that loop emits — ignoring it
		// made every such run resolve no metric and read as unmeasured.
		Metrics struct {
			Primary string `yaml:"primary"`
		} `yaml:"metrics"`
	} `yaml:"loops"`
}

func readExpManifest(appDir string) expManifest {
	if specPath, ok := ResolveSpecPath(appDir); ok {
		return readExpManifestCached(specPath)
	}
	return expManifest{}
}

// A big spec (Serving Lab: 522 KB, 48 experiments) is read, normalised (parse,
// rewrite, marshal) and parsed again, and every experiment read did that for
// itself: the workflow panel reads one experiment per study at once, so a page
// load queued dozens of ~100 ms parses on a 2-CPU node (2026-12-17, "serving lab
// app load slow": each /experiments/<id> took ~3 s). The parsed manifest is kept
// by file (path, mtime, size) for a few seconds — the TTL also covers the notes
// files the normaliser reads beside the spec. Callers get their own copy of the
// experiment list so none can reorder another's.
const expManifestTTL = 15 * time.Second

type expManifestKept struct {
	mod  time.Time
	size int64
	at   time.Time
	m    expManifest
}

var (
	expManifestMu    sync.Mutex
	expManifestCache = map[string]expManifestKept{}
)

func readExpManifestCached(specPath string) expManifest {
	st, err := os.Stat(specPath)
	if err != nil {
		return expManifest{}
	}
	fresh := func() (expManifest, bool) {
		expManifestMu.Lock()
		k, hit := expManifestCache[specPath]
		expManifestMu.Unlock()
		if hit && k.mod.Equal(st.ModTime()) && k.size == st.Size() && time.Since(k.at) < expManifestTTL {
			return copyExpManifest(k.m), true
		}
		return expManifest{}, false
	}
	if m, ok := fresh(); ok {
		return m
	}
	// One parse, the rest wait for it: when the TTL lapsed every parallel read of a page missed at once and each
	// parsed the spec itself (15 at a time on a 2-CPU node: ~1-3 s each; 2026-12-17, warm Serving Lab reloads).
	defer lockSpecLoad("manifest:" + specPath)()
	if m, ok := fresh(); ok {
		return m
	}
	b, err := readSpecAware(specPath)
	if err != nil {
		return expManifest{}
	}
	m := parseExpManifestBytes(b)
	expManifestMu.Lock()
	if len(expManifestCache) > 256 { // bounded: one entry per app file
		expManifestCache = map[string]expManifestKept{}
	}
	expManifestCache[specPath] = expManifestKept{mod: st.ModTime(), size: st.Size(), at: time.Now(), m: m}
	expManifestMu.Unlock()
	return copyExpManifest(m)
}

func copyExpManifest(m expManifest) expManifest {
	out := m
	out.Experiments = append([]expDecl(nil), m.Experiments...)
	return out
}

// parseExpManifestBytes parses the experiments block from raw spec bytes,
// accepting BOTH shapes: the list form `experiments: [{id: x, …}]` and the map
// form `experiments: {x: {…}}` (the key is the id). Lets the cross-node fallback
// build the experiments surface for a tenant app identity can't read on disk.
func parseExpManifestBytes(b []byte) expManifest {
	var m expManifest
	_ = yaml.Unmarshal(b, &m) // list form + loops[]
	if len(m.Experiments) == 0 {
		var mm struct {
			Experiments map[string]expDecl `yaml:"experiments"`
		}
		if yaml.Unmarshal(b, &mm) == nil {
			for id, d := range mm.Experiments {
				if d.ID == "" {
					d.ID = id
				}
				m.Experiments = append(m.Experiments, d)
			}
		}
	}
	return m
}

// expLoops — experiment id → loops attached to it.
// expRef is one experiment id, or a list of them.
//
// A single loop can legitimately feed several experiments — quant-research's
// `backtest` loop measures both backtest_evidence (every resolved claim) and
// backtest_performance (only the three-axes-real subset). Decoding into a bare
// string made the list form unmarshal to empty, so the second experiment showed
// `loops: null`: never attached, never evaluated, permanently n=0 while looking
// merely idle.
type expRef []string

func (e *expRef) UnmarshalYAML(value *yaml.Node) error {
	var one string
	if err := value.Decode(&one); err == nil {
		if one != "" {
			*e = []string{one}
		}
		return nil
	}
	var many []string
	if err := value.Decode(&many); err != nil {
		return nil // malformed: attach nothing rather than fail the whole spec
	}
	*e = many
	return nil
}

func expLoops(m expManifest) map[string][]string {
	out := map[string][]string{}
	for _, l := range m.Loops {
		ids := map[string]bool{}
		for _, id := range l.Engine.Experiment {
			if id != "" {
				ids[id] = true
			}
		}
		for _, st := range l.Steps {
			for _, id := range st.Experiment {
				if id != "" {
					ids[id] = true
				}
			}
		}
		for id := range ids {
			out[id] = append(out[id], l.Name)
		}
	}
	return out
}

// readExpState returns one experiment's evaluated state.
//
// Disk first, then the self-reported copy in MySQL. The ledger is written on
// the SCHEDULER's volume and identity mounts no tenant volume, so for a tenant
// install the disk read finds identity's own materialised copy of the published
// bundle — declaration, never results. Disk still WINS when it has something,
// because an operator-shared app runs in the daemon's own HOME and that ledger
// is the freshest copy.
//
// userSub/app may be empty (callers that only have a directory); the fallback
// is simply skipped then.
func readExpState(appDir, id string) map[string]any {
	return readExpStateFor("", "", appDir, id)
}

func readExpStateFor(userSub, app, appDir, id string) map[string]any {
	st := map[string]any{}
	p, _ := ResolveRuntimeReadPath(appDir, filepath.Join("data", "experiments", id, "state.json"))
	if b, err := readSpecAware(p); err == nil {
		_ = json.Unmarshal(b, &st)
		// The DISK path carried no staleness marker at all, so exactly the
		// installs identity CAN read served a number with no way to tell how old
		// it was. Both sides now say when they were computed.
		if _, has := st["state_updated_at"]; !has {
			if u, ok := st["updated_at"].(string); ok && u != "" {
				st["state_updated_at"] = u
			}
		}
	}
	diskN, _ := st["n_results"].(float64)
	if userSub == "" || app == "" {
		return st // caller has only a directory; there is no DB row to prefer
	}
	stored := storedExpState(userSub, app, id)
	if stored == nil {
		return st
	}
	// NEWER WINS, not "disk wins if it has anything".
	//
	// The old rule returned the on-disk blob whenever it carried n_results > 0,
	// so a stale materialised copy beat a fresh DB row — which is the wrong way
	// round for the case that actually occurs: evaluate() runs on the SCHEDULER's
	// volume and bridges its result here, so the DB is the side that moves.
	// Measured 2026-09-09 for a3f48236: judge_panel_parity held 52 rows against
	// n=17 served, and kol_alpha 12 against 2.
	//
	// Compare the two blobs' OWN `updated_at` — both are written by evaluate(),
	// so it is one clock on both sides. The DB row's transport timestamp is not
	// comparable to it and is not used here.
	diskWhen, _ := st["updated_at"].(string)
	dbWhen, _ := stored["updated_at"].(string)
	if diskWhen != "" && dbWhen != "" {
		if diskWhen > dbWhen { // RFC3339 sorts lexically
			return st
		}
		return stored
	}
	// One side (or neither) is undated: fall back to "more results wins", which
	// is the old rule's intent without its assumption that disk is authoritative.
	dbN, _ := stored["n_results"].(float64)
	if diskN > dbN {
		return st
	}
	if dbN > 0 || diskN == 0 {
		return stored
	}
	return st
}

type expRow struct {
	TS        string             `json:"ts"`
	CycleTS   string             `json:"cycle_ts,omitempty"`
	VariantID string             `json:"variant_id"`
	Metrics   map[string]float64 `json:"metrics"`
	Dims      map[string]string  `json:"dims,omitempty"`
	N         *int               `json:"n,omitempty"`
	// U1 unified-vocabulary mirrors: rows may carry `experiment` (≡ variant_id)
	// and `item` (≡ dims). normalize() folds them onto the canonical fields so
	// the rest of the handler keeps reading VariantID/Dims unchanged.
	Experiment string            `json:"experiment,omitempty"`
	Item       map[string]string `json:"item,omitempty"`
}

// normalize folds U1 mirror keys onto the canonical fields (legacy wins when
// both are present — the Python ledger writes both identically).
func (r *expRow) normalize() {
	if r.VariantID == "" && r.Experiment != "" {
		r.VariantID = r.Experiment
	}
	if r.Dims == nil && r.Item != nil {
		r.Dims = r.Item
	}
}

// readExpRows returns up to the LAST `cap` rows of the results ledger.
func readExpRows(appDir, id string, capN int) []expRow {
	rows, _ := readExpRowsCounted(appDir, id, capN)
	return rows
}

// readExpRowsCounted is readExpRows plus the TRUE number of rows in the ledger.
//
// The cap was applied after parsing the whole file and reported nowhere, so a
// long experiment served `n_results: 3000` (computed by evaluate() over every
// row) beside a 500-point series — two views of one experiment disagreeing by
// construction, with nothing on screen saying the second was a window. The
// per-case drill and the chat tool were clipped the same way.
//
// It also saved nothing: every line was still scanned and unmarshalled before
// being thrown away. Now the scan counts, and only the tail is unmarshalled.
func readExpRowsCounted(appDir, id string, capN int) ([]expRow, int) {
	p, _ := ResolveRuntimeReadPath(appDir, filepath.Join("data", "experiments", id, "results.jsonl"))
	f, err := os.Open(p)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	// Pass 1: keep only the last capN LINES. Cheap — no JSON parsing — and it
	// is what bounds the work, which slicing after the fact never did.
	ring := make([]string, 0, capN+1)
	total := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		total++
		if capN > 0 {
			ring = append(ring, line)
			if len(ring) > capN {
				ring = ring[1:]
			}
		} else {
			ring = append(ring, line)
		}
	}
	// Pass 2: parse only what survived.
	rows := make([]expRow, 0, len(ring))
	for _, line := range ring {
		var r expRow
		if json.Unmarshal([]byte(line), &r) == nil {
			r.normalize()
			if r.VariantID != "" {
				rows = append(rows, r)
			}
		}
	}
	return rows, total
}

// loadAppExperiments — declarations merged with ledger state. Shared with
// the chat tools (list_experiments).
func loadAppExperiments(appDir string) []gin.H {
	return loadAppExperimentsFor("", "", appDir)
}

// loadAppExperimentsFor is the same, with the identity needed to fall back to
// the self-reported state when the ledger is on a volume identity cannot read.
// Callers that only have a directory (chat tools resolving an operator app) use
// loadAppExperiments and simply get the disk view.
func loadAppExperimentsFor(userSub, app, appDir string) []gin.H {
	m := readExpManifest(appDir)
	loops := expLoops(m)
	out := make([]gin.H, 0, len(m.Experiments))
	for _, d := range m.Experiments {
		if d.ID == "" {
			continue
		}
		st := sharedExpState(&d, app, readExpStateFor(userSub, app, appDir, d.ID))
		row := gin.H{
			"id": d.ID, "hypothesis": d.Hypothesis, "kind": d.Kind,
			"dataset_id": d.DatasetID, "metric": d.Metric,
			"benchmark_id": d.Benchmark, "baseline": d.Baseline,
			"success_criteria": d.Criteria, "min_samples": d.MinSamples,
			"status": strOr(d.Status, "active"),
			"loops":  loops[d.ID],
			// Carried for the same reason `arms` is: a verb that reads this row
			// and rewrites the whole experiments[] entry must be able to put
			// back everything it did not mean to change.
			"dispatch": d.Dispatch, "cases": d.Cases, "description": d.Description, "title": d.Title,
			// The DECLARED arms. expDecl has parsed these since it was written
			// and the row dropped them, so the only arms any client could see
			// were the ones already OBSERVED in state.variants — i.e. a
			// never-run arm was invisible, and nothing could offer to run it.
			// This is the backend half of per-arm dispatch.
			"arms":         d.Arms,
			"n_results":    0,
			"criteria_met": false,
		}
		if len(d.Dispatch) > 0 {
			row["dispatch"] = d.Dispatch
		}
		setForkedFrom(row, &d)
		for _, k := range []string{
			"n_results", "variants", "best_variant", "baseline_value",
			"delta", "delta_pp", "criteria_met", "criteria_reason",
			"verdict", "updated_at", "metric", "higher_is_better",
			// The ROW COUNTS evaluate() already computes. They were written
			// into state.json since the drop was made countable and were then
			// dropped here, so the UI's "N of M rows" chip (it reads
			// n_rows_total/rows_dropped) could never render and the API
			// answered null for a fact it had in hand.
			"n_rows_total", "rows_dropped", "rows_out_of_scope",
			// Instrument/definition honesty, written by experiments.evaluate():
			// `comparable:false` means the ranking was withheld because the arms
			// were measured under different instruments — the client must not
			// render a winner in that case.
			"comparable", "instruments", "compare_within",
			"dataset_version", "dataset_versions_seen",
			// The metric keys the rows ACTUALLY carry, and why n is zero when
			// it is. Without these, `n_results: 0` reads identically whether
			// the loop has never run or the declared name matches nothing it
			// emits -- the shape that hid `real_tape_rate` for 19 runs. The
			// client needs them to offer real keys at define-time instead of
			// asking for a name typed from memory.
			"metric_keys_seen", "n_zero_reason",
			// A gated chain's progress (LumidOS #190, scheduler v0.4.137):
			// per version the furthest step reached and whether it passed, and
			// whether the best number passed its own step. Without them the
			// UI said "X leads — not confirmed yet" over a version every gate
			// had stopped (2026-11-28, quant fundamentals_search). And the
			// versions tied with the best, which the tie words read.
			"gate_progress", "best_failed_gate", "best_stopped_at", "not_separable_from",
			// When the state was computed — see storedExpState.
			"state_updated_at",
		} {
			if v, ok := st[k]; ok && v != nil {
				if k == "metric" {
					// state stores the resolved metric NAME; keep the
					// declaration's metric object and expose the resolved
					// name separately.
					row["metric_name"] = v
					continue
				}
				row[k] = v
			}
		}
		markZeroReasons(row, userSub, app, &d, st, loops[d.ID])
		out = append(out, row)
	}
	return out
}

// markZeroReasons runs the whole zero-marker ladder over one experiment row.
//
// It exists because the ladder was written out twice — once on the disk path
// (loadAppExperimentsFor) and once on the cross-node fallback in
// MeAppExperiments — and the copies had already drifted: the fallback ran
// markStarved and markUndispatched but never markUnfed, so a tenant install
// whose ledger identity cannot read rendered an unfed experiment as the bare
// "no results yet" the markers exist to replace. One list, called from both,
// is the only version of this that stays correct.
//
// st may be nil (no state at all — the cross-node fallback has no ledger); the
// ladder is built so that a nil state simply means "nothing to compare", not a
// reason to skip the markers that read the DECLARATION and the run store.
func markZeroReasons(row gin.H, userSub, app string, d *expDecl, st map[string]any, feeding []string) {
	if st == nil {
		st = map[string]any{}
	}
	markStaleState(row, d, st)
	if d != nil && d.Shared {
		// Measured centrally: "starved/unfed/undispatched" judge a tenant's own
		// runs and would tell every install its shared experiment is broken.
		row["shared"] = true
		return
	}
	markUnfed(row, d, feeding)
	markStarved(row, userSub, app, specMetricName(d), feederLoops(d, feeding))
	markUndispatched(row, d, feeding)
}

// feederLoops is every loop whose runs could explain this experiment's zero:
// the ones that list it under engine.experiment / steps, plus the one its
// dispatch names.
//
// They are not the same set, and using only the first is a real hole. Measured
// 2026-11-01 on mbb-consultant/analyst_local_gpu: it declares
// `dispatch.loop: case_eval`, but case_eval's own `engine.experiment` names
// judge_panel_parity and not this arm. So feeding was empty, markStarved
// returned immediately, markUnfed abstained (a dispatch exists) and
// markUndispatched abstained (the dispatch names a loop) — every marker
// passed, and the card said "0 results" while case_eval had failed its last
// twenty runs with "analyst call failed: HTTP Error 503". Reading the dispatch
// loop's runs turns that into the sentence the operator needs.
// rivalArms is the arm ids that OTHER experiments sharing a feeding loop with d
// also declare: the names under which an arm-only run cannot be told apart.
func rivalArms(m expManifest, d *expDecl, feeding []string) []string {
	if d == nil {
		return nil
	}
	loops := map[string]bool{}
	for _, l := range feeding {
		loops[l] = true
	}
	loopsOf := expLoops(m)
	seen := map[string]bool{}
	var out []string
	for i := range m.Experiments {
		o := &m.Experiments[i]
		if o.ID == d.ID {
			continue
		}
		shares := false
		for _, l := range feederLoops(o, loopsOf[o.ID]) {
			if loops[l] {
				shares = true
				break
			}
		}
		if !shares {
			continue
		}
		for _, a := range o.Arms {
			if id, _ := a["id"].(string); id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func feederLoops(d *expDecl, feeding []string) []string {
	if d == nil {
		return feeding
	}
	lp, _ := d.Dispatch["loop"].(string)
	lp = strings.TrimSpace(lp)
	if lp == "" {
		return feeding
	}
	for _, f := range feeding {
		if f == lp {
			return feeding
		}
	}
	return append(append([]string{}, feeding...), lp)
}

// markUnfed explains a zero-row experiment that NO loop can ever feed: no
// `dispatch.loop`, and no loop lists it under engine.experiment / steps.
// Measured 2026-09-27: 10 of 18 experiments declared on the scheduler volume
// had never recorded a row, and several were in exactly this shape, while the
// card said only "0 results" -- the same words as a loop that simply has not
// run yet.
func markUnfed(row gin.H, d *expDecl, feeding []string) {
	if len(feeding) > 0 || len(d.Dispatch) > 0 {
		return
	}
	if rowNResults(row) != 0 {
		return
	}
	// Its OWN field, not n_zero_reason: that one means "rows exist but none
	// carries the metric" (TestNeverRunCarriesNoReason), a different fact.
	row["unfed"] = true
	row["unfed_reason"] = "no loop feeds this experiment: declare dispatch.loop, or list it under a loop's engine.experiment"
}

// starvedRunWindow is how many of a feeding loop's newest runs markStarved reads.
const starvedRunWindow = 5

// rowNResults reads a row's result count as written by either path.
//
// The disk/self-reported path fills it from json.Unmarshal into map[string]any,
// where every number is a float64; only expStateFromRuns builds an int. Every
// zero-marker therefore asserted `.(int)` and got (0, false) for the real
// shape — the "this experiment has results, say nothing" guard never fired, so
// a study with hundreds of rows and no feeding loop was labelled `unfed`.
func rowNResults(row gin.H) int {
	switch n := row["n_results"].(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	}
	return 0
}

// markStarved explains a zero-row experiment that a loop DOES feed, but whose
// feeding loops either never ran or failed every recent run. markUnfed covers
// "nothing can feed this"; this covers "something should, and here is why it
// has not". Measured 2026-09-28: mbb-issue-tree's regression_sweep fired daily
// for 7 days, failed every time with "no inbox cases match. Run seed_inbox
// first.", and its experiment card said only "0 results".
// markUndispatched explains a zero-row experiment that runs ONLY when someone
// dispatches it (dispatch.ask, no loop lists it) and nobody has. Measured
// 2026-09-28: mbb-consultant's analyst_local_gpu on three installs carried
// neither `unfed` (it has a dispatch) nor `starved` (no loop feeds it), so its
// card said only "0 results".
func markUndispatched(row gin.H, d *expDecl, feeding []string) {
	if len(feeding) > 0 || len(d.Dispatch) == 0 {
		return
	}
	if lp, _ := d.Dispatch["loop"].(string); strings.TrimSpace(lp) != "" {
		return // fed through that loop; its runs are what explain a zero
	}
	if rowNResults(row) != 0 {
		return
	}
	reason := "it runs only when dispatched, and nothing has dispatched it yet"
	if ask, _ := d.Dispatch["ask"].(string); strings.TrimSpace(ask) != "" {
		reason += " — " + strings.TrimSpace(ask)
	}
	row["starved"] = true
	row["starved_reason"] = reason
}

func markStarved(row gin.H, userSub, app, metricName string, feeding []string) {
	if len(feeding) == 0 || userSub == "" || app == "" || common.DB == nil {
		return
	}
	if rowNResults(row) != 0 {
		return
	}
	var runs []models.MeAppRun
	if err := common.DB.Select("`loop`", "run_ts", "ok", "metrics").
		Where("user_sub = ? AND app = ? AND `loop` IN ?", userSub, app, feeding).
		Order("run_ts DESC").Limit(starvedRunWindow).Find(&runs).Error; err != nil {
		return
	}
	if starved, reason := starvedReason(runs, feeding); starved {
		row["starved"] = true
		row["starved_reason"] = reason
		return
	}
	// A run succeeded, so `starved` is silent — correctly, the loop is not the
	// fault. But an experiment can still have no rows after a healthy run, and
	// that is the one zero the card could not describe.
	markUnrecorded(row, runs, feeding, metricName)
}

// markUnrecorded explains the zero that no other marker covers: the feeding
// loop ran and SUCCEEDED, the experiment's state was then recomputed, and the
// ledger is still empty.
//
// Measured 2026-10-30 against production: study `qa_custom_coverage_20261030`
// stayed at 0 results across two successful runs of
// `qa_custom_analyze_20261030`, while each run's own recorded blob carried
// `"strategies_analyzed": 3` and `primary_metric:
// {name: strategies_analyzed, value: 3}`. The state was written at
// 14:29:24.047 — the same instant as the run — so this was not a stale
// snapshot: evaluate() genuinely found an EMPTY ledger. The module
// (commands/analyze.py) never calls experiments.record_result, so no row was
// ever appended, and state then emitted `n_zero_reason: null` — which the card
// renders as "Declared, no results yet", i.e. exactly the generic message the
// regression report rejects.
//
// The distinguishing evidence is all server-side, so this is decided here
// rather than guessed in the UI:
//
//   - n_results == 0 and metric_keys_seen empty  → the ledger has no rows at
//     all (not "rows that lack the metric"; that zero already has a reason)
//   - the newest feeding run is ok               → the loop itself worked
//   - state_updated_at is at/after that run      → evaluate() had already seen
//     the ledger as of that run, so the emptiness is post-run, not staleness
func markUnrecorded(row gin.H, runs []models.MeAppRun, feeding []string, metricName string) {
	if metricName == "" || len(runs) == 0 || !runs[0].Ok {
		return
	}
	if keys, ok := row["metric_keys_seen"].([]any); ok && len(keys) > 0 {
		return // rows exist; their zero is n_zero_reason's to explain
	}
	if keys, ok := row["metric_keys_seen"].([]string); ok && len(keys) > 0 {
		return
	}
	// Any existing reason wins: state_stale and the SDK's own n_zero_reason
	// describe a sharper fact than this one.
	if s, _ := row["n_zero_reason"].(string); strings.TrimSpace(s) != "" {
		return
	}
	runAt := time.Unix(int64(runs[0].RunTs), 0).UTC()
	// The loop's own account wins over the guess below. forward_test DOES call
	// record_result, but only for a scoped read (an unscoped one mixes
	// strategies and is evidence for none), so "a study collects rows only from
	// loops that call experiments.record_result(); forward_test does not" would
	// be false. A loop that skipped recording on purpose says why in
	// metrics.experiment_skip_reason, and that sentence is the one the card
	// needs. Checked before the state test: a loop that explains itself needs
	// no state to be believed, and a study whose only runs skipped never gets
	// a ledger row for evaluate() to summarise.
	if skip := stringFromBlob(runs[0].Metrics, "experiment_skip_reason"); skip != "" {
		row["n_zero_reason"] = fmt.Sprintf(
			"%s ran successfully at %s but recorded no result row for this study: %s",
			runs[0].Loop, runAt.Format(time.RFC3339), skip)
		row["unrecorded"] = true
		return
	}
	when, ok := stateUpdatedAt(row)
	if !ok {
		// No state at all → evaluate() has never run for this study, which is
		// genuinely "not yet", not "ran and recorded nothing".
		return
	}
	// evaluate() runs AFTER the cycle it summarises, so the state must be at
	// or after the run. In practice it can land a second EARLIER — the live
	// row for this study has state 14:29:23Z against run 14:29:24Z, because
	// the run timestamp is stamped at cycle close while state is written from
	// evaluate()'s own clock — so a minute of slack, not zero.
	if when.Add(time.Minute).Before(runAt) {
		return
	}
	loop := runs[0].Loop
	whenTxt := runAt.Format(time.RFC3339)
	reason := fmt.Sprintf(
		"%s ran successfully at %s but recorded no result row for this study",
		loop, whenTxt)
	if v := metricFromBlob(runs[0].Metrics, metricName); v != nil {
		reason += fmt.Sprintf(
			" — its own output carries %s=%s, so the measurement exists and the study cannot see it.",
			metricName, strconv.FormatFloat(*v, 'f', -1, 64))
		reason += fmt.Sprintf(
			" A study collects rows only from loops that call experiments.record_result(); %s does not.",
			loop)
	} else {
		reason += fmt.Sprintf(
			" and its output carries no %s, so this loop does not compute the declared metric.", metricName)
	}
	row["n_zero_reason"] = reason
	// Its own flag so the badge can say WHICH zero this is: n_zero_reason
	// otherwise renders as "metric mismatch", and this one is not a mismatch —
	// the declared name is right, the loop just never records a row.
	row["unrecorded"] = true
}

// stringFromBlob finds the first non-empty string value under key in a run's
// metrics blob, breadth-first (shallowest wins), depth-bounded like
// metricFromBlobPath. "" when absent, blank, or the blob does not parse.
func stringFromBlob(metricsJSON, key string) string {
	if key == "" || metricsJSON == "" {
		return ""
	}
	var doc any
	if json.Unmarshal([]byte(metricsJSON), &doc) != nil {
		return ""
	}
	level := []any{doc}
	for depth := 0; depth < 12 && len(level) > 0; depth++ {
		var next []any
		for _, n := range level {
			m, ok := n.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := m[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				next = append(next, m[k])
			}
		}
		level = next
	}
	return ""
}

// stateUpdatedAt parses the state's own computation timestamp. The blob's
// `updated_at` is evaluate()'s own clock and comes first; `state_updated_at`
// is the transport stamp identity adds (or copies) and is the fallback.
func stateUpdatedAt(row gin.H) (time.Time, bool) {
	for _, k := range []string{"updated_at", "state_updated_at"} {
		s, _ := row[k].(string)
		if strings.TrimSpace(s) == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// starvedReason is markStarved's decision, split out so it is testable
// without a database. (false, "") means "nothing to explain": a run succeeded,
// so the zero is the metric's business, not the loop's.
func starvedReason(runs []models.MeAppRun, feeding []string) (bool, string) {
	if len(runs) == 0 {
		return true, "no run of " + strings.Join(feeding, ", ") + " has been recorded yet"
	}
	for _, r := range runs {
		if r.Ok {
			return false, ""
		}
	}
	last := runs[0]
	msg := runErrorText(last.Metrics)
	reason := fmt.Sprintf("%s failed its last %d run(s)", last.Loop, len(runs))
	if msg != "" {
		reason += ": " + msg
	}
	return true, reason
}

// runErrorText pulls the error a cycle reported about itself, from the shapes
// the runtime writes (top-level `error`, or the command engine's).
func runErrorText(metrics string) string {
	var m map[string]any
	if json.Unmarshal([]byte(metrics), &m) != nil {
		return ""
	}
	pick := func(v any) string {
		s, _ := v.(string)
		s = strings.TrimSpace(s)
		if len(s) > 200 {
			s = s[:200] + "…"
		}
		return s
	}
	if ce, ok := m["command_engine"].(map[string]any); ok {
		if s := pick(ce["error"]); s != "" {
			return s
		}
		// Command apps often report failure as flags, not an error string —
		// auto-sysresearch's benchmark says "bench_failed: docker build
		// failed …" there on all 566 of its runs.
		if flags, ok := ce["flags"].([]any); ok && len(flags) > 0 {
			parts := make([]string, 0, len(flags))
			for _, f := range flags {
				if fs, ok := f.(string); ok && fs != "" {
					parts = append(parts, fs)
				}
			}
			if s := pick(strings.Join(parts, "; ")); s != "" {
				return s
			}
		}
		// A per-item FAILURE list, the shape a batch loop writes: one entry
		// per case that failed, each with its own error. Measured 2026-11-01 —
		// mbb-consultant/case_eval failed 78 runs this way ("analyst call
		// failed: HTTP Error 503: Service Unavailable") while its `flags` and
		// `error` were both null, so the card's reason carried no cause at all.
		if fails, ok := ce["failures"].([]any); ok && len(fails) > 0 {
			seen := map[string]bool{}
			parts := make([]string, 0, len(fails))
			for _, f := range fails {
				fm, ok := f.(map[string]any)
				if !ok {
					continue
				}
				s, _ := fm["error"].(string)
				s = strings.TrimSpace(s)
				if s == "" || seen[s] {
					continue // the same 503 on twelve cases is one fact
				}
				seen[s] = true
				parts = append(parts, s)
				if len(parts) == 3 {
					break
				}
			}
			if s := pick(strings.Join(parts, "; ")); s != "" {
				if len(fails) > len(parts) {
					s += fmt.Sprintf(" (%d failed items)", len(fails))
				}
				return s
			}
		}
	}
	return pick(m["error"])
}

// specMetricName is the metric the spec declares now, or "".
func specMetricName(d *expDecl) string {
	if d == nil {
		return ""
	}
	name, _ := d.Metric["name"].(string)
	return strings.TrimSpace(name)
}

// markStaleState makes a row whose state.json was computed under a different
// metric than the spec now declares say so, instead of presenting the old
// metric's name and verdict as current. Measured 2026-09-26: kol_alpha's spec
// moved real_tape -> realized_pnl_ticks, and every install whose loop had not
// run since showed the new hypothesis beside "measures real tape" and a
// verdict about a metric the experiment no longer has. evaluate() rewrites the
// state on the next cycle, so this only covers the gap.
func markStaleState(row gin.H, d *expDecl, st map[string]any) {
	spec := specMetricName(d)
	was, _ := st["metric"].(string)
	if spec == "" || was == "" || was == spec {
		return
	}
	row["metric_name"] = spec
	if hib, ok := d.Metric["higher_is_better"]; ok {
		row["higher_is_better"] = hib
	}
	row["state_stale"] = true
	row["state_metric"] = was
	for _, k := range []string{"variants", "best_variant", "baseline_value", "delta",
		"delta_pp", "criteria_reason", "verdict", "comparable"} {
		delete(row, k)
	}
	row["criteria_met"] = false
	row["n_results"] = 0
	row["n_zero_reason"] = fmt.Sprintf(
		"state predates the current metric (it measured %q); it is recomputed on this experiment's next run", was)
}

func strOr(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// baselineFromDecl extracts a numeric success threshold from an experiment
// declaration — `baseline: {value: X}` or `baseline: X`. App-agnostic; used to
// compute criteria_met from the run-store metric. Returns 0 when unspecified.
func baselineFromDecl(d expDecl) float64 {
	switch v := d.Baseline.(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case map[string]any:
		if x, ok := v["value"].(float64); ok {
			return x
		}
		if x, ok := v["value"].(int); ok {
			return float64(x)
		}
	}
	return 0
}

// loadExperimentDetail — state + results tail + per-variant series +
// per-case grouping (casebook observability). Shared with chat tools.
func loadExperimentDetail(appDir, id string) (gin.H, bool) {
	return loadExperimentDetailFor("", "", appDir, id)
}

func loadExperimentDetailFor(userSub, app, appDir, id string) (gin.H, bool) {
	m := readExpManifest(appDir)
	var decl *expDecl
	for i := range m.Experiments {
		if m.Experiments[i].ID == id {
			decl = &m.Experiments[i]
			break
		}
	}
	if decl == nil {
		return nil, false
	}
	st := sharedExpState(decl, app, readExpStateFor(userSub, app, appDir, id))
	rows, rowsTotal := readExpRowsCounted(appDir, id, expResultsTailCap)
	// The disk read finds nothing for a scheduler-run tenant: the ledger is on
	// the scheduler's volume, which identity does not mount. Measured: every
	// on-prem research app served `results: []`, so the evidence grid
	// (results[].dims.stage/passed/reason) was empty although the rows existed.
	// Serve the tail the cycle bridged instead. The disk wins whenever it has
	// rows; series and cases below derive from either source identically.
	resultsSource := "results_ledger"
	if len(rows) == 0 && userSub != "" && app != "" {
		sub := userSub
		if shared, _ := st["shared"].(bool); shared {
			// The centrally measured state is the operator's; so are its rows.
			sub = operatorStateSub
		}
		if tail := bridgedExpRows(sub, app, id, expResultsTailCap); len(tail) > 0 {
			rows, rowsTotal, resultsSource = tail, bridgedRowsTotal(st, len(tail)), "bridge_tail"
		}
	}
	metricName, _ := st["metric"].(string)
	stateMetric := metricName
	if spec := specMetricName(decl); spec != "" && spec != metricName {
		// The spec's metric wins: the series below must plot what the
		// experiment measures now, not what a stale state.json last measured.
		metricName = spec
	}

	// per-variant series over the primary metric (same point shape as
	// MeMetricSeries so the UI reuses sparkline/curve code)
	seriesBy := map[string][]gin.H{}
	for _, r := range rows {
		v, ok := r.Metrics[metricName]
		if !ok {
			continue
		}
		// case/q rows are grouped under cases below; the variant series
		// uses run-level rows (no dims) when any exist, else everything.
		seriesBy[r.VariantID] = append(seriesBy[r.VariantID], gin.H{"ts": r.TS, "v": v})
	}
	series := make([]gin.H, 0, len(seriesBy))
	for vid, pts := range seriesBy {
		series = append(series, gin.H{"variant_id": vid, "points": pts})
	}
	sort.Slice(series, func(i, j int) bool {
		return series[i]["variant_id"].(string) < series[j]["variant_id"].(string)
	})
	// No ledger rows at all → the ledger is on a volume identity cannot read
	// (every cloud install). Rebuild the curve from the run store the cycles
	// self-report into. Only when the ledger is EMPTY: a ledger whose rows lack
	// the metric is authoritative about that, and the run store must not paper
	// over it. See me_experiment_run_series.go.
	// Where the curve comes from, best first:
	//   1. the ledger on disk — but only if it produced points. A ledger whose
	//      rows carry no value for the declared metric (doc-readability) used
	//      to end the search with an empty curve;
	//   2. the scheduler's own per-arm history (state.history) — RUNNING MEANS
	//      from the same fenced rows as the means beside it;
	//   3. a rebuild from the run store, which knows an arm only when the run
	//      named one.
	seriesSource, seriesKind := "results_ledger", "raw"
	seriesTotal, seriesTruncated := 0, false
	if len(series) == 0 {
		if hs := expSeriesFromStateHistory(st); len(hs) > 0 {
			series, seriesSource, seriesKind = hs, "state_history", "running_mean"
		} else {
			feeding := feederLoops(decl, expLoops(m)[decl.ID])
			declared := make([]string, 0, len(decl.Arms))
			for _, a := range decl.Arms {
				if id, _ := a["id"].(string); id != "" {
					declared = append(declared, id)
				}
			}
			if s, n, tr := expRunStoreSeries(userSub, app, decl.ID, metricName, feeding, declared, rivalArms(m, decl, feeding)); len(s) > 0 {
				series, seriesTotal, seriesTruncated, seriesSource = s, n, tr, "run_store"
			}
		}
	}

	// cases: rows with dims.case_id and NO q_id (case-level), grouped —
	// the casebook view payload.
	type caseAgg struct {
		pts    []gin.H
		sum    float64
		latest float64
		prev   float64
		n      int
	}
	caseMap := map[string]*caseAgg{}
	for _, r := range rows {
		cid := r.Dims["case_id"]
		if cid == "" || r.Dims["q_id"] != "" {
			continue
		}
		v, ok := r.Metrics[metricName]
		if !ok {
			continue
		}
		ca := caseMap[cid]
		if ca == nil {
			ca = &caseAgg{}
			caseMap[cid] = ca
		}
		ca.pts = append(ca.pts, gin.H{"ts": r.TS, "v": v})
		ca.sum += v
		ca.prev = ca.latest
		ca.latest = v
		ca.n++
	}
	cases := make([]gin.H, 0, len(caseMap))
	for cid, ca := range caseMap {
		row := gin.H{
			"case_id": cid, "n": ca.n,
			"latest": ca.latest,
			"mean":   ca.sum / float64(ca.n),
			"points": ca.pts,
		}
		if ca.n > 1 {
			row["delta_vs_prev"] = ca.latest - ca.prev
		}
		cases = append(cases, row)
	}
	sort.Slice(cases, func(i, j int) bool {
		return cases[i]["case_id"].(string) < cases[j]["case_id"].(string)
	})

	detail := gin.H{
		"id": decl.ID, "hypothesis": decl.Hypothesis, "kind": decl.Kind,
		"dataset_id": decl.DatasetID, "metric": decl.Metric,
		"metric_name": metricName, "baseline": decl.Baseline,
		"state_stale":      stateMetric != "" && stateMetric != metricName,
		"success_criteria": decl.Criteria, "min_samples": decl.MinSamples,
		"status":      strOr(decl.Status, "active"),
		"description": decl.Description,
		"title":       decl.Title,
		// The DECLARED arms and the app's dispatch routing — the same two
		// fields the LIST row carries, for the same reason its comment gives:
		// an arm that has never run exists only in the declaration, so a
		// client without these can neither show it nor offer to run it.
		//
		// The list was fixed and this was not, so the two endpoints answered
		// differently about one object: /experiments returned kol_alpha with
		// two arms and `dispatch: {loop: kol_strategy}`, while
		// /experiments/kol_alpha returned `arms: []` and `dispatch: null`.
		// Anything reading detail — a deep link, a refresh on that route —
		// lost every dispatch button. Measured 2026-09-21.
		//
		// NOTE `cases` below is NOT decl.Cases: detail computes a per-case
		// aggregation under that key while the list row carries the declared
		// case list. Different meanings, same name; left alone deliberately
		// rather than "unified" into a breaking change to the casebook view.
		"arms":     decl.Arms,
		"dispatch": decl.Dispatch,
		"loops":    expLoops(m)[decl.ID],
		"state":    st,
		"results":  rows,
		"series":   series,
		"cases":    cases,
		// The ledger is served as a TAIL. Say so, and say how big the real
		// thing is: state.n_results is computed by evaluate() over every row,
		// so without this a long experiment shows `n_results: 3000` beside a
		// 500-point series and nothing explains the disagreement.
		"results_total":     rowsTotal,
		"results_truncated": rowsTotal > len(rows),
		"results_cap":       expResultsTailCap,
		// Where `results` came from: "results_ledger" = identity's own disk read;
		// "bridge_tail" = the newest rows the scheduler's cycle reported (at most
		// 200), for the installs whose ledger identity cannot read.
		"results_source": resultsSource,
		// Where `series` came from. `run_store` means the ledger was unreadable
		// and the curve was rebuilt from me_app_runs (newest expRunSeriesCap
		// points); `results`/`cases` stay empty then — they ARE the ledger.
		"series_source": seriesSource,
		// "raw" = one point per result; "running_mean" = each point is the
		// arm's mean so far (state.history) and carries its count `n`.
		"series_kind": seriesKind,
	}
	if seriesSource == "run_store" {
		detail["series_total"] = seriesTotal
		detail["series_truncated"] = seriesTruncated
		detail["series_cap"] = expRunSeriesCap
	}
	setForkedFrom(detail, decl)
	return detail, true
}

// ─── handlers ───────────────────────────────────────────────────────

// MeExperiments — GET /api/v1/me/experiments: cross-app aggregate
// (Workstream F). Iterates the caller's apps (tenant first, operator-
// shared after, tenant shadowing) and annotates each experiment with
// its owning app. Cheap — local file reads only.
func MeExperiments(c *gin.Context) {
	userID, okk := currentUserID(c)
	if !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	// Make the per-pod cache match what the user has installed, so this answers
	// the same on either replica.
	ensureTenantAppsMaterialised(userID)
	all := []gin.H{}
	seen := map[string]bool{}
	for _, root := range appListRoots(userID) {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || seen[e.Name()] {
				continue
			}
			seen[e.Name()] = true
			// loadAppExperimentsFor, not loadAppExperiments: the identity-less
			// variant passes "" for userSub, which skips readExpStateFor's
			// Postgres fallback entirely. Identity mounts no tenant volume, so
			// the ledger is unreadable here and the fallback is the ONLY source
			// of n_results/variants/verdict -- this endpoint reported
			// `n_results: 0` for every tenant experiment while the DB held real
			// state, which is why /studio/experiments is numberless. Same fix
			// already applied to the chat tool (me_agent.go, list_experiments).
			exps := loadAppExperimentsFor(userID, e.Name(), filepath.Join(root, e.Name()))
			for _, exp := range exps {
				exp["app"] = e.Name()
				all = append(all, exp)
			}
		}
	}
	// Newest movement first; experiments without an updated_at sort last.
	sort.SliceStable(all, func(i, j int) bool {
		ui, _ := all[i]["updated_at"].(string)
		uj, _ := all[j]["updated_at"].(string)
		return ui > uj
	})
	ok(c, "ok", gin.H{"experiments": all, "count": len(all)})
}

func MeAppExperiments(c *gin.Context) {
	userID, okk := currentUserID(c)
	if !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) || strings.Contains(app, "/") {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	appDir := resolveAppDir(userID, app)
	if appDir == "" {
		// Cross-node: identity can't read the tenant PVC (svc node ≠ scheduler
		// node; kind=agent apps in .xp/agents). Fall back to the published spec
		// for the experiment DECLARATIONS (runtime ledger state stays absent —
		// that's PVC-only). Kills the hard 404 + surfaces declared experiments.
		// The user's OWN spec first — their applied save, then the install's
		// echoed spec, then the published one (readAppSpecBytes) — not the
		// published repo alone: a repo fetch that failed made an installed app
		// with 12 experiments read "0 experiments" (round 11, 2026-11-29), and a
		// user's own experiments are never in the published spec.
		spec := readAppSpecForParse(userID, app, "")
		okf := len(spec) > 0
		if !okf {
			spec, okf = fetchRepoSpecForParse(userID, app)
		}
		if okf {
			m := parseExpManifestBytes(spec)
			loops := expLoops(m)
			// Overlay run-store metrics (me_app_runs) onto the declaration —
			// the runtime ledger is PVC-only, so the cross-node run store is the
			// metric source. App-agnostic. baselineFromDecl reads the declared
			// success threshold so criteria_met is computed generically.
			exps := make([]gin.H, 0, len(m.Experiments))
			for _, d := range m.Experiments {
				if d.ID == "" {
					continue
				}
				row := gin.H{
					"id": d.ID, "hypothesis": d.Hypothesis, "kind": d.Kind,
					"dataset_id": d.DatasetID, "metric": d.Metric,
					"benchmark_id": d.Benchmark, "baseline": d.Baseline,
					"success_criteria": d.Criteria, "min_samples": d.MinSamples,
					"status": strOr(d.Status, "active"), "loops": loops[d.ID],
					"n_results": 0, "criteria_met": false,
				}
				setForkedFrom(row, &d)
				mname := ""
				if d.Metric != nil {
					if s, ok := d.Metric["name"].(string); ok {
						mname = s
					}
				}
				if st := expStateFromRuns(appRunsFor(userID, app, ""), mname, baselineFromDecl(d)); st != nil {
					for k, v := range st {
						row[k] = v
					}
				}
				// nil state: the runtime ledger is PVC-only and unreadable
				// here, so the markers that read the DECLARATION and the run
				// store must still run. Dropping markUnfed from this list is
				// how an unfed experiment on a tenant install ended up with
				// no reason at all.
				markZeroReasons(row, userID, app, &d, nil, loops[d.ID])
				exps = append(exps, row)
			}
			ok(c, "ok", gin.H{"experiments": exps, "count": len(exps),
				"definitions": pendingStudyDefinitions(userID, app, experimentIDSet(exps))})
			return
		}
		// Not resolvable anywhere. For an app the user has INSTALLED that is a
		// read failure, not "no experiments": say so (503) so the page says it
		// didn't load and retries. Otherwise graceful empty (the app may still
		// be installing); the UI renders a clean empty state, not a console 404.
		if appInstalledBy(userID, app) {
			fail(c, http.StatusServiceUnavailable, 1503, "couldn't read this app's experiments right now")
			return
		}
		ok(c, "ok", gin.H{"experiments": []gin.H{}, "count": 0,
			"definitions": pendingStudyDefinitions(userID, app, nil)})
		return
	}
	exps := loadAppExperimentsFor(userID, app, appDir)
	// What the PUBLISHED app declares that this install does not. The tab lists
	// the local bundle and had no way to say "there is another one you do not
	// have" — an experiment that lands upstream after you installed is
	// invisible until someone runs app_update and notices.
	localIDs := make([]string, 0, len(exps))
	for _, e := range exps {
		if id, _ := e["id"].(string); id != "" {
			localIDs = append(localIDs, id)
		}
	}
	resp := gin.H{"experiments": exps, "count": len(exps),
		// Definitions still on their way to the scheduler, or refused by it:
		// without them a refused study is indistinguishable from a slow one.
		"definitions": pendingStudyDefinitions(userID, app, experimentIDSet(exps))}
	if d := experimentDivergenceFor(userID, app, localIDs); d != nil {
		resp["divergence"] = d
	}
	ok(c, "ok", resp)
}

func MeAppExperiment(c *gin.Context) {
	userID, okk := currentUserID(c)
	if !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app, id := c.Param("app"), c.Param("id")
	if !slugRe.MatchString(app) || strings.Contains(app, "/") ||
		!slugRe.MatchString(id) || strings.Contains(id, "/") {
		fail(c, http.StatusBadRequest, 1400, "invalid app or experiment")
		return
	}
	appDir := resolveAppDir(userID, app)
	if appDir == "" {
		fail(c, http.StatusNotFound, 1404, "app not found")
		return
	}
	detail, found := loadExperimentDetailFor(userID, app, appDir, id)
	def, hasDef := studyDefinitionStates(userID, app)[id]
	if !found {
		switch {
		case hasDef && def.Status == "defining":
			c.JSON(http.StatusAccepted, gin.H{"ret_code": 0, "message": "study is still being defined",
				"data": gin.H{"definition": def}})
		case hasDef && def.Status == "failed":
			c.JSON(http.StatusUnprocessableEntity, gin.H{"ret_code": 1422,
				"message": "study " + id + " was not defined: " + def.Error,
				"data":    gin.H{"definition": def}})
		default:
			fail(c, http.StatusNotFound, 1404, "experiment not found")
		}
		return
	}
	if hasDef && def.Status != "defined" {
		// A later edit of an existing study is still pending, or was refused:
		// the study below is the last definition that DID apply.
		detail["definition"] = def
	}
	ok(c, "ok", detail)
}

// MeAppExperimentCase — the per-case drill: that case's rows, q-level
// included, plus latest values per question.
func MeAppExperimentCase(c *gin.Context) {
	userID, okk := currentUserID(c)
	if !okk {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app, id, caseID := c.Param("app"), c.Param("id"), c.Param("caseId")
	if !slugRe.MatchString(app) || strings.Contains(app, "/") ||
		!slugRe.MatchString(id) || strings.Contains(id, "/") ||
		!slugRe.MatchString(caseID) || strings.Contains(caseID, "/") {
		fail(c, http.StatusBadRequest, 1400, "invalid path")
		return
	}
	appDir := resolveAppDir(userID, app)
	if appDir == "" {
		fail(c, http.StatusNotFound, 1404, "app not found")
		return
	}
	rows := readExpRows(appDir, id, expResultsTailCap)
	caseRows := make([]expRow, 0, 16)
	latestByQ := map[string]gin.H{}
	for _, r := range rows {
		if r.Dims["case_id"] != caseID {
			continue
		}
		caseRows = append(caseRows, r)
		if q := r.Dims["q_id"]; q != "" {
			latestByQ[q] = gin.H{"ts": r.TS, "metrics": r.Metrics}
		}
	}
	resp := gin.H{"case_id": caseID, "rows": caseRows, "latest_by_question": latestByQ}
	if len(caseRows) == 0 {
		// The per-case drill reads results.jsonl off disk with no DB fallback —
		// the aggregate state comes from the bridge, the ROWS do not. So an
		// empty answer here means "unreadable", not "this case was never
		// scored", and the two look the same.
		if why := unavailableReason(appDir, "per-case experiment rows"); why != "" {
			resp["unavailable"] = why
		}
	}
	ok(c, "ok", resp)
}

// ── arm resolution for dispatch ──────────────────────────────────────────────

// resolveExperimentArm looks up ONE declared arm of ONE experiment in the app's
// own spec, and reports which loop that experiment is attached to.
//
// Resolving against the manifest — rather than trusting the caller — is what
// keeps a dispatch honest. An arm id that does not exist must be refused BY
// NAME: the alternative is a cycle that runs the baseline and is then recorded
// under a label nobody declared, which is indistinguishable in the ledger from
// a real result. (The same failure the run-a-variant break produced for months,
// where unapplied variants landed as "current".)
//
// Returns (hypothesis, arm config minus its id/description, loop name).
func resolveExperimentArm(appDir, experimentID, armID string) (string, map[string]any, string, error) {
	m := readExpManifest(appDir)
	var decl *expDecl
	for i := range m.Experiments {
		if m.Experiments[i].ID == experimentID {
			decl = &m.Experiments[i]
			break
		}
	}
	if decl == nil {
		known := make([]string, 0, len(m.Experiments))
		for _, d := range m.Experiments {
			known = append(known, d.ID)
		}
		if len(known) == 0 {
			return "", nil, "", fmt.Errorf("this app declares no experiments")
		}
		return "", nil, "", fmt.Errorf("no experiment %q — declared: %s",
			experimentID, strings.Join(known, ", "))
	}
	var arm map[string]any
	names := make([]string, 0, len(decl.Arms))
	for _, a := range decl.Arms {
		id, _ := a["id"].(string)
		if id == "" {
			continue
		}
		names = append(names, id)
		if id == armID {
			arm = a
		}
	}
	if arm == nil {
		return "", nil, "", fmt.Errorf("experiment %q has no arm %q — declared: %s",
			experimentID, armID, strings.Join(names, ", "))
	}
	cfg := map[string]any{}
	for k, v := range arm {
		if k == "id" || k == "description" {
			continue
		}
		cfg[k] = v
	}
	// Which loop runs it. The declaration's dispatch.loop wins when it names
	// an ATTACHED loop — several loops can feed one experiment and only one
	// of them may be self-sufficient for a dispatch (mbb-consultant's
	// judge_panel_parity is fed by both `interview`, which needs a case, and
	// `case_eval`, whose defaults walk a bounded case subset on their own).
	// Falls back to the first attached loop, as before.
	loopName := ""
	attached := expLoops(m)[experimentID]
	if want, _ := decl.Dispatch["loop"].(string); want != "" {
		for _, l := range attached {
			if l == want {
				loopName = want
				break
			}
		}
	}
	if loopName == "" && len(attached) > 0 {
		loopName = attached[0]
	}
	return decl.Hypothesis, cfg, loopName, nil
}

// experimentDispatchAsk returns the app's own `dispatch.ask` question for an
// experiment, or "" when a dispatch needs no subject.
//
// `ask` means the run needs a SUBJECT the dispatcher cannot know — which
// strategy, which case. An arm supplies CONFIG; without a subject some loops
// run, fail, and record a row that measures nothing. The UI has honoured this
// since per-arm dispatch shipped (it hands the dispatch to the chat rail with
// this question instead of firing); the chat tool never read it, so the one
// path with no fallback was the one that fired blind. Measured 2026-09-21:
// dispatching backtest_evidence/current from chat produced
// `strategy is empty — pass raw .lqts source or a JSON payload`.
func experimentDispatchAsk(appDir, experimentID string) string {
	m := readExpManifest(appDir)
	for i := range m.Experiments {
		if m.Experiments[i].ID == experimentID {
			s, _ := m.Experiments[i].Dispatch["ask"].(string)
			return s
		}
	}
	return ""
}

// repeatVariant returns n copies of one variant — the enqueue contract is one
// entry per run, and each becomes its own queued unit so the drain's
// back-pressure (budget per tick, serial within an app) still applies.
func repeatVariant(v map[string]any, n int) []map[string]any {
	out := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, v)
	}
	return out
}

// splitCases turns "Case_001, Case_002" into a list, dropping blanks.
func splitCases(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ── cross-node experiment state ──────────────────────────────────────────────

type appExperimentBody struct {
	UserSub      string         `json:"user_sub"`
	App          string         `json:"app"`
	ExperimentID string         `json:"experiment_id"`
	State        map[string]any `json:"state"`
	// Rows — the ledger's newest rows, oldest first (LumidOS sends the last 200,
	// compacted, <= 1 MiB). A pointer so ABSENT (an older scheduler, or a tail
	// read that failed) is told apart from EMPTY (no rows yet): absent leaves the
	// stored tail alone, empty replaces it.
	Rows *[]json.RawMessage `json:"rows"`
}

// expRowsTailMaxBytes bounds the stored rows tail (a MEDIUMTEXT column, 16 MiB).
// The scheduler already sends <= 1 MiB; this is identity's own ceiling, so a
// misbehaving reporter cannot grow the row without limit.
const expRowsTailMaxBytes = 2 << 20

// encodeRowsTail serializes rows as one JSON array of at most maxBytes,
// dropping the OLDEST (leading) rows until it fits. Rows that are not JSON
// objects are discarded. Always returns a valid array, "[]" when nothing fits.
func encodeRowsTail(rows []json.RawMessage, maxBytes int) string {
	kept := make([][]byte, 0, len(rows))
	for _, r := range rows {
		var buf bytes.Buffer
		if json.Compact(&buf, r) != nil || buf.Len() == 0 || buf.Bytes()[0] != '{' {
			continue
		}
		kept = append(kept, buf.Bytes())
	}
	// "[" + rows joined by "," + "]"
	total := 2
	for i, r := range kept {
		total += len(r)
		if i > 0 {
			total++
		}
	}
	drop := 0
	for drop < len(kept) && total > maxBytes {
		total -= len(kept[drop])
		if len(kept)-drop > 1 {
			total--
		}
		drop++
	}
	return "[" + string(bytes.Join(kept[drop:], []byte(","))) + "]"
}

// expRowsFromTail parses a stored tail into the SAME row type the disk read
// produces (normalized, arm-less rows dropped), keeping at most the newest
// capN. One malformed row costs only itself.
func expRowsFromTail(tail string, capN int) []expRow {
	if tail == "" {
		return nil
	}
	var raws []json.RawMessage
	if json.Unmarshal([]byte(tail), &raws) != nil {
		return nil
	}
	if capN > 0 && len(raws) > capN {
		raws = raws[len(raws)-capN:]
	}
	rows := make([]expRow, 0, len(raws))
	for _, raw := range raws {
		var r expRow
		if json.Unmarshal(raw, &r) == nil {
			r.normalize()
			if r.VariantID != "" {
				rows = append(rows, r)
			}
		}
	}
	return rows
}

// storedExpRowsTail is the bridged ledger tail for one experiment, or nil.
func storedExpRowsTail(userSub, app, experimentID string, capN int) []expRow {
	if common.DB == nil {
		return nil
	}
	var row models.MeAppExperiment
	if common.DB.Select("rows_tail").Where("user_sub = ? AND app = ? AND experiment_id = ?",
		userSub, app, experimentID).First(&row).Error != nil {
		return nil
	}
	return expRowsFromTail(row.RowsTail, capN)
}

// bridgedExpRows is the tail source loadExperimentDetailFor falls back to; a
// var so the fallback rule can be tested without a database.
var bridgedExpRows = storedExpRowsTail

// bridgedRowsTotal is results_total for a served tail: the ledger size the
// scheduler counted (state.n_rows_total) when it reported one, else the tail's
// own length — never less than the rows actually served.
func bridgedRowsTotal(st map[string]any, served int) int {
	if v, ok := st["n_rows_total"].(float64); ok && int(v) > served {
		return int(v)
	}
	return served
}

// InternalAppExperimentRecord — POST /api/v1/internal/app-experiments
//
// The cycle self-reports an experiment's evaluated state so identity can serve
// it. The ledger lives on the SCHEDULER's volume; identity mounts no tenant
// volume and therefore reads its own materialised copy of the published
// bundle, which carries the declaration and never the results. Without this the
// Experiments panel shows declared arms whose results can never appear —
// measured 2026-09-04, a real row on disk against n=0 over the API.
//
// Idempotent on (user_sub, app, experiment_id): each cycle overwrites with the
// freshly evaluated state, which is what evaluate() already does to state.json.
// expStateMaxBytes bounds a stored state. The column is MEDIUMTEXT (16 MiB)
// since 2026-12-14; it was TEXT (64 KiB) with a 60,000 cap, which a 2-D
// Serving Lab grid outgrew even with its history dropped, so every report
// failed with MySQL 1406 and the panel froze on a stale state. 1 MiB is ~16x
// the largest real state and still bounds the per-cycle rewrite.
const expStateMaxBytes = 1 << 20

func InternalAppExperimentRecord(c *gin.Context) {
	var b appExperimentBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if b.UserSub == "" || b.App == "" || b.ExperimentID == "" {
		fail(c, http.StatusBadRequest, 1400, "user_sub, app, experiment_id required")
		return
	}
	if !allowRunAppWrite(c, b.UserSub, b.App) {
		return
	}
	sj := "{}"
	n := 0
	if b.State != nil {
		if raw, err := json.Marshal(b.State); err == nil {
			sj = string(raw)
		}
		// expStateMaxBytes bounds `state`. The per-arm history is the only
		// part that grows with arm count; if it would push the row past the
		// column, drop IT and keep the state — an over-long write fails whole
		// and the experiment would lose its numbers, not just its curve.
		if len(sj) > expStateMaxBytes {
			if _, has := b.State["history"]; has {
				trimmed := make(map[string]any, len(b.State))
				for k, v := range b.State {
					if k != "history" {
						trimmed[k] = v
					}
				}
				trimmed["history_dropped"] = "state too large for storage"
				if raw, err := json.Marshal(trimmed); err == nil {
					sj = string(raw)
				}
			}
			// Still over: refuse plainly rather than let MySQL fail the
			// write as a 500, and keep the last state that did fit.
			if len(sj) > expStateMaxBytes {
				fail(c, http.StatusRequestEntityTooLarge, 1413,
					fmt.Sprintf("experiment state is %d bytes, over the %d-byte limit", len(sj), expStateMaxBytes))
				return
			}
		}
		if v, ok := b.State["n_results"].(float64); ok {
			n = int(v)
		}
	}
	row := models.MeAppExperiment{
		UserSub: b.UserSub, App: b.App, ExperimentID: b.ExperimentID,
		State: sj, NResults: n,
	}
	// Only a body that CARRIES rows touches the tail. Assign with a struct
	// writes non-zero fields only, so RowsTail == "" (no `rows` key — every
	// scheduler that predates this) leaves the stored tail as it was; an empty
	// list is "[]", which is non-zero and does replace it.
	data := gin.H{"app": b.App, "experiment_id": b.ExperimentID, "n_results": n}
	if b.Rows != nil {
		row.RowsTail = encodeRowsTail(*b.Rows, expRowsTailMaxBytes)
		data["rows_stored"] = len(expRowsFromTail(row.RowsTail, 0))
	}
	res := common.DB.Where("user_sub = ? AND app = ? AND experiment_id = ?",
		b.UserSub, b.App, b.ExperimentID).Assign(row).FirstOrCreate(&models.MeAppExperiment{})
	if res.Error != nil {
		fail(c, http.StatusInternalServerError, 1500, "save: "+res.Error.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "recorded",
		"data": data})
}

// storedExpState returns the self-reported state for one experiment, or nil.
//
// DISK WINS when it has rows: an operator-shared app runs in the daemon's own
// HOME, so identity can read that ledger directly and it is the freshest copy.
// The DB is the fallback for everything identity cannot see — which is every
// tenant install.
// operatorStateSub is the user_sub operator-scope cycles report experiment
// state under (LumidOS LUMID_STATE_SUB). Not a user.
const operatorStateSub = "operator"

// sharedExpState swaps in the centrally measured state for a `shared`
// experiment, when there is one; otherwise the tenant's own state stands.
func sharedExpState(d *expDecl, app string, st map[string]any) map[string]any {
	if d == nil || !d.Shared || app == "" || common.DB == nil {
		return st
	}
	op := storedExpState(operatorStateSub, app, d.ID)
	if op == nil {
		return st
	}
	op["shared"] = true
	return op
}

func storedExpState(userSub, app, experimentID string) map[string]any {
	if common.DB == nil {
		return nil
	}
	var row models.MeAppExperiment
	q := common.DB.Where("user_sub = ? AND app = ? AND experiment_id = ?",
		userSub, app, experimentID).First(&row)
	if q.Error != nil || row.State == "" {
		return nil
	}
	var st map[string]any
	if json.Unmarshal([]byte(row.State), &st) != nil {
		return nil
	}
	// WHEN this was computed, not just what it says. The bridge only fires from
	// refresh_for_cycle, i.e. once per loop RUN, so a quiet experiment serves a
	// number that is arbitrarily old with nothing to say so. Measured 2026-09-09
	// for a3f48236: judge_panel_parity held 52 rows on the scheduler volume
	// against n=17 here, and kol_alpha 12 against 2 — both last pushed
	// 2026-09-05. The panel and the chat both quoted the stale figure as
	// current. Serving the timestamp lets a reader (and `list_experiments`)
	// tell "no results" from "no results SINCE".
	if st != nil && !row.UpdatedAt.IsZero() {
		st["state_updated_at"] = row.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return st
}

// experimentIDSet is the set of ids in an experiments listing.
func experimentIDSet(exps []gin.H) map[string]bool {
	set := map[string]bool{}
	for _, e := range exps {
		if id, _ := e["id"].(string); id != "" {
			set[id] = true
		}
	}
	return set
}

// appInstalledBy: the user has a completed install of the app.
func appInstalledBy(userID, app string) bool {
	for _, a := range tenantInstalledAppNames(userID) {
		if a == app {
			return true
		}
	}
	return false
}
