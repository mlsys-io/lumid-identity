package handler

// A run's items, and two runs compared item by item (round 12, contracts C3 and
// C4, 2026-12-14).
//
//	GET /me/runs/items?app=&loop=&run=<ts>        (or ?run_id=scheduled:<app>:<loop>:<ts>)
//	  → {run_id, source, key?, instrument?, items, patterns, judge, count, cost_usd}
//	GET /me/apps/:app/compare?a=<run>&b=<run>     (a run: <ts>, <loop>:<ts> or a full run_id; loop= helps)
//	  → paired by item id, bootstrap by case (2000 draws, fixed seed): paired_delta, ci_low, ci_high,
//	    wins, losses, ties, n_pairs, cases, cost_a, cost_b, …; 409 in words when the judges differ.
//
// Items (C3: {id: "<case>/<q>", case, q, type, score 0..1, …}) come from the
// run's measurements — the latest one whose result carries items (inline, or
// items_file kept in measure_items) — and otherwise from the run's own
// self-reported outputs (me_app_runs.outputs), so any app can emit them.
// Both reads are the caller's own: a run of someone else's is never found.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	pairedDraws    = 2000
	pairedSeed     = 20261128 // MBB's _paired SEED: the same rows give the same interval every time
	pairedTie      = 0.005    // MBB's TIE_PP (0.5 points) on the 0..1 score
	pairedMinCases = 5        // fewer cases: no interval (a cluster bootstrap is degenerate)
	pairedAlpha    = 0.05
)

var runTSParamRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// runItems is what one run's items read gave.
type runItems struct {
	RunID      string
	Source     string // measurement | run | ""
	Key        string
	Instrument string
	Items      []map[string]any
	Patterns   any
	Judge      any
	CostUSD    float64
	Note       string
}

func decodeNumbered(s string, v any) error {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	return dec.Decode(v)
}

func itemList(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m, isMap := x.(map[string]any); isMap {
			out = append(out, m)
		}
	}
	return out
}

// readRunItems finds the items of the caller's run `runID`.
func readRunItems(sub, runID string) runItems {
	out := runItems{RunID: runID}
	var reqs []models.MeasureRequest
	common.DB.Where("user_sub = ? AND run_id = ?", sub, runID).Order("id DESC").Limit(200).Find(&reqs)
	rates := currentRates()
	seen := map[string]bool{}
	for _, req := range reqs {
		if seen[req.Key] {
			continue
		}
		seen[req.Key] = true
		var row models.MeasureResult
		if common.DB.First(&row, "mkey = ?", req.Key).Error != nil {
			continue
		}
		// What the run paid: measurements it ran (reused ones cost it nothing).
		charged := row.ChargedRequestID == req.ID ||
			(row.ChargedRequestID == 0 && (req.Outcome == "submitted" || req.Outcome == "fresh"))
		if charged {
			gpu, cpu := 0.0, 0.0
			if row.GPUS != nil {
				gpu = *row.GPUS
			}
			if row.CPUS != nil {
				cpu = *row.CPUS
			}
			out.CostUSD += rates.cost(gpu, cpu, row.GPUType)
			if row.CostUSD != nil {
				out.CostUSD += *row.CostUSD
			}
		}
		if out.Source != "" || row.Status != "succeeded" {
			continue
		}
		var res map[string]any
		if decodeNumbered(row.Result, &res) != nil {
			continue
		}
		value, _ := res["value"].(map[string]any)
		if value == nil {
			continue
		}
		_, inline := value["items"]
		file, _ := value["items_file"].(string)
		if !inline && file == "" {
			continue
		}
		out.Source, out.Key, out.Instrument = "measurement", row.Key, row.Instrument
		out.Patterns, out.Judge = value["patterns"], value["judge"]
		if inline {
			out.Items = itemList(value["items"])
		} else {
			var spill models.MeasureItems
			var list []any
			if common.DB.First(&spill, "mkey = ?", row.Key).Error == nil && decodeNumbered(spill.Items, &list) == nil {
				out.Items = itemList(list)
			} else {
				out.Note = "the run's items were written to " + file + ", which lum.id does not hold"
			}
		}
	}
	out.CostUSD = math.Round(out.CostUSD*1e6) / 1e6
	if out.Source != "" {
		return out
	}
	// The run's own outputs (a step that emitted items itself).
	parts := strings.SplitN(runID, ":", 4)
	if len(parts) != 4 {
		return out
	}
	at, valid := runTS(parts[3])
	if !valid {
		return out
	}
	var run models.MeAppRun
	if common.DB.Where("user_sub = ? AND app = ? AND `loop` = ? AND run_ts = ?", sub, parts[1], parts[2], at.Unix()).
		First(&run).Error != nil || run.Outputs == "" {
		return out
	}
	var outputs map[string]any
	if decodeNumbered(run.Outputs, &outputs) != nil {
		return out
	}
	holder := outputs
	if _, has := outputs["items"]; !has {
		holder = nil
		keys := make([]string, 0, len(outputs))
		for k := range outputs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m, isMap := outputs[k].(map[string]any); isMap {
				if _, has := m["items"]; has {
					holder = m
					break
				}
			}
		}
	}
	if holder != nil {
		out.Source = "run"
		out.Items, out.Patterns, out.Judge = itemList(holder["items"]), holder["patterns"], holder["judge"]
	}
	return out
}

// runIDParam builds a run id from app + loop + run (a ts, "<loop>:<ts>" or a
// full run id). When the loop is not given, the caller's one run of the app
// with that ts is used. why != "" is a refusal in words.
func runIDParam(sub, app, loop, run string) (string, int, string) {
	run = strings.TrimSpace(run)
	if strings.HasPrefix(run, "scheduled:") {
		a, _, valid := runOf(run)
		if !valid {
			return "", http.StatusBadRequest, "a run id is scheduled:<app>:<workflow>:<ts>"
		}
		if app != "" && a != app {
			return "", http.StatusBadRequest, "run " + run + " is not a run of " + app
		}
		return run, 0, ""
	}
	if i := strings.LastIndex(run, ":"); i > 0 && loop == "" {
		loop, run = run[:i], run[i+1:]
	}
	if !slugRe.MatchString(app) || !runTSParamRe.MatchString(run) || (loop != "" && !slugRe.MatchString(loop)) {
		return "", http.StatusBadRequest, "give app, and the run as <ts>, <workflow>:<ts> or a full run id"
	}
	if loop != "" {
		return "scheduled:" + app + ":" + loop + ":" + run, 0, ""
	}
	var ids []string
	common.DB.Model(&models.MeasureRequest{}).Distinct("run_id").
		Where("user_sub = ? AND run_id LIKE ?", sub, "scheduled:"+escapeLike(app)+":%:"+escapeLike(run)).
		Limit(5).Pluck("run_id", &ids)
	switch len(ids) {
	case 0:
		return "", http.StatusNotFound, "you have no run " + run + " of " + app
	case 1:
		return ids[0], 0, ""
	}
	return "", http.StatusBadRequest, "two workflows of " + app + " have a run " + run + "; say which with loop="
}

// MeRunItems: GET /me/runs/items — a run's items, patterns and judge.
func MeRunItems(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	run := c.Query("run_id")
	if run == "" {
		run = c.Query("run")
	}
	runID, code, why := runIDParam(sub, strings.TrimSpace(c.Query("app")), strings.TrimSpace(c.Query("loop")), run)
	if why != "" {
		fail(c, code, 1000+code, why)
		return
	}
	got := readRunItems(sub, runID)
	if got.Source == "" {
		words := "this run has no items (none of its measurements or steps reported any)"
		if got.Note != "" {
			words = got.Note
		}
		fail(c, http.StatusNotFound, 1404, words)
		return
	}
	out := gin.H{"run_id": got.RunID, "source": got.Source, "items": got.Items, "patterns": got.Patterns,
		"judge": got.Judge, "count": len(got.Items), "cost_usd": got.CostUSD}
	if got.Patterns == nil {
		out["patterns"] = []any{}
	}
	if got.Key != "" {
		out["key"], out["instrument"] = got.Key, got.Instrument
	}
	if got.Note != "" {
		out["note"] = got.Note
	}
	ok(c, "", out)
}

// ── Compare ──────────────────────────────────────────────────────────────

// judgeFingerprint: which rubric graded a run — its outputs' judge.prompt_sha
// (MBB's rubric fingerprint, which carries its RUBRIC_REV), else the sha in its
// items' judge labels ("claude-sonnet-4-6 · judge <sha>"), else the labels
// themselves. "" when it names none. words describe it for a refusal.
func judgeFingerprint(judge any, items []map[string]any) (fp, words string) {
	if m, isMap := judge.(map[string]any); isMap && len(m) > 0 {
		words = strings.TrimSpace(fmt.Sprint(m["model"]))
		if m["model"] == nil {
			words = "a judge"
		}
		if sha := strings.TrimSpace(fmt.Sprint(m["prompt_sha"])); m["prompt_sha"] != nil && sha != "" {
			short := sha
			if len(short) > 8 {
				short = short[:8]
			}
			words += " · judge " + short
			if m["panel"] != nil {
				words += " · panel " + fmt.Sprint(m["panel"])
			}
			return sha, words
		}
		s, _ := canonicalJSON(m)
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])[:12], words
	}
	labels, shas := map[string]bool{}, map[string]bool{}
	for _, it := range items {
		j, _ := it["judge"].(string)
		if j = strings.TrimSpace(j); j == "" {
			continue
		}
		labels[j] = true
		if i := strings.LastIndex(j, "judge "); i >= 0 {
			if f := strings.Fields(j[i+len("judge "):]); len(f) > 0 {
				shas[strings.TrimRight(f[0], "…")] = true
			}
		}
	}
	if len(labels) == 0 {
		return "", ""
	}
	names := make([]string, 0, len(labels))
	for j := range labels {
		names = append(names, j)
	}
	sort.Strings(names)
	words = strings.Join(names, "; ")
	if len(shas) == 1 && len(shas) == len(labels) {
		for sha := range shas {
			return sha, words
		}
	}
	h := sha256.Sum256([]byte(words))
	return hex.EncodeToString(h[:])[:12], words
}

// sameJudge: equal fingerprints, or a short sha (an item label's) that begins
// the other's full one.
func sameJudge(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	return len(a) >= 6 && strings.HasPrefix(b, a)
}

func itemScore(it map[string]any) (float64, bool) {
	switch v := it["score"].(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	case int:
		return float64(v), true
	}
	return 0, false
}

func itemCase(it map[string]any) string {
	if c, _ := it["case"].(string); c != "" {
		return c
	}
	id, _ := it["id"].(string)
	if i := strings.Index(id, "/"); i > 0 {
		return id[:i]
	}
	return id
}

// quantile: linear interpolation between order statistics (MBB's _quantile).
func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	ys := append([]float64(nil), xs...)
	sort.Float64s(ys)
	k := float64(len(ys)-1) * q
	lo := int(k)
	hi := lo + 1
	if hi > len(ys)-1 {
		hi = len(ys) - 1
	}
	return ys[lo] + (ys[hi]-ys[lo])*(k-float64(lo))
}

func round4(x float64) float64 { return math.Round(x*1e4) / 1e4 }

// pairedCompare pairs a's and b's items by id (delta = b − a) and bootstraps
// the mean delta by case, MBB's _paired rule (pure).
func pairedCompare(a, b []map[string]any, trials int) gin.H {
	byID := func(items []map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, it := range items {
			if id, _ := it["id"].(string); id != "" {
				if _, scored := itemScore(it); scored {
					out[id] = it
				}
			}
		}
		return out
	}
	ia, ib := byID(a), byID(b)
	var ids []string
	onlyA, onlyB := 0, 0
	for id := range ia {
		if _, both := ib[id]; both {
			ids = append(ids, id)
		} else {
			onlyA++
		}
	}
	for id := range ib {
		if _, both := ia[id]; !both {
			onlyB++
		}
	}
	sort.Strings(ids)
	out := gin.H{"n_pairs": len(ids), "only_a": onlyA, "only_b": onlyB, "unit": "score (0 to 1)", "tie": pairedTie}
	if len(ids) == 0 {
		return out
	}
	byCase := map[string][]float64{}
	byType := map[string][]float64{}
	sum := 0.0
	wins, losses, ties := 0, 0, 0
	for _, id := range ids {
		sa, _ := itemScore(ia[id])
		sb, _ := itemScore(ib[id])
		d := sb - sa
		sum += d
		switch {
		case d >= pairedTie:
			wins++
		case d <= -pairedTie:
			losses++
		default:
			ties++
		}
		cs := itemCase(ib[id])
		byCase[cs] = append(byCase[cs], d)
		if t, _ := ib[id]["type"].(string); t != "" {
			byType[t] = append(byType[t], d)
		}
	}
	cases := make([]string, 0, len(byCase))
	for cs := range byCase {
		cases = append(cases, cs)
	}
	sort.Strings(cases)
	if trials < 1 {
		trials = 1
	}
	out["paired_delta"], out["wins"], out["losses"], out["ties"] = round4(sum/float64(len(ids))), wins, losses, ties
	out["cases"], out["trials"] = len(cases), trials
	if len(cases) < pairedMinCases {
		out["ci_withheld"] = true
		out["ci_reason"] = fmt.Sprintf("too few cases for an interval (%d of the %d needed)", len(cases), pairedMinCases)
	} else {
		adj := pairedAlpha / float64(trials)
		rng := rand.New(rand.NewSource(pairedSeed))
		boots := make([]float64, 0, pairedDraws)
		for range pairedDraws {
			total, n := 0.0, 0
			for range cases {
				for _, d := range byCase[cases[rng.Intn(len(cases))]] {
					total += d
					n++
				}
			}
			boots = append(boots, total/float64(n))
		}
		out["ci_low"], out["ci_high"] = round4(quantile(boots, adj/2)), round4(quantile(boots, 1-adj/2))
	}
	if len(byType) > 0 {
		types := gin.H{}
		worst := math.Inf(1)
		for t, ds := range byType {
			s := 0.0
			for _, d := range ds {
				s += d
			}
			m := s / float64(len(ds))
			types[t] = gin.H{"n": len(ds), "delta": round4(m)}
			worst = math.Min(worst, m)
		}
		out["by_type"], out["worst_type_delta"] = types, round4(worst)
	}
	return out
}

// MeAppCompare: GET /me/apps/:app/compare?a=&b= — b against a on the items both
// runs share, graded by the same judge.
func MeAppCompare(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app, loop := strings.TrimSpace(c.Param("app")), strings.TrimSpace(c.Query("loop"))
	if c.Query("a") == "" || c.Query("b") == "" {
		fail(c, http.StatusBadRequest, 1400, "give the two runs to compare as a= and b=")
		return
	}
	var runs [2]runItems
	for i, q := range []string{"a", "b"} {
		runID, code, why := runIDParam(sub, app, loop, c.Query(q))
		if why != "" {
			fail(c, code, 1000+code, q+": "+why)
			return
		}
		runs[i] = readRunItems(sub, runID)
		if runs[i].Source == "" {
			fail(c, http.StatusNotFound, 1404, fmt.Sprintf("run %s has no items to compare (none of its "+
				"measurements or steps reported any)", runID))
			return
		}
	}
	fa, wa := judgeFingerprint(runs[0].Judge, runs[0].Items)
	fb, wb := judgeFingerprint(runs[1].Judge, runs[1].Items)
	if !sameJudge(fa, fb) {
		if wa == "" {
			wa = "no judge named"
		}
		if wb == "" {
			wb = "no judge named"
		}
		fail(c, http.StatusConflict, 1409, fmt.Sprintf("These two runs were graded by different judges "+
			"(a: %s; b: %s), so their scores can't be compared. Run both versions again with the same judge.", wa, wb))
		return
	}
	trials := 1
	if n, err := strconv.Atoi(c.Query("trials")); err == nil && n > 1 && n <= 1000 {
		trials = n
	}
	out := pairedCompare(runs[0].Items, runs[1].Items, trials)
	if n, _ := out["n_pairs"].(int); n == 0 {
		fail(c, http.StatusConflict, 1409, "These two runs share no questions, so there is nothing to pair. "+
			"Run the version on the same scope as the other run.")
		return
	}
	out["app"], out["a"], out["b"] = app, runs[0].RunID, runs[1].RunID
	out["cost_a"], out["cost_b"] = runs[0].CostUSD, runs[1].CostUSD
	out["judge"] = gin.H{"fingerprint": fa, "words": wa}
	out["compared_at"] = time.Now().UTC().Format(time.RFC3339)
	ok(c, "", out)
}
