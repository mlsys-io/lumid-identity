package handler

// What a design may ask for, checked BEFORE it is submitted (Round 15, 2026-12-16).
//
// A tester's report: Max concurrency 999 or "abc" (the page says 1 to 64) was
// accepted, queued for a GPU and failed only after the run, with half a
// sentence; GB10 takes at most 0.5 of its memory, yet the form's defaults
// (0.7, 0.8, 0.9) were refused only once a run had waited its turn.
//
// Two things live here:
//
//   - mlsysCheckOverrides: the ranges of the decision variables every MLSys
//     exercise shares (hello-mlsys-agent simulator_profiles.py decision_space),
//     enforced in mlsysDesignPayload, so Simulate and a GPU run refuse a bad
//     value at submit with "Max concurrency must be between 1 and 64".
//   - the GPU list (GET /me/measure/gpus) and check (POST /me/measure/gpu-check):
//     which cards a GPU run can ask for, where each is, and what a design may
//     set on it (a unified-memory card shares its memory with the host, so
//     vLLM may take only part of it), so a form can say so before Run.
//
// Nothing here replaces the simulator's own check (mlab validate_candidate);
// it only answers earlier, in plain words.

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// mlsysRange is one decision variable's allowed span and its name in words.
type mlsysRange struct {
	Label    string
	Min, Max float64
}

// mlsysOverrideRanges: the spans of hello-mlsys-agent's decision_space that
// are the same in every exercise (9.1 fixes max_concurrency at 1; the
// simulator's own check still refuses 2 there).
var mlsysOverrideRanges = map[string]mlsysRange{
	"serving.max_concurrency":        {"Max concurrency", 1, 64},
	"serving.gpu_memory_utilization": {"GPU memory share", 0.5, 0.95},
	"serving.chunked_prefill_tokens": {"Prefill chunk (tokens)", 64, 4096},
	"serving.kv_fraction":            {"KV-cache share", 0.1, 0.9},
	"deployments.context_tokens":     {"Context length (tokens)", 512, 40960},
}

// words: "Max concurrency must be between 1 and 64".
func (r mlsysRange) words() string {
	return fmt.Sprintf("%s must be between %s and %s", r.Label,
		strconv.FormatFloat(r.Min, 'g', -1, 64), strconv.FormatFloat(r.Max, 'g', -1, 64))
}

// mlsysNumber reads a decision value as a number: a JSON number, or text that
// is one ("16" from a form). ok is false for anything else ("abc", true, a list).
func mlsysNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case float64:
		return t, !math.IsNaN(t) && !math.IsInf(t, 0)
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

// mlsysOverridesMap reads `overrides`: an object, or the JSON text of one.
// Text that is not an object reads as no map (the simulator words it).
func mlsysOverridesMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case string:
		s := strings.TrimSpace(t)
		if !strings.HasPrefix(s, "{") {
			return nil
		}
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) != nil {
			return nil
		}
		return m
	}
	return nil
}

// mlsysCheckOverrides refuses a value outside the range of a decision variable
// it knows, in words. A key it does not know is left to the simulator.
func mlsysCheckOverrides(overrides any) error {
	m := mlsysOverridesMap(overrides)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// deployments[1].context_tokens is deployments.context_tokens for one deployment.
		generic := k
		if i := strings.Index(k, "["); i > 0 {
			if j := strings.Index(k, "]."); j > i {
				generic = k[:i] + "." + k[j+2:]
			}
		}
		r, known := mlsysOverrideRanges[generic]
		if !known {
			continue
		}
		if n, isNum := mlsysNumber(m[k]); !isNum || n < r.Min || n > r.Max {
			return fmt.Errorf("%s", r.words())
		}
	}
	return nil
}

// ── The GPUs a run can ask for ──

// mlsysGPU is one card a GPU run can be sent to.
type mlsysGPU struct {
	// Gpu is the name the form sends (`gpu` input); FlowMesh matches it as a
	// case-insensitive part of the card's name.
	Gpu   string `json:"gpu"`
	Name  string `json:"name"`
	Site  string `json:"site"`
	Where string `json:"where"`
	// Profile is the simulator profile that models this card, when there is one.
	Profile string  `json:"profile,omitempty"`
	MemGiB  float64 `json:"memory_gib"`
	// Unified: the card shares its memory with the host, so vLLM may take only
	// MaxMemoryShare of it (a kernel OOM there takes the whole box down).
	Unified        bool    `json:"unified_memory"`
	MinMemoryShare float64 `json:"min_memory_share"`
	MaxMemoryShare float64 `json:"max_memory_share"`
	// Note: one sentence for the picker.
	Note string `json:"note,omitempty"`
}

// mlsysGPUs: office RTX cards, the home card, the office GX10s (GB10, unified
// memory: vllm_harness.UNIFIED_MAX_SHARE) and the AMD lab's Ryzen AI MAX+ 395
// (Radeon 8060S). Memory sizes are nominal.
var mlsysGPUs = []mlsysGPU{
	{Gpu: "RTX 5080", Name: "NVIDIA GeForce RTX 5080", Site: "office", Where: "Office", Profile: "protocol-v1.21", MemGiB: 16},
	{Gpu: "RTX 5090", Name: "NVIDIA GeForce RTX 5090", Site: "office", Where: "Office", MemGiB: 32},
	{Gpu: "RTX PRO 4000", Name: "NVIDIA RTX PRO 4000 Blackwell SFF", Site: "home", Where: "Home", MemGiB: 24},
	{Gpu: "GB10", Name: "NVIDIA GB10 (GX10)", Site: "office", Where: "Office", MemGiB: 120, Unified: true, MaxMemoryShare: 0.5,
		Note: "Its memory is shared with the machine, so a design may use at most half of it."},
	{Gpu: "Radeon 8060S", Name: "AMD Radeon 8060S (Ryzen AI MAX+ 395)", Site: "amd", Where: "AMD lab", Profile: "protocol-v1.22", MemGiB: 117,
		Unified: true, Note: "Use profile protocol-v1.22 for its limits."},
}

func init() {
	for i := range mlsysGPUs {
		g := &mlsysGPUs[i]
		g.MinMemoryShare = mlsysOverrideRanges["serving.gpu_memory_utilization"].Min
		if g.MaxMemoryShare == 0 {
			g.MaxMemoryShare = mlsysOverrideRanges["serving.gpu_memory_utilization"].Max
		}
	}
}

// mlsysGPUFor finds the card a `gpu` input names (a case-insensitive part of
// its name or label); nil for "any", a size, or a card not listed.
func mlsysGPUFor(gpu string) *mlsysGPU {
	want := strings.ToLower(strings.TrimSpace(gpu))
	if len(want) < 3 {
		return nil
	}
	for i := range mlsysGPUs {
		g := &mlsysGPUs[i]
		if strings.EqualFold(g.Gpu, want) || strings.Contains(strings.ToLower(g.Name), want) {
			return g
		}
	}
	return nil
}

// vllmDefaultMemoryShare is the share a design that does not set one runs with.
const vllmDefaultMemoryShare = 0.8

// mlsysGPUProblems: what is wrong with asking `g` to run a design with these
// overrides, before it is submitted. A card that shares memory with its host
// refuses a share above its cap, and a design that leaves the share unset runs
// at vLLM's 0.8 default, which it refuses too.
func mlsysGPUProblems(g *mlsysGPU, overrides any) []gin.H {
	if g == nil || !g.Unified || g.MaxMemoryShare >= mlsysOverrideRanges["serving.gpu_memory_utilization"].Max {
		return []gin.H{}
	}
	share := vllmDefaultMemoryShare
	set := false
	if v, has := mlsysOverridesMap(overrides)["serving.gpu_memory_utilization"]; has {
		if n, isNum := mlsysNumber(v); isNum {
			share, set = n, true
		}
	}
	if share <= g.MaxMemoryShare {
		return []gin.H{}
	}
	msg := fmt.Sprintf("On %s, GPU memory share must be at most %g (its memory is shared with the machine); this design asks %g",
		g.Gpu, g.MaxMemoryShare, share)
	if !set {
		msg = fmt.Sprintf("On %s, set GPU memory share to %g or less (its memory is shared with the machine); "+
			"left unset it runs at %g", g.Gpu, g.MaxMemoryShare, share)
	}
	return []gin.H{{"field": "serving.gpu_memory_utilization", "message": msg, "max": g.MaxMemoryShare}}
}

// mlsysGPUDefaultSeconds: a GPU run takes 2.5 to 5 minutes (tester, 2026-12-15);
// shown until enough runs have been timed.
var mlsysGPUDefaultSeconds = [2]float64{150, 300}

// mlsysGPUEstimate: how long a GPU run takes once it has a card (the median of
// the last runs that succeeded, from_runs of them), and how many are ahead in line.
func mlsysGPUEstimate() gin.H {
	est := gin.H{"min_seconds": mlsysGPUDefaultSeconds[0], "max_seconds": mlsysGPUDefaultSeconds[1], "from_runs": 0, "ahead": 0}
	if common.DB == nil {
		return est
	}
	var rows []models.MeasureResult
	common.DB.Select("admitted_at, settled_at").
		Where("instrument = ? AND status = ? AND admitted_at IS NOT NULL AND settled_at IS NOT NULL", "mlsys-sandbox", "succeeded").
		Order("settled_at DESC").Limit(serviceETASamples).Find(&rows)
	xs := []float64{}
	for _, r := range rows {
		if d := r.SettledAt.Sub(*r.AdmittedAt).Seconds(); d > 0 {
			xs = append(xs, d)
		}
	}
	if m := medianOf(xs); m != nil && len(xs) >= 3 {
		est["median_seconds"], est["from_runs"] = math.Round(*m), len(xs)
	}
	var ahead int64
	common.DB.Model(&models.MeasureResult{}).
		Where("instrument = ? AND status IN ?", "mlsys-sandbox", []string{"queued", "running"}).Count(&ahead)
	est["ahead"] = ahead
	return est
}

// MeMeasureGPUs — GET /me/measure/gpus: the cards a GPU run can ask for.
//
//	{"gpus": [{gpu, name, site, where, profile?, memory_gib, unified_memory,
//	           min_memory_share, max_memory_share, note?}],
//	 "sites": ["office","home","amd"],
//	 "estimate": {min_seconds, max_seconds, median_seconds?, from_runs, ahead}}
func MeMeasureGPUs(c *gin.Context) {
	if _, authed := measureCaller(c); !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	sites := []string{}
	seen := map[string]bool{}
	for _, g := range mlsysGPUs {
		if !seen[g.Site] {
			seen[g.Site] = true
			sites = append(sites, g.Site)
		}
	}
	ok(c, "", gin.H{"gpus": mlsysGPUs, "sites": sites, "estimate": mlsysGPUEstimate()})
}

// MeMeasureGPUCheck — POST /me/measure/gpu-check {gpu, site?, overrides?}: would
// this design be accepted on this card? Nothing is submitted or charged.
//
//	-> {"ok": bool, "gpu": {…the card, when known…}, "problems": [{field, message, max?}],
//	    "estimate": {…as above…}}
//
// A site that is not the card's is a problem too.
func MeMeasureGPUCheck(c *gin.Context) {
	if _, authed := measureCaller(c); !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var b struct {
		GPU       string `json:"gpu"`
		Site      string `json:"site"`
		Overrides any    `json:"overrides"`
	}
	dec := json.NewDecoder(c.Request.Body)
	dec.UseNumber()
	if dec.Decode(&b) != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return
	}
	g := mlsysGPUFor(b.GPU)
	problems := mlsysGPUProblems(g, b.Overrides)
	if err := mlsysCheckOverrides(b.Overrides); err != nil {
		problems = append([]gin.H{{"message": err.Error()}}, problems...)
	}
	if g != nil && b.Site != "" && b.Site != g.Site {
		problems = append(problems, gin.H{"field": "site",
			"message": fmt.Sprintf("%s is at %s, not %s", g.Gpu, g.Site, b.Site), "expected": g.Site})
	}
	data := gin.H{"ok": len(problems) == 0, "problems": problems, "estimate": mlsysGPUEstimate()}
	if g != nil {
		data["gpu"] = g
	}
	ok(c, "", data)
}
