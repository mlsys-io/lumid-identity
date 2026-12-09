package handler

// A workflow's step graph (2026-12-09): `steps.workflows` items are NODES —
// a service, another workflow, one Lumilake op, a Python command or a whole
// drawn graph — joined by `needs`, each with optional timeout_s / retries /
// on_failure. Go twin of LumidOS sdk/apps/spec_v2.py (NODE_KINDS …
// chain_graph_errors): same forms, same rules, so a spec identity saves is
// one LumidOS runs, and testdata/spec_v2_dag.yaml translates the same on both
// sides. Identity only writes the run intent; LumidOS walks the graph.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	stepNodeKinds    = []string{"module", "use", "op", "python", "dag"}
	stepNodeSettings = []string{"needs", "timeout_s", "retries", "on_failure"}
	stepOnFailure    = []string{"stop", "skip", "continue"}
	// The Lumilake ops a node may be: the ones Lumilake accepts as a graph's
	// only op (a lone FormatOp / MessageOp / DataOp is refused; a terminal
	// LambdaOp can't be an output — Python is its own node kind). Each is a
	// op identity's drafts know (TestStepNodeOpsAreDraftOps).
	stepNodeOps = []string{"LLMChatOp", "LLMVisionOp", "LLMCompletionOp", "ClassificationOp",
		"EmbeddingOp", "ImageGenerationOp", "DataRetrievalOp"}
	// The keys each node form takes. A nested workflow runs in-process, so it
	// can't be killed: no timeout_s (refused in words rather than ignored).
	stepNodeKeys = map[string][]string{
		"module": {"module", "id", "inputs", "needs", "timeout_s", "retries", "on_failure"},
		"use":    {"use", "inputs", "needs", "retries", "on_failure"},
		"op":     {"op", "id", "inputs", "needs", "timeout_s", "retries", "on_failure"},
		"python": {"python", "id", "inputs", "needs", "timeout_s", "retries", "on_failure"},
		"dag":    {"dag", "id", "inputs", "needs", "timeout_s", "retries", "on_failure"},
	}
	stepPyNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	// A reference anywhere in a value (LumidOS spec_v2.REF_IN_TEXT): {{ prev.<name> }},
	// {{ args.<name> }}, {{ steps.<id>.<name> }} or {{ steps.<id> }} (all of that
	// step's results). Text may hold several (2026-12-09: an LLM step reads
	// "Summarize: {{ steps.simulate }}"). An empty second group = no name.
	stepRefInTextRe = regexp.MustCompile(`\{\{\s*(prev|args|steps\.[A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_]+))?\s*\}\}`)
)

func inStrings(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// stepNodeKind is which form a `steps.workflows` mapping is: the first node
// key it has, else "use".
func stepNodeKind(m map[string]any) string {
	for _, k := range stepNodeKinds {
		if _, has := m[k]; has {
			return k
		}
	}
	return "use"
}

// stepDagName: "workflows/trace_stats.yaml" → "trace_stats" (a bare name as is).
func stepDagName(v any) string {
	d := strings.TrimSpace(specStr(v))
	if strings.HasSuffix(d, ".yaml") || strings.HasSuffix(d, ".yml") {
		b := filepath.Base(d)
		return strings.TrimSuffix(b, filepath.Ext(b))
	}
	return d
}

func stageID(st map[string]any) string { return specStr(st["loop"]) }

// stageParents: each stage's parents by id — its needs, else the stage listed
// before it (none for the first).
func stageParents(stages []map[string]any) map[string][]string {
	out := map[string][]string{}
	prev := ""
	for _, st := range stages {
		sid := stageID(st)
		if l, ok := st["needs"].([]any); ok {
			ps := make([]string, 0, len(l))
			for _, n := range l {
				ps = append(ps, specStr(n))
			}
			out[sid] = ps
		} else if prev != "" {
			out[sid] = []string{prev}
		} else {
			out[sid] = []string{}
		}
		prev = sid
	}
	return out
}

// stageOrder is a run order (every parent first, else the order written —
// Kahn, stable), or an error in words for an unknown parent or a circle.
func stageOrder(stages []map[string]any) ([]int, error) {
	parents := stageParents(stages)
	ids := make([]string, len(stages))
	pos := map[string]bool{}
	for i, st := range stages {
		ids[i] = stageID(st)
		pos[ids[i]] = true
	}
	for _, sid := range ids {
		for _, p := range parents[sid] {
			if !pos[p] {
				return nil, fmt.Errorf("step %q needs %q, which is not a step of this workflow", sid, p)
			}
			if p == sid {
				return nil, fmt.Errorf("step %q needs itself", sid)
			}
		}
	}
	done := map[string]bool{}
	var order []int
	for len(order) < len(ids) {
		next := -1
		for i, sid := range ids {
			if done[sid] {
				continue
			}
			ready := true
			for _, p := range parents[sid] {
				if !done[p] {
					ready = false
					break
				}
			}
			if ready {
				next = i
				break
			}
		}
		if next < 0 {
			return nil, fmt.Errorf("the steps wait on each other in a circle: %s", strings.Join(stagesOnCircle(ids, done, parents), " → "))
		}
		done[ids[next]] = true
		order = append(order, next)
	}
	return order, nil
}

// stagesOnCircle: of the steps not yet done, the ones on a circle (a step
// that only waits for one is left out — "a → c → hi" named hi, which merely
// came after it), in the order written.
func stagesOnCircle(ids []string, done map[string]bool, parents map[string][]string) []string {
	var out []string
	for _, sid := range ids {
		if done[sid] {
			continue
		}
		seen := map[string]bool{}
		stack := append([]string{}, parents[sid]...)
		for len(stack) > 0 {
			p := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if p == sid {
				out = append(out, sid)
				break
			}
			if seen[p] || done[p] {
				continue
			}
			seen[p] = true
			stack = append(stack, parents[p]...)
		}
	}
	return out
}

// stageSinks: the stages no other stage needs, in the order written.
func stageSinks(stages []map[string]any) []string {
	parents := stageParents(stages)
	used := map[string]bool{}
	for _, ps := range parents {
		for _, p := range ps {
			used[p] = true
		}
	}
	out := []string{}
	for _, st := range stages {
		if !used[stageID(st)] {
			out = append(out, stageID(st))
		}
	}
	return out
}

// feedbackMeasureStages: a workflow's measurements (feedback[].module) as
// stages {loop, module, inputs?} (LumidOS spec_v2.feedback_measures).
func feedbackMeasureStages(w map[string]any) []map[string]any {
	var out []map[string]any
	for _, f := range asList(w["feedback"]) {
		fm := asMap(f)
		mod := strings.TrimSpace(specStr(fm["module"]))
		if fm == nil || mod == "" {
			continue
		}
		sid := strings.TrimSpace(specStr(fm["step"]))
		if sid == "" {
			sid = moduleStageID(mod)
		}
		st := map[string]any{"loop": sid, "module": mod}
		if in := asMap(fm["inputs"]); len(in) > 0 {
			st["inputs"] = in
		}
		out = append(out, st)
	}
	return out
}

// measuredAfter: the ids of a workflow's own steps that run AFTER its
// measurement — those that need a measurement's step id, and every step that
// needs one of those (LumidOS spec_v2.measured_after).
func measuredAfter(own, measures []map[string]any) map[string]bool {
	ownIDs := map[string]bool{}
	for _, st := range own {
		ownIDs[stageID(st)] = true
	}
	roots := map[string]bool{}
	for _, m := range measures {
		if !ownIDs[stageID(m)] {
			roots[stageID(m)] = true
		}
	}
	after := map[string]bool{}
	if len(roots) == 0 {
		return after
	}
	parents := stageParents(own)
	for changed := true; changed; {
		changed = false
		for _, st := range own {
			sid := stageID(st)
			if after[sid] {
				continue
			}
			for _, p := range parents[sid] {
				if roots[p] || after[p] {
					after[sid] = true
					changed = true
					break
				}
			}
		}
	}
	return after
}

// chainWithMeasures: the graph a measured workflow runs (LumidOS
// spec_v2.chain_with_measures, for steps that run after the measurement):
// the other steps with their parents written out, then the measurements (the
// first waits for those steps' ends), then the steps after them.
func chainWithMeasures(own, measures []map[string]any, after map[string]bool) []map[string]any {
	parents := stageParents(own)
	pin := func(st map[string]any) map[string]any {
		c := map[string]any{}
		for k, v := range st {
			c[k] = v
		}
		needs := []any{}
		for _, p := range parents[stageID(st)] {
			needs = append(needs, p)
		}
		c["needs"] = needs
		return c
	}
	var before, later []map[string]any
	for _, st := range own {
		if after[stageID(st)] {
			later = append(later, pin(st))
		} else {
			before = append(before, pin(st))
		}
	}
	out := append([]map[string]any{}, before...)
	for i, m := range measures {
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		if i == 0 {
			needs := []any{}
			for _, p := range stageSinks(before) {
				needs = append(needs, p)
			}
			c["needs"] = needs
		}
		out = append(out, c)
	}
	return append(out, later...)
}

// stageAncestors: every stage's ancestors (parents, their parents, …) by id.
func stageAncestors(stages []map[string]any) map[string]map[string]bool {
	parents := stageParents(stages)
	memo := map[string]map[string]bool{}
	var walk func(sid string, seen map[string]bool) map[string]bool
	walk = func(sid string, seen map[string]bool) map[string]bool {
		if a, ok := memo[sid]; ok {
			return a
		}
		acc := map[string]bool{}
		for _, p := range parents[sid] {
			if seen[p] {
				continue
			}
			acc[p] = true
			next := map[string]bool{p: true}
			for k := range seen {
				next[k] = true
			}
			for k := range walk(p, next) {
				acc[k] = true
			}
		}
		memo[sid] = acc
		return acc
	}
	for _, st := range stages {
		walk(stageID(st), map[string]bool{})
	}
	return memo
}

// chainGraphErrors is everything wrong with one workflow's step graph, in
// words (LumidOS spec_v2.chain_graph_errors). Two services under one name are
// left to specModulesError, which already says so.
func chainGraphErrors(w map[string]any) []error {
	raw, ok := asMap(w["steps"])["workflows"].([]any)
	if !ok {
		return nil
	}
	wid := specStr(w["id"])
	if wid == "" {
		wid = specStr(w["name"])
	}
	var errs []error
	bad := func(f string, a ...any) {
		errs = append(errs, fmt.Errorf("workflow %q: "+f, append([]any{wid}, a...)...))
	}
	for n, s := range raw {
		i := n + 1
		m := asMap(s)
		if m == nil {
			continue
		}
		var forms []string
		for _, k := range stepNodeKinds {
			if _, has := m[k]; has {
				forms = append(forms, k)
			}
		}
		if len(forms) > 1 {
			bad("step %d is one of %s, not %s", i, strings.Join(stepNodeKinds, ", "), strings.Join(forms, " and "))
			continue
		}
		kind := stepNodeKind(m)
		var extra []string
		for k := range m {
			if !inStrings(stepNodeKeys[kind], k) {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		if kind == "use" && inStrings(extra, "timeout_s") {
			bad("step %d runs another workflow, which can't be timed out — set the timeout on that workflow's own steps", i)
			kept := extra[:0]
			for _, k := range extra {
				if k != "timeout_s" {
					kept = append(kept, k)
				}
			}
			extra = kept
		}
		if len(extra) > 0 {
			allowed := append([]string{}, stepNodeKeys[kind]...)
			sort.Strings(allowed)
			bad("step %d has %s, which a %s step doesn't take (%s)", i, strings.Join(extra, ", "), kind, strings.Join(allowed, ", "))
		}
		if kind == "op" || kind == "python" || kind == "dag" {
			if !moduleStageIDRe.MatchString(specStr(m["id"])) {
				bad("step %d needs an id, a short slug", i)
			}
		}
		if kind == "op" {
			name, _ := asMap(m["op"])["op"].(string)
			if !inStrings(stepNodeOps, name) {
				bad("step %d's op %q can't run as a step on its own (one of %s)", i, name, strings.Join(stepNodeOps, ", "))
			}
		}
		if kind == "python" && !stepPyNameRe.MatchString(strings.TrimSpace(specStr(m["python"]))) {
			bad("step %d's python names commands/<name>.py by its name", i)
		}
		if kind == "dag" && stepDagName(m["dag"]) == "" {
			bad("step %d's dag names a file in workflows/", i)
		}
		if t, has := m["timeout_s"]; has && kind != "use" {
			var f float64
			ok := true
			switch v := t.(type) {
			case int:
				f = float64(v)
			case int64:
				f = float64(v)
			case uint64:
				f = float64(v)
			case float64:
				f = v
			default:
				ok = false
			}
			if !ok || f < 1 || f > 3600 {
				bad("step %d's timeout_s is seconds, 1 to 3600", i)
			}
		}
		if r, has := m["retries"]; has {
			v, ok := r.(int)
			if !ok || v < 0 || v > 3 {
				bad("step %d's retries is 0 to 3", i)
			}
		}
		if f, has := m["on_failure"]; has {
			v, ok := f.(string)
			if !ok || !inStrings(stepOnFailure, v) {
				bad("step %d's on_failure is one of %s", i, strings.Join(stepOnFailure, ", "))
			}
		}
		if nd, has := m["needs"]; has {
			l, ok := nd.([]any)
			for _, x := range l {
				if v, isStr := x.(string); !isStr || v == "" {
					ok = false
				}
			}
			if !ok {
				bad("step %d's needs is a list of step ids", i)
			}
		}
	}
	if len(errs) > 0 {
		return errs
	}
	stages, _ := chainStages(w)
	count := map[string]int{}
	allModules := map[string]bool{}
	for _, st := range stages {
		sid := stageID(st)
		if count[sid] == 0 {
			allModules[sid] = true
		}
		count[sid]++
		if specStr(st["module"]) == "" {
			allModules[sid] = false
		}
	}
	var dup, rest []string
	for sid, c := range count {
		if c > 1 && sid != "" {
			dup = append(dup, sid)
			if !allModules[sid] {
				rest = append(rest, sid)
			}
		}
	}
	if len(dup) > 0 {
		if len(rest) == 0 {
			return nil
		}
		sort.Strings(rest)
		bad("two steps are called %s; give each its own id", strings.Join(rest, ", "))
		return errs
	}
	// Steps that run after the measurement (they need its step id): the graph
	// checked is the one LumidOS translates, measurements included.
	full, checked := stages, stages
	if _, explicit := w["engine"].(map[string]any); !explicit {
		measures := feedbackMeasureStages(w)
		if after := measuredAfter(stages, measures); len(after) > 0 {
			var clash []string
			for _, m := range measures {
				if count[stageID(m)] > 0 {
					clash = append(clash, stageID(m))
				}
			}
			if len(clash) > 0 {
				sort.Strings(clash)
				bad("a step is called %s, like its measurement; give the step its own id", strings.Join(clash, ", "))
				return errs
			}
			full = chainWithMeasures(stages, measures, after)
			checked = append(append([]map[string]any{}, stages...), measures...)
		}
	}
	if _, err := stageOrder(full); err != nil {
		bad("%s", err)
		return errs
	}
	parents := stageParents(full)
	anc := stageAncestors(full)
	for _, st := range checked {
		sid := stageID(st)
		in := asMap(st["inputs"])
		keys := specV2SortedKeys(in)
		for _, k := range keys {
			v, isStr := in[k].(string)
			if !isStr {
				continue
			}
			for _, mm := range stepRefInTextRe.FindAllStringSubmatch(v, -1) {
				src, name := mm[1], mm[2]
				if name == "" && (src == "prev" || src == "args") {
					bad("step %q's input %q reads {{ %s }} — say what: {{ %s.<name> }}", sid, k, src, src)
					continue
				}
				if src == "prev" && len(parents[sid]) != 1 {
					bad("step %q reads {{ prev.%s }} but has %d steps before it — name one: {{ steps.<id>.%s }}", sid, name, len(parents[sid]), name)
				}
				if strings.HasPrefix(src, "steps.") && !anc[sid][src[6:]] {
					bad("step %q's input %q reads step %q, which doesn't run before it", sid, k, src[6:])
				}
			}
		}
	}
	return errs
}
