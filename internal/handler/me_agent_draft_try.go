package handler

// Two fixes from one chat (2026-12-01, operator: "I wanted the new workflow
// (with city) to be executed. It picked the old workflow instead"):
//
//  1. draft_try — the chat can run the DRAFT the person is looking at, once,
//     on the fleet, with the inputs they named, saving nothing: what the
//     canvas's Try it does. Before, its only run tool ran the SAVED workflow of
//     that name, which here was a different, older workflow.
//  2. workflowInputProblem — a run of a saved workflow refuses arguments the
//     workflow doesn't take. `{city: Singapore}` was handed to a workflow with
//     no city input, silently ignored, and the chat then said it had been used.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	// Under Claude Code's MCP tool timeout (a 90 s wait timed out client-side
	// and the model resent the try, 2026-12-01); past it, the job id is read.
	draftTryWait   = 45 * time.Second
	draftTryPoll   = 3 * time.Second
	draftTryOutMax = 6000 // bytes of outputs handed back to the model
)

func draftTryToolDef() map[string]any {
	def := draftWorkflowToolDef()
	props := map[string]any{}
	for k, v := range def["input_schema"].(map[string]any)["properties"].(map[string]any) {
		switch k {
		case "steps", "fetch", "outputs", "title":
			props[k] = v
		}
	}
	props["steps_yaml"] = map[string]any{"type": "string", "description": "the draft's step graph as YAML (draft_workflow returns it as steps_yaml) — instead of steps"}
	props["inputs"] = map[string]any{"type": "object", "description": "the run's inputs by name, e.g. {\"city\": \"Singapore\"} (a list runs one row per value)"}
	props["site"] = map[string]any{"type": "string", "description": "fleet site; leave out for the default"}
	props["job_id"] = map[string]any{"type": "string", "description": "only this, to read a try that was still running"}
	return map[string]any{
		"name": "draft_try",
		"description": "Try a workflow DRAFT once on the fleet with the inputs given, saving nothing — what the canvas's Try it does. " +
			"Use it whenever the person wants to test or run a workflow that isn't created yet (the draft in the canvas): pass the same steps/fetch/outputs you gave draft_workflow (or its steps_yaml) plus inputs. " +
			"Never use workflow_run for a draft: that runs the SAVED workflow, which may be a different one. " +
			"Waits up to ~90 s; if it is still running it returns job_id — call draft_try again with just {job_id}.",
		"input_schema": map[string]any{"type": "object", "properties": props},
	}
}

// draftTryInputs merges the draft's declared defaults with the given values
// (given wins, per name) and makes each a list of rows, as Lumilake wants.
func draftTryInputs(given map[string]any, workflow string) map[string]any {
	out := map[string]any{}
	for k, v := range declaredWorkflowInputs(workflow) {
		out[k] = v
	}
	for k, v := range given {
		out[k] = v
	}
	for k, v := range out {
		switch x := v.(type) {
		case []any:
		case nil:
			out[k] = []any{""}
		default:
			out[k] = []any{fmt.Sprint(x)}
		}
	}
	if len(out) == 0 {
		out["run"] = []any{"1"}
	}
	return out
}

// Per-turn limits (2026-12-01: one turn called draft_try 53 times over 20
// minutes, resending the same failing draft a dozen times and never answering).
const (
	draftTryMaxPerTurn  = 4 // tries (submissions)
	draftTryMaxReads    = 6 // job_id reads
	draftTryReadWait    = 40 * time.Second
	draftTryKeyCount    = "draftTry.n"
	draftTryKeyReads    = "draftTry.reads"
	draftTryKeyFailures = "draftTry.failed"
)

// turnCounter bumps and returns a per-request (per-turn) counter; 0 limits when c is nil.
func turnCounter(c *gin.Context, key string) int {
	if c == nil {
		return 0
	}
	n := c.GetInt(key) + 1
	c.Set(key, n)
	return n
}

func turnFailures(c *gin.Context) map[string]string {
	if c == nil {
		return map[string]string{}
	}
	if v, ok := c.Get(draftTryKeyFailures); ok {
		if m, ok := v.(map[string]string); ok {
			return m
		}
	}
	m := map[string]string{}
	c.Set(draftTryKeyFailures, m)
	return m
}

func toolDraftTry(c *gin.Context, ctx context.Context, userID string, args map[string]any) (map[string]any, bool) {
	if jid := strings.TrimSpace(argStr(args, "job_id")); jid != "" {
		if c != nil && turnCounter(c, draftTryKeyReads) > draftTryMaxReads {
			return map[string]any{"error": "That's enough reads of this try for one turn. Tell the person it is still running, with its job id, and stop; they can ask you to check later."}, false
		}
		id, valid := parseFleetJobID(jid)
		if !valid || id.Kind != fleetKindLL {
			return map[string]any{"error": "job_id is not a try from draft_try"}, false
		}
		var row models.MeFleetJob
		if common.DB.Where("site = ? AND kind = ? AND native_id = ? AND user_sub = ?", id.Site, id.Kind, id.Native, userID).First(&row).Error != nil {
			return map[string]any{"error": "no such try"}, false
		}
		return draftTryRead(ctx, userID, id, draftTryReadWait)
	}
	workflow := strings.TrimSpace(argStr(args, "steps_yaml"))
	if workflow == "" {
		built, ok := toolDraftWorkflow(args)
		if !ok {
			return built, false
		}
		workflow, _ = built["steps_yaml"].(string)
	}
	if workflow == "" || detectFleetFormat(workflow) != fleetFormatLumilake {
		return map[string]any{"error": "draft_try runs a step graph (Lumilake, top-level ops:) — pass the draft's steps or its steps_yaml"}, false
	}
	if len(workflow) > fleetMaxWorkflowBytes {
		return map[string]any{"error": "the draft is too large to try"}, false
	}
	// The shape Lumilake 500s on (Lumilake#202): a lum.id/llm model step that
	// reads a web, Python or template step. Run it on the fleet model, as
	// draft_workflow does, and say so.
	workflow, moved := draftTryFixAPIReads(workflow)
	workflow, _ = dropPreloadedImports(workflow)
	workflow = raiseReasoningBudgets(workflow)
	// The shape the fleet always fails (HTTP 500): a model step downstream of a
	// web request step. Said before sending, with the way that works.
	if bad := inlineLambdaProblems(draftTryOps(workflow)); len(bad) > 0 {
		return map[string]any{"error": "Not sent: " + strings.Join(bad, ", ") + " feeds a model step, so it runs inline on the worker, where try/except and import lines are refused. Remove them (json/re/math are loaded; guard with if/else and .get()) and try again."}, false
	}
	if bad := llmDownstreamOfHTTPFetch(draftTryOps(workflow)); len(bad) > 0 {
		return map[string]any{"error": "Not sent: " + strings.Join(bad, ", ") + " is a model step downstream of a web request step (HttpFetchOp), which the fleet can't run (a Lumilake fault — it fails every time). " +
			"Replace the web request with a web input: draft_workflow `fetch` {name: \"https://…{city}…\"} — a {name} in the address is filled from that input when the run starts — parse it in a LambdaOp, and give that to the model."}, false
	}
	given0, _ := args["inputs"].(map[string]any)
	key := draftTryKey(workflow, given0)
	failures := turnFailures(c)
	if prev, seen := failures[key]; seen {
		return map[string]any{"error": "This exact draft already failed this turn (" + prev + "). Don't resend it: change what the error points at, or stop and tell the person what failed."}, false
	}
	if n := turnCounter(c, draftTryKeyCount); c != nil && n > draftTryMaxPerTurn {
		return map[string]any{"error": fmt.Sprintf("That's %d tries this turn — stop here. Tell the person in plain words what you tried, what failed (quote the errors above) and what you would change; let them decide.", draftTryMaxPerTurn)}, false
	}
	site := strings.TrimSpace(argStr(args, "site"))
	if site == "" {
		site = fleetDefaultSite()
	}
	if !computeSiteRe.MatchString(site) {
		return map[string]any{"error": "invalid site"}, false
	}
	given, _ := args["inputs"].(map[string]any)
	bearer, err := fleetWriteBearer(userID, fleetKindLL)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	inputs, err := fleetResolveFetches(ctx, draftTryInputs(given, workflow), false)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	item := map[string]any{"workflow": workflow, "inputs": inputs,
		"output_location": map[string]any{"type": "s3", "prefix": fleetRunOutputPrefix(userID, "", time.Now(), fleetNonce())}}
	body, _ := json.Marshal(map[string]any{"data": []any{item}})
	base := fleetSiteBase(fleetKindLL, site)
	resp, code := fleetDo(ctx, fleetCall{method: http.MethodPost, url: base + "/api/v1/jobs", bearer: bearer,
		body: body, contentType: "application/json", headers: map[string]string{"Workflow-Format": "yaml"}})
	if code < 200 || code >= 300 {
		why := fmt.Sprintf("the fleet refused the draft (HTTP %d): %s", code, fleetClip(string(resp), 600))
		if code >= 500 {
			why = fmt.Sprintf("the fleet failed with an internal error (HTTP %d) — a fault in the fleet, not a detail of the draft; resending it, or small variations, won't help. Tell the person.", code)
		}
		failures[key] = why
		return map[string]any{"error": why}, false
	}
	rec := fleetJSON(resp)
	native := ""
	for _, k := range []string{"workflow_id", "job_id", "id"} {
		if v, isStr := rec[k].(string); isStr && v != "" {
			native = v
			break
		}
	}
	id := fleetJobID{Site: site, Kind: fleetKindLL, Native: native}
	if _, valid := parseFleetJobID(id.String()); !valid {
		return map[string]any{"error": "the fleet accepted the draft but returned no job id"}, false
	}
	title := strings.TrimSpace(argStr(args, "title"))
	if title == "" {
		title = "draft"
	}
	common.DB.Create(&models.MeFleetJob{Site: site, Kind: fleetKindLL, NativeID: native, UserSub: userID,
		Format: fleetFormatLumilake, Name: fleetClip("Try: "+title, 128), Status: "queued"})
	out, ok := draftTryRead(ctx, userID, id, draftTryWait)
	if len(moved) > 0 {
		out["changed"] = fmt.Sprintf("Ran %s on the fleet model (%s): a lum.id/llm model step can't read a web, Python or template step's output (a Lumilake fault). Make the same change in the draft.", strings.Join(moved, ", "), draftFleetModel)
	}
	if !ok {
		if e, _ := out["error"].(string); e != "" {
			failures[key] = fleetClip(e, 200)
		}
	}
	return out, ok
}

// draftTryRead waits up to `wait` for the try to finish, then says how it went.
func draftTryRead(ctx context.Context, userID string, id fleetJobID, wait time.Duration) (map[string]any, bool) {
	bearer, err := fleetReadBearer(userID, fleetKindLL)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	base := fleetSiteBase(fleetKindLL, id.Site)
	deadline := time.Now().Add(wait)
	for {
		b, code := fleetDo(ctx, fleetCall{method: http.MethodGet, url: base + "/api/v1/jobs/" + id.Native, bearer: bearer})
		rec := fleetJSON(b)
		native, _ := rec["status"].(string)
		status, terminal := fleetStatus(native)
		if code >= 200 && code < 300 && terminal {
			out := map[string]any{"job_id": id.String(), "status": status, "saved": false,
				"note": "This was the DRAFT, tried once; nothing was saved. Say what came back, from these outputs only."}
			if e := rec["error"]; e != nil {
				out["error"] = e
			}
			if status == "succeeded" {
				rb, rc := fleetDo(ctx, fleetCall{method: http.MethodGet, url: base + "/api/v1/jobs/" + id.Native + "/result", bearer: bearer})
				if rc >= 200 && rc < 300 {
					res := fleetJSON(rb)
					outputs := res["result"]
					if outputs == nil {
						outputs = res
					}
					if s, _ := json.Marshal(outputs); len(s) > draftTryOutMax {
						outputs = string(s[:draftTryOutMax]) + "…(clipped)"
					}
					out["outputs"] = outputs
					src := res["result"]
					if src == nil {
						src = any(res)
					}
					if empty := emptyOutputs(src); len(empty) > 0 {
						out["empty"] = fmt.Sprintf("%s came back empty (null). For a model step that usually means its max_tokens was spent reasoning (lum.id/llm models think first — give it 2048+), or its messages name no step/input that has text.", strings.Join(empty, ", "))
					}
				}
			}
			return out, status == "succeeded"
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return map[string]any{"job_id": id.String(), "status": status, "saved": false,
				"next": "still running — call draft_try with just this job_id to read it"}, true
		}
		time.Sleep(draftTryPoll)
	}
}

// workflowInputProblem says why `given` doesn't fit app/loop's declared inputs
// ("" when it fits or the workflow's shape can't be read — legacy loops take
// free-form args). Run-shaping keys are not inputs and are never checked.
func workflowInputProblem(userID, app, loop string, given map[string]any) string {
	if len(given) == 0 {
		return ""
	}
	names, known := workflowDeclaredInputs(userID, app, loop)
	if !known {
		return ""
	}
	return inputProblemWords(loop, names, given)
}

// inputProblemWords: the refusal for arguments `loop` doesn't take ("" if none).
func inputProblemWords(loop string, names map[string]bool, given map[string]any) string {
	var extra []string
	for k := range given {
		switch k {
		case "variant", "experiment", "from_run_ts", "branch_label", "criteria", "cases":
			continue
		}
		if !names[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) == 0 {
		return ""
	}
	sort.Strings(extra)
	takes := make([]string, 0, len(names))
	for k := range names {
		takes = append(takes, k)
	}
	sort.Strings(takes)
	what := "no inputs"
	if len(takes) > 0 {
		what = "only " + strings.Join(takes, ", ")
	}
	return fmt.Sprintf("Nothing was run: the saved workflow %q takes %s, not %s — so a run would have ignored %s. "+
		"If the person means a workflow that isn't created yet (the draft in the canvas), try that with draft_try; "+
		"otherwise run %q without those arguments.", loop, what, strings.Join(extra, ", "), strings.Join(extra, ", "), loop)
}

// workflowDeclaredInputs reads a v2 workflow's inputs: its spec `inputs:` and,
// for a step graph, the graph file's top-level `inputs:` (queued saves first).
func workflowDeclaredInputs(userID, app, loop string) (map[string]bool, bool) {
	if !slugRe.MatchString(app) {
		return nil, false
	}
	appDir := resolveAppDir(userID, app)
	if appDir == "" {
		return nil, false
	}
	var doc map[string]any
	if yaml.Unmarshal(readAppSpecBytes(userID, app, appDir), &doc) != nil {
		return nil, false
	}
	for _, raw := range asList(doc["workflows"]) {
		w := asMap(raw)
		if w == nil || specStr(w["id"]) != loop || !isV2Workflow(w) {
			continue
		}
		names := map[string]bool{}
		for k := range asMap(w["inputs"]) {
			names[k] = true
		}
		steps := asMap(w["steps"])
		if dag := specStr(steps["dag"]); dag != "" {
			rel := dag
			if !strings.HasSuffix(rel, ".yaml") && !strings.HasSuffix(rel, ".yml") {
				rel = "workflows/" + rel + ".yaml"
			}
			b, deleted, found := appFileOverlay(userID, app, rel)
			if !found {
				b, _ = os.ReadFile(filepath.Join(appDir, filepath.Clean("/"+rel)))
			} else if deleted {
				b = nil
			}
			if len(b) == 0 {
				return nil, false // can't read the graph: don't guess
			}
			for k := range declaredWorkflowInputs(string(b)) {
				names[k] = true
			}
		} else if specStr(steps["python"]) == "" {
			return nil, false // chains, modules, measure steps: not checked here
		}
		return names, true
	}
	return nil, false
}

// draftTryFixAPIReads moves every lum.id/llm (config.api) LLMChatOp that reads a
// LambdaOp, HttpFetchOp or FormatOp onto the fleet model; returns the new YAML
// and the moved step ids. Unparseable YAML is returned unchanged.
func draftTryFixAPIReads(workflow string) (string, []string) {
	var doc map[string]any
	if yaml.Unmarshal([]byte(workflow), &doc) != nil {
		return workflow, nil
	}
	ops, _ := doc["ops"].([]any)
	kindOf := map[string]string{}
	for _, raw := range ops {
		if o, ok := raw.(map[string]any); ok {
			kindOf[fmt.Sprint(o["id"])] = fmt.Sprint(o["op"])
		}
	}
	var moved []string
	for _, raw := range ops {
		o, ok := raw.(map[string]any)
		if !ok || fmt.Sprint(o["op"]) != "LLMChatOp" {
			continue
		}
		cfg, _ := o["config"].(map[string]any)
		if cfg == nil {
			continue
		}
		if _, api := cfg["api"]; !api {
			continue
		}
		ins, _ := o["inputs"].([]any)
		reads := false
		for _, in := range ins {
			switch kindOf[strings.Split(fmt.Sprint(in), ".")[0]] {
			case "LambdaOp", "HttpFetchOp", "FormatOp":
				reads = true
			}
		}
		if !reads {
			continue
		}
		delete(cfg, "api")
		if m := fmt.Sprint(orEmpty(cfg["model"])); !strings.Contains(m, "/") {
			cfg["model"] = draftFleetModel
		}
		moved = append(moved, fmt.Sprint(o["id"]))
	}
	if len(moved) == 0 {
		return workflow, nil
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return workflow, nil
	}
	return string(b), moved
}

// draftTryKey identifies one try: the draft and its inputs.
func draftTryKey(workflow string, inputs map[string]any) string {
	b, _ := json.Marshal(inputs)
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte(workflow), b...)))
}

// draftTryOps reads a steps file's ops as maps (nil if it doesn't parse).
func draftTryOps(workflow string) []map[string]any {
	var doc struct {
		Ops []map[string]any `yaml:"ops"`
	}
	if yaml.Unmarshal([]byte(workflow), &doc) != nil {
		return nil
	}
	return doc.Ops
}

// A LambdaOp that feeds a model step runs inline on the worker, where import
// statements are refused (422 "imports 'json' … not available"); json, re and
// math are preloaded there. Drop those import lines (2026-12-01: every draft
// the chat wrote had `import json` and needed a debugging round to remove it).
var preloadedImportRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(json|re|math)([ \t]*,[ \t]*(json|re|math))*[ \t]*\r?\n`)

func stripPreloadedImports(code string) string { return preloadedImportRe.ReplaceAllString(code, "") }

// dropPreloadedImports applies stripPreloadedImports to every LambdaOp in a
// steps file; returns the new YAML and whether anything changed.
func dropPreloadedImports(workflow string) (string, bool) {
	var doc map[string]any
	if yaml.Unmarshal([]byte(workflow), &doc) != nil {
		return workflow, false
	}
	ops, _ := doc["ops"].([]any)
	changed := false
	for _, raw := range ops {
		o, ok := raw.(map[string]any)
		if !ok || fmt.Sprint(o["op"]) != "LambdaOp" {
			continue
		}
		if code, ok := o["code"].(string); ok {
			if c := stripPreloadedImports(code); c != code {
				o["code"] = c
				changed = true
			}
		}
	}
	if !changed {
		return workflow, false
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return workflow, false
	}
	return string(b), true
}

// raiseReasoningBudgets applies raiseReasoningBudget to every op in a steps file.
func raiseReasoningBudgets(workflow string) string {
	var doc map[string]any
	if yaml.Unmarshal([]byte(workflow), &doc) != nil {
		return workflow
	}
	ops, _ := doc["ops"].([]any)
	changed := false
	for _, raw := range ops {
		if o, ok := raw.(map[string]any); ok && raiseReasoningBudget(o) {
			changed = true
		}
	}
	if !changed {
		return workflow
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return workflow
	}
	return string(b)
}

// emptyOutputs lists output names whose every row is empty or "null".
func emptyOutputs(outputs any) []string {
	m, _ := outputs.(map[string]any)
	if inner, ok := m["outputs"].(map[string]any); ok {
		m = inner
	}
	var out []string
	for _, g := range m {
		graph, _ := g.(map[string]any)
		for name, rows := range graph {
			list, _ := rows.([]any)
			empty := len(list) > 0
			for _, r := range list {
				if s := strings.TrimSpace(fmt.Sprint(r)); s != "" && s != "null" && s != "<nil>" {
					empty = false
				}
			}
			if empty {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}
