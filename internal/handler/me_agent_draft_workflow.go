package handler

// draft_workflow — the chat drafts a NEW workflow straight into Studio's
// workflow canvas (2026-11-30, operator: "the compose_workflow function in chat
// is out dated. redesign … I don't mind install or not. Just use it in the
// workflow edit canvas").
//
// compose_workflow assembled marketplace skills into a scheduled xpio app and
// offered to install it — so it asked "when should it run each day?" and staged
// a draft app. Studio no longer works that way: a workflow is made in the app's
// New workflow canvas (Steps · Data · Compute · Feedback · Name), runs only when
// the person presses Run, and is saved only when they press Create.
//
// So this tool WRITES NOTHING. It validates the model's draft — real steps in
// the step-graph format the canvas edits, plus the data, compute and feedback
// tabs — renders the steps file, and returns it. The Studio chat drops the
// result into the canvas (opening it if needed); the person reviews the tabs
// and presses Create. Problems come back as words so the model can fix them in
// the same turn.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The step kinds the canvas edits (the Lumilake ops; lumid-ui
// src/workflow/registry/lumilake.ts). Each line is what the model is told.
var draftOps = []struct{ op, about string }{
	// 2026-12-01 (operator: "make sure the chat has enough capability to generate
	// workflows with these ops"): every op with the fields the deployed Lumilake
	// accepts — each shape below passed the home site's dry run. A field marked
	// REF names an earlier step id or a workflow input (and must be in inputs).
	{"LLMChatOp", "Ask a model, once per row. messages: [{role, content}] — a content that is exactly a step/input id is replaced by that step's text per row. config: {model, max_tokens, temperature, top_p, seed, stop: [..], presence_penalty, frequency_penalty}. lum.id/llm models reason before they answer: max_tokens is at least 2048 there (a smaller budget is spent thinking and the answer comes back null). Where it runs: config.api: {} calls lum.id/llm (fast, no GPU; model is a lum.id/llm name: " + draftLLMModels + ") — the default when its messages read only inputs, inline data or other model steps; a model step that reads a LambdaOp, HttpFetchOp or FormatOp must run on a fleet GPU (no api; model a HuggingFace id, e.g. " + draftFleetModel + "). Structured answers: config.output_enforcement: {json_schema: {...} | text_regex: '...', mode: retry, max_attempts: 3}. Optional messages_ref: REF to a MessageOp instead of messages."},
	{"LambdaOp", "Python. fn_name + code (`def <fn_name>(inputs: tuple) -> str`; return a string — json.dumps a dict). mode: row (default: once per row, inputs = one value per input) | list (once over all rows, inputs = a list per input) | aligned. Optional timeout_s (<=600), memory_mb (128-8192), cache. Only json, re, math, np, pd are available (already loaded — write no import lines); NO internet. A LambdaOp whose output a model step reads runs INLINE: no import lines and no try/except there — guard with if/else and .get() instead."},
	{"HttpFetchOp", "Call a web API once per row. url with {query} in it (or in params/body), query: REF whose value fills {query}, method: GET|POST, params: {k: v}, body (POST). config: {headers, timeout_sec, retries, fail_open}. Each row's result is JSON text {status_code, json, url, truncated} — parse .json in a LambdaOp. This is how a workflow reads the web (fleet steps have no internet otherwise)."},
	{"DataRetrievalOp", "Read the lumid-data warehouse. data_spec: {type: lumid, mode: sql, template: 'SELECT … {param}', params: [{label, node: REF, path}], output_format: jsonl} | {type: lumid, mode: s3, template: 'docs/{entity}.json', params} | {type: lumid, mode: agent, description: 'the data you want, in words', max_steps}. Use data_catalog for real table names."},
	{"FormatOp", "Fill a text template once per row: template with {name} placeholders, format_kwargs: {name: REF}."},
	{"DataOp", "Rows written into the workflow: data, a list of strings (a JSON object goes in as its JSON text)."},
	{"MessageOp", "A fixed list of chat messages another model step reads via messages_ref: messages: [{role, content}]."},
	{"ClassificationOp", "Pick the best label per row (fleet GPU). query: REF (the text), candidates: REF (a row that is a JSON list of labels), config: {model: a HuggingFace id, e.g. BAAI/bge-small-en-v1.5}."},
	{"LLMCompletionOp", "Plain text completion (fleet GPU). prompt: REF to a step/input giving ONE prompt string per row (not a FormatOp), config: {model: a HuggingFace id, max_tokens}."},
	{"EmbeddingOp", "Embed each row's text (fleet GPU). input: REF, config: {model, e.g. BAAI/bge-small-en-v1.5}."},
	{"LLMVisionOp", "Ask a vision model about images (fleet GPU). image_source: REF (rows carry image URLs/paths), messages, config: {model, e.g. Qwen/Qwen2.5-VL-7B-Instruct}."},
}

// draftFleetModel runs a model step on a fleet GPU (vLLM, a HuggingFace id).
const draftFleetModel = "Qwen/Qwen2.5-7B-Instruct"

// draftLLMModels are lum.id/llm's names a draft may use in API mode.
const draftLLMModels = "qwen3.8-27b, qwen3.8-flash-next, deepseek-v4.1-flash"

// draftRefFields: per op, the fields that must name an earlier step or input.
var draftRefFields = map[string][]string{
	"LLMVisionOp": {"image_source"}, "EmbeddingOp": {"input"}, "ImageGenerationOp": {"content"},
	"LLMCompletionOp": {"prompt"}, "ClassificationOp": {"query", "candidates"}, "HttpFetchOp": {"query"},
}

func draftOpKnown(op string) bool {
	for _, o := range draftOps {
		if o.op == op {
			return true
		}
	}
	return false
}

// draftOpsHelp is the op catalog, for the tool description and the prompt.
func draftOpsHelp() string {
	var b strings.Builder
	for _, o := range draftOps {
		fmt.Fprintf(&b, "  - %s — %s\n", o.op, o.about)
	}
	return b.String()
}

var draftStepIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,47}$`)

// draftDefaultModel is what a model step runs when the draft names none:
// Lumilake refuses an LLMChatOp without config.model.
const draftDefaultModel = "qwen3.8-27b"

// draftNetCodeRe spots step code that reaches for the network, which fails on
// the fleet ("Temporary failure in name resolution").
var draftNetCodeRe = regexp.MustCompile(`\b(urllib|requests|httpx|http\.client|aiohttp|socket)\b`)

// draftDataRows turns DataOp data into the list of strings Lumilake takes
// ("DataOp requires 'data: list[str]'"): a string stays, anything else goes
// in as its JSON text.
func draftDataRows(v any) []string {
	list, ok := v.([]any)
	if !ok {
		if v == nil {
			return nil
		}
		list = []any{v}
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, isStr := x.(string); isStr {
			out = append(out, s)
			continue
		}
		b, err := json.Marshal(x)
		if err != nil {
			out = append(out, fmt.Sprint(x))
			continue
		}
		out = append(out, string(b))
	}
	return out
}

// draftFetches reads the tool's `fetch` map {input name: https address}.
func draftFetches(v any, problems *[]string) map[string]string {
	m, _ := v.(map[string]any)
	out := map[string]string{}
	for name, raw := range m {
		addr := strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(orEmpty(raw))), fleetFetchPrefix)
		if !draftStepIDRe.MatchString(name) {
			*problems = append(*problems, fmt.Sprintf("fetch %q: a name must start with a letter and use letters, digits or _", name))
			continue
		}
		// {name} placeholders are filled from the run's inputs when it starts
		// (fleetFillAddress); validate the address with them filled in.
		if _, err := fleetFetchURL(fleetPlaceholderRe.ReplaceAllString(addr, "x")); err != nil {
			*problems = append(*problems, fmt.Sprintf("fetch %s: %s %s", name, addr, err.Error()))
			continue
		}
		out[name] = addr
	}
	return out
}

// agentDraftWorkflow is draft_workflow as the chat calls it: the pure check
// below, plus the one thing it can't know — whether `parent` is a workflow the
// caller's app actually has. A made-up parent would create a workflow hanging
// under nothing, so it is refused in words the model can act on.
func agentDraftWorkflow(userID string, args map[string]any) (map[string]any, bool) {
	parent := strings.TrimSpace(fmt.Sprint(orEmpty(args["parent"])))
	app := strings.TrimSpace(fmt.Sprint(orEmpty(args["app"])))
	if parent != "" {
		if app == "" {
			return map[string]any{"error": "parent needs app: say which app the workflow " + parent + " is in"}, false
		}
		ids := draftAppWorkflowIDs(readAppSpecForParse(userID, app, ""))
		if ids != nil && !containsString(ids, parent) {
			return map[string]any{"error": fmt.Sprintf("parent %q is not a workflow of %s — its workflows are: %s", parent, app, strings.Join(ids, ", "))}, false
		}
	}
	return toolDraftWorkflow(args)
}

// draftAppWorkflowIDs lists a spec's workflow ids (simple scheme `workflows:`
// with `id`, or legacy `loops:` with `name`); nil when the spec can't be read,
// so an unreadable spec never blocks a draft.
func draftAppWorkflowIDs(spec []byte) []string {
	if len(spec) == 0 {
		return nil
	}
	loops, err := readYamlLoopsBytes(spec)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(loops))
	for _, l := range loops {
		if l.Name != "" {
			ids = append(ids, l.Name)
		}
	}
	return ids
}

// toolDraftWorkflow validates a draft and renders its steps file. Pure.
func toolDraftWorkflow(args map[string]any) (map[string]any, bool) {
	title := strings.TrimSpace(fmt.Sprint(orEmpty(args["title"])))
	if title == "" {
		return map[string]any{"error": "title required — a short name for the workflow"}, false
	}
	app := strings.TrimSpace(fmt.Sprint(orEmpty(args["app"])))
	about := strings.TrimSpace(fmt.Sprint(orEmpty(args["about"])))
	rawSteps, _ := args["steps"].([]any)
	if len(rawSteps) == 0 {
		return map[string]any{"error": "steps required — at least one step, e.g. a LambdaOp that fetches the data and an LLMChatOp that decides"}, false
	}

	var problems []string
	seen := map[string]bool{}
	autoAPI := map[string]bool{} // model steps put on lum.id/llm by default, not by the draft
	fetches := draftFetches(args["fetch"], &problems)
	// Names steps read that are neither steps nor web fetches: the workflow's
	// inputs, set per run. Their defaults come from `inputs` ({city: "Singapore"}).
	var runInputs []string
	runInputSeen := map[string]bool{}
	inputDefaults := map[string]string{}
	if m, ok := args["inputs"].(map[string]any); ok {
		for k, v := range m {
			if v != nil {
				inputDefaults[k] = fmt.Sprint(v)
			}
		}
	}
	// A web input's address can name a run input (https://wttr.in/{city}?…).
	for _, addr := range fetches {
		for _, ph := range fleetPlaceholderRe.FindAllString(addr, -1) {
			n := strings.Trim(ph, "{}")
			if _, isFetch := fetches[n]; !isFetch && !runInputSeen[n] {
				runInputSeen[n] = true
				runInputs = append(runInputs, n)
			}
		}
	}
	for name := range fetches {
		seen[name] = true
	}
	var ops []map[string]any
	var cards []map[string]any
	for i, rs := range rawSteps {
		s, _ := rs.(map[string]any)
		if s == nil {
			problems = append(problems, fmt.Sprintf("step %d isn't an object", i+1))
			continue
		}
		id := strings.TrimSpace(fmt.Sprint(orEmpty(s["id"])))
		op := strings.TrimSpace(fmt.Sprint(orEmpty(s["op"])))
		if !draftStepIDRe.MatchString(id) {
			problems = append(problems, fmt.Sprintf("step %d: id %q must start with a letter and use letters, digits or _", i+1, id))
		}
		if seen[id] {
			problems = append(problems, fmt.Sprintf("two steps are called %q", id))
		}
		seen[id] = true
		if !draftOpKnown(op) {
			problems = append(problems, fmt.Sprintf("step %s: %q isn't a step kind the canvas knows (use one of the listed ops)", id, op))
		}
		var inputs []string
		if raw, ok := s["inputs"].([]any); ok {
			for _, in := range raw {
				name := strings.TrimSpace(fmt.Sprint(in))
				if name == "" {
					continue
				}
				if !seen[name] && name != id {
					// Not an earlier step: a workflow input, set per run. Declared at the
					// top of the steps file (draftStepsYAML) so a run can set it
					// (2026-12-01: "city" was read but declared nowhere, so no run could pass it).
					if _, isFetch := fetches[name]; !isFetch && !runInputSeen[name] {
						runInputSeen[name] = true
						runInputs = append(runInputs, name)
					}
				}
				inputs = append(inputs, name)
			}
		}
		params, _ := s["params"].(map[string]any)
		switch op {
		case "LambdaOp":
			fn := strings.TrimSpace(fmt.Sprint(orEmpty(params["fn_name"])))
			code := fmt.Sprint(orEmpty(params["code"]))
			// json, re and math are preloaded; an import line is refused where a
			// LambdaOp runs inline (feeding a model step) — drop it.
			if c := stripPreloadedImports(code); c != code && params != nil {
				params["code"] = c
				code = c
			}
			if fn == "" || !strings.Contains(code, "def "+fn) {
				problems = append(problems, fmt.Sprintf("step %s: a LambdaOp needs fn_name and code that defines def %s(inputs)", id, orDefault(fn, "<fn_name>")))
			}
			if m := draftNetCodeRe.FindString(code); m != "" {
				problems = append(problems, fmt.Sprintf("step %s uses %s, but fleet steps have no internet — put the web address in fetch {name: https://…} and read that input instead", id, m))
			}
		case "LLMChatOp", "LLMVisionOp":
			_, hasMsgs := params["messages"].([]any)
			_, hasRef := params["messages_ref"].(string)
			if !hasMsgs && !(op == "LLMChatOp" && hasRef) {
				problems = append(problems, fmt.Sprintf("step %s: a model step needs messages (a list of {role, content}); a top-level prompt is ignored", id))
			}
			if params == nil {
				params = map[string]any{}
			}
			cfg, _ := params["config"].(map[string]any)
			if cfg == nil {
				cfg = map[string]any{}
			}
			model := strings.TrimSpace(fmt.Sprint(orEmpty(cfg["model"])))
			if op == "LLMChatOp" {
				// lum.id/llm by default (no GPU wait); a name without "/" is a
				// lum.id/llm name, so it needs api — a fleet model is owner/name.
				if model == "" {
					cfg["model"] = draftDefaultModel
					model = draftDefaultModel
				}
				if _, isAPI := cfg["api"]; !isAPI && !strings.Contains(model, "/") {
					cfg["api"] = map[string]any{}
					autoAPI[id] = true
				}
			} else if model == "" {
				cfg["model"] = "Qwen/Qwen2.5-VL-7B-Instruct"
			}
			params["config"] = cfg
		case "HttpFetchOp":
			url := strings.TrimSpace(fmt.Sprint(orEmpty(params["url"])))
			if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
				problems = append(problems, fmt.Sprintf("step %s: a HttpFetchOp needs url, a full https:// address with {query} in it (or in params/body)", id))
			} else if !strings.Contains(url, "{query}") && !strings.Contains(fmt.Sprint(params["params"]), "{query}") && !strings.Contains(fmt.Sprint(params["body"]), "{query}") {
				problems = append(problems, fmt.Sprintf("step %s: put {query} in the url, a param or the body — it is filled from the query REF per row", id))
			}
		case "MessageOp":
			if _, ok := params["messages"].([]any); !ok {
				problems = append(problems, fmt.Sprintf("step %s: a MessageOp needs messages (a list of {role, content})", id))
			}
		case "DataRetrievalOp":
			ds, _ := params["data_spec"].(map[string]any)
			mode := strings.TrimSpace(fmt.Sprint(orEmpty(ds["mode"])))
			switch {
			case ds == nil:
				problems = append(problems, fmt.Sprintf("step %s: a DataRetrievalOp needs data_spec {type: lumid, mode, …}", id))
			case mode == "agent" && strings.TrimSpace(fmt.Sprint(orEmpty(ds["description"]))) == "":
				problems = append(problems, fmt.Sprintf("step %s: agent mode needs data_spec.description (the data you want, in words)", id))
			case mode != "agent" && strings.TrimSpace(fmt.Sprint(orEmpty(ds["template"]))) == "":
				problems = append(problems, fmt.Sprintf("step %s: %s mode needs data_spec.template", id, orDefault(mode, "sql")))
			}
			if ds != nil && ds["type"] == nil {
				ds["type"] = "lumid"
			}
		case "LLMCompletionOp", "ClassificationOp", "EmbeddingOp", "ImageGenerationOp":
			if params == nil {
				params = map[string]any{}
			}
			cfg, _ := params["config"].(map[string]any)
			if cfg == nil {
				cfg = map[string]any{}
			}
			if strings.TrimSpace(fmt.Sprint(orEmpty(cfg["model"]))) == "" {
				cfg["model"] = map[string]string{"LLMCompletionOp": "Qwen/Qwen2.5-0.5B-Instruct", "ClassificationOp": "BAAI/bge-small-en-v1.5",
					"EmbeddingOp": "BAAI/bge-small-en-v1.5", "ImageGenerationOp": "stabilityai/sdxl-turbo"}[op]
			}
			params["config"] = cfg
		case "DataOp":
			if params == nil || params["data"] == nil {
				problems = append(problems, fmt.Sprintf("step %s: a DataOp needs data (a list of strings)", id))
			} else {
				params["data"] = draftDataRows(params["data"])
			}
		case "FormatOp":
			if strings.TrimSpace(fmt.Sprint(orEmpty(params["template"]))) == "" {
				problems = append(problems, fmt.Sprintf("step %s: a FormatOp needs a template", id))
			}
		}
		// A REF field names an earlier step or input, and the step must list it
		// in inputs too (the engine refuses an unlisted one): checked, and added.
		for _, f := range draftRefFields[op] {
			r := strings.TrimSpace(fmt.Sprint(orEmpty(params[f])))
			if r == "" {
				problems = append(problems, fmt.Sprintf("step %s: %s needs %s — the id of an earlier step or a workflow input", id, op, f))
				continue
			}
			if r == id {
				problems = append(problems, fmt.Sprintf("step %s: %s can't name the step itself", id, f))
				continue
			}
			// Not a step or a fetch: a workflow input set per run (like city),
			// declared at the top of the steps file — not a problem.
			if !seen[r] {
				if _, isFetch := fetches[r]; !isFetch && !runInputSeen[r] {
					runInputSeen[r] = true
					runInputs = append(runInputs, r)
				}
			}
			if !containsString(inputs, r) {
				inputs = append(inputs, r)
			}
		}
		node := map[string]any{"id": id, "op": op}
		if len(inputs) > 0 {
			node["inputs"] = inputs
		}
		for k, v := range params {
			if k == "id" || k == "op" || k == "inputs" {
				continue
			}
			node[k] = v
		}
		ops = append(ops, node)
		cards = append(cards, map[string]any{"id": id, "op": op, "inputs": inputs, "note": strings.TrimSpace(fmt.Sprint(orEmpty(s["note"])))})
	}

	// lum.id/llm (API mode) can't take a Python or Web request step's output into
	// its messages ("a Lambda message transform is not supported in API mode";
	// a Web request upstream 500s the planner — home Lumilake, 2026-12-01). A
	// model step reading one runs on a fleet GPU instead, said in problems only
	// when the draft asked for api itself.
	opOf := map[string]string{}
	for _, o := range ops {
		opOf[fmt.Sprint(o["id"])] = fmt.Sprint(o["op"])
	}
	for _, o := range ops {
		if o["op"] != "LLMChatOp" {
			continue
		}
		cfg, _ := o["config"].(map[string]any)
		if cfg == nil || cfg["api"] == nil {
			continue
		}
		var feeds []string
		if in, ok := o["inputs"].([]string); ok {
			for _, r := range in {
				if opOf[r] == "LambdaOp" || opOf[r] == "HttpFetchOp" || opOf[r] == "FormatOp" {
					feeds = append(feeds, r)
				}
			}
		}
		if len(feeds) == 0 {
			continue
		}
		delete(cfg, "api")
		if m := fmt.Sprint(orEmpty(cfg["model"])); !strings.Contains(m, "/") {
			cfg["model"] = draftFleetModel
		}
		if !autoAPI[fmt.Sprint(o["id"])] {
			problems = append(problems, fmt.Sprintf("step %s reads %s, which lum.id/llm can't take — it runs on a fleet GPU (%s) instead", o["id"], strings.Join(feeds, ", "), cfg["model"]))
		}
	}

	// What the run returns: the steps named in outputs, else the last step. Without
	// a top-level outputs: the job fails with "Missing output for workflow" (the
	// canvas flags it too — caught on the operator's umbrella example).
	var outs []string
	for _, o := range draftStrings(args["outputs"]) {
		if seen[o] {
			outs = append(outs, o)
		} else {
			problems = append(problems, fmt.Sprintf("outputs names %q, which isn't a step", o))
		}
	}
	if len(outs) == 0 && len(ops) > 0 {
		outs = []string{fmt.Sprint(ops[len(ops)-1]["id"])}
	}
	// Lumilake only accepts a model, warehouse-query or Python step as an output
	// ("OutputOp … must be an LLMOp, DataRetrievalOp or LambdaOp").
	for _, o := range outs {
		for _, op := range ops {
			if fmt.Sprint(op["id"]) != o {
				continue
			}
			switch fmt.Sprint(op["op"]) {
			case "LambdaOp", "LLMChatOp", "LLMVisionOp", "DataRetrievalOp":
			default:
				problems = append(problems, fmt.Sprintf("the run returns %s, a %s — an output must be a model (LLMChatOp), warehouse query (DataRetrievalOp) or Python (LambdaOp) step; end with one of those", o, op["op"]))
			}
		}
	}

	// Lumilake fails (HTTP 500, every time) on any graph where a model step has a
	// web request step upstream — even through a Python step (measured
	// 2026-12-01; Lumilake#202). Say so, with the way that works.
	for _, id := range llmDownstreamOfHTTPFetch(ops) {
		problems = append(problems, fmt.Sprintf("step %s is a model step downstream of a web request step (HttpFetchOp) — the fleet can't run that (Lumilake fault). Fetch the page with `fetch` instead: {name: \"https://…{city}…\"}; a {name} in the address is filled from that input when the run starts. Then parse it in a LambdaOp and give that to the model.", id))
	}
	for _, o := range ops {
		raiseReasoningBudget(o)
	}
	// A LambdaOp a model step reads runs inline on the worker, where the engine
	// refuses imports and exception handling (422 "references 'Exception'…",
	// 2026-12-01). Caught here so the first try runs.
	for _, id := range inlineLambdaProblems(ops) {
		problems = append(problems, fmt.Sprintf("step %s feeds a model step, so it runs inline: no try/except and no import lines there (json/re/math are loaded) — guard with if/else and .get() instead", id))
	}
	// The workflow's inputs are information, not problems (2026-12-01, operator:
	// the note belongs on the canvas — and a "problem" told the model to fix it
	// and call again). They are returned as `inputs`; the canvas shows each as an
	// input node ("set per run · default Singapore"). Only a missing default is
	// worth fixing.
	inputsOut := map[string]string{}
	for _, name := range runInputs {
		inputsOut[name] = inputDefaults[name]
		if inputDefaults[name] == "" {
			problems = append(problems, fmt.Sprintf("input %q has no default — give one in inputs, e.g. {%q: \"…\"}, so Try it and Run start filled in", name, name))
		}
	}
	stepsYAML, err := draftStepsYAML(title, about, ops, outs, fetches, runInputs, inputDefaults)
	if err != nil {
		return map[string]any{"error": "couldn't write the steps file: " + err.Error()}, false
	}

	out := map[string]any{
		"kind":       "workflow_draft",
		"title":      title,
		"about":      about,
		"steps_yaml": stepsYAML,
		"inputs":     inputsOut, // the workflow's own inputs → default (shown on the canvas)
		"steps":      cards,
		"saved":      false,
		"next":       "The draft is now in the app's New workflow canvas (tabs Steps · Data · Compute · Feedback · Name). Tell the user, in one or two lines, what each step does and to review the tabs and press Create workflow — nothing is saved or run until they do. For changes, call draft_workflow again with the WHOLE updated draft.",
	}
	if app != "" {
		out["app"] = app
	}
	// A variant: a workflow made from another (2026-12-03 — Make a variant →
	// "Describe it" asked the chat for one and no tool could draft it, so the
	// model spent its turn searching the filesystem and died). The canvas
	// creates the workflow with `parent:` set. agentDraftWorkflow checks the id
	// is one of the app's workflows before this is reached.
	if parent := strings.TrimSpace(fmt.Sprint(orEmpty(args["parent"]))); parent != "" {
		out["parent"] = parent
	}
	if data := draftStrings(args["data"]); len(data) > 0 {
		out["data"] = data
	}
	if c, ok := args["compute"].(map[string]any); ok {
		comp := map[string]any{}
		if v := strings.TrimSpace(fmt.Sprint(orEmpty(c["site"]))); v != "" {
			comp["site"] = v
		}
		if v := strings.TrimSpace(fmt.Sprint(orEmpty(c["gpu"]))); v != "" {
			comp["gpu"] = v
		}
		if len(comp) > 0 {
			out["compute"] = comp
		}
	}
	if fb := draftFeedback(args["feedback"]); len(fb) > 0 {
		out["feedback"] = fb
	}
	if len(problems) > 0 {
		out["problems"] = problems
	}
	return out, true
}

// draftStepsYAML renders `ops:` with id, op, inputs first, then the op's params in name order.
func draftStepsYAML(title, about string, ops []map[string]any, outputs []string, fetches map[string]string, runInputs []string, defaults map[string]string) (string, error) {
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, o := range ops {
		m := &yaml.Node{Kind: yaml.MappingNode}
		add := func(k string, v any) error {
			var vn yaml.Node
			if err := vn.Encode(v); err != nil {
				return err
			}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: k}, &vn)
			return nil
		}
		keys := make([]string, 0, len(o))
		for k := range o {
			if k != "id" && k != "op" && k != "inputs" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if err := add("id", o["id"]); err != nil {
			return "", err
		}
		if err := add("op", o["op"]); err != nil {
			return "", err
		}
		if in, ok := o["inputs"]; ok {
			if err := add("inputs", in); err != nil {
				return "", err
			}
		}
		for _, k := range keys {
			if err := add(k, o[k]); err != nil {
				return "", err
			}
		}
		seq.Content = append(seq.Content, m)
	}
	root := &yaml.Node{Kind: yaml.MappingNode}
	if len(fetches) > 0 || len(runInputs) > 0 {
		in := &yaml.Node{Kind: yaml.MappingNode}
		// Run inputs first (what a run sets, e.g. city), each with its default.
		for _, n := range runInputs {
			var vn yaml.Node
			if err := vn.Encode([]string{defaults[n]}); err != nil {
				return "", err
			}
			in.Content = append(in.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: n}, &vn)
		}
		// Web inputs: lum.id fetches each when the run starts (me_fleet_fetch.go).
		names := make([]string, 0, len(fetches))
		for n := range fetches {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			var vn yaml.Node
			if err := vn.Encode([]string{fleetFetchPrefix + fetches[n]}); err != nil {
				return "", err
			}
			in.Content = append(in.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: n}, &vn)
		}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "inputs"}, in)
	}
	root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "ops"}, seq)
	if len(outputs) > 0 {
		outs := make([]map[string]string, 0, len(outputs))
		for _, o := range outputs {
			outs = append(outs, map[string]string{"name": o, "ref": o})
		}
		var on yaml.Node
		if err := on.Encode(outs); err != nil {
			return "", err
		}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "outputs"}, &on)
	}
	b, err := yaml.Marshal(root)
	if err != nil {
		return "", err
	}
	head := "# " + title + " — drafted in the chat; edit freely.\n"
	if about != "" {
		head += "# " + strings.ReplaceAll(about, "\n", " ") + "\n"
	}
	return head + string(b), nil
}

func draftStrings(v any) []string {
	raw, _ := v.([]any)
	var out []string
	for _, x := range raw {
		if s := strings.TrimSpace(fmt.Sprint(x)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// draftFeedback accepts [{step, metrics:[{name, better}]}] or a bare [{name, better}] list.
func draftFeedback(v any) []map[string]any {
	raw, _ := v.([]any)
	metric := func(x any) map[string]any {
		mm, _ := x.(map[string]any)
		name := strings.TrimSpace(fmt.Sprint(orEmpty(mm["name"])))
		if name == "" {
			return nil
		}
		better := "higher"
		if strings.HasPrefix(strings.ToLower(fmt.Sprint(orEmpty(mm["better"]))), "low") {
			better = "lower"
		}
		return map[string]any{"name": name, "better": better}
	}
	var steps, bare []map[string]any
	for _, x := range raw {
		sm, _ := x.(map[string]any)
		if ms, ok := sm["metrics"].([]any); ok {
			var list []map[string]any
			for _, m := range ms {
				if mm := metric(m); mm != nil {
					list = append(list, mm)
				}
			}
			if len(list) > 0 {
				steps = append(steps, map[string]any{"step": orDefault(strings.TrimSpace(fmt.Sprint(orEmpty(sm["step"]))), "score"), "metrics": list})
			}
		} else if mm := metric(x); mm != nil {
			bare = append(bare, mm)
		}
	}
	if len(steps) == 0 && len(bare) > 0 {
		steps = append(steps, map[string]any{"step": "score", "metrics": bare})
	}
	return steps
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// draftWorkflowToolDef is the tool's schema for the agent.
func draftWorkflowToolDef() map[string]any {
	opNames := make([]string, 0, len(draftOps))
	for _, o := range draftOps {
		opNames = append(opNames, o.op)
	}
	return map[string]any{
		"name": "draft_workflow",
		"description": "Draft a NEW workflow — or a new VERSION of one (a workflow made from it, with its steps changed: set parent) — into the app's workflow canvas in Studio. Writes and runs NOTHING: the person reviews the canvas's tabs (Steps · Data · Compute · Feedback · Name) and presses Create. This is how a workflow is proposed for approval; there is no other way to stage one. " +
			"Give real, runnable steps in the step-graph format, one per op:\n" + draftOpsHelp() +
			"Call it again with the WHOLE updated draft to change it.",
		"input_schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title":  map[string]any{"type": "string", "description": "short name, e.g. 'Umbrella check'"},
				"about":  map[string]any{"type": "string", "description": "one sentence: what it does and how a result is judged"},
				"app":    map[string]any{"type": "string", "description": "the app it belongs to — the app this chat is about; leave out if unsure"},
				"parent": map[string]any{"type": "string", "description": "for a new VERSION: the id of the workflow it is made from (it then hangs under that workflow on the graph). Read the original first (agent_get its steps file) and give the WHOLE changed draft."},
				"steps": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"id":     map[string]any{"type": "string", "description": "letters, digits, _; unique"},
							"op":     map[string]any{"type": "string", "enum": opNames},
							"inputs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ids of earlier steps it reads (an unknown name becomes a workflow input)"},
							"params": map[string]any{"type": "object", "description": "the op's own fields (see the list above), e.g. {fn_name, code} or {messages, config}"},
							"note":   map[string]any{"type": "string", "description": "one line: what this step does"},
						},
						"required": []string{"id", "op"},
					},
				},
				"fetch":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "web data the run needs, as {input name: https address}, e.g. {forecast: \"https://api.open-meteo.com/v1/forecast?latitude=1.29&longitude=103.85&hourly=precipitation_probability\"}. lum.id fetches each when the run starts; a step lists the name in its inputs and receives the response text. Fleet steps have no internet, so this is the only way to read a web API."},
				"outputs":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ids of the steps whose results the run returns (default: the last step)"},
				"inputs":   map[string]any{"type": "object", "description": "the workflow's own inputs — names steps read that aren't steps — with a default each, e.g. {\"city\": \"Singapore\"}. A run can set them (workflow_run args, draft_try inputs)."},
				"data":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ids of THIS app's data it reads (only ones that exist); leave out if the steps fetch their own"},
				"compute":  map[string]any{"type": "object", "description": "{site, gpu} — leave out for the app's default"},
				"feedback": map[string]any{"type": "array", "description": "what judges each run: [{step, metrics: [{name, better: higher|lower}]}] — metric names are numbers a step returns"},
			},
			"required": []string{"title", "steps"},
		},
	}
}

func containsString(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// llmDownstreamOfHTTPFetch: model steps with an HttpFetchOp anywhere upstream.
func llmDownstreamOfHTTPFetch(ops []map[string]any) []string {
	kind := map[string]string{}
	ins := map[string][]string{}
	for _, o := range ops {
		id := fmt.Sprint(o["id"])
		kind[id] = fmt.Sprint(o["op"])
		switch v := o["inputs"].(type) {
		case []string:
			ins[id] = v
		case []any:
			for _, x := range v {
				ins[id] = append(ins[id], fmt.Sprint(x))
			}
		}
	}
	var hasFetchUp func(id string, seen map[string]bool) bool
	hasFetchUp = func(id string, seen map[string]bool) bool {
		for _, in := range ins[id] {
			in = strings.Split(in, ".")[0]
			if seen[in] {
				continue
			}
			seen[in] = true
			if kind[in] == "HttpFetchOp" || hasFetchUp(in, seen) {
				return true
			}
		}
		return false
	}
	var out []string
	for _, o := range ops {
		id := fmt.Sprint(o["id"])
		switch kind[id] {
		case "LLMChatOp", "LLMCompletionOp", "LLMVisionOp", "ClassificationOp", "EmbeddingOp":
			if hasFetchUp(id, map[string]bool{}) {
				out = append(out, id)
			}
		}
	}
	return out
}

var inlineForbiddenRe = regexp.MustCompile(`(?m)^\s*(try\s*:|except\b|import\s|from\s+\S+\s+import\s)|\bException\b`)

// inlineLambdaProblems: LambdaOps read directly by a model step whose code uses
// what an inline LambdaOp can't (try/except, Exception, import lines).
func inlineLambdaProblems(ops []map[string]any) []string {
	feedsModel := map[string]bool{}
	for _, o := range ops {
		switch fmt.Sprint(o["op"]) {
		case "LLMChatOp", "LLMCompletionOp", "LLMVisionOp", "ClassificationOp", "EmbeddingOp":
			var ins []string
			switch v := o["inputs"].(type) {
			case []string:
				ins = v
			case []any:
				for _, x := range v {
					ins = append(ins, fmt.Sprint(x))
				}
			}
			for _, in := range ins {
				feedsModel[strings.Split(in, ".")[0]] = true
			}
		}
	}
	var out []string
	for _, o := range ops {
		id := fmt.Sprint(o["id"])
		if fmt.Sprint(o["op"]) != "LambdaOp" || !feedsModel[id] {
			continue
		}
		if code, _ := o["code"].(string); inlineForbiddenRe.MatchString(code) {
			out = append(out, id)
		}
	}
	return out
}

// lum.id/llm's models (qwen3.8, flash-next, deepseek) reason before answering;
// with a small max_tokens the whole budget goes to reasoning and the step's
// output is null — "succeeded", with nothing in it (2026-12-01: max_tokens 200
// and 300 both came back null). A lum.id/llm model step gets at least this.
const reasoningMaxTokensFloor = 2048

// raiseReasoningBudget lifts a lum.id/llm (config.api) model step's max_tokens to
// the floor; reports whether it changed anything.
func raiseReasoningBudget(o map[string]any) bool {
	switch fmt.Sprint(o["op"]) {
	case "LLMChatOp", "LLMCompletionOp", "LLMVisionOp", "ClassificationOp":
	default:
		return false
	}
	cfg, _ := o["config"].(map[string]any)
	if cfg == nil {
		return false
	}
	if _, api := cfg["api"]; !api {
		return false
	}
	var n float64
	switch v := cfg["max_tokens"].(type) {
	case int:
		n = float64(v)
	case float64:
		n = v
	case int64:
		n = float64(v)
	case nil:
		n = 0
	default:
		return false
	}
	if n >= reasoningMaxTokensFloor {
		return false
	}
	cfg["max_tokens"] = reasoningMaxTokensFloor
	return true
}
