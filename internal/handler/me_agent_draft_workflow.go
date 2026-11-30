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
	{"LambdaOp", "Python (per row): fn_name + code (`def <fn_name>(inputs: tuple) -> str`; inputs arrive as a tuple of strings in the order listed; return a string — json.dumps a dict). Only json, re, math, np, pd are available. Fleet steps have NO internet: never call HTTP from code — put a web API's address in `fetch` and read that input instead."},
	{"LLMChatOp", "A model call: messages (a list of {role, content}; refer to an input step by its id inside content) and config.model (default " + draftDefaultModel + ")."},
	{"FormatOp", "String formatting: template with {name} placeholders filled from its inputs."},
	{"DataRetrievalOp", "Read the lumid-data warehouse: data_spec {mode: sql, template: <SQL>}."},
	{"MessageOp", "A fixed value: content."},
	{"DataOp", "Inline literal values: data, a list of strings (one per row; a JSON object goes in as its JSON text)."},
	{"LLMVisionOp", "A vision + text model call: messages with images from its inputs."},
	{"EmbeddingOp", "Text embeddings over its inputs: optional config.model."},
	{"ImageGenerationOp", "Text-to-image: optional config.model."},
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
const draftDefaultModel = "Qwen/Qwen2.5-7B-Instruct"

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
		if _, err := fleetFetchURL(addr); err != nil {
			*problems = append(*problems, fmt.Sprintf("fetch %s: %s %s", name, addr, err.Error()))
			continue
		}
		out[name] = addr
	}
	return out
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
	fetches := draftFetches(args["fetch"], &problems)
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
					// Not an earlier step: Lumilake treats it as a workflow input (given per run).
					problems = append(problems, fmt.Sprintf("step %s reads %q, which isn't an earlier step — it will be a workflow input given per run (fine if meant)", id, name))
				}
				inputs = append(inputs, name)
			}
		}
		params, _ := s["params"].(map[string]any)
		switch op {
		case "LambdaOp":
			fn := strings.TrimSpace(fmt.Sprint(orEmpty(params["fn_name"])))
			code := fmt.Sprint(orEmpty(params["code"]))
			if fn == "" || !strings.Contains(code, "def "+fn) {
				problems = append(problems, fmt.Sprintf("step %s: a LambdaOp needs fn_name and code that defines def %s(inputs)", id, orDefault(fn, "<fn_name>")))
			}
			if m := draftNetCodeRe.FindString(code); m != "" {
				problems = append(problems, fmt.Sprintf("step %s uses %s, but fleet steps have no internet — put the web address in fetch {name: https://…} and read that input instead", id, m))
			}
		case "LLMChatOp", "LLMVisionOp":
			if _, ok := params["messages"].([]any); !ok {
				problems = append(problems, fmt.Sprintf("step %s: a model step needs messages (a list of {role, content}); a top-level prompt is ignored", id))
			}
			if params == nil {
				params = map[string]any{}
			}
			cfg, _ := params["config"].(map[string]any)
			if cfg == nil {
				cfg = map[string]any{}
			}
			if strings.TrimSpace(fmt.Sprint(orEmpty(cfg["model"]))) == "" {
				cfg["model"] = draftDefaultModel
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

	stepsYAML, err := draftStepsYAML(title, about, ops, outs, fetches)
	if err != nil {
		return map[string]any{"error": "couldn't write the steps file: " + err.Error()}, false
	}

	out := map[string]any{
		"kind":       "workflow_draft",
		"title":      title,
		"about":      about,
		"steps_yaml": stepsYAML,
		"steps":      cards,
		"saved":      false,
		"next":       "The draft is now in the app's New workflow canvas (tabs Steps · Data · Compute · Feedback · Name). Tell the user, in one or two lines, what each step does and to review the tabs and press Create workflow — nothing is saved or run until they do. For changes, call draft_workflow again with the WHOLE updated draft.",
	}
	if app != "" {
		out["app"] = app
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
func draftStepsYAML(title, about string, ops []map[string]any, outputs []string, fetches map[string]string) (string, error) {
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
	if len(fetches) > 0 {
		// Web inputs: lum.id fetches each when the run starts (me_fleet_fetch.go).
		names := make([]string, 0, len(fetches))
		for n := range fetches {
			names = append(names, n)
		}
		sort.Strings(names)
		in := &yaml.Node{Kind: yaml.MappingNode}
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
		"description": "Draft a NEW workflow into the app's workflow canvas in Studio. Writes and runs NOTHING: the person reviews the canvas's tabs (Steps · Data · Compute · Feedback · Name) and presses Create. " +
			"Give real, runnable steps in the step-graph format, one per op:\n" + draftOpsHelp() +
			"Call it again with the WHOLE updated draft to change it.",
		"input_schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title": map[string]any{"type": "string", "description": "short name, e.g. 'Umbrella check'"},
				"about": map[string]any{"type": "string", "description": "one sentence: what it does and how a result is judged"},
				"app":   map[string]any{"type": "string", "description": "the app it belongs to — the app this chat is about; leave out if unsure"},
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
				"data":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ids of THIS app's data it reads (only ones that exist); leave out if the steps fetch their own"},
				"compute":  map[string]any{"type": "object", "description": "{site, gpu} — leave out for the app's default"},
				"feedback": map[string]any{"type": "array", "description": "what judges each run: [{step, metrics: [{name, better: higher|lower}]}] — metric names are numbers a step returns"},
			},
			"required": []string{"title", "steps"},
		},
	}
}
