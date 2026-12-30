package handler

// Staged proposals are checked before they land (2026-12-03, "harden the
// chatbox as a control plane"). A chat asked to try an umbrella check across
// cities staged a card dispatched to `umbrella` whose arms each set `city` —
// a setting `umbrella` never reads. Approving it would have created an
// experiment whose every arm ran the same Singapore check. Staging accepted it
// unchecked; now it says what is wrong in words the model can act on.

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// specWorkflowInputs maps each workflow of a simple-scheme spec to the inputs
// it declares there, and to its step graph's name when it has one. Legacy
// `loops:` entries appear with no inputs known (nil), so they are never
// second-guessed.
type specWorkflow struct {
	inputs map[string]bool // nil = not known from the spec alone
	dag    string
}

func specWorkflowsForCheck(spec []byte) map[string]specWorkflow {
	var doc struct {
		Workflows []struct {
			ID     string         `yaml:"id"`
			Name   string         `yaml:"name"`
			Inputs map[string]any `yaml:"inputs"`
			Steps  struct {
				Dag    string `yaml:"dag"`
				Python string `yaml:"python"`
			} `yaml:"steps"`
		} `yaml:"workflows"`
		Loops []struct {
			Name string `yaml:"name"`
		} `yaml:"loops"`
	}
	if yaml.Unmarshal(spec, &doc) != nil {
		return nil
	}
	out := map[string]specWorkflow{}
	for _, w := range doc.Workflows {
		id := w.ID
		if id == "" {
			id = w.Name
		}
		if id == "" {
			continue
		}
		sw := specWorkflow{dag: w.Steps.Dag}
		// A step graph declares its inputs in its own file (added by the
		// caller); a Python step's are the spec's own.
		if w.Steps.Dag == "" {
			sw.inputs = map[string]bool{}
			for k := range w.Inputs {
				sw.inputs[k] = true
			}
		}
		out[id] = sw
	}
	for _, l := range doc.Loops {
		if _, ok := out[l.Name]; !ok && l.Name != "" {
			out[l.Name] = specWorkflow{}
		}
	}
	return out
}

// graphFileInputs reads the names a step graph file declares under `inputs:`.
func graphFileInputs(b []byte) map[string]bool {
	var doc struct {
		Inputs map[string]any `yaml:"inputs"`
	}
	if yaml.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := map[string]bool{}
	for k := range doc.Inputs {
		out[k] = true
	}
	return out
}

// proposalProblems checks a slate against the app's workflows. `read` returns
// one bundle file (nil when it can't be read — then that workflow's inputs are
// treated as unknown, never as empty).
func proposalProblems(slate map[string]any, spec []byte, read func(rel string) []byte) []string {
	wfs := specWorkflowsForCheck(spec)
	if len(wfs) == 0 {
		return nil // an unreadable spec never blocks staging
	}
	names := make([]string, 0, len(wfs))
	for id := range wfs {
		names = append(names, id)
	}
	sort.Strings(names)
	props, _ := slate["proposals"].([]any)
	var problems []string
	for _, raw := range props {
		p, _ := raw.(map[string]any)
		if p == nil {
			continue
		}
		pid := fmt.Sprint(orEmpty(p["id"]))
		loop := ""
		if d, ok := p["dispatch"].(map[string]any); ok {
			loop = strings.TrimSpace(fmt.Sprint(orEmpty(d["loop"])))
		}
		if loop == "" {
			continue
		}
		wf, ok := wfs[loop]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s dispatches to %q, which is not a workflow of this app — its workflows are: %s", pid, loop, strings.Join(names, ", ")))
			continue
		}
		inputs := wf.inputs
		if wf.dag != "" {
			if b := read("workflows/" + wf.dag + ".yaml"); b != nil {
				inputs = graphFileInputs(b)
			}
		}
		if inputs == nil {
			continue // not known: don't guess
		}
		varied := map[string]bool{}
		arms, _ := p["arms"].([]any)
		for _, a := range arms {
			am, _ := a.(map[string]any)
			if in, ok := am["inputs"].(map[string]any); ok {
				for k := range in {
					varied[k] = true
				}
			}
		}
		var unread []string
		for k := range varied {
			if !inputs[k] {
				unread = append(unread, k)
			}
		}
		if len(unread) > 0 {
			sort.Strings(unread)
			have := make([]string, 0, len(inputs))
			for k := range inputs {
				have = append(have, k)
			}
			sort.Strings(have)
			reads := "no inputs"
			if len(have) > 0 {
				reads = strings.Join(have, ", ")
			}
			problems = append(problems, fmt.Sprintf("%s varies %s, which %q does not read (it reads: %s) — every arm would run the same. Make it an input of that workflow first (draft_workflow with parent: %q, the person creates it), then dispatch to the workflow that reads it.", pid, strings.Join(unread, ", "), loop, reads, loop))
		}
	}
	return problems
}
