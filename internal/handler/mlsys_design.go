package handler

// mlsys-simulator `job: design` (services batch 2, 2026-12-11): Simulate as an
// executor offer. MLSys Research's `simulate` module becomes
// `executor: mlsys-simulator` with `setup: {image, job: design}`; its caller
// passes ONE design in the service's own input names (task, base, overrides,
// workload, profile, seed) and gets back mlab.service.design's FLAT answer —
// top-level numbers plus `measured_on` — so a step's metrics are those numbers
// (job evaluate answers with nested results[], which reach no metrics).
//
// The design inputs become the payload (unset ones dropped), so the content
// key covers the job and exactly what was asked; the graph is the same
// one-stage, no-network python stage on the pinned image.

import (
	"encoding/json"
	"errors"
	"fmt"
)

// mlsysDesignInputs are the inputs job design passes to mlab.service.design.
var mlsysDesignInputs = []string{"task", "base", "overrides", "workload", "profile", "seed"}

// mlsysDesignPayload builds the design payload from the inputs: unset (absent,
// null or "") are dropped, so mlab.service applies its own defaults.
func mlsysDesignPayload(in map[string]any) (map[string]any, error) {
	payload := map[string]any{}
	for _, k := range mlsysDesignInputs {
		v, has := in[k]
		if !has || v == nil {
			continue
		}
		switch k {
		case "seed":
			n, isNum := v.(json.Number)
			if !isNum {
				return nil, errors.New("seed is an integer")
			}
			if _, err := n.Int64(); err != nil {
				return nil, errors.New("seed is an integer")
			}
			payload[k] = n
		case "overrides":
			// A value outside a decision variable's range is refused here, at submit,
			// not after the run (mlsys_design_check.go).
			if err := mlsysCheckOverrides(v); err != nil {
				return nil, err
			}
			// An object, or the JSON text of one (a form field); mlab.service
			// reads both and words a bad one itself.
			switch t := v.(type) {
			case map[string]any:
				if len(t) > 0 {
					payload[k] = t
				}
			case string:
				if t != "" && t != "{}" {
					payload[k] = t
				}
			default:
				return nil, errors.New("overrides is a JSON object of decision -> value")
			}
		default:
			// Words; a number (task 9.2) is its text.
			switch t := v.(type) {
			case string:
				if t != "" {
					payload[k] = t
				}
			case json.Number:
				payload[k] = t.String()
			default:
				return nil, fmt.Errorf("%s is text", k)
			}
		}
	}
	return payload, nil
}

// mlsysDesignCode is the stage's python: mlab.service.design returns the flat
// dict itself (a rejected design raises, so the measurement fails in words).
func mlsysDesignCode(payloadJSON string) string {
	return "PAYLOAD = " + pyStr(payloadJSON) + "\n\n" +
		"def main():\n" +
		"    import json\n" +
		"    from mlab.service import design\n" +
		"    return design(json.loads(PAYLOAD))\n"
}
