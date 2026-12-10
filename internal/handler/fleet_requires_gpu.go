package handler

// A Lumilake job whose ops need a GPU but that names no hardware.gpu
// (services batch 2, 2026-12-11). Identity used to treat it as CPU, so it
// bypassed the Fleet GPU line. Lumilake answers a cheap, parse-only
//
//	POST /api/v1/jobs/requires-gpu   (the POST /jobs payload)
//	→ {ok, data: {requires_gpu: bool, gpu_nodes: [...]}}
//
// by the same rule its dispatcher uses. It is asked as the caller (the
// per-user Lumilake credential the submit goes with), with a short timeout,
// and any failure answers "no": the job runs as before, never refused. Gating
// stays per job, never per task.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// lumilakeRequiresGPUTimeout bounds the ask; a slow Lumilake costs the submit
// at most this.
var lumilakeRequiresGPUTimeout = 3 * time.Second

// lumilakeRequiresGPU asks the site's Lumilake whether the job needs a GPU
// worker. False on any error (fail open to CPU).
func lumilakeRequiresGPU(ctx context.Context, site string, b fleetRunBody, bearer string) bool {
	if bearer == "" {
		return false
	}
	// Only each entry's workflow and its input names are read; fetch: rows are
	// not resolved here (that is a network call per row).
	item := map[string]any{"workflow": b.Workflow, "inputs": fleetInputsFor(b.Inputs, b.Workflow)}
	body, err := json.Marshal(map[string]any{"data": []any{item}})
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, lumilakeRequiresGPUTimeout)
	defer cancel()
	resp, code := fleetDo(ctx, fleetCall{
		method: http.MethodPost, bearer: bearer, contentType: "application/json",
		headers: map[string]string{"Workflow-Format": "yaml"},
		url:     fleetSiteBase(fleetKindLL, site) + "/api/v1/jobs/requires-gpu",
		body:    body,
	})
	if code != http.StatusOK {
		return false
	}
	m := fleetJSON(resp)
	need, _ := m["requires_gpu"].(bool)
	return need
}
