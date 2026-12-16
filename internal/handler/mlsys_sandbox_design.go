package handler

// mlsys-sandbox `job: design` (2026-12-14): a real GPU run as a service,
// exactly like Simulate (mlsys_design.go). MLSys Research's `gpu_run` module is
// `executor: mlsys-sandbox` with `setup: {image, job: design}`; its caller
// passes ONE design in the simulator's own input names (task, base, overrides,
// workload, profile, seed), plus where to run it (gpu, site) and, optionally,
// capacity — no graph, no code. Identity builds the graph itself:
//
//	prepare  the tool image (`image`), CPU, no network:
//	         python -m mlab.service_gpu prepare — the design, checked against the
//	         task and vLLM's own plan; the RunSpec and the exact trace (+ sha256)
//	measure  the pinned sandbox image (sandboxDesignTag), ONE GPU, network for
//	         a model download: vllm_harness.measure_many, every load on one server
//	score    the tool image, CPU: python -m mlab.service_gpu score — the SAME
//	         flat names as mlab.service design (calculate + verdict), energy,
//	         VRAM, the card, and `measured_on`
//
// The run's value is the SCORE stage's flat object (not the first stage's), so
// a step's metrics are its numbers and `measured_on` says "vLLM on <card> at
// <site> (sandbox-v0.2.3) · task 9.2, development workload, seed 42".
//
// Not measured, in words: a design the sandbox cannot reproduce stops at
// prepare (FlowMesh reports `NotMeasurable: <why>`) before any GPU is asked
// for; the harness's own refusal or an out-of-time session comes back from
// score as status not_measured with its reason; no GPU picking the measure
// step up within queue_timeout_s of prepare finishing cancels the job.
//
// GPU time is charged like Simulate's: to the caller's app and workflow (the
// `app`/`workflow`/`run_id` the run's module engine sends), so its budget,
// `compute.budget.parallel` and /me/usage are the calling app's.
//
// The graph input (an app-built graph) still works as before; a request with
// `graph` is always the graph path, whatever job/image a default setup fills in.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

const (
	// The sandbox image job design measures on (its tag in sandboxImages());
	// MEASURE_MLSYS_SANDBOX_DESIGN names another accepted tag without a release.
	sandboxDesignTag = "sandbox-v0.2.3"
	// The first sandbox image whose harness takes a workload as its trace text
	// + sha256 (what prepare sends); an older one cannot run job design.
	sandboxDesignMinTag = "sandbox-v0.2.2"
	// vllm_harness STARTUP_TIMEOUT_S + RUN_TIMEOUT_S: one design, one replay.
	sandboxDesignGPUS = 900 + 600
	// A capacity ladder replays up to five loads on one server.
	sandboxDesignCapacityGPUS = 3600
	// The harness stops starting replays this long before the stage's kill, so
	// it reports what it measured.
	sandboxDesignDeadlineMarginS = 300
	sandboxDesignToolS           = 600
	// FlowMesh's words for a prepare that refused the design (mlab.service_gpu.NotMeasurable).
	sandboxNotMeasurableMark = "NotMeasurable: "
)

// sandboxSiteImageEnv: the accepted sandbox image a site's job design measures on, when the
// release default cannot run there. The AMD site's worker is ROCm, so its image is built from
// the ROCm base (Dockerfile.sandbox.rocm); every other site keeps MEASURE_MLSYS_SANDBOX_DESIGN.
func sandboxSiteImageEnv(site string) string {
	if site == "amd" {
		return "MEASURE_MLSYS_SANDBOX_DESIGN_AMD"
	}
	return ""
}

// sandboxDesignImage: the accepted sandbox image job design measures on.
func sandboxDesignImage(site string) (ref, tag string, err error) {
	want := strings.TrimSpace(os.Getenv("MEASURE_MLSYS_SANDBOX_DESIGN"))
	if env := sandboxSiteImageEnv(site); env != "" {
		want = strings.TrimSpace(os.Getenv(env))
		if want == "" {
			return "", "", fmt.Errorf("the %s site needs its own sandbox image; set %s to an accepted sandbox image (accepted: %s)",
				site, env, strings.Join(sandboxAcceptedTags(), ", "))
		}
	}
	if want == "" {
		want = sandboxDesignTag
	}
	for r, t := range sandboxImages() {
		if t == want {
			ref, tag = r, t
		}
	}
	if ref == "" {
		return "", "", fmt.Errorf("the GPU sandbox image %s is not accepted here (accepted: %s)", want,
			strings.Join(sandboxAcceptedTags(), ", "))
	}
	if !sandboxTagAtLeast(tag, sandboxDesignMinTag) {
		return "", "", fmt.Errorf("the GPU sandbox image %s predates traces; job design needs %s or newer",
			tag, sandboxDesignMinTag)
	}
	return ref, tag, nil
}

var sandboxTagRe = regexp.MustCompile(`^sandbox-v(\d+)\.(\d+)\.(\d+)(?:-rocm)?$`)

// sandboxTagAtLeast: sandbox-v0.2.10 >= sandbox-v0.2.2. An unparseable tag is not.
func sandboxTagAtLeast(tag, min string) bool {
	a, b := sandboxTagRe.FindStringSubmatch(tag), sandboxTagRe.FindStringSubmatch(min)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return true
}

var (
	sandboxGPUMemRe  = regexp.MustCompile(`(?i)^\s*(\d+(?:\.\d+)?)\s*(g|gb|gi|gib)?\s*$`)
	sandboxGPUTypeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$`)
)

// sandboxGPUMemorySlack: a "24 GB" card reports 23.9 GiB, a "16 GB" one 15.9.
const sandboxGPUMemorySlack = 0.97

// sandboxGPURequirement reads `gpu`: a card ("RTX 5080"), a size ("24Gi"),
// both ("RTX 5090, 32Gi"), "any", or the graph path's {type, memory}. Returns
// FlowMesh's resources.hardware.gpu and the words for it.
func sandboxGPURequirement(v any) (map[string]any, string, error) {
	req := map[string]any{"count": json.Number("1")}
	switch t := v.(type) {
	case nil:
		return req, "any GPU", nil
	case map[string]any:
		if s, _ := t["type"].(string); s != "" {
			if !sandboxGPUTypeRe.MatchString(s) {
				return nil, "", fmt.Errorf("gpu type %q: say a card, e.g. RTX 5080", s)
			}
			req["type"] = s
		}
		if m, isNum := t["memory"].(json.Number); isNum {
			req["memory"] = m
		}
		return req, sandboxGPUWords(req), nil
	case string:
		words := []string{}
		for _, part := range strings.Split(t, ",") {
			part = strings.TrimSpace(part)
			switch {
			case part == "":
			case sandboxGPUMemRe.MatchString(part):
				gib, _ := strconv.ParseFloat(sandboxGPUMemRe.FindStringSubmatch(part)[1], 64)
				if gib < 1 || gib > 1024 {
					return nil, "", fmt.Errorf("GPU memory %q is not a plausible card size", part)
				}
				req["memory"] = json.Number(strconv.FormatInt(int64(gib*(1<<30)*sandboxGPUMemorySlack), 10))
				words = append(words, fmt.Sprintf("at least %g GB", gib))
			case strings.EqualFold(part, "any") || part == "*" || strings.EqualFold(part, "auto"):
			case sandboxGPUTypeRe.MatchString(part):
				req["type"] = part // FlowMesh matches it as a case-insensitive substring of the card name
				words = append([]string{part}, words...)
			default:
				return nil, "", fmt.Errorf("gpu %q: say a card (RTX 5080), a size (24Gi), both, or any", part)
			}
		}
		if len(words) == 0 {
			return req, "any GPU", nil
		}
		return req, strings.Join(words, " with "), nil
	}
	return nil, "", errors.New("gpu is a card (RTX 5080), a size (24Gi), both (RTX 5090, 32Gi), or any")
}

// sandboxDesignCapacity checks `capacity` (true / false / {"max_x": n} / the
// JSON text of one) and says whether a ladder was asked for; mlab.service_gpu
// words a bad value itself.
func sandboxDesignCapacity(v any) (any, bool, error) {
	switch t := v.(type) {
	case nil:
		return nil, false, nil
	case bool:
		return t, t, nil
	case map[string]any:
		return t, true, nil
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		switch s {
		case "", "false", "off", "no", "0":
			return nil, false, nil
		}
		return t, true, nil
	}
	return nil, false, errors.New(`capacity is true, false or {"max_x": <1..16>}`)
}

// sandboxIsDesign: a row measured by job design (its stored material says so).
func sandboxIsDesign(row *models.MeasureResult) bool {
	if row.Instrument != "mlsys-sandbox" {
		return false
	}
	job, _ := lqtMaterial(row)["job"].(string)
	return job == "design"
}

func mlsysSandboxDesignPlan(in map[string]any) (measurePlan, error) {
	image, _ := in["image"].(string)
	toolTag, accepted := mlsysImages()[image]
	if !accepted {
		return measurePlan{}, fmt.Errorf("image is the hello-mlsys-agent tool image that prepares and scores the "+
			"run, pinned by digest; it must be an accepted version (accepted: %s)", strings.Join(mlsysAcceptedTags(), ", "))
	}
	payload, err := mlsysDesignPayload(in)
	if err != nil {
		return measurePlan{}, err
	}
	capacity, ladder, err := sandboxDesignCapacity(in["capacity"])
	if err != nil {
		return measurePlan{}, err
	}
	if capacity != nil {
		payload["capacity"] = capacity
	}
	gpu, gpuWords, err := sandboxGPURequirement(in["gpu"])
	if err != nil {
		return measurePlan{}, err
	}
	site, _ := in["site"].(string)
	if site == "" {
		site = "office"
	}
	if !computeSiteRe.MatchString(site) {
		return measurePlan{}, errors.New("invalid site")
	}
	// A card that shares its memory with the machine (GB10) refuses a design that asks for more
	// than its share: say so now, not after the run has waited for the card.
	if gpuName, _ := in["gpu"].(string); gpuName != "" {
		for _, part := range strings.Split(gpuName, ",") {
			if probs := mlsysGPUProblems(mlsysGPUFor(part), payload["overrides"]); len(probs) > 0 {
				return measurePlan{}, errors.New(fmt.Sprint(probs[0]["message"]))
			}
		}
	}
	queue := sandboxDefaultQueueS
	if n, isNum := in["queue_timeout_s"].(json.Number); isNum {
		if v, err := n.Int64(); err == nil && v >= 60 && v <= measureMaxTimeoutS {
			queue = int(v)
		}
	}
	sandboxRef, sandboxTag, err := sandboxDesignImage(site)
	if err != nil {
		return measurePlan{}, err
	}
	once := lqtNonce()
	gpuS := sandboxDesignGPUS
	if ladder {
		gpuS = sandboxDesignCapacityGPUS
	}
	// What prepare reads: the design, and the words score puts in measured_on.
	prep := map[string]any{"site": site, "gpu": gpuWords, "sandbox": sandboxTag}
	for k, v := range payload {
		prep[k] = v
	}
	wf, err := sandboxDesignGraph(image, toolTag, sandboxRef, sandboxTag, prep, gpu, gpuS, "measure-sandbox-"+once[:12])
	if err != nil {
		return measurePlan{}, err
	}
	task, _ := payload["task"].(string)
	if task == "" {
		task = "9.2"
	}
	material := map[string]any{"job": "design", "image": image, "payload": payload, "site": site, "gpu": gpu,
		"gpu_words": gpuWords, "queue_timeout_s": queue, "once": once}
	return measurePlan{version: sandboxRef[strings.Index(sandboxRef, "@")+1:], label: sandboxTag, material: material,
		workflow: wf, site: site, name: fleetClip("measure mlsys-sandbox design "+task+" on "+gpuWords, 128)}, nil
}

// sandboxDesignGraph: prepare (tool image) -> measure (sandbox image, one GPU) -> score (tool image).
func sandboxDesignGraph(toolImage, toolTag, sandboxImage, sandboxTag string, prep, gpu map[string]any,
	gpuS int, name string) (string, error) {
	pj, err := canonicalJSON(prep)
	if err != nil {
		return "", err
	}
	stage := func(name, image, code string, timeoutS int) map[string]any {
		return map[string]any{"name": name, "spec": map[string]any{"taskType": "python", "entrypoint": "main",
			"image": image, "timeoutSeconds": timeoutS, "network": "none", "code": code}}
	}
	prepare := stage("prepare", toolImage, sandboxPrepareCode(pj), sandboxDesignToolS)
	measure := stage("measure", sandboxImage, sandboxMeasureCode(gpuS-sandboxDesignDeadlineMarginS), gpuS)
	ms := measure["spec"].(map[string]any)
	// bridge: Qwen3-4B is not baked into the image and comes from Hugging Face on first use.
	ms["network"], ms["resources"] = "bridge", map[string]any{"hardware": map[string]any{"gpu": gpu}}
	ms["env"] = map[string]any{"HF_HOME": "/tmp/hf", "HF_HUB_DISABLE_TELEMETRY": "1", "VLLM_NO_USAGE_STATS": "1",
		"DO_NOT_TRACK": "1"}
	measure["dependsOn"] = []any{"prepare"}
	score := stage("score", toolImage, sandboxScoreCode, sandboxDesignToolS)
	score["dependsOn"] = []any{"measure"}
	graph := map[string]any{
		"apiVersion": "flowmesh/v1", "kind": "Workflow",
		"metadata": map[string]any{"name": name, "annotations": map[string]any{
			"description": "mlsys-sandbox design (" + toolTag + " / " + sandboxTag + "), measured via /me/measure"}},
		"spec": map[string]any{"stages": []any{prepare, measure, score}},
	}
	return canonicalJSON(graph)
}

func sandboxPrepareCode(payloadJSON string) string {
	return "PAYLOAD = " + pyStr(payloadJSON) + "\n\n" +
		"def main():\n" +
		"    import json\n" +
		"    from mlab.service_gpu import prepare\n" +
		"    return prepare(json.loads(PAYLOAD))\n"
}

// sandboxMeasureCode runs in the sandbox image, where mlab is not installed:
// only vllm_harness (/opt/mlab). Every load prepare made goes to ONE
// measure_many call, so they share one vLLM server; what the harness answers
// is passed on as is, with prepare's inputs for score. A sequential workload
// (9.1) is issued one request after the previous finished, as the simulator
// models it (the harness alone would fire every request at its arrival time).
func sandboxMeasureCode(deadlineS int) string {
	return "DEADLINE_S = " + strconv.Itoa(deadlineS) + "\n\n" +
		"def main(prepare):\n" +
		"    import sys, time\n" +
		"    sys.path.insert(0, '/opt/mlab')\n" +
		"    import vllm_harness as harness\n" +
		"    out = {'score': prepare['score']}\n" +
		"    if prepare.get('sequential'):\n" +
		"        replay = harness.replay\n" +
		"        async def one_at_a_time(port, model, requests, t0, deadline):\n" +
		"            done = []\n" +
		"            for row in requests:\n" +
		"                issued = max(0.0, (time.monotonic() - t0) * 1000)\n" +
		"                done += await replay(port, model, [dict(row, arrival_ms=issued)], t0, deadline)\n" +
		"            return done\n" +
		"        harness.replay = one_at_a_time\n" +
		"    designs = [{'id': rid, 'spec': run['spec'], 'trace': run['trace'], 'label': prepare['label'] + '-' + rid}\n" +
		"               for rid, run in prepare['runs'].items()]\n" +
		"    try:\n" +
		"        measured = harness.measure_many(designs, deadline_s=DEADLINE_S)\n" +
		"    except ValueError as error:  # the batch itself was refused (e.g. a trace that does not hash)\n" +
		"        return dict(out, ok=False, error={'code': 'E_SANDBOX', 'message': str(error)[:400]})\n" +
		"    return dict(out, ok=True, results=measured['results'], session=measured.get('summary') or {})\n"
}

const sandboxScoreCode = "def main(measure):\n" +
	"    from mlab.service_gpu import score\n" +
	"    return score(measure)\n"

// sandboxDesignSettle reads a finished design job's stage values: the score
// stage's flat object, or why it was not measured (status, reason).
func sandboxDesignSettle(values map[string]any) (status string, value map[string]any, why string) {
	v, _ := values["score"].(map[string]any)
	if v == nil {
		return "failed", nil, "the GPU run finished but its score step returned no value"
	}
	reason, _ := v["reason"].(string)
	switch s, _ := v["status"].(string); s {
	case "succeeded":
		return "succeeded", v, ""
	case "not_measured":
		if reason == "" {
			reason = "the design was not measured on the GPU"
		}
		return "not_measured", nil, reason
	default:
		if reason == "" {
			reason = "the GPU run ended " + s
		}
		return "failed", nil, reason
	}
}

// sandboxDesignFailure words a failed design job: a design prepare refused is
// not_measured (no GPU was asked for); a tool image without the GPU service
// says so.
func sandboxDesignFailure(step, msg, toolTag string) (status, words string) {
	if i := strings.Index(msg, sandboxNotMeasurableMark); i >= 0 {
		return "not_measured", strings.TrimSpace(msg[i+len(sandboxNotMeasurableMark):])
	}
	if strings.Contains(msg, "mlab.service_gpu") && strings.Contains(msg, "No module named") {
		return "failed", "the tool image " + toolTag + " has no GPU service (mlab.service_gpu); " +
			"the module's setup must pin a newer hello-mlsys-agent image"
	}
	if step != "" {
		return "failed", "the " + step + " step failed: " + msg
	}
	return "failed", msg
}

// sandboxDesignToolTag: the tool image's tag, for words.
func sandboxDesignToolTag(row *models.MeasureResult) string {
	image, _ := lqtMaterial(row)["image"].(string)
	if tag, ok := mlsysImages()[image]; ok {
		return tag
	}
	return "pinned"
}

// sandboxDesignWaitTimedOut: while a design job runs, nobody may hold it
// waiting for a GPU forever. The GPU wait starts when prepare finished (the
// measure step is pending from then on); a job no worker started at all is
// timed from its start. Past queue_timeout_s it is cancelled as not_measured.
func sandboxDesignWaitTimedOut(c *gin.Context, row *models.MeasureResult, id fleetJobID, bearer, status string) bool {
	queue := sandboxDefaultQueueS
	if n, ok := lqtMaterial(row)["queue_timeout_s"].(json.Number); ok {
		if v, err := n.Int64(); err == nil && v > 0 {
			queue = int(v)
		}
	}
	since, what := measureStartedAt(row), "picked the job up"
	if status != "queued" {
		tasks := fleetTaskListing(c, fleetSiteBase(id.Kind, id.Site), id.Native, bearer)
		var prepare, measure *fleetTask
		for _, t := range tasks {
			t := t
			switch t.Name {
			case "prepare":
				prepare = &t
			case "measure":
				measure = &t
			}
		}
		if prepare == nil || measure == nil || !strings.EqualFold(prepare.Status, "DONE") ||
			!strings.EqualFold(measure.Status, "PENDING") {
			return false // preparing, measuring or scoring: the stages' own timeouts bound it
		}
		if prepare.FinishedTS > 0 {
			since = time.Unix(0, int64(prepare.FinishedTS*float64(time.Second)))
		}
		what = "started the measurement"
	}
	if time.Since(since) <= time.Duration(queue)*time.Second {
		return false
	}
	fleetDo(c.Request.Context(), fleetCall{method: http.MethodPost, bearer: bearer,
		url: fleetSiteBase(id.Kind, id.Site) + "/api/v1/workflows/" + id.Native + "/cancel"})
	words, _ := lqtMaterial(row)["gpu_words"].(string)
	if words == "" {
		words = "a matching GPU"
	}
	measureSettle(row, "not_measured", "", fmt.Sprintf(
		"no GPU worker at %s with %s %s within %d minutes, so it was cancelled; try again later",
		id.Site, words, what, queue/60))
	return true
}
