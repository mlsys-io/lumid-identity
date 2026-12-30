package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// Research Fleet jobs — one API for work run on the fleet.
//
//	POST /me/fleet/jobs              run     a FlowMesh compute graph or a Lumilake
//	                                         workflow (dry_run: validate only)
//	GET  /me/fleet/jobs              get     the caller's jobs, newest first
//	GET  /me/fleet/jobs/:id?view=    get     status | result | logs | trace
//	POST /me/fleet/jobs/:id/cancel   cancel
//
// It replaces a spread of per-backend verbs (submit_workflow, run_workflow,
// run_lumilake_job, workflow_status, lumilake_job_status/result/trace,
// workflow_logs, cancel_workflow, cancel_lumilake_job, optimize_workflow) with
// the grammar in LumidOS docs/architecture/VERBS.md: status, result, logs and
// trace are VIEWS of get, and validation is run(dry_run).
//
// ONE ID FORM, <site>:<kind>:<native>: "home:fm:wfl-3f2a", "cloud:ll:req-9Xc…".
// A FlowMesh workflow id or a Lumilake job id means nothing without its site —
// cloud/home/office each answer "not found" for the others' jobs — so the site
// travels inside the id instead of beside it, where it kept getting dropped.
//
// ONE STATUS VOCABULARY, queued|running|succeeded|failed|canceled, mapped here
// from FlowMesh's PENDING/DISPATCHED/DONE/… and Lumilake's pending/running/
// completed/…, with the upstream word kept as native_status. An unrecognised
// upstream status maps to running, never to a terminal state: a poller that is
// told "done" stops, and stopping on a word nobody mapped loses the result.
//
// WHO THE WORK RUNS AS. Writes go upstream as the CALLER — a short-lived bridge
// JWT for FlowMesh, the per-user lumilake:jobs:write PAT (compute_token.go) for
// Lumilake — so quotas, ownership and audit upstream name the user, not this
// service. Lumilake reads use the read-only service token the canvas status
// route already uses, gated by the ownership check below.

const (
	fleetKindFM = "fm"
	fleetKindLL = "ll"

	fleetFormatFlowMesh = "flowmesh"
	fleetFormatLumilake = "lumilake"

	fleetMaxWorkflowBytes = 1 << 20
	fleetListMax          = 200
	fleetResultTaskMax    = 32

	// The compute-PAT cache is keyed by app; fleet jobs are not an app's.
	fleetPATCacheApp = "__research_fleet"
)

// What a FlowMesh bridge JWT for fleet work may do: submit/validate/cancel a
// workflow and read its tasks, results and logs. Nothing on nodes or workers.
var fleetFlowMeshScopes = []string{
	"flowmesh:workflows:write",
	"flowmesh:workflows:read",
	"flowmesh:tasks:read",
	"flowmesh:results:read",
}

// What a fleet READ that lists workers may use: the job scopes plus the worker
// list. The plugin authorizes WORKER as a fleet kind on that scope alone, and
// the submit scopes deliberately stay without it.
var fleetWorkerReadScopes = append(append([]string{}, fleetFlowMeshScopes...), "flowmesh:workers:read")

var (
	fleetLabelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}$`)
	fleetNativeFM = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	// The app a job runs for (services 4b): a path part of its output prefix.
	fleetAppRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// fleetJobID is <site>:<kind>:<native>.
type fleetJobID struct{ Site, Kind, Native string }

func (id fleetJobID) String() string { return id.Site + ":" + id.Kind + ":" + id.Native }

// parseFleetJobID validates every part: all three land in URLs this service
// builds, and the whole id is caller-supplied.
func parseFleetJobID(s string) (fleetJobID, bool) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || !computeSiteRe.MatchString(parts[0]) {
		return fleetJobID{}, false
	}
	id := fleetJobID{Site: parts[0], Kind: parts[1], Native: parts[2]}
	if (id.Kind == fleetKindFM || id.Kind == fleetKindLL) && fleetLineNativeRe.MatchString(id.Native) {
		return id, true // a job in the Fleet GPU line (fleet_line.go)
	}
	switch id.Kind {
	case fleetKindFM:
		return id, fleetNativeFM.MatchString(id.Native)
	case fleetKindLL:
		return id, computeJobRe.MatchString(id.Native)
	}
	return fleetJobID{}, false
}

// fleetStatuses maps every upstream status word to the unified vocabulary.
var fleetStatuses = map[string]string{
	// FlowMesh workflow / task
	"PENDING": "queued", "DISPATCHED": "running", "RUNNING": "running",
	"CANCELLING": "running", "DONE": "succeeded", "FAILED": "failed",
	"CANCELLED": "canceled",
	// Lumilake job
	"pending": "queued", "queued": "queued", "optimizing": "running",
	"running": "running", "completed": "succeeded", "failed": "failed",
	"error": "failed", "cancelled": "canceled", "canceled": "canceled",
}

// fleetStatus returns (unified status, terminal) for an upstream status word.
func fleetStatus(native string) (string, bool) {
	s, known := fleetStatuses[strings.TrimSpace(native)]
	if !known {
		return "running", false
	}
	return s, s == "succeeded" || s == "failed" || s == "canceled"
}

func fleetBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("FLEET_BASE_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://lum.id"
}

// fleetDefaultSite is where a job without an explicit site runs: the site every
// signed-in user can read on Research Fleet.
func fleetDefaultSite() string {
	if v := strings.TrimSpace(os.Getenv("FLEET_DEFAULT_SITE")); v != "" {
		return v
	}
	return "home"
}

// fleetSiteBase is the federator prefix for one site: /fm/<site> or /ll/<site>.
func fleetSiteBase(kind, site string) string {
	return fmt.Sprintf("%s/%s/%s", fleetBaseURL(), kind, site)
}

// detectFleetFormat tells a Lumilake workflow (top-level `ops:`) from a
// FlowMesh compute graph (apiVersion/kind/spec). "" when it is neither.
func detectFleetFormat(workflow string) string {
	var top map[string]any
	if yaml.Unmarshal([]byte(workflow), &top) != nil || top == nil {
		return ""
	}
	if _, has := top["ops"]; has {
		return fleetFormatLumilake
	}
	if _, has := top["spec"]; has {
		return fleetFormatFlowMesh
	}
	if _, has := top["apiVersion"]; has {
		return fleetFormatFlowMesh
	}
	return ""
}

// declaredWorkflowInputs is a Lumilake workflow's own top-level `inputs:` map,
// or {} when it declares none. Never nil: a nil map would reach the server as
// `inputs: null`.
func declaredWorkflowInputs(workflow string) map[string]any {
	var top struct {
		Inputs map[string]any `yaml:"inputs"`
	}
	if yaml.Unmarshal([]byte(workflow), &top) != nil || top.Inputs == nil {
		return map[string]any{}
	}
	return top.Inputs
}

func fleetKindOf(format string) string {
	if format == fleetFormatLumilake {
		return fleetKindLL
	}
	return fleetKindFM
}

// ── upstream calls ──────────────────────────────────────────────────────────

var errFleetCredential = errors.New("no credential for this compute service")

// fleetWriteBearer is the credential a WRITE goes upstream with: the caller's.
func fleetWriteBearer(userID, kind string) (string, error) {
	if kind == fleetKindLL {
		if tok := computePATCached(userID, fleetPATCacheApp); tok != "" {
			return tok, nil
		}
		return "", errFleetCredential
	}
	email, role := userEmailRole(userID)
	tok, _, _, err := common.IssueBridgeJWT(userID, email, role, "flowmesh", fleetFlowMeshScopes, 15*time.Minute)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errFleetCredential, err)
	}
	return tok, nil
}

// fleetReadBearer: reads go as the caller. Lumilake authorizes a job read per
// job, and grants it to the principal that submitted it; the read-only service
// token is refused on a user's job (403 "read on job/<id> denied"). It remains
// the fallback when no caller credential can be minted.
func fleetReadBearer(userID, kind string) (string, error) {
	if kind == fleetKindFM {
		email, role := userEmailRole(userID)
		tok, _, _, err := common.IssueBridgeJWT(userID, email, role, "flowmesh", fleetWorkerReadScopes, 15*time.Minute)
		if err != nil {
			return "", fmt.Errorf("%w: %v", errFleetCredential, err)
		}
		return tok, nil
	}
	tok, err := fleetWriteBearer(userID, kind)
	if err == nil {
		return tok, nil
	}
	if svc := strings.TrimSpace(os.Getenv(computeStatusTokenEnv)); svc != "" {
		return svc, nil
	}
	return "", fmt.Errorf("%w: set %s", errFleetCredential, computeStatusTokenEnv)
}

type fleetCall struct {
	method, url, bearer, contentType string
	headers                          map[string]string
	body                             []byte
}

// fleetDo performs one upstream call and returns the body and status. Status 0
// means the service was unreachable.
func fleetDo(ctx context.Context, call fleetCall) ([]byte, int) {
	var rdr io.Reader
	if call.body != nil {
		rdr = bytes.NewReader(call.body)
	}
	req, err := http.NewRequestWithContext(ctx, call.method, call.url, rdr)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("Authorization", "Bearer "+call.bearer)
	if call.contentType != "" {
		req.Header.Set("Content-Type", call.contentType)
	}
	for k, v := range call.headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return b, resp.StatusCode
}

// fleetJSON decodes a response, unwrapping Lumilake's {ok, data} envelope.
func fleetJSON(b []byte) map[string]any {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	if d, isMap := m["data"].(map[string]any); isMap {
		return d
	}
	return m
}

// failUpstream turns a failed upstream call into the caller's error. The
// upstream's own 4xx is passed through: a 404 for an unknown job must not read
// as a server fault, and a 422 on a bad workflow is the caller's to fix.
func failUpstream(c *gin.Context, code int, b []byte) {
	if code == 0 {
		fail(c, http.StatusBadGateway, 1502, "compute service unreachable")
		return
	}
	msg := fmt.Sprintf("compute service returned %d", code)
	if m := fleetJSON(b); m != nil {
		for _, k := range []string{"detail", "error", "message", "msg"} {
			if v, isStr := m[k].(string); isStr && v != "" {
				msg += ": " + v
				break
			}
		}
	}
	status := code
	if code >= 500 {
		status = http.StatusBadGateway
	}
	fail(c, status, 1400+code%100, msg)
}

// ── run ─────────────────────────────────────────────────────────────────────

type fleetRunBody struct {
	Workflow       string         `json:"workflow"`
	Format         string         `json:"format"`
	Inputs         map[string]any `json:"inputs"`
	Site           string         `json:"site"`
	DryRun         bool           `json:"dry_run"`
	Hardware       map[string]any `json:"hardware"`
	OutputLocation map[string]any `json:"output_location"`
	Name           string         `json:"name"`
	Labels         struct {
		Study      string `json:"study"`
		Experiment string `json:"experiment"`
	} `json:"labels"`
	// App keys the default output prefix (fleet-jobs/<sub>/<app>/…) and the row.
	App string `json:"app"`
	// LumidJob: the lum.id/data hub job this fleet job runs for, when the hub
	// sends it (services batch 2). Kept on the row and echoed.
	LumidJob string `json:"lumid_job"`
	// LumidBinding: the runtime's own `lumid_job` binding object, which scopes
	// the job's data reads to that hub job. Accepted only from a hub (it holds
	// the bridge secret, fleet_bind.go); then sent upstream as `lumid_job`,
	// with a credential carrying the bind scope.
	LumidBinding json.RawMessage `json:"lumid_binding,omitempty"`
}

// MeFleetJobRun — POST /me/fleet/jobs.
func MeFleetJobRun(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var b fleetRunBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if strings.TrimSpace(b.Workflow) == "" || len(b.Workflow) > fleetMaxWorkflowBytes {
		fail(c, http.StatusBadRequest, 1400, "workflow is required (at most 1 MiB of YAML)")
		return
	}
	site := strings.TrimSpace(b.Site)
	if site == "" {
		site = fleetDefaultSite()
	}
	if !computeSiteRe.MatchString(site) {
		fail(c, http.StatusBadRequest, 1400, "invalid site")
		return
	}
	for _, l := range []string{b.Labels.Study, b.Labels.Experiment} {
		if l != "" && !fleetLabelRe.MatchString(l) {
			fail(c, http.StatusBadRequest, 1400, "invalid label "+strconv.Quote(l))
			return
		}
	}
	b.App = strings.TrimSpace(b.App)
	if b.App != "" && (!fleetAppRe.MatchString(b.App) || strings.Contains(b.App, "..")) {
		fail(c, http.StatusBadRequest, 1400, "invalid app "+strconv.Quote(b.App))
		return
	}
	b.LumidJob = strings.TrimSpace(b.LumidJob)
	if b.LumidJob != "" && !fleetLabelRe.MatchString(b.LumidJob) {
		fail(c, http.StatusBadRequest, 1400, "invalid lumid_job "+strconv.Quote(b.LumidJob))
		return
	}
	if words, code := fleetBindingFromHub(c, &b); words != "" {
		fail(c, code, 1400+code%100, words)
		return
	}
	format := strings.ToLower(strings.TrimSpace(b.Format))
	if format == "" || format == "auto" {
		format = detectFleetFormat(b.Workflow)
		if format == "" {
			fail(c, http.StatusBadRequest, 1400,
				"cannot tell the workflow format: a Lumilake workflow has top-level `ops:`, "+
					"a FlowMesh compute graph has `apiVersion`/`spec`; or pass format explicitly")
			return
		}
	}
	if format != fleetFormatFlowMesh && format != fleetFormatLumilake {
		fail(c, http.StatusBadRequest, 1400, "format must be flowmesh, lumilake or auto")
		return
	}
	kind := fleetKindOf(format)
	bearer, err := fleetSubmitBearer(sub, kind, len(b.LumidBinding) > 0)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, err.Error())
		return
	}

	if !b.DryRun {
		// A GPU job at a site with a line waits its turn there (fleet_line.go).
		// A Lumilake job that names no GPU asks Lumilake whether its ops need
		// one (fleet_requires_gpu.go; fails open to CPU).
		askGPU := func() bool { return lumilakeRequiresGPU(c.Request.Context(), site, b, bearer) }
		if svc, lined := fleetLineFor(site, format, b, askGPU); lined {
			fleetLineEnqueue(c, sub, svc, b, site, format, kind)
			return
		}
	}
	call, perr, pcode := fleetPrepareCall(c.Request.Context(), sub, b, site, kind, bearer)
	if perr != "" {
		fail(c, pcode, 1400+pcode%100, perr)
		return
	}
	body, code := fleetDo(c.Request.Context(), call)
	if code < 200 || code >= 300 {
		failUpstream(c, code, body)
		return
	}
	resp := fleetJSON(body)
	if b.DryRun {
		ok(c, "", gin.H{"dry_run": true, "valid": true, "format": format, "site": site, "detail": resp})
		return
	}

	native := ""
	for _, k := range []string{"workflow_id", "job_id", "id"} {
		if v, isStr := resp[k].(string); isStr && v != "" {
			native = v
			break
		}
	}
	id := fleetJobID{Site: site, Kind: kind, Native: native}
	if _, valid := parseFleetJobID(id.String()); !valid {
		fail(c, http.StatusBadGateway, 1502, "compute service accepted the job but returned no usable id")
		return
	}
	nativeStatus, _ := resp["status"].(string)
	status, terminal := fleetStatus(nativeStatus)
	if nativeStatus == "" {
		status, terminal = "queued", false
	}
	row := models.MeFleetJob{
		Site: site, Kind: kind, NativeID: native, UserSub: sub, Format: format,
		Name: fleetClip(b.Name, 128), Study: b.Labels.Study, Experiment: b.Labels.Experiment,
		App: b.App, LumidJob: b.LumidJob, Status: status, Terminal: terminal,
	}
	if err := common.DB.Create(&row).Error; err != nil {
		// The job is running and cannot be un-run; say so rather than 500 and
		// leave the caller retrying a submit that already happened.
		fail(c, http.StatusInternalServerError, 1500,
			"job "+id.String()+" started but could not be recorded: "+err.Error())
		return
	}
	// 202, in the same envelope ok() writes: a client parsing ret_code must not
	// have to special-case the one route that accepts rather than completes.
	c.JSON(http.StatusAccepted, gin.H{"ret_code": 0, "message": "", "data": fleetJobView(row)})
}

// fleetPrepareCall builds the submit (or dry-run) request for a fleet job, as
// MeFleetJobRun sends it and as the Fleet GPU line sends it when the job's
// turn comes. A refusal is (call, words, http status).
func fleetPrepareCall(ctx context.Context, sub string, b fleetRunBody, site, kind, bearer string) (fleetCall, string, int) {
	call := fleetCall{method: http.MethodPost, bearer: bearer}
	base := fleetSiteBase(kind, site)
	if kind == fleetKindFM {
		call.contentType = "text/plain"
		call.body = []byte(b.Workflow)
		if len(b.LumidBinding) > 0 && !b.DryRun {
			// FlowMesh's JSON submit carries the binding beside the YAML,
			// exactly as a hub's direct submit does.
			call.contentType = "application/json"
			call.body, _ = json.Marshal(map[string]any{"yaml": b.Workflow, "lumid_job": b.LumidBinding})
		}
		call.url = base + "/api/v1/workflows"
		if b.DryRun {
			call.url += "/validate"
		}
	} else {
		// Lumilake requires non-empty inputs keyed by the workflow's declared
		// inputs (422 "inputs is required" otherwise), and a workflow carries
		// defaults in its own top-level `inputs:` block — which is what the
		// SDK's optimize_workflow falls back to as well. A caller's inputs win.
		inputs := fleetInputsFor(b.Inputs, b.Workflow)
		// Fleet workers are offline: a `fetch:https://…` row is fetched here
		// and the step gets the text (me_fleet_fetch.go).
		inputs, err := fleetResolveFetches(ctx, inputs, b.DryRun)
		if err != nil {
			return fleetCall{}, err.Error(), http.StatusUnprocessableEntity
		}
		item := map[string]any{"workflow": b.Workflow, "inputs": inputs}
		if !b.DryRun {
			loc := b.OutputLocation
			if loc == nil {
				loc = map[string]any{"type": "s3", "prefix": fleetRunOutputPrefix(sub, b.App, time.Now(), fleetNonce())}
			}
			item["output_location"] = loc
		}
		req := map[string]any{"data": []any{item}}
		if b.Hardware != nil {
			// REQUEST level, never inside data[]: the server accepts it there
			// and silently ignores it (see optimize_workflow in the SDK).
			req["hardware"] = b.Hardware
		}
		if len(b.LumidBinding) > 0 && !b.DryRun {
			req["lumid_job"] = b.LumidBinding
		}
		call.body, _ = json.Marshal(req)
		call.contentType = "application/json"
		call.headers = map[string]string{"Workflow-Format": "yaml"}
		call.url = base + "/api/v1/jobs"
		if b.DryRun {
			call.url += "/preview"
		}
	}
	return call, "", 0
}

// fleetClip bounds a string to a column size, with no ellipsis appended.
// fleetOutputPrefix is a Lumilake job's default output location for one user.
// The deployed server accepts only s3/db outputs, and authorizes an S3 prefix by
// exact id, claimed by the first principal to write it: one shared prefix would
// belong to whoever ran the first job, and every other user would get
// "403 write on object-prefix/... denied".
func fleetOutputPrefix(sub string) string { return "fleet-jobs/" + sub + "/" }

// fleetRunOutputPrefix is one run's folder under the user's prefix. All of a
// user's runs used to share fleet-jobs/<sub>/, and Lumilake writes item-000001.txt
// at the same key every time, so each run overwrote the last (2026-11-25). The
// folder is still the user's (claimed by them on first write), just per run.
// With an app (services 4b, 2026-12-10) the run's folder sits under it,
// fleet-jobs/<sub>/<app>/<run>/, so each app's outputs can be counted and
// cleaned; still a child of the user's own prefix, so no new grant.
func fleetRunOutputPrefix(sub, app string, at time.Time, nonce string) string {
	p := fleetOutputPrefix(sub)
	if app != "" && fleetAppRe.MatchString(app) && !strings.Contains(app, "..") {
		p += app + "/"
	}
	return p + at.UTC().Format("20060102-150405") + "-" + nonce + "/"
}

func fleetNonce() string {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return "000000"
	}
	return hex.EncodeToString(b)
}

func fleetClip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func fleetJobView(r models.MeFleetJob) gin.H {
	id := fleetJobID{Site: r.Site, Kind: r.Kind, Native: r.NativeID}
	out := gin.H{
		"id": id.String(), "site": r.Site, "kind": r.Kind, "format": r.Format,
		"status": r.Status, "terminal": r.Terminal, "created_at": r.CreatedAt,
	}
	if r.Name != "" {
		out["name"] = r.Name
	}
	if r.Study != "" || r.Experiment != "" {
		out["labels"] = gin.H{"study": r.Study, "experiment": r.Experiment}
	}
	if r.App != "" {
		out["app"] = r.App
	}
	if r.LumidJob != "" {
		out["lumid_job"] = r.LumidJob
	}
	fleetLineWaitingView(out, r)
	return out
}

// ── get (list) ──────────────────────────────────────────────────────────────

// MeFleetJobList — GET /me/fleet/jobs?study=&experiment=&status=&limit=.
//
// Reads this service's own records, never a fan-out across sites: one site's
// task list alone has measured 13.8 MB. Statuses are the last ones observed,
// and the stale unfinished ones among the page are re-read first (one small
// status GET each, bounded — fleetRefreshRows). Before that only a read of the
// job itself refreshed its row, so a list showed finished jobs as queued for
// hours (2026-11-26: ten measure jobs "Waiting at Nus" 2–6 h after they ran).
func MeFleetJobList(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	limit := 50
	if v, err := strconv.Atoi(c.Query("limit")); err == nil && v > 0 {
		limit = min(v, fleetListMax)
	}
	q := common.DB.Where("user_sub = ?", sub)
	if v := c.Query("study"); v != "" {
		q = q.Where("study = ?", v)
	}
	if v := c.Query("experiment"); v != "" {
		q = q.Where("experiment = ?", v)
	}
	if v := c.Query("status"); v != "" {
		q = q.Where("status = ?", v)
	}
	var rows []models.MeFleetJob
	if err := q.Order("created_at desc").Limit(limit).Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read: "+err.Error())
		return
	}
	fleetRefreshRows(c.Request.Context(), sub, rows)
	statusFilter := c.Query("status")
	jobs := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		// A row asked for by its old status that has since moved on is no
		// longer an answer to the filter.
		if statusFilter != "" && r.Status != statusFilter {
			continue
		}
		jobs = append(jobs, fleetJobView(r))
	}
	ok(c, "", gin.H{"jobs": jobs})
}

const (
	// fleetListRefreshMax unfinished rows are re-read per list, newest first.
	fleetListRefreshMax = 8
	// A row observed this recently is not asked about again.
	fleetListRefreshAfter = 20 * time.Second
	// The whole refresh waits at most this long; a slow or unreachable site
	// leaves its rows as they were rather than holding up the list.
	fleetListRefreshWait = 4 * time.Second
)

// fleetRefreshRows re-reads the upstream status of the stale, unfinished rows
// among rows (in place) and writes it back. updated_at is touched even when
// nothing changed, so a list polled every few seconds asks each site at most
// once per fleetListRefreshAfter per job.
func fleetRefreshRows(ctx context.Context, sub string, rows []models.MeFleetJob) {
	now := time.Now()
	var idx []int
	for i := range rows {
		if !rows[i].Terminal && !fleetUnsubmitted(rows[i]) && now.Sub(rows[i].UpdatedAt) >= fleetListRefreshAfter {
			idx = append(idx, i)
			if len(idx) == fleetListRefreshMax {
				break
			}
		}
	}
	if len(idx) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, fleetListRefreshWait)
	defer cancel()
	bearers := map[string]string{}
	for _, i := range idx {
		k := rows[i].Kind
		if _, seen := bearers[k]; !seen {
			tok, err := fleetReadBearer(sub, k)
			if err != nil {
				tok = ""
			}
			bearers[k] = tok
		}
	}
	var wg sync.WaitGroup
	for _, i := range idx {
		r := &rows[i]
		tok := bearers[r.Kind]
		if tok == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := "/api/v1/jobs/" + r.NativeID
			if r.Kind == fleetKindFM {
				path = "/api/v1/workflows/" + r.NativeID
			}
			b, code := fleetDo(ctx, fleetCall{method: http.MethodGet, url: fleetSiteBase(r.Kind, r.Site) + path, bearer: tok})
			if code < 200 || code >= 300 {
				return
			}
			native, _ := fleetJSON(b)["status"].(string)
			if native == "" {
				return
			}
			status, terminal := fleetStatus(native)
			at := time.Now()
			common.DB.Model(&models.MeFleetJob{}).Where("id = ?", r.ID).
				Updates(map[string]any{"status": status, "terminal": terminal, "updated_at": at})
			r.Status, r.Terminal, r.UpdatedAt = status, terminal, at
		}()
	}
	wg.Wait()
}

// ── get (one) ───────────────────────────────────────────────────────────────

// fleetOwnedJob resolves :id to a job the caller owns. A Lumilake job run
// before this API existed (a chat claim or a cycle's run row) is owned through
// the same check the canvas status route uses, and has no fleet row.
func fleetOwnedJob(c *gin.Context) (fleetJobID, *models.MeFleetJob, bool) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return fleetJobID{}, nil, false
	}
	id, valid := parseFleetJobID(c.Param("id"))
	if !valid {
		fail(c, http.StatusBadRequest, 1400, "invalid job id: want <site>:<fm|ll>:<id>")
		return fleetJobID{}, nil, false
	}
	var row models.MeFleetJob
	var err error
	if fleetLineNativeRe.MatchString(id.Native) {
		// The provisional id of a job in the Fleet GPU line; once it starts,
		// the same id reaches the started job.
		err = common.DB.Where("site = ? AND kind = ? AND line_id = ?", id.Site, id.Kind, id.Native).First(&row).Error
		if err == nil && row.UserSub == sub {
			id.Native = row.NativeID
			return id, &row, true
		}
		fail(c, http.StatusNotFound, 1404, "no such job for this user")
		return fleetJobID{}, nil, false
	}
	err = common.DB.Where("site = ? AND kind = ? AND native_id = ?", id.Site, id.Kind, id.Native).
		First(&row).Error
	if err == nil && row.UserSub == sub {
		return id, &row, true
	}
	if err == nil || id.Kind != fleetKindLL || !callerOwnsComputeJob(sub, id.Site, id.Native) {
		// 404, not 403: a 403 would confirm the job exists to someone who has
		// no business knowing that.
		fail(c, http.StatusNotFound, 1404, "no such job for this user")
		return fleetJobID{}, nil, false
	}
	return id, nil, true
}

// MeFleetJobGet — GET /me/fleet/jobs/:id?view=status|result|logs|trace.
func MeFleetJobGet(c *gin.Context) {
	id, row, owned := fleetOwnedJob(c)
	if !owned {
		return
	}
	if row != nil && fleetUnsubmitted(*row) {
		// In the Fleet GPU line: nothing upstream to read yet.
		if c.DefaultQuery("view", "status") == "status" {
			ok(c, "", fleetJobView(*row))
			return
		}
		why := "it hasn't started yet"
		if info := fleetLineInfo(*row); info != nil {
			why += ": " + serviceLineWords(*info)
		} else if row.LineReason != "" {
			why = "it never started: " + row.LineReason
		}
		fail(c, http.StatusConflict, 1409, why)
		return
	}
	sub, _ := currentUserID(c)
	bearer, err := fleetReadBearer(sub, id.Kind)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, err.Error())
		return
	}
	view := c.DefaultQuery("view", "status")
	switch {
	case view == "status":
		fleetStatusView(c, id, row, bearer)
	case view == "result":
		fleetResultView(c, id, bearer)
	case view == "logs" && id.Kind == fleetKindFM:
		fleetLogsView(c, id, bearer)
	case view == "trace" && id.Kind == fleetKindLL:
		fleetTraceView(c, id, bearer)
	case view == "file":
		fleetFileView(c, id, bearer)
	case view == "logs" || view == "trace":
		fail(c, http.StatusBadRequest, 1400, fmt.Sprintf(
			"view=%s is not available for %s jobs (FlowMesh: logs; Lumilake: trace, "+
				"which lists the FlowMesh workflows to read logs from)", view, id.Kind))
	default:
		fail(c, http.StatusBadRequest, 1400, "view must be status, result, logs, trace or file")
	}
}

// ── files ───────────────────────────────────────────────────────────────────
//
// GET /me/fleet/jobs/:id?view=file&path=<p> streams one file a run produced,
// to its owner only (fleetOwnedJob), fetched upstream AS the owner:
//
//	Lumilake: p is an artifact URI from the run's result (contains /artifacts/,
//	          e.g. a generated image). Lumilake re-checks it is one of THIS
//	          job's artifacts (GET /jobs/{id}/artifact?path=).
//	FlowMesh: p is "<task_id>/<relative path>" (e.g. tsk-…/images/image_0.png).
//	          The task must belong to this run; FlowMesh serves it from
//	          /results/{task}/files/{path}.
//
// No store credential is involved: outputs are read through the runtimes, which
// already scope them to the submitting user.

const fleetFileMaxBytes = 256 << 20

var fleetTaskIDRe = regexp.MustCompile(`^tsk-[A-Za-z0-9-]{1,64}$`)

// fleetFMFilePath splits and validates "<task_id>/<relative path>".
func fleetFMFilePath(p string) (task, rel string, ok bool) {
	task, rel, found := strings.Cut(p, "/")
	if !found || !fleetTaskIDRe.MatchString(task) || rel == "" || len(rel) > 512 ||
		strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") || strings.Contains(rel, "\x00") {
		return "", "", false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", false
		}
	}
	return task, rel, true
}

// fleetLLArtifactOK accepts a Lumilake artifact URI as found in a result.
func fleetLLArtifactOK(p string) bool {
	return p != "" && len(p) <= 2048 && strings.Contains(p, "/artifacts/") && !strings.ContainsAny(p, "\r\n\x00")
}

func fleetFileView(c *gin.Context, id fleetJobID, bearer string) {
	p := strings.TrimSpace(c.Query("path"))
	base := fleetSiteBase(id.Kind, id.Site)
	var upstream string
	if id.Kind == fleetKindLL {
		if !fleetLLArtifactOK(p) {
			fail(c, http.StatusBadRequest, 1400, "path must be an artifact from this run's result")
			return
		}
		upstream = base + "/api/v1/jobs/" + id.Native + "/artifact?path=" + url.QueryEscape(p)
	} else {
		task, rel, ok := fleetFMFilePath(p)
		if !ok {
			fail(c, http.StatusBadRequest, 1400, "path must be <task_id>/<file path>")
			return
		}
		rec, raw, code := fleetGet(c, base+"/api/v1/workflows/"+id.Native, bearer)
		if code < 200 || code >= 300 {
			failUpstream(c, code, raw)
			return
		}
		mine := false
		for _, t := range fleetWorkflowTaskIDs(rec) {
			if t == task {
				mine = true
				break
			}
		}
		if !mine {
			fail(c, http.StatusNotFound, 1404, "no such file in this run")
			return
		}
		segs := strings.Split(rel, "/")
		for i := range segs {
			segs[i] = url.PathEscape(segs[i])
		}
		upstream = base + "/api/v1/results/" + task + "/files/" + strings.Join(segs, "/")
	}
	fleetStream(c, upstream, bearer, p)
}

// fleetStream proxies one file: status and errors as JSON, bytes as-is.
func fleetStream(c *gin.Context, upstream, bearer, name string) {
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, upstream, nil)
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "bad file path")
		return
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		failUpstream(c, 0, nil)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		failUpstream(c, resp.StatusCode, b)
		return
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	c.Header("Cache-Control", "private, max-age=300")
	c.Header("X-Content-Type-Options", "nosniff")
	file := name
	if i := strings.LastIndexAny(file, "/="); i >= 0 {
		file = file[i+1:]
	}
	file = strings.Map(func(r rune) rune {
		if r < 0x20 || r == '"' || r == '\\' || r > 0x7e {
			return '_'
		}
		return r
	}, file)
	if file != "" {
		c.Header("Content-Disposition", `inline; filename="`+file+`"`)
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		c.Header("Content-Length", cl)
	}
	c.Status(http.StatusOK)
	c.Header("Content-Type", ct)
	_, _ = io.Copy(c.Writer, io.LimitReader(resp.Body, fleetFileMaxBytes))
}

func fleetGet(c *gin.Context, url, bearer string) (map[string]any, []byte, int) {
	b, code := fleetDo(c.Request.Context(), fleetCall{method: http.MethodGet, url: url, bearer: bearer})
	return fleetJSON(b), b, code
}

func fleetStatusView(c *gin.Context, id fleetJobID, row *models.MeFleetJob, bearer string) {
	base := fleetSiteBase(id.Kind, id.Site)
	var rec map[string]any
	var raw []byte
	var code int
	if id.Kind == fleetKindFM {
		rec, raw, code = fleetGet(c, base+"/api/v1/workflows/"+id.Native, bearer)
	} else {
		rec, raw, code = fleetGet(c, base+"/api/v1/jobs/"+id.Native, bearer)
	}
	if code < 200 || code >= 300 {
		failUpstream(c, code, raw)
		return
	}
	native, _ := rec["status"].(string)
	status, terminal := fleetStatus(native)
	out := gin.H{
		"id": id.String(), "site": id.Site, "kind": id.Kind,
		"status": status, "native_status": native, "terminal": terminal,
	}
	if e := rec["error"]; e != nil {
		out["error"] = e
	}
	if id.Kind == fleetKindFM {
		ids := fleetWorkflowTaskIDs(rec)
		if len(ids) > 0 {
			out["tasks"] = len(ids)
		}
		if status == "failed" && out["error"] == nil {
			if step, msg := fleetFirstFailure(ids, fleetTaskListing(c, base, id.Native, bearer)); msg != "" {
				out["error"] = msg
				out["failed_step"] = step
			}
		}
	} else if prog, _, pc := fleetGet(c, base+"/api/v1/jobs/"+id.Native+"/progress", bearer); pc == http.StatusOK {
		// Best-effort, as on the canvas route: a readable job with an
		// unreadable progress endpoint still has a status worth returning.
		if p, isMap := prog["progress"].(map[string]any); isMap {
			out["progress"] = p
		}
	}
	if row != nil {
		out["format"] = row.Format
		if row.LineID != "" {
			// Started from the Fleet GPU line: the id it was given while it waited.
			out["line_id"] = fleetJobID{Site: row.Site, Kind: row.Kind, Native: row.LineID}.String()
		}
		if row.Status != status || row.Terminal != terminal {
			common.DB.Model(row).Updates(map[string]any{"status": status, "terminal": terminal})
		}
	}
	ok(c, "", out)
}

// fleetResultView returns the job's outputs plus `metrics`: the merged
// metrics.json of every Python step, which is what an experiment records.
func fleetResultView(c *gin.Context, id fleetJobID, bearer string) {
	base := fleetSiteBase(id.Kind, id.Site)
	if id.Kind == fleetKindLL {
		rec, raw, code := fleetGet(c, base+"/api/v1/jobs/"+id.Native+"/result", bearer)
		if code == http.StatusConflict {
			fail(c, http.StatusConflict, 1409, "job has not finished; read view=status until terminal")
			return
		}
		if code < 200 || code >= 300 {
			failUpstream(c, code, raw)
			return
		}
		outputs := rec["result"]
		if outputs == nil {
			outputs = rec
		}
		ok(c, "", gin.H{"id": id.String(), "outputs": outputs, "metrics": gin.H{}})
		return
	}
	wf, raw, code := fleetGet(c, base+"/api/v1/workflows/"+id.Native, bearer)
	if code < 200 || code >= 300 {
		failUpstream(c, code, raw)
		return
	}
	if _, terminal := fleetStatus(fmt.Sprint(wf["status"])); !terminal {
		fail(c, http.StatusConflict, 1409, "job has not finished; read view=status until terminal")
		return
	}
	tasks := fleetTaskListing(c, base, id.Native, bearer)
	results := []gin.H{}
	metrics := map[string]any{}
	for _, taskID := range fleetWorkflowTaskIDs(wf) {
		if !fleetNativeFM.MatchString(taskID) {
			continue
		}
		res, _, rc := fleetGet(c, base+"/api/v1/results/"+taskID, bearer)
		entry := gin.H{"task_id": taskID}
		task := tasks[taskID]
		if task.Name != "" {
			entry["name"] = task.Name
		}
		if rc == http.StatusOK {
			entry["result"] = res
			if m, isMap := res["metrics"].(map[string]any); isMap {
				for k, v := range m {
					metrics[k] = v
				}
			}
		} else if task.Error != "" {
			// A failed step has no result; what it does have is the reason.
			entry["error"] = task.Error
		} else {
			entry["error"] = fmt.Sprintf("result unavailable (%d)", rc)
		}
		results = append(results, entry)
		if len(results) >= fleetResultTaskMax {
			break
		}
	}
	ok(c, "", gin.H{"id": id.String(), "outputs": results, "metrics": metrics})
}

// fleetWorkflowTaskIDs reads a FlowMesh workflow record's task ids: the
// server's `task_ids`, or the ids of a `tasks` list of task objects.
func fleetWorkflowTaskIDs(wf map[string]any) []string {
	var ids []string
	if list, isList := wf["task_ids"].([]any); isList {
		for _, v := range list {
			if id, isStr := v.(string); isStr {
				ids = append(ids, id)
			}
		}
		return ids
	}
	list, _ := wf["tasks"].([]any)
	for _, t := range list {
		if tm, isMap := t.(map[string]any); isMap {
			if id, isStr := tm["task_id"].(string); isStr {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// fleetTask is what the result and status views need from one FlowMesh task:
// its stage name (the part of `task.metadata.name` after the workflow name,
// "wf:score" -> "score"), its native status, and why it failed.
type fleetTask struct {
	Name   string
	Status string
	Error  string
	// The FlowMesh worker it was given (me_run_placement reads it; never sent on as is).
	Worker string
	// FinishedTS: when it finished (epoch seconds), 0 when not yet or unknown.
	FinishedTS float64
}

// fleetErrorMax bounds a step's failure text: a traceback is useful, a
// megabyte of one is not.
const fleetErrorMax = 2000

// fleetTaskListing reads every task of a FlowMesh workflow in one call.
// Best-effort: an unreadable listing leaves results unnamed and failures
// unexplained, never the view itself broken.
func fleetTaskListing(c *gin.Context, base, workflowID, bearer string) map[string]fleetTask {
	b, code := fleetDo(c.Request.Context(), fleetCall{
		method: http.MethodGet, url: base + "/api/v1/tasks?workflow_id=" + url.QueryEscape(workflowID), bearer: bearer,
	})
	out := map[string]fleetTask{}
	if code != http.StatusOK {
		return out
	}
	var tasks []struct {
		TaskID    string   `json:"task_id"`
		Status    string   `json:"status"`
		Error     *string  `json:"error"`
		LastError *string  `json:"last_error"`
		Worker    *string  `json:"assigned_worker"`
		Finished  *float64 `json:"finished_ts"`
		Task      struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"task"`
	}
	if json.Unmarshal(b, &tasks) != nil {
		return out
	}
	for _, t := range tasks {
		name := t.Task.Metadata.Name
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[i+1:]
		}
		msg := ""
		if t.Error != nil {
			msg = *t.Error
		}
		if msg == "" && t.LastError != nil {
			msg = *t.LastError
		}
		if len(msg) > fleetErrorMax {
			msg = msg[:fleetErrorMax] + "…"
		}
		worker := ""
		if t.Worker != nil {
			worker = *t.Worker
		}
		finished := 0.0
		if t.Finished != nil {
			finished = *t.Finished
		}
		out[t.TaskID] = fleetTask{Name: name, Status: t.Status, Error: msg, Worker: worker, FinishedTS: finished}
	}
	return out
}

// fleetFirstFailure names the first failed step, in workflow order, and why —
// so a failed job says what broke without the caller reading its logs.
func fleetFirstFailure(ids []string, tasks map[string]fleetTask) (string, string) {
	for _, id := range ids {
		t, found := tasks[id]
		if found && t.Error != "" && strings.EqualFold(t.Status, "FAILED") {
			return t.Name, t.Error
		}
	}
	return "", ""
}

func fleetLogsView(c *gin.Context, id fleetJobID, bearer string) {
	limit := 200
	if v, err := strconv.Atoi(c.Query("limit")); err == nil && v > 0 {
		limit = min(v, 1000)
	}
	url := fmt.Sprintf("%s/api/v1/workflows/%s/logs?limit=%d", fleetSiteBase(id.Kind, id.Site), id.Native, limit)
	b, code := fleetDo(c.Request.Context(), fleetCall{method: http.MethodGet, url: url, bearer: bearer})
	if code == http.StatusNotFound {
		if archived, found := fleetArchivedLogs(c, id, bearer, limit); found {
			ok(c, "", gin.H{"id": id.String(), "logs": archived, "archived": true})
			return
		}
	}
	if code < 200 || code >= 300 {
		failUpstream(c, code, b)
		return
	}
	var lines any
	if json.Unmarshal(b, &lines) != nil {
		lines = string(b)
	}
	ok(c, "", gin.H{"id": id.String(), "logs": lines})
}

// fleetArchivedTaskMax bounds the per-task archive reads one logs view makes.
const fleetArchivedTaskMax = 50

// fleetArchivedLogs rebuilds a finished workflow's logs from its tasks' archived
// logs.jsonl files. FlowMesh keeps the live workflow stream only
// LOG_STREAM_TTL_SEC (an hour) after close and archives per task, never per
// workflow, so without this every run's logs view 404s an hour after it ends.
// Entries keep the live response's {entries:[{cursor, event}]} shape, ordered
// by event time, newest `limit`.
func fleetArchivedLogs(c *gin.Context, id fleetJobID, bearer string, limit int) (gin.H, bool) {
	base := fleetSiteBase(id.Kind, id.Site)
	tasks := fleetTaskListing(c, base, id.Native, bearer)
	if len(tasks) == 0 {
		return nil, false
	}
	taskIDs := make([]string, 0, len(tasks))
	for t := range tasks {
		taskIDs = append(taskIDs, t)
	}
	sort.Strings(taskIDs)
	truncated := len(taskIDs) > fleetArchivedTaskMax
	if truncated {
		taskIDs = taskIDs[:fleetArchivedTaskMax]
	}
	type entry struct {
		Cursor string         `json:"cursor"`
		Event  map[string]any `json:"event"`
	}
	var entries []entry
	found := false
	for _, t := range taskIDs {
		b, code := fleetDo(c.Request.Context(), fleetCall{
			method: http.MethodGet, url: base + "/api/v1/results/" + url.PathEscape(t) + "/logs", bearer: bearer,
		})
		if code != http.StatusOK {
			continue
		}
		found = true
		for n, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			ev := map[string]any{}
			if json.Unmarshal([]byte(line), &ev) != nil {
				ev = map[string]any{"message": line, "level": "INFO", "stream": "system"}
			}
			if _, has := ev["task_id"]; !has {
				ev["task_id"] = t
			}
			entries = append(entries, entry{Cursor: fmt.Sprintf("archived:%s:%d", t, n), Event: ev})
		}
	}
	if !found {
		return nil, false
	}
	sort.SliceStable(entries, func(i, j int) bool {
		ti, _ := entries[i].Event["ts"].(string)
		tj, _ := entries[j].Event["ts"].(string)
		return ti < tj
	})
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	out := gin.H{"entries": entries}
	if truncated {
		out["truncated_tasks"] = len(tasks) - fleetArchivedTaskMax
	}
	return out, true
}

// fleetTraceView lists the FlowMesh workflows a Lumilake job dispatched, as
// fleet ids on the same site, so a caller can read their logs with this API.
func fleetTraceView(c *gin.Context, id fleetJobID, bearer string) {
	rec, raw, code := fleetGet(c, fleetSiteBase(id.Kind, id.Site)+"/api/v1/jobs/"+id.Native+"/workflows", bearer)
	if code < 200 || code >= 300 {
		failUpstream(c, code, raw)
		return
	}
	refs := jobWorkflowRefs(rec)
	workflows := make([]gin.H, 0, len(refs))
	for _, r := range refs {
		st, _ := fleetStatus(r.Status)
		workflows = append(workflows, gin.H{
			"id":     fleetJobID{Site: id.Site, Kind: fleetKindFM, Native: r.WorkflowID}.String(),
			"status": st, "native_status": r.Status,
		})
	}
	ok(c, "", gin.H{"id": id.String(), "workflows": workflows})
}

// ── cancel ──────────────────────────────────────────────────────────────────

// MeFleetJobCancel — POST /me/fleet/jobs/:id/cancel.
func MeFleetJobCancel(c *gin.Context) {
	id, row, owned := fleetOwnedJob(c)
	if !owned {
		return
	}
	sub, _ := currentUserID(c)
	if row != nil && fleetUnsubmitted(*row) {
		words, done := fleetLineCancel(c.Request.Context(), row, sub)
		if !done {
			fail(c, http.StatusConflict, 1409, words)
			return
		}
		ok(c, "", gin.H{"id": fleetJobID{Site: row.Site, Kind: row.Kind, Native: row.LineID}.String(),
			"cancelled": true, "words": words})
		return
	}
	bearer, err := fleetWriteBearer(sub, id.Kind)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, err.Error())
		return
	}
	path := "/api/v1/workflows/"
	if id.Kind == fleetKindLL {
		path = "/api/v1/jobs/"
	}
	url := fleetSiteBase(id.Kind, id.Site) + path + id.Native + "/cancel"
	b, code := fleetDo(c.Request.Context(), fleetCall{method: http.MethodPost, url: url, bearer: bearer})
	if code < 200 || code >= 300 {
		failUpstream(c, code, b)
		return
	}
	// Requested, not done: FlowMesh passes through CANCELLING and a Lumilake
	// job can finish before the cancel lands. The next status read records
	// whichever it was, rather than this call guessing.
	_ = row
	ok(c, "", gin.H{"id": id.String(), "cancel_requested": true})
}

// fleetInputsFor: what a Lumilake job is given. The caller's inputs win, then
// the workflow's own top-level `inputs:` defaults. A workflow that reads no
// input at all (its first step fetches or computes everything itself — the
// operator's umbrella workflow, 2026-11-30) still has to be given SOMETHING:
// Lumilake rejects empty inputs ("inputs is required") and counts rows from
// the input lists. One row, `run: ["1"]`, is one run of the graph. Verified by
// a dry run against the home fleet: valid, worker assigned.
func fleetInputsFor(given map[string]any, workflow string) map[string]any {
	// MERGE, given wins per name (2026-12-01). It used to REPLACE the declared
	// inputs whenever any were given, so a run that set only `city` dropped the
	// graph's other inputs (a `forecast: [fetch:…]` default) and Lumilake
	// refused the job. The runtime now passes run arguments for declared inputs.
	out := map[string]any{}
	for k, v := range declaredWorkflowInputs(workflow) {
		out[k] = v
	}
	for k, v := range given {
		out[k] = v
	}
	if len(out) == 0 {
		return map[string]any{"run": []any{"1"}}
	}
	return out
}
