package handler

// Measure executors in sandboxes (2026-12-19, onboarding v0.2 C3).
//
// Three executors can run a measurement in a sandbox lum.id makes under its
// platform accounts instead of where they ran before. Each is a canary of its
// own, picked by the measurement's key (a stable share), off by default:
//
//	MEASURE_SBX_PERCENT_APP_COMMAND   an app-command service: a CPU sandbox on
//	                                  the runmesh sandbox service, not a home
//	                                  scheduler intent
//	MEASURE_SBX_PERCENT_MODULE        an image module whose pinned image has a
//	                                  sandbox template (MEASURE_SBX_MODULE_TEMPLATES
//	                                  "<image@sha256:…>=<template>,…"), not a
//	                                  FlowMesh CPU worker
//	MEASURE_SBX_PERCENT_MLSYS_SANDBOX a GPU measurement (mlsys-sandbox): its
//	                                  graph's stages in sandbox-control boxes at
//	                                  the plan's site, not a FlowMesh graph
//
// MEASURE_BACKEND=fleet switches all of them off. Nothing else changes: the
// content key, cache, single flight, the line, not_measured in words, budgets.
// An INFRASTRUCTURE failure before the work started (no sandbox, a refused
// create, a file that could not be written, a box that never became Running)
// falls back to the executor's old path, so a sandbox problem never fails a
// measurement the old path could run. Once the work started, its failure is
// the measurement's, in words.
//
// The sandbox is recorded as a sandbox session of the caller (Measure = the
// key, me_sandbox_sessions.go), so the reaper ends it if this replica dies; the
// measurement row's executor_ref is "sbs:<session id>".
//
// app-command in a sandbox: the offering app's published bundle (xp.io, at the
// head_sha the key covers) is fetched server side, packed, and written into
// the sandbox with inputs.json and a small runner (the scheduler's
// lumid-run-command contract: commands/<module>.py's function called with the
// inputs; ONE JSON line last on stdout, at most 1 MiB). The caller's command
// bearer (aud lumid-measure, run id cmd:<key>) is in a 0600 file named by
// LUMID_PAT_FILE, so its model calls are still the caller's, charged as before.
// A command that imports what the sandbox template does not have (the LumidOS
// sdk, say) falls back to the scheduler.
//
// Own-app modules (user decision 12-19, MEASURE_OWN_APP_COMMANDS=on): a
// command module of an app the CALLER has installed, which no offer
// registered (its app is not an admin's, or the module is not public), may be
// measured by that caller: share you, never public, no line, never on the
// Services page. The admin-only rule for public offers is unchanged.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	dispatchRefPrefix     = "sbs:"
	commandSbxStdoutMax   = 1 << 20
	commandSbxItemsMax    = appCommandItemsMax
	commandBundleMaxFiles = 2000
	commandBundleMaxBytes = 32 << 20
	commandSbxRoot        = "/home/user/lumid"
	gpuDispatchStageDir   = "/tmp/lumid"
	gpuDispatchChunk      = 600000 // bytes per read; base64 stays under the 1 MiB exec output cap
	gpuDispatchWriteChunk = 700000 // base64 characters per write; under the 1 MiB command cap
	gpuDispatchValueMax   = 64 << 20
)

// ── Switches ─────────────────────────────────────────────────────────────

func measureDispatchPercent(executor string) int {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MEASURE_SBX_PERCENT_" + executor)))
	if err != nil {
		return 0
	}
	return min(max(v, 0), 100)
}

// measureDispatchPicks: whether this key is in the executor's canary share.
func measureDispatchPicks(executor, key string) bool {
	if strings.EqualFold(os.Getenv("MEASURE_BACKEND"), "fleet") {
		return false
	}
	pct := measureDispatchPercent(executor)
	if pct <= 0 {
		return false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(executor + ":" + key))
	return int(h.Sum32()%100) < pct
}

// measureDispatchConfigured: some executor may run in a sandbox (the reaper runs then).
func measureDispatchConfigured() bool {
	for _, e := range []string{"APP_COMMAND", "MODULE", "MLSYS_SANDBOX"} {
		if measureDispatchPercent(e) > 0 {
			return true
		}
	}
	return false
}

func ownAppCommandsOn() bool { return envOn("MEASURE_OWN_APP_COMMANDS") }

// ── The session a measurement runs in ───────────────────────────────────

func isDispatchRef(ref string) bool { return strings.HasPrefix(ref, dispatchRefPrefix) }

// dispatchClaim marks an admitted row running in session sid.
func dispatchClaim(row *models.MeasureResult, sid string) error {
	ref := dispatchRefPrefix + sid
	if err := common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", row.Key).
		Updates(map[string]any{"status": "running", "executor_ref": ref}).Error; err != nil {
		return err
	}
	row.Status, row.ExecutorRef = "running", ref
	return nil
}

// dispatchOurs: the row, when ref still runs it (not cancelled, settled or re-claimed).
func dispatchOurs(key, ref string) (models.MeasureResult, bool) {
	var cur models.MeasureResult
	if common.DB.First(&cur, "mkey = ?", key).Error != nil {
		return cur, false
	}
	return cur, (cur.Status == "queued" || cur.Status == "running") && cur.ExecutorRef == ref
}

// openMeasureSession records a sandbox a measurement holds.
func openMeasureSession(id string, row *models.MeasureResult, kind, executor, site, native string, life time.Duration,
	vcpu float64, gpus int) *models.SandboxSession {
	s := &models.SandboxSession{ID: id, UserSub: row.ExecutorSub, Kind: kind, Executor: executor, Site: site,
		Native: native, VCPU: vcpu, GPUs: gpus, Measure: row.Key, Status: "ready", Purpose: "measure " + row.Instrument,
		ExpiresAt: time.Now().Add(life)}
	if err := common.DB.Create(s).Error; err != nil {
		log.Printf("[measure-dispatch] %s: session record: %v", fleetClip(row.Key, 12), err)
	}
	return s
}

// endMeasureSessions ends every sandbox a measurement holds.
func endMeasureSessions(key, reason string) int {
	var open []models.SandboxSession
	common.DB.Where("measure = ? AND ended_at IS NULL", key).Find(&open)
	n := 0
	for i := range open {
		if endSession(&open[i], reason) {
			n++
		}
	}
	return n
}

// dispatchCancel stops a measurement's sandboxes (its goroutine then finds the row is no longer its).
func dispatchCancel(row *models.MeasureResult) string {
	if endMeasureSessions(row.Key, "the measurement was cancelled") > 0 {
		return "its sandbox was stopped"
	}
	return "it had not started"
}

// dispatchStaleAfter: when a sandbox-run row whose goroutine died with its replica is given up.
func dispatchStaleAfter(row *models.MeasureResult) time.Duration {
	switch {
	case row.Executor == "module":
		return (moduleMaxTimeoutS+moduleTimeoutGraceS)*time.Second + 10*time.Minute
	case row.Instrument == "mlsys-sandbox":
		return 4 * time.Hour
	}
	return time.Hour
}

// dispatchAdvance: the run settles itself; this only gives up on one whose
// replica died (past stale), and ends its sandboxes.
func dispatchAdvance(row *models.MeasureResult, stale time.Duration) {
	if row.Status != "queued" && row.Status != "running" {
		return
	}
	if time.Since(measureStartedAt(row)) <= stale {
		return
	}
	endMeasureSessions(row.Key, "its measurement was given up")
	const why = "the sandbox run did not finish (the service restarted); asking again retries it"
	if row.Executor == appCommandExecutor {
		appCommandSettleRow(row, "failed", "", why)
		return
	}
	measureSettle(row, "failed", "", why)
}

// ── app-command in a CPU sandbox ─────────────────────────────────────────

var commandParseRe = regexp.MustCompile(`^(?:commands/)?([A-Za-z_][A-Za-z0-9_]{0,63})(?:\.py)?(?:\s*[:\s.]\s*([A-Za-z_][A-Za-z0-9_]{0,63}))?$`)

// parseCommandTarget: (module, function) of a command, as LumidOS spec_v2.parse_command reads it.
func parseCommandTarget(cmd string) (string, string, bool) {
	m := commandParseRe.FindStringSubmatch(strings.TrimSpace(cmd))
	if m == nil {
		return "", "", false
	}
	if m[2] == "" {
		m[2] = "run"
	}
	return m[1], m[2], true
}

func appCommandSbxEligible(row *models.MeasureResult, plan measurePlan) bool {
	if row.Executor != appCommandExecutor || plan.command == nil || sessionSbx().Key == "" {
		return false
	}
	if _, _, ok := parseCommandTarget(plan.command.Command); !ok {
		return false // the scheduler resolves (or refuses) the other spellings
	}
	return measureDispatchPicks("APP_COMMAND", row.Key)
}

func commandSbxTemplate() string { return envStr("MEASURE_SBX_COMMAND_TEMPLATE", "common") }

// appCommandSbxSubmit claims the row for a sandbox run and starts it.
func appCommandSbxSubmit(row *models.MeasureResult, plan measurePlan) error {
	sid := newSessionID()
	if err := dispatchClaim(row, sid); err != nil {
		return err
	}
	go appCommandSbxRun(row.Key, sid, plan)
	return nil
}

// errDispatchInfra marks a failure before the work started: fall back.
type errDispatchInfra struct{ error }

func appCommandSbxRun(key, sid string, plan measurePlan) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[measure-dispatch] command %s panicked: %v", fleetClip(key, 12), r)
			endMeasureSessions(key, "the measurement stopped on an internal error")
		}
	}()
	ref := dispatchRefPrefix + sid
	job := *plan.command
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(job.TimeoutS)*time.Second+15*time.Minute)
	defer cancel()
	settle, err := appCommandSbxAttempt(ctx, key, sid, job)
	defer endMeasureSessions(key, "the measurement finished")
	cur, ours := dispatchOurs(key, ref)
	if !ours {
		return // cancelled or settled meanwhile
	}
	var infra errDispatchInfra
	if errors.As(err, &infra) {
		log.Printf("[measure-dispatch] command %s: %v; falling back to the scheduler", fleetClip(key, 12), err)
		endMeasureSessions(key, "falling back to the scheduler")
		if e := appCommandSubmitIntent(&cur, plan); e != nil {
			appCommandSettleRow(&cur, "failed", "", "the sandbox could not run the command ("+fleetClip(err.Error(), 200)+
				") and it could not be queued for the scheduler either: "+fleetClip(e.Error(), 300))
		}
		return
	}
	if err != nil {
		appCommandSettleRow(&cur, "failed", "", err.Error())
		return
	}
	appCommandSettleResult(&cur, settle)
}

// appCommandSbxAttempt runs the command once and returns the settle body
// ({ok, metrics, outputs} / {ok:false, error}); an errDispatchInfra is a
// failure before the command ran, any other error the command's, in words.
func appCommandSbxAttempt(ctx context.Context, key, sid string, job commandJob) ([]byte, error) {
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", key).Error != nil {
		return nil, errDispatchInfra{errors.New("the measurement could not be read")}
	}
	mod, fn, _ := parseCommandTarget(job.Command)
	repo := job.Repo
	if repo == "" {
		repo = job.OwnerSub + "/" + job.App
	}
	tgz, err := commandBundleTarball(ctx, repo, job.Bundle)
	if err != nil {
		return nil, errDispatchInfra{fmt.Errorf("the app's published files could not be read: %v", err)}
	}
	var u models.User
	if common.DB.First(&u, "id = ?", row.ExecutorSub).Error != nil {
		return nil, errDispatchInfra{errors.New("the caller could not be read")}
	}
	bearer, _, err := commandBearerFor(&u, key, job.TimeoutS, job.CallerApp, job.CallerWorkflow)
	if err != nil {
		return nil, errDispatchInfra{errors.New("no credential could be made for the command")}
	}
	var material map[string]any
	dec := json.NewDecoder(strings.NewReader(row.Inputs))
	dec.UseNumber()
	_ = dec.Decode(&material)
	inputs, _ := material["inputs"].(map[string]any)
	if inputs == nil {
		inputs = map[string]any{}
	}
	inJSON, _ := json.Marshal(inputs)

	acct := sessionSbx()
	life := time.Duration(job.TimeoutS)*time.Second + 5*time.Minute
	box, err := acct.create(ctx, commandSbxTemplate(), int(life.Seconds()),
		map[string]string{"lumid_session": sid, "app": "measure-command"})
	if err != nil {
		return nil, errDispatchInfra{fmt.Errorf("no sandbox: %v", err)}
	}
	openMeasureSession(sid, &row, "cpu", sessionExecutorSbx, "", box.ID, life, sessionVCPU(), 0)
	for path, data := range map[string][]byte{
		commandSbxRoot + "/bundle.tgz":  tgz,
		commandSbxRoot + "/inputs.json": inJSON,
		commandSbxRoot + "/run.py":      []byte(commandRunnerPy),
		commandSbxRoot + "/pat":         []byte(bearer),
	} {
		if err := acct.writeFile(ctx, box, path, data); err != nil {
			return nil, errDispatchInfra{fmt.Errorf("writing %s into the sandbox: %v", path[len(commandSbxRoot)+1:], err)}
		}
	}
	envs := map[string]string{
		"HOME": commandSbxRoot + "/home", "PYTHONUNBUFFERED": "1", "PYTHONPATH": commandSbxRoot + "/app",
		"LUMID_IDENTITY_URL": envStr("MEASURE_SBX_IDENTITY_URL", "https://lum.id"),
		"LUMID_PAT_FILE":     commandSbxRoot + "/pat", "LUMID_INPUTS_FILE": commandSbxRoot + "/inputs.json",
		"LUMID_RUN_ID": appCommandRunPrefix + key, "LUMID_CALLER_RUN_ID": job.CallerRunID,
		"LUMID_CALLER_SUB": row.ExecutorSub, "LUMID_CALLER_APP": job.CallerApp,
		"LUMID_CALLER_WORKFLOW": job.CallerWorkflow, "LUMID_MEASUREMENT": key, "LUMID_APP_NAME": job.App,
		"LUMID_APP_DIR": commandSbxRoot + "/app", "LUMID_ITEMS_DIR": commandSbxRoot + "/items",
		"LUMID_SERVICE_COMMAND": "1", "LUMID_COMMAND_MODULE": mod, "LUMID_COMMAND_FN": fn,
	}
	cmd := fmt.Sprintf("cd %s && mkdir -p app items home && tar xzf bundle.tgz -C app && chmod 600 pat && "+
		"exec timeout -k 10 %d python3 run.py", commandSbxRoot, job.TimeoutS)
	runCtx, cancelRun := context.WithTimeout(ctx, time.Duration(job.TimeoutS+60)*time.Second)
	defer cancelRun()
	r, err := acct.exec(runCtx, box, cmd, envs, "", commandSbxStdoutMax)
	if err != nil {
		return nil, fmt.Errorf("the sandbox run broke off (%s); asking again retries it", fleetClip(err.Error(), 200))
	}
	stderr := scrubSecret(r.Stderr, bearer)
	if r.TimedOut || r.Exit == 124 || r.Exit == 137 {
		return nil, fmt.Errorf("the command did not finish within its limit of %d minutes; asking again retries it "+
			"(answers it already got from the model are reused free)", int(math.Ceil(float64(job.TimeoutS)/60)))
	}
	if r.StdoutOver {
		return nil, errors.New("the command wrote more than 1 MiB on stdout; a command's result is at most 1 MiB " +
			"(put many items in items_file)")
	}
	line, perr := lastJSONLine(r.Stdout)
	if perr != nil {
		if r.Exit == 127 {
			return nil, errDispatchInfra{errors.New("the sandbox has no python3")}
		}
		tail := strings.TrimSpace(stderr)
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		return nil, fmt.Errorf("the command printed no result (its stdout is not one JSON object; exit %d): %s", r.Exit, tail)
	}
	if missing, _ := line["missing_module"].(string); missing != "" {
		return nil, errDispatchInfra{fmt.Errorf("the sandbox template has no %s", missing)}
	}
	readItems := func(name string) (string, bool) {
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			return "", false
		}
		b, e := acct.readFile(ctx, box, commandSbxRoot+"/items/"+name, commandSbxItemsMax)
		return string(b), e == nil
	}
	body := commandSettleBody(line, readItems)
	if why, _ := body["error"].(string); why != "" {
		body["error"] = scrubSecret(why, bearer)
	}
	return json.Marshal(body)
}

// scrubSecret: text with a secret replaced (a bearer never goes back in words).
func scrubSecret(text, secret string) string {
	if len(secret) < 8 {
		return text
	}
	return strings.ReplaceAll(text, secret, "[redacted]")
}

// lastJSONLine: the last non-empty stdout line, as one JSON object.
func lastJSONLine(stdout string) (map[string]any, error) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	var v map[string]any
	dec := json.NewDecoder(strings.NewReader(last))
	dec.UseNumber()
	if last == "" || dec.Decode(&v) != nil || v == nil || dec.More() {
		return nil, errors.New("not one JSON object")
	}
	return v, nil
}

// commandSettleBody turns the runner's line into the intent-result shape
// appCommandSettleResult reads (LumidOS service_command.settle_body).
func commandSettleBody(line map[string]any, readItems func(string) (string, bool)) map[string]any {
	if okFlag, _ := line["ok"].(bool); !okFlag {
		why, _ := line["error"].(string)
		return map[string]any{"ok": false, "error": why}
	}
	result, isMap := line["result"].(map[string]any)
	if !isMap {
		return map[string]any{"ok": true, "metrics": map[string]any{}, "outputs": map[string]any{"value": line["result"]}}
	}
	if okv, has := result["ok"]; has && okv == false {
		why, _ := result["error"].(string)
		if why == "" {
			why = "the service refused"
		}
		return map[string]any{"ok": false, "error": fleetClip(why, 2000)}
	}
	raw, isM := result["metrics"].(map[string]any)
	if !isM {
		raw = result
	}
	metrics := map[string]any{}
	for k, v := range raw {
		if f, isNum := moduleNumber(v); isNum && !math.IsInf(f, 0) && !math.IsNaN(f) {
			metrics[k] = v
		}
	}
	outputs := map[string]any{}
	for k, v := range result {
		if k != "ok" && k != "metrics" && k != "items_file" {
			outputs[k] = v
		}
	}
	if name, _ := result["items_file"].(string); name != "" {
		if text, found := readItems(name); found {
			outputs["items_jsonl"] = text
		}
	}
	return map[string]any{"ok": true, "metrics": metrics, "outputs": outputs}
}

// commandRunnerPy: the sandbox side of a command run (LumidOS lumid-run-command's contract).
const commandRunnerPy = `import contextlib, importlib, inspect, json, os, sys, traceback

REAL = sys.stdout


def emit(d):
    REAL.write("\n" + json.dumps(d, default=str, separators=(",", ":")) + "\n")
    REAL.flush()


def call(fn, inputs):
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        params = []
    if len(params) == 1 and params[0].name == "inputs" and params[0].kind in (
            inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
        return fn(inputs)
    return fn(**inputs)


def main():
    app_dir = os.environ["LUMID_APP_DIR"]
    mod_name = os.environ["LUMID_COMMAND_MODULE"]
    fn_name = os.environ.get("LUMID_COMMAND_FN") or "run"
    try:
        with open(os.environ["LUMID_INPUTS_FILE"], encoding="utf-8") as f:
            inputs = json.load(f)
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be a JSON object")
        sys.path.insert(0, app_dir)
        os.chdir(app_dir)
        with contextlib.redirect_stdout(sys.stderr):
            mod = importlib.import_module("commands." + mod_name)
            fn = getattr(mod, fn_name, None)
            if not callable(fn):
                raise ValueError("commands/%s.py has no function %r" % (mod_name, fn_name))
            result = call(fn, inputs)
    except ModuleNotFoundError as exc:
        traceback.print_exc(limit=6)
        top = (exc.name or "").split(".")[0]
        if top and top != "commands" and not os.path.exists(os.path.join(app_dir, top)) \
                and not os.path.exists(os.path.join(app_dir, top + ".py")):
            return emit({"ok": False, "error": "%s: %s" % (type(exc).__name__, exc), "missing_module": top})
        return emit({"ok": False, "error": ("%s: %s" % (type(exc).__name__, exc))[:2000]})
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt):
            raise
        traceback.print_exc(limit=6)
        return emit({"ok": False, "error": ("%s: %s" % (type(exc).__name__, exc))[:2000]})
    try:
        json.dumps(result, allow_nan=False)
    except (TypeError, ValueError):
        return emit({"ok": False, "error": "the command's result is not JSON (dicts, lists, numbers, text)"})
    emit({"ok": True, "result": result})


main()
`

// ── The bundle ───────────────────────────────────────────────────────────

// commandBundleSkip: folders that are never part of what a command runs.
var commandBundleSkip = map[string]bool{".git": true, ".lumid": true, "history": true, "__pycache__": true,
	"node_modules": true, ".venv": true}

// commandBundleFetch reads every file of repo ("<owner>/<name>") at ref from
// xp.io, as its owner (server side; the repo may be private). A var so tests
// need no xp.io.
var commandBundleFetch = func(ctx context.Context, repo, ref string) (map[string][]byte, error) {
	owner, name, _ := strings.Cut(repo, "/")
	bearer, err := xpcloudUserJWT(owner)
	if err != nil {
		return nil, errors.New("no credential for its publisher")
	}
	base := xpcloudBaseURL() + "/api/v1/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	files, total := map[string][]byte{}, 0
	var walk func(dir string) error
	walk = func(dir string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		u := base + "/tree/" + url.PathEscape(ref)
		if dir != "" {
			u += "/" + dir
		}
		code, resp, err := xpcloudJSON(http.MethodGet, u, bearer, nil)
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("xp.io answered %d for the tree", code)
		}
		entries, _ := resp["entries"].([]any)
		for _, e := range entries {
			m, _ := e.(map[string]any)
			n, _ := m["name"].(string)
			kind, _ := m["type"].(string)
			if n == "" || strings.ContainsAny(n, "/\\") || n == "." || n == ".." || commandBundleSkip[n] {
				continue
			}
			p := n
			if dir != "" {
				p = dir + "/" + n
			}
			if kind == "tree" {
				if err := walk(p); err != nil {
					return err
				}
				continue
			}
			if len(files) >= commandBundleMaxFiles {
				return fmt.Errorf("the app has more than %d files", commandBundleMaxFiles)
			}
			code, blob, err := xpcloudJSON(http.MethodGet, base+"/blob/"+url.PathEscape(ref)+"/"+p, bearer, nil)
			if err != nil || code != http.StatusOK {
				return fmt.Errorf("xp.io answered %d for %s", code, p)
			}
			content, _ := blob["content"].(string)
			total += len(content)
			if total > commandBundleMaxBytes {
				return fmt.Errorf("the app is over %d MiB", commandBundleMaxBytes>>20)
			}
			files[p] = []byte(content)
		}
		return nil
	}
	if err := walk(""); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("the published app has no files")
	}
	return files, nil
}

var (
	commandTarballs   sync.Map // "<repo>@<ref>" → []byte (a commit never changes)
	commandTarballsMu sync.Mutex
	commandTarballsN  int
)

// commandBundleTarball: repo at ref as a .tar.gz, kept (a few) once read.
func commandBundleTarball(ctx context.Context, repo, ref string) ([]byte, error) {
	if !commandBundleRe.MatchString(ref) {
		return nil, errors.New("no published commit is known")
	}
	k := repo + "@" + ref
	if v, ok := commandTarballs.Load(k); ok {
		return v.([]byte), nil
	}
	files, err := commandBundleFetch(ctx, repo, ref)
	if err != nil {
		return nil, err
	}
	tgz, err := tarGz(files)
	if err != nil {
		return nil, err
	}
	commandTarballsMu.Lock()
	if commandTarballsN >= 8 { // a handful of apps run commands; forget them all now and then
		commandTarballs.Range(func(key, _ any) bool { commandTarballs.Delete(key); return true })
		commandTarballsN = 0
	}
	commandTarballs.Store(k, tgz)
	commandTarballsN++
	commandTarballsMu.Unlock()
	return tgz, nil
}

func tarGz(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])),
			ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ── Own-app modules ──────────────────────────────────────────────────────

// ownAppCommandOffer: a command module of the caller's own install of app,
// offered to the caller alone (share you). A command module of someone else's
// app (named <owner>/<app>.<id>) stays refused unless an admin's offer
// registered it.
func ownAppCommandOffer(sub, name string, mod appModule) (commandOffer, *moduleRefusal) {
	owner, app, id, _ := parseModuleName(name)
	if owner != "" && owner != sub {
		return commandOffer{}, &moduleRefusal{http.StatusForbidden, name + " runs a command; another person's " +
			"command can be measured only once an admin publishes its app, which registers it as a service"}
	}
	// Only a finished install names another owner's repo: a failed install of a repo the caller could not see
	// must not make lum.id read it as its owner. Otherwise it is the caller's own app.
	repoOwner, repo := sub, app
	if src := installSources(sub)[app]; src != "" {
		repoOwner, repo, _ = strings.Cut(src, "/")
	}
	bundle, err := commandBundleOf(repoOwner, repo)
	if err != nil {
		return commandOffer{}, &moduleRefusal{http.StatusServiceUnavailable, fmt.Sprintf("%s: which published "+
			"version of %s to run could not be read from xp.io (%v); try again in a minute", name, app, err)}
	}
	mod.Share, mod.Public = "you", false
	title := mod.Title
	if title == "" {
		title = app + "." + id
	}
	svc := models.ServiceCatalog{ID: app + "." + id, Title: title, About: mod.About, OwnerSub: sub,
		OwnerApp: app, Executor: appCommandExecutor}
	return commandOffer{Service: svc, App: app, ID: id, Module: mod, Bundle: bundle, Repo: repoOwner + "/" + repo}, nil
}

// ── Modules in a CPU sandbox ─────────────────────────────────────────────

// moduleSbxTemplates: pinned image → the sandbox template built from it.
func moduleSbxTemplates() map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("MEASURE_SBX_MODULE_TEMPLATES"), ",") {
		img, tpl, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if img, tpl = strings.TrimSpace(img), strings.TrimSpace(tpl); ok && moduleImageRe.MatchString(img) &&
			sessionTplRe.MatchString(tpl) {
			out[img] = tpl
		}
	}
	return out
}

// graphStage is one stage of a FlowMesh graph, as the sandbox runners read it.
type graphStage struct {
	Name      string
	DependsOn []string
	Image     string
	Code      string
	TimeoutS  int
	Env       map[string]string
	CPU       float64
	GPU       map[string]any // nil = a CPU stage
}

func parseGraphStages(workflow string) ([]graphStage, error) {
	var g map[string]any
	dec := json.NewDecoder(strings.NewReader(workflow))
	dec.UseNumber()
	if err := dec.Decode(&g); err != nil {
		return nil, errors.New("the job's graph could not be read")
	}
	spec, _ := g["spec"].(map[string]any)
	raw, _ := spec["stages"].([]any)
	var out []graphStage
	for _, s := range raw {
		st, _ := s.(map[string]any)
		ss, _ := st["spec"].(map[string]any)
		gs := graphStage{Env: map[string]string{}}
		gs.Name, _ = st["name"].(string)
		gs.Image, _ = ss["image"].(string)
		gs.Code, _ = ss["code"].(string)
		if f, ok := moduleNumber(ss["timeoutSeconds"]); ok {
			gs.TimeoutS = int(f)
		}
		if deps, ok := st["dependsOn"].([]any); ok {
			for _, d := range deps {
				if ds, isStr := d.(string); isStr {
					gs.DependsOn = append(gs.DependsOn, ds)
				}
			}
		}
		if env, ok := ss["env"].(map[string]any); ok {
			for k, v := range env {
				gs.Env[k] = fmt.Sprint(v)
			}
		}
		res, _ := ss["resources"].(map[string]any)
		hw, _ := res["hardware"].(map[string]any)
		if f, ok := moduleNumber(hw["cpu"]); ok {
			gs.CPU = f
		}
		if gpu, wants := hw["gpu"]; wants {
			gs.GPU, _ = gpu.(map[string]any)
			if gs.GPU == nil {
				gs.GPU = map[string]any{}
			}
		}
		if !stageNameRe.MatchString(gs.Name) || gs.Image == "" || gs.Code == "" {
			return nil, fmt.Errorf("stage %q cannot run in a sandbox", gs.Name)
		}
		out = append(out, gs)
	}
	if len(out) == 0 {
		return nil, errors.New("the graph has no stages")
	}
	return out, nil
}

var (
	stageNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	envNameRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func moduleSbxEligible(row *models.MeasureResult, plan measurePlan) bool {
	if row.Executor != "module" || sessionSbx().Key == "" || plan.workflow == "" {
		return false
	}
	stages, err := parseGraphStages(plan.workflow)
	if err != nil || len(stages) != 1 {
		return false
	}
	if _, has := moduleSbxTemplates()[stages[0].Image]; !has {
		return false
	}
	return measureDispatchPicks("MODULE", row.Key)
}

func moduleSbxSubmit(row *models.MeasureResult, plan measurePlan, sub, app string) error {
	sid := newSessionID()
	if err := dispatchClaim(row, sid); err != nil {
		return err
	}
	go moduleSbxRun(row.Key, sid, plan, sub, app)
	return nil
}

func moduleSbxRun(key, sid string, plan measurePlan, sub, app string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[measure-dispatch] module %s panicked: %v", fleetClip(key, 12), r)
			endMeasureSessions(key, "the measurement stopped on an internal error")
		}
	}()
	ref := dispatchRefPrefix + sid
	ctx, cancel := context.WithTimeout(context.Background(), (moduleMaxTimeoutS+moduleTimeoutGraceS)*time.Second+5*time.Minute)
	defer cancel()
	value, cpuS, err := moduleSbxAttempt(ctx, key, sid, plan)
	endMeasureSessions(key, "the measurement finished")
	cur, ours := dispatchOurs(key, ref)
	if !ours {
		return
	}
	var infra errDispatchInfra
	if errors.As(err, &infra) {
		log.Printf("[measure-dispatch] module %s: %v; falling back to the fleet", fleetClip(key, 12), err)
		if e := measureSubmitFleet(ctx, &cur, plan, sub, app); e != nil {
			measureSettle(&cur, "failed", "", "the sandbox could not run the module ("+fleetClip(err.Error(), 200)+
				") and neither could the fleet: "+fleetClip(e.Error(), 300))
		}
		return
	}
	if cpuS > 0 {
		cur.CPUS, cur.Metered = &cpuS, "measured"
		common.DB.Model(&cur).Updates(map[string]any{"cpu_s": cpuS, "metered": "measured"})
	}
	if err != nil {
		measureSettle(&cur, "failed", "", err.Error())
		return
	}
	out, why := moduleSettleValue(value)
	if why != "" {
		measureSettle(&cur, "failed", "", why)
		return
	}
	res, _ := canonicalJSON(map[string]any{"value": out, "values": map[string]any{"module": out}, "metrics": nil})
	measureSettle(&cur, "succeeded", res, "")
}

var moduleErrorRe = regexp.MustCompile(`(?m)^(?:__main__\.)?ModuleError: (.+)$`)

// moduleSbxAttempt runs the module's fixed wrapper (the same code the fleet
// stage runs) in a sandbox of its image's template.
func moduleSbxAttempt(ctx context.Context, key, sid string, plan measurePlan) (map[string]any, float64, error) {
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", key).Error != nil {
		return nil, 0, errDispatchInfra{errors.New("the measurement could not be read")}
	}
	stages, err := parseGraphStages(plan.workflow)
	if err != nil || len(stages) != 1 {
		return nil, 0, errDispatchInfra{errors.New("the module's job could not be read")}
	}
	st := stages[0]
	tpl := moduleSbxTemplates()[st.Image]
	timeout := st.TimeoutS
	if timeout <= 0 {
		timeout = moduleDefTimeoutS + moduleTimeoutGraceS
	}
	acct := sessionSbx()
	life := time.Duration(timeout)*time.Second + 3*time.Minute
	t0 := time.Now()
	box, err := acct.create(ctx, tpl, int(life.Seconds()), map[string]string{"lumid_session": sid, "app": "measure-module"})
	if err != nil {
		return nil, 0, errDispatchInfra{fmt.Errorf("no sandbox: %v", err)}
	}
	vcpu := st.CPU
	if vcpu <= 0 {
		vcpu = moduleDefCPU
	}
	openMeasureSession(sid, &row, "cpu", sessionExecutorSbx, "", box.ID, life, vcpu, 0)
	code := st.Code + "\n\nif __name__ == '__main__':\n    import json as _j, sys as _s\n" +
		"    _s.stdout.write(_j.dumps(main()))\n"
	if err := acct.writeFile(ctx, box, commandSbxRoot+"/module.py", []byte(code)); err != nil {
		return nil, 0, errDispatchInfra{fmt.Errorf("writing the module job: %v", err)}
	}
	r, err := acct.exec(ctx, box, fmt.Sprintf("timeout -k 5 %d python3 %s/module.py", timeout, commandSbxRoot), nil,
		"", 2*moduleMaxOutBytes)
	cpuS := time.Since(t0).Seconds() * vcpu
	switch {
	case err != nil:
		return nil, cpuS, errDispatchInfra{fmt.Errorf("the sandbox run broke off: %v", err)}
	case r.TimedOut || r.Exit == 124 || r.Exit == 137:
		return nil, cpuS, fmt.Errorf("the module did not finish within its limit of %d s", timeout-moduleTimeoutGraceS)
	case r.Exit != 0:
		if m := moduleErrorRe.FindAllStringSubmatch(r.Stderr, -1); len(m) > 0 {
			return nil, cpuS, errors.New(strings.TrimSpace(m[len(m)-1][1]))
		}
		return nil, cpuS, errDispatchInfra{fmt.Errorf("the module job did not run (exit %d)", r.Exit)}
	case r.StdoutOver:
		return nil, cpuS, errors.New("the module wrote more than 1 MiB on stdout; a module's output is at most 1 MiB")
	}
	var value map[string]any
	dec := json.NewDecoder(strings.NewReader(r.Stdout))
	dec.UseNumber()
	if dec.Decode(&value) != nil || value == nil {
		return nil, cpuS, errors.New("the module stage returned no output object")
	}
	return value, cpuS, nil
}

// ── GPU measurements on sandbox-control ─────────────────────────────────

func gpuDispatchEligible(row *models.MeasureResult, plan measurePlan) bool {
	if row.Instrument != "mlsys-sandbox" || plan.workflow == "" {
		return false
	}
	if _, ok := sbxctlSiteFor(plan.site); !ok {
		return false
	}
	return measureDispatchPicks("MLSYS_SANDBOX", row.Key)
}

func gpuDispatchSubmit(row *models.MeasureResult, plan measurePlan, sub, app string) error {
	sid := newSessionID()
	if err := dispatchClaim(row, sid); err != nil {
		return err
	}
	go gpuDispatchRun(row.Key, sid, plan, sub, app)
	return nil
}

// gpuDispatchPoll: how often a running stage is looked at (a var so tests are quick).
var gpuDispatchPoll = 10 * time.Second

// gpuBox: one sandbox-control box the graph's stages of one image run in.
type gpuBox struct {
	name, image string
	gpu         bool
	session     *models.SandboxSession
	started     time.Time
}

func gpuDispatchRun(key, sid string, plan measurePlan, sub, app string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[measure-dispatch] gpu %s panicked: %v", fleetClip(key, 12), r)
			endMeasureSessions(key, "the measurement stopped on an internal error")
		}
	}()
	ref := dispatchRefPrefix + sid
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
	defer cancel()
	res, err := gpuDispatchAttempt(ctx, key, sid, plan)
	endMeasureSessions(key, "the measurement finished")
	cur, ours := dispatchOurs(key, ref)
	if !ours {
		return
	}
	var infra errDispatchInfra
	if errors.As(err, &infra) {
		log.Printf("[measure-dispatch] gpu %s: %v; falling back to the fleet", fleetClip(key, 12), err)
		if e := measureSubmitFleet(ctx, &cur, plan, sub, app); e != nil {
			measureSettle(&cur, "failed", "", "the GPU sandbox could not run it ("+fleetClip(err.Error(), 200)+
				") and neither could the fleet: "+fleetClip(e.Error(), 300))
		}
		return
	}
	upd := map[string]any{"metered": "measured", "gpu_s": res.gpuS, "cpu_s": res.cpuS, "gpu_type": res.gpuType}
	cur.GPUS, cur.CPUS, cur.GPUType, cur.Metered = &res.gpuS, &res.cpuS, res.gpuType, "measured"
	common.DB.Model(&cur).Updates(upd)
	if err != nil {
		measureSettle(&cur, res.status, "", err.Error())
		return
	}
	measureSettle(&cur, res.status, res.result, "")
}

type gpuDispatchResult struct {
	status, result, gpuType string
	gpuS, cpuS              float64
}

// gpuDispatchAttempt runs every stage of the plan's graph in sandbox-control
// boxes (one per image; the GPU stage's box has the GPU), in dependency order,
// each stage's value handed to the stages that depend on it as main(<name>=…),
// as FlowMesh does.
func gpuDispatchAttempt(ctx context.Context, key, sid string, plan measurePlan) (res gpuDispatchResult, err error) {
	res = gpuDispatchResult{status: "failed"}
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", key).Error != nil {
		return res, errDispatchInfra{errors.New("the measurement could not be read")}
	}
	site, ok := sbxctlSiteFor(plan.site)
	if !ok {
		return res, errDispatchInfra{errors.New("no sandbox-control at " + plan.site)}
	}
	stages, perr := parseGraphStages(plan.workflow)
	if perr != nil {
		return res, errDispatchInfra{perr}
	}
	order, err := graphStageOrder(stages)
	if err != nil {
		return res, errDispatchInfra{err}
	}
	// One box per image; the GPU stage's image gets the GPU.
	boxes := map[string]*gpuBox{}
	var list []*gpuBox
	gpuWant := map[string]any{}
	for _, st := range stages {
		b := boxes[st.Image]
		if b == nil {
			b = &gpuBox{image: st.Image}
			boxes[st.Image], list = b, append(list, b)
		}
		if st.GPU != nil {
			b.gpu, gpuWant = true, st.GPU
		}
	}
	if m, isMap := plan.material["gpu"].(map[string]any); isMap && len(m) > 0 {
		gpuWant = m
	}
	product, _ := gpuWant["type"].(string)
	res.gpuType = product
	if res.gpuType == "" {
		res.gpuType = "GPU"
	}
	longest := 0
	for _, st := range stages {
		longest += max(st.TimeoutS, 60)
	}
	ttlH := int(math.Ceil((time.Duration(longest)*time.Second + sessionGPUReady() + 30*time.Minute).Hours()))
	defer func() {
		now := time.Now()
		for _, b := range list {
			if b.started.IsZero() {
				continue
			}
			held := now.Sub(b.started).Seconds()
			if b.gpu {
				res.gpuS += held
				res.cpuS += held * 4
			} else {
				res.cpuS += held * 2
			}
		}
	}()
	for i, b := range list {
		suffix, _ := randHex(7)
		b.name = fmt.Sprintf("m%s-%d", suffix, i)
		spec := map[string]any{"name": b.name, "image": b.image, "cpu": 2, "memory_gi": 4, "gpu": 0,
			"ttl_hours": ttlH}
		if b.gpu {
			spec["cpu"], spec["memory_gi"], spec["gpu"] = 4, 16, 1
			if product != "" {
				spec["gpu_product"] = product
			}
		}
		kind, gpus, vcpu := "cpu", 0, 2.0
		if b.gpu {
			kind, gpus, vcpu = "gpu", 1, 4
		}
		id := sid
		if i > 0 {
			id = newSessionID()
		}
		// The row comes first: a create that times out after sandbox-control made the box must still leave
		// a row the cleanup ends (endSession deletes by name; 404 = it was never made).
		b.started = time.Now()
		b.session = openMeasureSession(id, &row, kind, sessionExecutorSbxctl, site.Site, b.name,
			time.Duration(ttlH)*time.Hour, vcpu, gpus)
		b.session.GPUType = product
		if _, err := site.create(ctx, spec); err != nil {
			return res, errDispatchInfra{fmt.Errorf("no sandbox for %s: %s", b.image, sessionErrWords(err))}
		}
	}
	for _, b := range list {
		if err := site.waitRunning(ctx, b.name, sessionGPUReady()); err != nil {
			return res, errDispatchInfra{fmt.Errorf("the sandbox for %s did not start: %s", b.image, sessionErrWords(err))}
		}
		if err := sbxctlWriteFile(ctx, site, b.name, gpuDispatchStageDir+"/drive.py", []byte(stageDriverPy)); err != nil {
			return res, errDispatchInfra{fmt.Errorf("the sandbox could not be prepared: %s", sessionErrWords(err))}
		}
	}
	values := map[string]any{}
	raw := map[string][]byte{}
	where := map[string]*gpuBox{} // a value's bytes are in these boxes already
	for _, st := range order {
		b := boxes[st.Image]
		for _, d := range st.DependsOn {
			if where[d+"@"+b.name] == nil {
				if err := sbxctlWriteFile(ctx, site, b.name, gpuDispatchStageDir+"/"+d+".json", raw[d]); err != nil {
					return res, fmt.Errorf("the %s step's input could not be handed over: %s", st.Name, sessionErrWords(err))
				}
				where[d+"@"+b.name] = b
			}
		}
		if err := sbxctlWriteFile(ctx, site, b.name, gpuDispatchStageDir+"/"+st.Name+"_code.py", []byte(st.Code)); err != nil {
			return res, fmt.Errorf("the %s step could not be written: %s", st.Name, sessionErrWords(err))
		}
		out, why, err := gpuRunStage(ctx, site, b.name, st)
		if err != nil {
			return res, err
		}
		if why != "" {
			if sandboxIsDesign(&row) {
				res.status, why = sandboxDesignFailure(st.Name, why, sandboxDesignToolTag(&row))
				return res, errors.New(why)
			}
			return res, errors.New(why)
		}
		raw[st.Name] = out
		where[st.Name+"@"+b.name] = b
		var v any
		dec := json.NewDecoder(bytes.NewReader(out))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return res, fmt.Errorf("the %s step returned no value", st.Name)
		}
		values[st.Name] = v
	}
	if sandboxIsDesign(&row) {
		st, value, why := sandboxDesignSettle(values)
		res.status = st
		if st != "succeeded" {
			return res, errors.New(why)
		}
		res.result, _ = canonicalJSON(map[string]any{"value": value, "values": map[string]any{"score": value}, "metrics": nil})
		return res, nil
	}
	first, _ := values[stages[0].Name].(map[string]any)
	if first == nil {
		return res, errors.New("the job succeeded but returned no value")
	}
	res.status = "succeeded"
	res.result, _ = canonicalJSON(map[string]any{"value": first, "values": values, "metrics": nil})
	return res, nil
}

// graphStageOrder: the stages in dependency order (graph order among equals).
func graphStageOrder(stages []graphStage) ([]graphStage, error) {
	byName := map[string]bool{}
	for _, s := range stages {
		byName[s.Name] = true
	}
	done := map[string]bool{}
	var out []graphStage
	for len(out) < len(stages) {
		progressed := false
		for _, s := range stages {
			if done[s.Name] {
				continue
			}
			ready := true
			for _, d := range s.DependsOn {
				if !byName[d] {
					return nil, fmt.Errorf("stage %s depends on an unknown stage %s", s.Name, d)
				}
				ready = ready && done[d]
			}
			if ready {
				done[s.Name], out, progressed = true, append(out, s), true
			}
		}
		if !progressed {
			return nil, errors.New("the graph's stages depend on each other in a circle")
		}
	}
	return out, nil
}

// gpuRunStage runs one stage in the background and waits for it. why is the
// stage's own failure (its exception, in its words); err a run that broke off.
func gpuRunStage(ctx context.Context, site sbxctlSite, box string, st graphStage) ([]byte, string, error) {
	timeout := st.TimeoutS
	if timeout <= 0 {
		timeout = 600
	}
	var exports []string
	keys := make([]string, 0, len(st.Env))
	for k := range st.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if envNameRe.MatchString(k) {
			exports = append(exports, "export "+k+"="+shQuote(st.Env[k])+";")
		}
	}
	deps := strings.Join(st.DependsOn, " ")
	d := gpuDispatchStageDir
	cmd := fmt.Sprintf("cd %s && %s PY=$(command -v python3 || command -v python); timeout -k 10 %d \"$PY\" drive.py %s %s "+
		">%s.stdout 2>%s.log; echo $? >%s.rc", d, strings.Join(exports, " "), timeout, st.Name, deps, st.Name, st.Name, st.Name)
	if _, err := site.exec(ctx, box, cmd, true, 60); err != nil {
		return nil, "", fmt.Errorf("the %s step could not be started: %s", st.Name, sessionErrWords(err))
	}
	deadline := time.Now().Add(time.Duration(timeout+120) * time.Second)
	rc := ""
	for rc == "" {
		select {
		case <-ctx.Done():
			return nil, "", fmt.Errorf("the %s step did not finish in time", st.Name)
		case <-time.After(gpuDispatchPoll):
		}
		r, err := site.exec(ctx, box, "cat "+d+"/"+st.Name+".rc 2>/dev/null || true", false, 30)
		if err != nil {
			if e, isCtl := err.(*sbxctlError); isCtl && (e.Code == http.StatusNotFound || e.Code == http.StatusConflict) {
				return nil, "", fmt.Errorf("the sandbox running the %s step went away (%s)", st.Name, sessionErrWords(err))
			}
			continue // a blip: ask again
		}
		rc = strings.TrimSpace(r.Stdout)
		if rc == "" && time.Now().After(deadline) {
			return nil, "", fmt.Errorf("the %s step did not finish within %d s", st.Name, timeout)
		}
	}
	switch rc {
	case "0":
		out, err := sbxctlReadFile(ctx, site, box, d+"/"+st.Name+".json", gpuDispatchValueMax)
		if err != nil {
			return nil, "", fmt.Errorf("the %s step's value could not be read: %v", st.Name, err)
		}
		return out, "", nil
	case "124", "137":
		return nil, fmt.Sprintf("the %s step did not finish within its limit of %d s", st.Name, timeout), nil
	}
	r, _ := site.exec(ctx, box, "cat "+d+"/"+st.Name+".err 2>/dev/null || tail -c 2000 "+d+"/"+st.Name+".log", false, 30)
	why := strings.TrimSpace(r.Stdout)
	if why == "" {
		why = "the " + st.Name + " step exited " + rc
	}
	return nil, fleetClip(why, 1000), nil
}

// stageDriverPy: runs one stage: main(<dep>=<its value>, …) from <name>_code.py,
// its value to <name>.json, its exception's words to <name>.err.
const stageDriverPy = `import importlib.util, json, sys, traceback

name, deps = sys.argv[1], sys.argv[2:]
try:
    spec = importlib.util.spec_from_file_location("stage_" + name, name + "_code.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    kwargs = {}
    for d in deps:
        with open(d + ".json", encoding="utf-8") as f:
            kwargs[d] = json.load(f)
    value = mod.main(**kwargs)
    with open(name + ".json", "w", encoding="utf-8") as f:
        json.dump(value, f)
except BaseException as exc:
    traceback.print_exc()
    with open(name + ".err", "w", encoding="utf-8") as f:
        f.write(("%s: %s" % (type(exc).__name__, exc))[:2000])
    sys.exit(3)
`

// sbxctlWriteFile writes data into a sandbox-control box through exec, in
// base64 chunks that each fit one command.
func sbxctlWriteFile(ctx context.Context, site sbxctlSite, box, path string, data []byte) error {
	b64 := base64.StdEncoding.EncodeToString(data)
	tmp := path + ".b64"
	dir := path[:strings.LastIndex(path, "/")]
	if _, err := site.exec(ctx, box, "mkdir -p "+shQuote(dir)+" && : >"+shQuote(tmp), false, 30); err != nil {
		return err
	}
	for i := 0; i < len(b64); i += gpuDispatchWriteChunk {
		chunk := b64[i:min(i+gpuDispatchWriteChunk, len(b64))]
		if r, err := site.exec(ctx, box, "printf %s '"+chunk+"' >>"+shQuote(tmp), false, 60); err != nil {
			return err
		} else if r.ExitCode == nil || *r.ExitCode != 0 {
			return errors.New("a write into the sandbox failed")
		}
	}
	r, err := site.exec(ctx, box, "base64 -d "+shQuote(tmp)+" >"+shQuote(path)+" && rm -f "+shQuote(tmp), false, 60)
	if err != nil {
		return err
	}
	if r.ExitCode == nil || *r.ExitCode != 0 {
		return errors.New("a write into the sandbox failed")
	}
	return nil
}

// sbxctlReadFile reads a file out of a sandbox-control box through exec, in
// base64 chunks that each fit the 1 MiB output cap.
func sbxctlReadFile(ctx context.Context, site sbxctlSite, box, path string, maxBytes int) ([]byte, error) {
	r, err := site.exec(ctx, box, "wc -c <"+shQuote(path), false, 30)
	if err != nil {
		return nil, err
	}
	n, perr := strconv.Atoi(strings.TrimSpace(r.Stdout))
	if perr != nil {
		return nil, errors.New("the file is not there")
	}
	if n > maxBytes {
		return nil, fmt.Errorf("it is %d MiB, over %d MiB", n>>20, maxBytes>>20)
	}
	var out bytes.Buffer
	for off := 0; off < n; off += gpuDispatchChunk {
		r, err := site.exec(ctx, box, fmt.Sprintf("tail -c +%d %s | head -c %d | base64 | tr -d '\\n'", off+1,
			shQuote(path), gpuDispatchChunk), false, 60)
		if err != nil {
			return nil, err
		}
		b, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Stdout))
		if derr != nil {
			return nil, errors.New("a read from the sandbox came back garbled")
		}
		out.Write(b)
	}
	if out.Len() != n {
		return nil, errors.New("a read from the sandbox came back short")
	}
	return out.Bytes(), nil
}
