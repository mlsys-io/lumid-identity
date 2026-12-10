package handler

// Branching-runtime + recommender ops for the agent app page (items 18-20).
//
// These four routes are thin Go shims over the `lumid-trajectory` Python CLI
// (LumidOS/LumidOS/bin/lumid-trajectory). The CLI is the source of truth: it
// reads/writes ONLY the app's local .lumid state (resolving the same dual-read
// paths the runner uses) and prints a single JSON object to stdout. The Go side
// stays thin — bind HOME to the caller's tenant root (exactly as MeLoopRunNow
// does for run-now), shell the subcommand with args passed as exec args (never
// shell-interpolated), parse the one JSON object, and forward it in the
// {ret_code,message,data} envelope.
//
//   GET  /me/apps/:app/next-actions              → next-actions --app
//   GET  /me/apps/:app/loops/:loop/lineage       → lineage --app --loop
//   POST /me/apps/:app/runs/:ts/promote          → promote --app --ts [--loop]
//   POST /me/apps/:app/runs/:ts/discard          → discard --app --ts [--loop]
//
// The CLI resolves the app under $HOME/.xp/apps/<app>; binding HOME to the
// caller's tenant root scopes it to that tenant's install (same isolation the
// other tenant-HOME handlers rely on).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// trajectoryOpTimeout bounds the CLI subprocess. The CLI only reads/writes
// small local JSON state (no network, no LLM), so this is generous.
const trajectoryOpTimeout = 25 * time.Second

// trajectoryBinPath returns the absolute path to the lumid-trajectory CLI as
// exposed inside the container (codebaseRoot is /var/lib/lumid-codebase = /proj,
// overridable via LUMID_CODEBASE_ROOT). An explicit LUMID_TRAJECTORY_BIN wins.
func trajectoryBinPath() string {
	if v := os.Getenv("LUMID_TRAJECTORY_BIN"); v != "" {
		return v
	}
	return filepath.Join(codebaseRoot(), "LumidOS", "LumidOS", "bin", "lumid-trajectory")
}

// runTrajectoryCLI shells `lumid-trajectory <args...>` with HOME bound to the
// caller's tenant root (so the CLI's Path.home()/.xp/apps lookup resolves to the
// tenant install), bounded by trajectoryOpTimeout. It parses the single JSON
// object the CLI prints to stdout and returns it. `args` are passed as exec
// args — never shell-interpolated — so :app/:loop/:ts can't inject.
func runTrajectoryCLI(userSub string, args ...string) (map[string]any, error, int) {
	bin := trajectoryBinPath()
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		return nil, errTrajectoryUnavailable, http.StatusServiceUnavailable
	}

	ctx, cancel := context.WithTimeout(context.Background(), trajectoryOpTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	// Bind HOME to the tenant root — identical scoping to MeLoopRunNow's
	// tenant-HOME convention. Inherit the rest of the env (PATH so the
	// `#!/usr/bin/env python3` shebang resolves).
	cmd.Env = append(os.Environ(), "HOME="+tenantRoot(userSub))

	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, errTrajectoryTimeout, http.StatusGatewayTimeout
	}
	if err != nil {
		// Surface stderr (capped) so a CLI failure (e.g. missing python dep,
		// unknown app) is diagnosable rather than a bare 500.
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = strings.TrimSpace(string(ee.Stderr))
		}
		if len(stderr) > 400 {
			stderr = stderr[:400]
		}
		return nil, &trajectoryErr{msg: "trajectory CLI failed: " + err.Error() + truncSep(stderr)}, http.StatusBadGateway
	}

	// The CLI prints exactly one JSON object. Trim any trailing newline.
	var obj map[string]any
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &obj); jerr != nil {
		return nil, &trajectoryErr{msg: "trajectory CLI emitted non-JSON output"}, http.StatusBadGateway
	}
	return obj, nil, http.StatusOK
}

func truncSep(s string) string {
	if s == "" {
		return ""
	}
	return " — " + s
}

type trajectoryErr struct{ msg string }

func (e *trajectoryErr) Error() string { return e.msg }

var (
	errTrajectoryUnavailable = &trajectoryErr{msg: "trajectory CLI not available on this host"}
	errTrajectoryTimeout     = &trajectoryErr{msg: "trajectory CLI timed out"}
)

// MeNextActions — GET /me/apps/:app/next-actions
// Recommender: what the user should do next on this app (run more samples,
// promote a champion, fix a regression, …). Forwards {actions:[...]}.
func MeNextActions(c *gin.Context) {
	userSub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	if obj, status, msg, routed := trajectoryQueryViaScheduler(ginReqCtx(c), userSub, "next-actions", app, ""); routed {
		if msg != "" {
			fail(c, status, 1502, msg)
			return
		}
		ok(c, "ok", obj)
		return
	}
	obj, err, status := runTrajectoryCLI(userSub, "next-actions", "--app", app)
	if err != nil {
		fail(c, status, 1502, err.Error())
		return
	}
	ok(c, "ok", obj)
}

// MeLoopLineage — GET /me/apps/:app/loops/:loop/lineage
// Branch tree for one loop: nodes (runs) + roots, with parent_run_id edges.
// Forwards {nodes:[...], roots:[...], ...}.
func MeLoopLineage(c *gin.Context) {
	userSub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	loop := c.Param("loop")
	if !slugRe.MatchString(app) || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	if !slugRe.MatchString(loop) || strings.ContainsAny(loop, "/\\") || strings.Contains(loop, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid loop name")
		return
	}
	if obj, status, msg, routed := trajectoryQueryViaScheduler(ginReqCtx(c), userSub, "lineage", app, loop); routed {
		if msg != "" {
			fail(c, status, 1502, msg)
			return
		}
		ok(c, "ok", obj)
		return
	}
	obj, err, status := runTrajectoryCLI(userSub, "lineage", "--app", app, "--loop", loop)
	if err != nil {
		fail(c, status, 1502, err.Error())
		return
	}
	ok(c, "ok", obj)
}

// trajectoryQueryViaScheduler answers next-actions / lineage for the caller's
// own install when identity cannot see it: the CLI would run here against a
// tenant root that does not exist. The picker runs the same CLI with HOME bound
// to the real tenant root (a `trajectory_query` read intent) and returns its
// JSON merged with `ok`, which is stripped so the response matches the local
// path's. routed=false means "not this case — run the CLI locally as before".
// A non-empty msg is the failure to report with `status`.
func trajectoryQueryViaScheduler(ctx context.Context, userSub, verb, app, loop string) (obj map[string]any, status int, msg string, routed bool) {
	_, direct, viaIntent, _ := ownerWriteTarget(userSub, app)
	if direct || !viaIntent {
		return nil, 0, "", false
	}
	payload := map[string]any{"verb": verb, "app": app}
	if loop != "" {
		payload["loop"] = loop
	}
	data, err := runReadIntent(ctx, userSub, "trajectory_query", payload, readIntentDefaultTimeout)
	switch {
	case errors.Is(err, errReadIntentTimeout):
		return nil, http.StatusGatewayTimeout, "trajectory " + verb + " timed out waiting for the scheduler — try again in a moment", true
	case err != nil:
		var rf *readIntentFailed
		if errors.As(err, &rf) {
			return nil, http.StatusBadGateway, "trajectory CLI failed: " + rf.msg, true
		}
		return nil, http.StatusBadGateway, "trajectory " + verb + ": " + err.Error(), true
	}
	delete(data, "ok")
	// The picker wraps unparseable stdout as {output}; the local path 502s it.
	if _, raw := data["output"]; raw && len(data) == 1 {
		return nil, http.StatusBadGateway, "trajectory CLI emitted non-JSON output", true
	}
	return data, http.StatusOK, "", true
}

// MeRunPromote — POST /me/apps/:app/runs/:ts/promote
// Marks a run as the chosen branch (writes promoted.json; advisory only —
// never rewrites cycle.json history). Optional ?loop= narrows the search.
func MeRunPromote(c *gin.Context) { meRunMark(c, "promote") }

// MeRunDiscard — POST /me/apps/:app/runs/:ts/discard
// Greys out a run (writes discarded.json; advisory only).
func MeRunDiscard(c *gin.Context) { meRunMark(c, "discard") }

// meRunMark backs promote + discard — both take :app/:ts and an optional ?loop=.
func meRunMark(c *gin.Context, verb string) {
	userSub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	ts := c.Param("ts")
	if !slugRe.MatchString(app) || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	// ts is a cycle dir name (e.g. 20060102T150405Z). Reuse slugRe + the
	// traversal guard so it can't escape the cycles dir or inject into argv.
	if !slugRe.MatchString(ts) || strings.ContainsAny(ts, "/\\") || strings.Contains(ts, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid run ts")
		return
	}
	args := []string{verb, "--app", app, "--ts", ts}
	if loop := c.Query("loop"); loop != "" {
		if !slugRe.MatchString(loop) || strings.ContainsAny(loop, "/\\") || strings.Contains(loop, "..") {
			fail(c, http.StatusBadRequest, 1400, "invalid loop name")
			return
		}
		args = append(args, "--loop", loop)
	}
	// Owner write — this marked whatever $HOME/.xp/apps/<app> the CLI found,
	// with no ownership check. identity mounts no tenant volume; the scheduler
	// can see the disk: for an install only it sees, the CLI would run against
	// an empty pod-local tree, so the whole mark is a trajectory_mark intent
	// (the picker runs the same CLI with HOME bound to the real tenant root).
	_, direct, viaIntent, shared := ownerWriteTarget(userSub, app)
	if viaIntent {
		id := writeIntent(c, "trajectory_mark", userSub, trajectoryMarkPayload(verb, app, ts, c.Query("loop")))
		if id != "" {
			respondQueued(c, id, gin.H{"app": app, "ts": ts, "op": verb})
		}
		return
	}
	if !direct {
		ownerWriteFail(c, shared)
		return
	}
	obj, err, status := runTrajectoryCLI(userSub, args...)
	if err == nil {
		ok(c, verb+"d", obj)
		return
	}
	// ── The CLI is not in this image, and never was ──
	//
	// promote-to-champion and discard shell out to a `trajectory` binary that
	// the identity container does not ship, so every click returned 503 and a
	// red toast. The error is honest and the outcome is not: two controls the
	// run tree offers have never worked for anyone.
	//
	// Fall through to an intent, the way every other tenant-affecting write in
	// this service does. The scheduler owns the volume the marker lands on;
	// this process was never going to be able to write it. The CLI path stays
	// first because an operator install that DOES have the binary gets the
	// synchronous answer it always got.
	if status == http.StatusServiceUnavailable {
		payload := map[string]any{"app": app, "ts": ts, "op": verb}
		if loop := c.Query("loop"); loop != "" {
			payload["loop"] = loop
		}
		if id := writeIntent(c, "mark_run", userSub, payload); id != "" {
			c.JSON(http.StatusAccepted, gin.H{
				"ret_code": 0, "message": verb + " queued",
				"data": gin.H{"app": app, "ts": ts, "op": verb,
					"intent_id": id, "status": "pending"},
			})
		}
		return
	}
	fail(c, status, 1502, err.Error())
}

// trajectoryMarkPayload is the `trajectory_mark` intent: {verb, app, ts, loop?}.
func trajectoryMarkPayload(verb, app, ts, loop string) map[string]any {
	p := map[string]any{"verb": verb, "app": app, "ts": ts}
	if loop != "" {
		p["loop"] = loop
	}
	return p
}

// meLoopEnqueueBody — fan-out a batch of variants into the trajectory queue.
// Each variant becomes one queued run (count 1). The shared knobs
// (from_run_ts / branch_label / criteria / priority) apply to every variant.
type meLoopEnqueueBody struct {
	FromRunTs   string           `json:"from_run_ts,omitempty"`
	BranchLabel string           `json:"branch_label,omitempty"`
	Criteria    string           `json:"criteria,omitempty"`
	Priority    int              `json:"priority,omitempty"`
	Variants    []map[string]any `json:"variants"`
	// Cases was declared in src/api/me.ts's enqueueRuns contract from the start
	// but existed in neither this struct nor experiment_queue.enqueue — a
	// three-layer drift, so a fanned-out arm silently ran the FULL casebook.
	Cases []string `json:"cases,omitempty"`
	// ExperimentID names the study these runs belong to (experiments[].id).
	ExperimentID string `json:"experiment_id,omitempty"`
	// Args are the loop's own invocation args ({{ args.* }}). An arm changes
	// CONFIG; the loop still needs a SUBJECT. Without these a dispatched arm
	// runs cleanly and measures nothing.
	Args map[string]any `json:"args,omitempty"`
}

// MeLoopEnqueue — POST /me/apps/:app/loops/:loop/enqueue
//
// Fan-out (Phase C): for EACH variant in the body, shell `lumid-trajectory
// enqueue` once (count 1) so the trajectory engine queues a run with that
// variant baked in. Best-effort per variant — we attempt them all and report
// how many were successfully queued. HOME is bound to the caller's tenant root
// (via runTrajectoryCLI), and every arg is passed as an exec arg (never
// shell-interpolated), so :app/:loop and the variant JSON can't inject.
func MeLoopEnqueue(c *gin.Context) {
	userSub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	loop := c.Param("loop")
	if !slugRe.MatchString(app) || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	if !slugRe.MatchString(loop) || strings.ContainsAny(loop, "/\\") || strings.Contains(loop, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid loop name")
		return
	}
	var body meLoopEnqueueBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if len(body.Variants) == 0 {
		fail(c, http.StatusBadRequest, 1400, "variants must be a non-empty array")
		return
	}

	// A dispatch the app says needs a SUBJECT must not be queued without one.
	//
	// THE GUARD BELONGS HERE, not only in the callers. `dispatch.ask` means the
	// run needs something the dispatcher cannot know — which strategy, which
	// case — and without it some loops run, fail, and record a row that
	// measures nothing. A failed row is worse than a refusal: it reads as
	// evidence the arm was tried.
	//
	// It was enforced in the panel (ArmsBlock hands the dispatch to the chat
	// rail instead of firing) and then in the chat tool. Both are CLIENTS. This
	// endpoint is what they call, and it accepted a subject-less dispatch from
	// anyone calling it directly — demonstrated 2026-09-21 against
	// quant-research/backtest_evidence, whose own declaration reads "Which
	// strategy should this arm backtest? Dispatch with args.strategy_id". Two
	// client-side guards in front of an open server is the same bug the first
	// fix was for, one layer down.
	//
	// `cases` counts as a subject as well as `args`: that is what a case-scoped
	// loop varies over, and demanding `args` specifically would refuse a
	// perfectly-specified casebook dispatch. An experiment declaring no `ask`
	// is untouched, so one-click arms stay one click.
	if body.ExperimentID != "" && len(body.Args) == 0 && len(body.Cases) == 0 {
		if dir := resolveAppDir(userSub, app); dir != "" {
			if ask := experimentDispatchAsk(dir, body.ExperimentID); ask != "" {
				fail(c, http.StatusBadRequest, 1400,
					"this arm needs a subject before it can run — "+ask+
						" Supply it as `args` (the loop's own invocation args) or `cases`.")
				return
			}
		}
	}

	if refuse, words := storageRefusal(userSub); refuse { // storage_refusal.go
		storageRunRefuse(c, words)
		return
	}

	payload := map[string]any{
		"app":      app,
		"loop":     loop,
		"variants": body.Variants,
		"priority": body.Priority,
	}
	if body.FromRunTs != "" {
		payload["from_run_ts"] = body.FromRunTs
	}
	if body.BranchLabel != "" {
		payload["branch_label"] = body.BranchLabel
	}
	if body.Criteria != "" {
		payload["criteria"] = body.Criteria
	}
	if len(body.Cases) > 0 {
		payload["cases"] = body.Cases
	}
	if body.ExperimentID != "" {
		payload["experiment"] = body.ExperimentID
	}
	if len(body.Args) > 0 {
		payload["args"] = body.Args
	}
	id := writeIntent(c, "enqueue_runs", userSub, payload)
	if id == "" {
		return // writeIntent already wrote the error response
	}

	// 202, and NO `queued` count.
	//
	// Identity does not know the count and must not claim one. The old handler
	// shelled `lumid-trajectory` once per variant and counted the successes —
	// but that CLI does not exist in this image (the pod holds /app/{configs,
	// identity} and mounts one volume, signing-keys), so every exec failed,
	// `queued` stayed 0, and this returned HTTP 200 {"queued": 0}. A success
	// status over work that never happened.
	//
	// It cannot be fixed by packaging either: the app trees live on the
	// scheduler's xpio-state PVC (ReadWriteOnce, another cluster), so a CLI
	// running here would write a queue file nothing drains. me_app_intents is
	// the only transport that crosses, and the scheduler's enqueue_runs handler
	// does the writes and returns the real count on the intent result —
	// pollable at GET /me/intents/:id, the same argument MeLoopRunNow makes for
	// job_id.
	c.JSON(http.StatusAccepted, gin.H{
		"code": 0, "message": "queued",
		"data": gin.H{"intent_id": id, "requested": len(body.Variants), "state": "queued"},
	})
}
