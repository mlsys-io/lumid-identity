// /me/workflows — the unified workflow surface (W1).
//
// Aggregates three sources behind a single response shape so Studio's
// /studio/workflows page renders one table:
//   1. Scheduled — xpio loops walked from the user's tenant tree +
//      operator-shared ~/.xp/apps/. Reuses AdminLoops' loopRow scan.
//   2. Visual — n8n workflows fetched via the REST API (W1 best-effort
//      without SSO; an empty list is normal until W2 lands the bridge).
//   3. Skill (catalog-only kind) — not enumerated here. The Studio
//      "Available" lens hits /api/v1/skills/catalog directly.
//
// Tenant-isolated by construction: scheduled rows are scoped to the
// caller's ~/.tenants/<sub>/ tree via the same MeLoopsHealth path; the
// n8n REST call uses the caller's session cookie when forwarded.

package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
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

// MeLoopDelete hard-removes a single workflow (loop) from one of the caller's
// OWN apps — drops it from the spec's `workflows:` (simple scheme, by id) or
// `loops:` (legacy, by name), and from manifest.json::loops[] if present, and
// archives its cycle history. The lumid-scheduler unregisters the apscheduler
// job on its next discovery pass.
//
// Guards: tenant apps only (operator-shared xpcloud.yaml lives in the operator
// home and must not be edited per-user); refuses to remove the LAST workflow
// (an app with zero workflows is meaningless — delete the app instead); refuses
// while a chain runs it as a stage, or while an experiment runs on it.
//
// `?force=1` (also true/yes) drops the experiments that run on the workflow
// along with it. It never overrides the chain or last-workflow refusals.
func MeLoopDelete(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	loop := c.Param("loop")
	r := removeLoopFromApp(userID, app, loop, truthyParam(c.Query("force")))
	if r.Status != http.StatusOK {
		fail(c, r.Status, r.Code, r.Msg)
		return
	}
	if r.IntentID != "" {
		data := gin.H{
			"app": app, "removed_loop": loop, "remaining": nil,
			"note": "removal queued for the scheduler; it unregisters this workflow and archives " +
				"its past runs once applied",
		}
		if r.Plan != nil {
			// What identity planned on the bytes it read. remove_loop re-checks
			// against the spec on disk; its intent result is the final word.
			data["remaining"] = r.Remaining
			r.addDetails(data)
		}
		if r.SpecWrite {
			// A spec write checked against the bytes identity read (base_sha),
			// so the count is exact if it applies at all.
			data["note"] = "removal queued for the scheduler (a spec write, refused if the spec " +
				"changed since); it unregisters this workflow once applied. Its past runs stay where they are."
		}
		respondQueued(c, r.IntentID, data)
		return
	}
	data := gin.H{
		"app": app, "removed_loop": loop, "remaining": r.Remaining,
		"note": "scheduler unregisters this workflow within a few minutes",
	}
	r.addDetails(data)
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": data})
}

// truthyParam reads a boolean query/body flag: 1, true, yes (any case).
func truthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// loopRemoval is removeLoopFromApp's answer. Status==200 means success; a
// non-empty IntentID means it was QUEUED, not done.
type loopRemoval struct {
	Remaining int
	IntentID  string
	Status    int
	Code      int
	Msg       string
	Plan      *workflowDeletePlan // nil when identity could not read the spec
	SpecWrite bool                // queued as an app_file_write of Plan.Out, not remove_loop
}

func loopRemovalFail(status, code int, msg string) loopRemoval {
	return loopRemoval{Status: status, Code: code, Msg: msg}
}

// addDetails reports what the delete changed besides the workflow itself.
func (r loopRemoval) addDetails(data gin.H) {
	if r.Plan == nil {
		return
	}
	if len(r.Plan.DroppedExperiments) > 0 {
		data["dropped_experiments"] = r.Plan.DroppedExperiments
	}
	if len(r.Plan.ReparentedNodes) > 0 {
		data["reparented_nodes"] = r.Plan.ReparentedNodes
	}
	if len(r.Plan.ReparentedWorkflows) > 0 {
		data["reparented_workflows"] = r.Plan.ReparentedWorkflows
	}
}

// removeLoopFromApp removes a loop/workflow from the caller's tenant app:
// strips it from the spec (planWorkflowDelete — a comment-preserving
// yaml.Node edit that also re-parents its children and, with force, drops its
// experiments), mirrors manifest.json::loops[], and ARCHIVES its cycle history
// into .xp/.trash (never destroys it). Shared by MeLoopDelete (HTTP) and the
// delete_loop chatbox tool.
//
// identity mounts no tenant volume; the scheduler can see the disk. For an
// install only it can see, the checks identity CAN make from the spec it reads
// (unknown workflow, last one, chain, experiments) answer immediately, in
// words, and the removal is queued as a `remove_loop` intent carrying `force`.
// The scheduler re-runs the same plan on the spec on disk (LumidOS
// me_intent_picker.py _plan_workflow_delete, a mirror of planWorkflowDelete),
// edits it, mirrors the manifest and archives the cycle history.
//
// Version skew: a scheduler older than that LumidOS change only reads
// `loops:`, and refuses a simple-scheme remove_loop ("declares no loop") or
// ignores `force`. So unless LUMID_SCHEDULER_REMOVES_WORKFLOWS says the
// scheduler is new (schedulerRemovesWorkflows), a delete that is not a plain
// legacy `loops:` removal still goes as an app_file_write of the rewritten
// spec, checked by base_sha against the bytes identity planned on — which
// leaves the workflow's past runs where they are.
func removeLoopFromApp(userID, app, loop string, force bool) loopRemoval {
	if !slugRe.MatchString(app) || loop == "" {
		return loopRemovalFail(http.StatusBadRequest, 1400, "invalid app or loop")
	}
	appDir, direct, viaIntent, _ := ownerWriteTarget(userID, app)
	if viaIntent {
		if !safeSeg(loop) {
			return loopRemovalFail(http.StatusBadRequest, 1400, "invalid loop")
		}
		// The tenant's own bytes first (applied write overlay, then the
		// scheduler's echo of the install); the published bundle last.
		b := readAppSpecBytes(userID, app, "")
		if len(b) == 0 {
			b = readAppSpecBytes(userID, app, resolveAppDir(userID, app))
		}
		var plan *workflowDeletePlan
		if len(b) > 0 {
			p, status, code, msg := planWorkflowDelete(b, app, loop, force)
			switch {
			case status == http.StatusOK:
				plan = p
			case status != http.StatusInternalServerError:
				return loopRemovalFail(status, code, msg)
			}
			// Unparseable here: leave the verdict to the scheduler.
		}
		if plan != nil && !plan.onlyRemovesLegacyLoop() && !schedulerRemovesWorkflows() {
			id, _, err := queueAppFileWrite(userID, app, appFileSpecRel, "write", string(plan.Out), contentSHA(b))
			if err != nil {
				if errors.Is(err, errAppFileTooBig) {
					return loopRemovalFail(http.StatusRequestEntityTooLarge, 1413, err.Error())
				}
				return loopRemovalFail(http.StatusInternalServerError, 1500, "queue intent: "+err.Error())
			}
			return loopRemoval{Remaining: plan.Remaining, IntentID: id, Status: http.StatusOK, Plan: plan, SpecWrite: true}
		}
		payload := map[string]any{"app": app, "loop": loop}
		if force {
			payload["force"] = true
		}
		id, err := insertIntent("remove_loop", userID, payload)
		if err != nil {
			return loopRemovalFail(http.StatusInternalServerError, 1500, "queue intent: "+err.Error())
		}
		r := loopRemoval{IntentID: id, Status: http.StatusOK, Plan: plan}
		if plan != nil {
			r.Remaining = plan.Remaining
		}
		return r
	}
	if !direct {
		return loopRemovalFail(http.StatusNotFound, 1404,
			"app not found in your account (operator-shared apps can't be edited)")
	}
	return removeLoopInDir(userID, app, appDir, loop, force)
}

// schedulerRemovesWorkflows reports whether the scheduler draining intents
// runs a remove_loop that deletes simple-scheme workflows, honours `force` and
// keeps the graph consistent (LumidOS fix/remove-loop-simple-scheme). Set
// LUMID_SCHEDULER_REMOVES_WORKFLOWS=1 once EVERY scheduler that drains
// me_app_intents runs it; until then deletes other than a plain legacy
// `loops:` removal stay spec writes, which work against any scheduler.
func schedulerRemovesWorkflows() bool {
	return truthyParam(os.Getenv("LUMID_SCHEDULER_REMOVES_WORKFLOWS"))
}

// removeLoopInDir is the direct (tenant tree mounted) half of
// removeLoopFromApp: rewrite the spec where SpecWritePath says (the
// .xpcloud.yaml dotfile), mirror manifest.json, archive the cycle history.
func removeLoopInDir(userID, app, appDir, loop string, force bool) loopRemoval {
	xpPath, _ := ResolveSpecPath(appDir)
	b, err := os.ReadFile(xpPath)
	if err != nil {
		return loopRemovalFail(http.StatusNotFound, 1404,
			"app not found in your account (operator-shared apps can't be edited)")
	}
	plan, status, code, msg := planWorkflowDelete(b, app, loop, force)
	if status != http.StatusOK {
		return loopRemovalFail(status, code, msg)
	}
	specOut := SpecWritePath(appDir)
	tmp := specOut + ".tmp"
	if err := os.WriteFile(tmp, plan.Out, 0o644); err != nil {
		return loopRemovalFail(http.StatusInternalServerError, 1500, "write xpcloud.yaml: "+err.Error())
	}
	if err := os.Rename(tmp, specOut); err != nil {
		_ = os.Remove(tmp)
		return loopRemovalFail(http.StatusInternalServerError, 1500, "write xpcloud.yaml: "+err.Error())
	}
	if xpPath != specOut {
		_ = os.Remove(xpPath) // don't orphan a pre-existing legacy spec file
	}
	// Mirror into manifest.json::loops[] if it carries them (legacy shape).
	manPath, _ := ResolveManifestPath(appDir)
	if mb, err := os.ReadFile(manPath); err == nil {
		var mj map[string]any
		if json.Unmarshal(mb, &mj) == nil {
			if ml, ok := mj["loops"].([]any); ok {
				keptM := make([]any, 0, len(ml))
				for _, l := range ml {
					lm, _ := l.(map[string]any)
					if n, _ := lm["name"].(string); n == loop {
						continue
					}
					keptM = append(keptM, l)
				}
				mj["loops"] = keptM
				if nb, e := json.MarshalIndent(mj, "", "  "); e == nil {
					manOut := ManifestWritePath(appDir)
					if e2 := os.WriteFile(manOut, nb, 0o644); e2 == nil && manPath != manOut {
						_ = os.Remove(manPath) // don't orphan a pre-existing legacy manifest
					}
				}
			}
		}
	}
	// ARCHIVE the loop's cycle history (don't destroy) so "walk me through
	// run X" stays answerable after a workflow delete. Move it into
	// .xp/.trash/<app>/<loop>-<ts>/ (dot-dir → skipped by the apps scan).
	cyclesRoot, _ := ResolveRuntimeReadPath(appDir, "data/cycles")
	srcCycles := filepath.Join(cyclesRoot, loop)
	if _, err := os.Stat(srcCycles); err == nil {
		trashDir := filepath.Join(tenantAppsDir(userID), "..", ".trash", app)
		_ = os.MkdirAll(trashDir, 0o755)
		dest := filepath.Join(trashDir, fmt.Sprintf("%s-%d", loop, time.Now().Unix()))
		if err := os.Rename(srcCycles, dest); err != nil {
			_ = os.RemoveAll(srcCycles) // fallback: still remove from the live tree
		}
	}
	return loopRemoval{Remaining: plan.Remaining, Status: http.StatusOK, Plan: plan}
}

// readAppVersion reads an app's version from manifest.json (preferred) or
// xpcloud.yaml. Used so EVERY card carries a version badge — loadAppGitStatus
// only reads the operator home, so tenant apps were version-less without this.
func readAppVersion(appDir string) string {
	manPath, _ := ResolveManifestPath(appDir)
	if b, err := os.ReadFile(manPath); err == nil {
		var m struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &m) == nil && m.Version != "" {
			return m.Version
		}
	}
	specPath, _ := ResolveSpecPath(appDir)
	if b, err := readSpecAware(specPath); err == nil {
		var m struct {
			Version string `yaml:"version"`
		}
		if yaml.Unmarshal(b, &m) == nil {
			return m.Version
		}
	}
	return ""
}

// appAgentMemoryCount sums the memories banked across the app's memory_agents
// (cheap line count of each bank.jsonl) — the agent's CURRENT version magnitude.
// Tenant bank first (~/.tenants/<sub>/.xp/kg), then the operator bank.
func appAgentMemoryCount(userID, appDir string) int {
	specPath, _ := ResolveSpecPath(appDir)
	total := 0
	for _, ag := range readYamlMemoryAgents(specPath) {
		bankPath := ""
		if d, ok := tenantKGBankDir(userID, ag); ok {
			bankPath = filepath.Join(d, "bank.jsonl")
		} else if d, ok := KGBankDir(ag); ok {
			bankPath = filepath.Join(d, "bank.jsonl")
		}
		if bankPath == "" {
			continue
		}
		f, err := os.Open(bankPath)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			if len(strings.TrimSpace(sc.Text())) > 0 {
				total++
			}
		}
		f.Close()
	}
	return total
}

// DatasetRef — one mounted dataset repo with its own version (an independently
// versioned xpio DATASET repo, distinct from the app's AGENT repo).
type DatasetRef struct {
	ID      string `json:"id,omitempty"`
	Repo    string `json:"repo,omitempty"`
	Version string `json:"version,omitempty"`
	// Table is a Data Warehouse table the app reads (`data: source: table:<schema>.<name>`,
	// services 4a): listed, never mounted or copied.
	Table string `json:"table,omitempty"`
}

// readAppDatasets parses the app's TOP-LEVEL `datasets:` block (xpcloud.yaml) —
// each is a SEPARATE, independently-versioned xpio DATASET repo the app mounts
// (e.g. mbb-ai → a3f48236/mbb-casebook v0.7.6). Distinct from the app's own
// AGENT repo (readAppVersion). Powers the Data tab's "this dataset is its own
// versioned repo" header. Loop-level `loops[].datasets` (string refs) stays as
// row.Datasets; this is the richer repo+version detail.
func readAppDatasets(appDir string) []DatasetRef {
	specPath, _ := ResolveSpecPath(appDir)
	b, err := readSpecAware(specPath)
	if err != nil {
		return nil
	}
	return readAppDatasetsBytes(b)
}

// readAppDatasetsBytes parses the top-level datasets[] from raw spec bytes —
// lets the cross-node fallback populate the Data tab's mounted-dataset detail
// for a tenant app identity can't read from disk.
func readAppDatasetsBytes(b []byte) []DatasetRef {
	b = normalizeSpecBytes(b, "") // the simple scheme reads as legacy (spec_v2.go)
	var doc struct {
		Datasets []struct {
			ID      string `yaml:"id"`
			Repo    string `yaml:"repo"`
			Version string `yaml:"version"`
			Table   string `yaml:"table"`
		} `yaml:"datasets"`
	}
	if yaml.Unmarshal(b, &doc) != nil {
		return nil
	}
	out := make([]DatasetRef, 0, len(doc.Datasets))
	for _, d := range doc.Datasets {
		if d.ID == "" && d.Repo == "" && d.Table == "" {
			continue
		}
		out = append(out, DatasetRef{ID: d.ID, Repo: d.Repo, Version: d.Version, Table: d.Table})
	}
	return out
}

// showcaseApps returns the set of operator-shared app slugs that should
// appear on the home grid for every user (the curated demo set). Backend-
// driven so the list can change WITHOUT a frontend rebuild — the old
// RUNNING_APPS constant was baked into the JS bundle. Override via the
// LUMID_SHOWCASE_APPS env var (comma-separated); defaults to the canonical
// showcase. A user's OWN tenant apps always show regardless of this list.
// userIsAdmin reports whether the user holds an operator-level role.
// One indexed-PK lookup; callers are list endpoints, not hot paths.
func userIsAdmin(userID string) bool {
	var role string
	common.DB.Raw(`SELECT role FROM users WHERE id = ? LIMIT 1`, userID).Scan(&role)
	return role == "admin" || role == "super_admin"
}

func showcaseApps() map[string]bool {
	raw := os.Getenv("LUMID_SHOWCASE_APPS")
	if strings.TrimSpace(raw) == "" {
		raw = "personal-agent,mbb-ai,auto-sysresearch,auto-quant"
	}
	out := map[string]bool{}
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out[s] = true
		}
	}
	return out
}

// WorkflowRow is the unified per-workflow record the UI consumes.
type WorkflowRow struct {
	Slug     string `json:"slug"`          // unique within tenant: "<app>:<name>" or "n8n:<id>"
	Kind     string `json:"kind"`          // "scheduled" | "visual"
	Name     string `json:"name"`          // display name (loop name or n8n workflow name)
	App      string `json:"app,omitempty"` // for scheduled
	Trigger  string `json:"trigger"`       // human-readable
	Enabled  bool   `json:"enabled"`
	Tenant   bool   `json:"tenant"`            // true = tenant-installed; false = operator-shared
	Showcase bool   `json:"showcase"`          // operator-shared app on the backend showcase list (curates the home grid without a frontend rebuild)
	Version  string `json:"version,omitempty"` // app version (manifest.json/xpcloud.yaml) — surfaced so EVERY card shows a version badge, incl. tenant apps loadAppGitStatus can't see
	// Experiments this workflow is attached to (steps[].experiment /
	// engine.experiment) — drives the flask chip in the detail card.
	ExperimentIDs []string `json:"experiment_ids,omitempty"`
	LastRunTS     float64  `json:"last_run_ts,omitempty"`
	LastRunOK     *bool    `json:"last_run_ok,omitempty"`
	// The experiment version the last run ran, when it ran one (see RunRow.Version).
	LastRunVersion string `json:"last_run_version,omitempty"`
	// What the last run found, when it recorded that (runResultOf). Read from the run
	// record only, so a run known just from the journal has none.
	LastResult *RunResult `json:"last_result,omitempty"`
	// Whether the run before the last succeeded: the run spark says it for a
	// journal-backed install; a cloud install has no spark, only this.
	PrevRunOK *bool   `json:"prev_run_ok,omitempty"`
	NextRunTS float64 `json:"next_run_ts,omitempty"`
	// Set when it will not run although it is declared (see loopRow.ScheduleProblem).
	ScheduleProblem       string `json:"schedule_problem,omitempty"`
	ScheduleProblemReason string `json:"schedule_problem_reason,omitempty"`
	Description           string `json:"description,omitempty"`
	// The workflow graph (2026-11-25, spec_v2.go). Title is the human name;
	// Parent the workflow this is a variant of; Node the child node it sits in;
	// Role "helper" folds it into its parent on the graph; Feedback the ordered
	// feedback steps + metrics. All read from the spec: graph edits are spec
	// edits (PUT /config), the one write identity can see on UKS.
	Title     string `json:"title,omitempty"`
	Parent    string `json:"parent,omitempty"`
	Node      string `json:"node,omitempty"`
	Role      string `json:"role,omitempty"`
	Feedback  []any  `json:"feedback,omitempty"`
	Engine    string `json:"engine,omitempty"` // "runner_steps" | "command:<verb>" (scheduled)
	StepCount int    `json:"step_count,omitempty"`
	N8nID     string `json:"n8n_id,omitempty"` // for kind=visual
	// Sparkline of recent run states (W5+ visual polish). One char per
	// run, oldest→newest, last 14 runs max. Encoding: "."=skipped,
	// "✓"=succeeded, "✗"=failed, "·"=running. The UI renders these as
	// state-colored squares. Empty when no journal entries exist.
	RunSpark string `json:"run_spark,omitempty"`
	// G2 — month-to-date cost in cents from usage_events. 0 when the
	// workflow hasn't generated any server-funded LLM/external-API
	// usage this month (visual workflows that run entirely client-side
	// will be 0 here). Omitted from JSON when 0 for clean responses.
	CostCentsMTD int `json:"cost_cents_mtd,omitempty"`
	// Running — a cycle is in-progress right now: the loop's newest cycle
	// dir is newer than its last completed journal entry (a cycle creates
	// its dir at start, journals on completion). Lets the dashboard show a
	// live "running" indicator so long loops don't look frozen/stale.
	Running bool `json:"running,omitempty"`
	// LastRunRecovered — the last completed run succeeded but only after a
	// retry/fallback self-healed an LLM call. Dashboard shows an amber dot
	// (flaky-but-recovering) instead of clean green.
	LastRunRecovered bool `json:"last_run_recovered,omitempty"`
	// RunsRecent — per-dot addressing for the sparkline. One entry per
	// run_spark char, SAME order (oldest→newest), so the UI can make each
	// dot clickable: hover/click → open that cycle's detail. `Ts` is the
	// cycle dir-id (matches GET /me/cycles/:app/:loop/:ts) resolved by
	// nearest-start match (the journal logs completion, the dir is named
	// from cycle start ~seconds earlier). Empty `Ts` = no cycle dir found
	// (e.g. a skipped run) → that dot stays non-clickable.
	RunsRecent []SparkRun `json:"runs_recent,omitempty"`
	// Goal — the loop's declared objective from xpcloud.yaml (goal.primary +
	// tracked metric names). Drives the app-overview goal header so users see
	// what the loop is chasing, not just a generic description.
	Goal *WorkflowGoal `json:"goal,omitempty"`
	// Metric — the loop's primary metric name (xpcloud.yaml loops[].metrics.
	// primary). A loop with a metric AND a dataset is an experiment; without a
	// metric it is a plain workflow. The workflows table renders this as its
	// own column, so a row can say what it is scored on instead of leaving an
	// unexplained dash.
	Metric string `json:"metric,omitempty"`
	// DatasetID — the subject set this loop runs over. Declared either on the
	// loop (loops[].dataset_id) or, far more commonly, on the experiment the
	// loop feeds (experiments[].dataset_id) — resolved here so the table does
	// not have to fetch and join the experiments payload just to name it.
	DatasetID string `json:"dataset_id,omitempty"`
	// Datasets — dataset ids/refs the loop runs against (xpcloud.yaml).
	Datasets []string `json:"datasets,omitempty"`
	// DatasetsDetail — the app's top-level dataset repos with their own
	// version (each a separate, independently-versioned xpio DATASET repo).
	// Lets the Data tab show "this dataset is its own versioned repo".
	DatasetsDetail []DatasetRef `json:"datasets_detail,omitempty"`
	// AgentVersion — the workflow's agent at its CURRENT version: "v<N>" where
	// N = memories banked across the app's memory_agents. The agent attaches to
	// the workflow and evolves; this is its "now" version (the run tree shows the
	// per-run versions). Empty when the app has no memory agents.
	AgentVersion string `json:"agent_version,omitempty"`
	// MemoryAgents — the app's knowledge agents (xpcloud.yaml top-level
	// memory_agents + roles[].memory_agent). Powers the learning-history
	// timeline (what the app has banked over time). App-level, repeated on
	// each of the app's loop rows for the UI's convenience.
	MemoryAgents []string `json:"memory_agents,omitempty"`
}

// WorkflowGoal mirrors xpcloud.yaml loops[].goal.
type WorkflowGoal struct {
	Primary string   `json:"primary"`
	Tracked []string `json:"tracked,omitempty"`
}

// SparkRun is one addressable dot in a workflow's run sparkline.
type SparkRun struct {
	Ts string `json:"ts"` // cycle dir-id, "" when unmatched
	St string `json:"st"` // state char: o|r|x|_|.  (mirrors run_spark)
}

// MeWorkflows — GET /me/workflows[?kind=scheduled|visual]
//
// Optional kind filter narrows to one source; default returns the union.
func MeWorkflows(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	kindFilter := strings.TrimSpace(c.Query("kind"))

	rows := make([]WorkflowRow, 0, 32)

	// Run the two sources CONCURRENTLY — the scheduled scan is filesystem-bound
	// (tenant + operator app trees) and the visual fetch is an n8n HTTP round-
	// trip; running them sequentially made /me/workflows the slowest aggregate
	// on the apps page (~400ms = fs + n8n). max() instead of sum(). The main
	// goroutine only reads c inside the worker (cookie/request ctx) while
	// blocked on Wait, so there's no concurrent gin.Context write.
	var sched, vis []WorkflowRow
	var wg sync.WaitGroup
	// 1. Scheduled — the caller's tenant tree + operator-shared xpio loops.
	if kindFilter == "" || kindFilter == "scheduled" {
		wg.Add(1)
		go func() { defer wg.Done(); sched = scheduledWorkflowsCached(userID) }()
	}
	// 2. Visual — n8n. Soft-fail on unauthenticated (W1 norm); empty until the
	//    user signs into n8n directly.
	if kindFilter == "" || kindFilter == "visual" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(c.Request.Context(), 6*time.Second)
			defer cancel()
			vis = visualWorkflows(ctx, c)
		}()
	}
	wg.Wait()
	rows = append(rows, sched...)
	rows = append(rows, vis...)

	// ?app=<slug> — narrow to one app's workflows. The param was accepted and
	// IGNORED: every caller got all rows across every app (26 rows spanning 6
	// apps, measured 2026-09-06) and the UI filtered client-side. A consumer
	// that trusted the param got another app's loops, and every caller paid for
	// a payload ~13x what it asked for. Filtering here makes the param mean what
	// it says; the client-side filter stays harmless.
	if appFilter := strings.TrimSpace(c.Query("app")); appFilter != "" {
		kept := rows[:0:0]
		for _, r := range rows {
			if r.App == appFilter {
				kept = append(kept, r)
			}
		}
		rows = kept
	}

	// A run pressed and not finished marks its workflow running from the press
	// (the cycle-dir check above sees nothing on a cloud pod).
	if live := inFlightWorkflows(userID, time.Now()); len(live) > 0 {
		for i := range rows {
			if rows[i].Kind == "scheduled" && live[rows[i].App+":"+rows[i].Name] {
				rows[i].Running = true
			}
		}
	}

	applyScheduleState(c.Request.Context(), userID, rows, time.Now())

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"workflows": rows,
			"count":     len(rows),
			"as_of":     time.Now().UTC().Format(time.RFC3339),
		},
	})
}

// scheduledWorkflows walks the tenant + operator app trees and returns
// one WorkflowRow per xpio loop (post-coalesce, so workflows: entries
// are included as scheduled rows too).
func scheduledWorkflows(userID string) []WorkflowRow {
	out := []WorkflowRow{}
	// One DB hit for the user's month-to-date costs, keyed by
	// `endpoint = <app>.<loop>`. Distributed lookup-by-key in the
	// row-build loop below.
	costMap := fetchCostsByEndpoint(userID)

	showcase := showcaseApps()          // backend-driven home-grid curation
	seenTenantApps := map[string]bool{} // dedupe: tenant app shadows operator-shared
	privileged := userIsAdmin(userID)   // admins see all operator loops; users only showcase

	scan := func(appsRoot string, isTenant bool) {
		entries, err := os.ReadDir(appsRoot)
		if err != nil {
			return
		}
		state := readSchedulerState(operatorHome())
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			// Dedupe: when the caller's tenant has an app of the same name as
			// an operator-shared one, the tenant copy wins — skip the operator
			// dup so the UI doesn't merge both into one card (the auto-quant
			// collision). Tenant pass runs first and records names.
			if isTenant {
				seenTenantApps[e.Name()] = true
			} else if seenTenantApps[e.Name()] {
				continue
			}
			// Privacy: the operator tree carries personal/ops loops
			// (yao-agent, lqt-mailbox, skill-ci, …). Plain users only get
			// the curated showcase set; everything else is operator-private.
			if !isTenant && !privileged && !showcase[e.Name()] {
				continue
			}
			appDir := filepath.Join(appsRoot, e.Name())
			specPath, _ := ResolveSpecPath(appDir)
			manPath, _ := ResolveManifestPath(appDir)
			loops, err := readYamlLoops(specPath)
			if err != nil || len(loops) == 0 {
				// Try manifest.json fallback.
				loops, _ = readManifestLoops(manPath)
			}
			if len(loops) == 0 {
				continue
			}
			memAgents := readYamlMemoryAgents(specPath)
			appDatasets := readAppDatasets(appDir)
			appVersion := readAppVersion(appDir)
			// The workflow's agent at its current version ("v<N>" memories).
			agentVer := ""
			if n := appAgentMemoryCount(userID, appDir); n > 0 {
				agentVer = "v" + strconv.Itoa(n)
			}
			// Runtime artifacts now live under .lumid/ (legacy data/ still
			// honored). Resolve once per app; .lumid/ wins when present.
			journalPath, _ := ResolveRuntimeReadPath(appDir, "data/journal.jsonl")
			cyclesRoot, _ := ResolveRuntimeReadPath(appDir, "data/cycles")
			// Tolerant goal read — survives loops whose other fields break the
			// full rawLoop parse (object-typed datasets/skills_invoked).
			goalsByLoop := readYamlLoopGoals(specPath)
			// metric + dataset per loop (loops[].metrics.primary, resolving the
			// dataset through the attached experiment) — the two columns the
			// workflows table needs to say what a row is measured on.
			measureByLoop := readYamlLoopMeasurement(specPath)
			enabledMap := readEnabledOverrides(filepath.Join(appDir, ".user-overrides.yaml"))
			scheduleMap := readScheduleOverrides(filepath.Join(appDir, ".user-overrides.yaml"))
			goalMap := readGoalOverrides(filepath.Join(appDir, ".user-overrides.yaml"))
			for _, L := range loops {
				if L.Name == "" {
					continue
				}

				if s, ok := scheduleMap[L.Name]; ok {
					L.Schedule = s
				}
				// Scheduler job-ids are tenant-scoped for tenant installs
				// (xpio:<sub[:8]>:<app>:<loop>, see xpio_scheduler.job_id).
				// Looking up the unprefixed key for a tenant row would
				// inherit the OPERATOR's stale run state — a fresh install
				// must read "no runs yet", not someone else's failures.
				jobID := "xpio:" + e.Name() + ":" + L.Name
				if isTenant {
					sub := userID
					if len(sub) > 8 {
						sub = sub[:8]
					}
					jobID = "xpio:" + sub + ":" + e.Name() + ":" + L.Name
				}
				s := state.Loops[jobID]
				enabled := true
				if v, ok := enabledMap[L.Name]; ok {
					enabled = v
				}
				engine := "runner_steps"
				if L.Engine.Type != "" {
					engine = L.Engine.Type
					if L.Engine.Module != "" {
						engine += ":" + L.Engine.Module
					}
				}
				row := WorkflowRow{
					Slug:         e.Name() + ":" + L.Name,
					Kind:         "scheduled",
					Name:         L.Name,
					App:          e.Name(),
					Trigger:      L.Schedule,
					Enabled:      enabled,
					Tenant:       isTenant,
					Showcase:     showcase[e.Name()],
					Version:      appVersion,
					LastRunTS:    s.LastRunTS,
					Description:  L.Description,
					Title:        L.DisplayName,
					Parent:       L.Parent,
					Node:         L.Node,
					Role:         L.Role,
					Feedback:     L.Feedback,
					Engine:       engine,
					StepCount:    len(L.Steps),
					CostCentsMTD: costMap[e.Name()+"."+L.Name],
				}
				// Experiments attached to this loop (flask chip). expRef —
				// either key may carry one id or a list.
				expIDs := map[string]bool{}
				for _, id := range L.Engine.Experiment {
					if id != "" {
						expIDs[id] = true
					}
				}
				for _, st := range L.Steps {
					for _, id := range st.Experiment {
						if id != "" {
							expIDs[id] = true
						}
					}
				}
				for eid := range expIDs {
					row.ExperimentIDs = append(row.ExperimentIDs, eid)
				}
				row.RunSpark, row.RunsRecent = buildRunSparkDetailed(
					journalPath,
					filepath.Join(cyclesRoot, L.Name),
					L.Name, 14)
				if g, ok := goalsByLoop[L.Name]; ok {
					row.Goal = &WorkflowGoal{Primary: g.Primary, Tracked: g.Tracked}
				} else if L.Goal.Primary != "" || len(L.Goal.Tracked) > 0 {
					row.Goal = &WorkflowGoal{Primary: L.Goal.Primary, Tracked: L.Goal.Tracked}
				}
				// User goal override (PATCH /me/loops) wins over the declared
				// goal — keep the declared tracked-metric names alongside it.
				if gv, ok := goalMap[L.Name]; ok && gv != "" {
					if row.Goal == nil {
						row.Goal = &WorkflowGoal{}
					}
					row.Goal.Primary = gv
				}
				if m, ok := measureByLoop[L.Name]; ok {
					row.Metric = m.Metric
					row.DatasetID = m.DatasetID
				}
				row.Datasets = []string(L.Datasets)
				row.DatasetsDetail = appDatasets
				row.AgentVersion = agentVer
				row.MemoryAgents = memAgents
				if s.LastOk != nil {
					b := *s.LastOk
					row.LastRunOK = &b
				}
				// The scheduler state file is operator-scoped and goes stale
				// for tenant loops (frozen at the last operator run). The
				// per-app journal is the real run log — prefer it so
				// last-run reflects what actually ran.
				if jts, jok, jver, ok := lastRunFromJournal(journalPath, L.Name); ok {
					row.LastRunTS = jts
					row.LastRunOK = &jok
					row.LastRunVersion = jver
				}
				// ...and the DB run record, which is the only source that
				// crosses nodes. The journal lives on the scheduler's PVC that
				// identity does not mount, so for a cloud-installed app it is
				// simply absent — an interactive @trigger cycle would report
				// "never ran" forever. Newest of the two wins, so a real
				// scheduled run is never masked by an older interactive one.
				if dts, dok, dver, dprev, dres, ok := lastRunDetailFromDB(userID, e.Name(), L.Name); ok && dts >= row.LastRunTS {
					row.PrevRunOK = dprev
					row.LastResult = dres
					// >=: the same run in both sources — the store may know its version.
					if dts > row.LastRunTS || row.LastRunVersion == "" {
						row.LastRunVersion = dver
					}
					row.LastRunTS = dts
					row.LastRunOK = &dok
				}
				row.Running = loopRunning(cyclesRoot, L.Name, row.LastRunTS)
				row.LastRunRecovered = lastRunRecovered(journalPath, L.Name)
				out = append(out, row)
			}
		}
	}

	// Tenant first so Studio shows the user's own workflows on top.
	scan(tenantAppsDir(userID), true)
	scan(filepath.Join(operatorHome(), ".xp", "apps"), false)

	// Cross-node fallback: on UKS identity can't read the scheduler's app PVC,
	// and kind=agent apps install to .xp/agents (not the .xp/apps dir scanned
	// above), so a tenant app's loops never surface here — /me/workflows comes
	// back empty even though the app runs. Backfill loops from the caller's
	// PUBLISHED xp.io spec (same fallback MeAppConfig/MeAppsList use) for any
	// installed tenant app not already represented. Run/next-run state is
	// Run state used to be omitted here because identity can't read the journal
	// cross-node — which left every cloud-installed app reporting "never ran".
	// The DB run record does cross nodes, so last-run is filled from it.
	covered := map[string]bool{}
	for _, r := range out {
		if r.App != "" {
			covered[r.App] = true
		}
	}
	for _, app := range tenantInstalledAppNames(userID) {
		if covered[app] {
			continue
		}
		// The SAME spec the config editor and Manage read (readAppSpecBytes):
		// the user's applied save, else the install's echoed spec, else the
		// published one. This read only the PUBLISHED spec, so a loop the user
		// added to their own install was listed in Manage, ran, and appeared
		// in global Runs — yet the Workflows page and the New-study picker
		// showed only the 13 shipped loops, and the run's deep link fell back
		// to another workflow (LQ-20261006-04).
		spec := readAppSpecForParse(userID, app, "")
		if len(spec) == 0 {
			continue
		}
		loops, err := readYamlLoopsBytes(spec)
		if err != nil {
			continue
		}
		var ver struct {
			Version string `yaml:"version"`
		}
		_ = yaml.Unmarshal(spec, &ver)
		dsDetail := readAppDatasetsBytes(spec) // mounted dataset repos → Data tab
		measureByLoop := readYamlLoopMeasurementBytes(spec)
		// Pause / resume / reschedule the scheduler applied on its own disk.
		patches := loopPatches(userID, app)
		for _, L := range loops {
			if L.Name == "" {
				continue
			}
			engine := "runner_steps"
			if L.Engine.Type != "" {
				engine = L.Engine.Type
				if L.Engine.Module != "" {
					engine += ":" + L.Engine.Module
				}
			}
			row := WorkflowRow{
				Slug:           app + ":" + L.Name,
				Kind:           "scheduled",
				Name:           L.Name,
				App:            app,
				Trigger:        L.Schedule,
				Enabled:        true,
				Tenant:         true,
				Version:        ver.Version,
				Description:    L.Description,
				Title:          L.DisplayName,
				Parent:         L.Parent,
				Node:           L.Node,
				Role:           L.Role,
				Feedback:       L.Feedback,
				Engine:         engine,
				StepCount:      len(L.Steps),
				Datasets:       []string(L.Datasets),
				DatasetsDetail: dsDetail,
			}
			if m, ok := measureByLoop[L.Name]; ok {
				row.Metric = m.Metric
				row.DatasetID = m.DatasetID
			}
			if len(L.Engine.Experiment) > 0 {
				row.ExperimentIDs = append([]string(nil), L.Engine.Experiment...)
			}
			// The only run evidence that survives the node boundary. Without
			// it an app whose loop is @trigger — "it runs when you talk" —
			// showed last_run_ts: null however many turns it had served.
			if p, ok := patches[L.Name]; ok {
				if p.Enabled != nil {
					row.Enabled = *p.Enabled
				}
				if p.Schedule != nil {
					row.Trigger = *p.Schedule
				}
			}
			if dts, dok, dver, dprev, dres, okRun := lastRunDetailFromDB(userID, app, L.Name); okRun {
				row.PrevRunOK = dprev
				row.LastResult = dres
				row.LastRunTS = dts
				row.LastRunOK = &dok
				row.LastRunVersion = dver
			}
			out = append(out, row)
		}
	}
	return out
}

// tenantInstalledAppNames returns the caller's installed app names from the
// me-intents DB queue (the node-agnostic install registry). Used by the
// cross-node workflow fallback since identity can't enumerate the tenant PVC.
//
// A completed `new_app` (Studio "+ New app") is an install too: it made the
// app in the caller's tree. Counting only `install` left every brand-new app
// unwritable — no install row and no runs yet, so ownerWriteTarget found no
// owner path and every edit (goal, workflows, data) failed 403 "operator-shared
// (read-only)" (2026-11-29, found walking step 1 of building an app).
func tenantInstalledAppNames(userSub string) []string {
	var rows []models.MeAppIntent
	if err := common.DB.
		// restore_app: a restored app is installed again (2026-12-03) — without
		// it here the app is never CANDIDATE for the spec backfill below, so its
		// loops stayed missing however correct the spec was.
		Where("user_sub = ? AND action IN ? AND status = ?", userSub, []string{"install", "new_app", "restore_app"}, "done").
		Order("created_at desc").Limit(200).Find(&rows).Error; err != nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	installedAt := map[string]time.Time{} // newest completed install per app (rows are newest first)
	for i := range rows {
		var payload map[string]any
		if rows[i].Payload != "" {
			_ = json.Unmarshal([]byte(rows[i].Payload), &payload)
		}
		if n := installAppName(payload); n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
			installedAt[n] = rows[i].CreatedAt
		}
	}
	// Intent history is not the whole truth: an install that predates the
	// intent system — or arrived under a previous app name and was renamed on
	// the scheduler's volume — has no `install` row, so the published-spec
	// fallback above never fired and the app's loops were invisible here
	// (admin's quant-research: 948 recorded runs, zero workflow rows). The
	// run record crosses nodes and cannot lie about which apps actually run
	// for this user, so union it in.
	var runApps []string
	if err := common.DB.Model(&models.MeAppRun{}).
		Distinct("app").
		Where("user_sub = ?", userSub).
		Order("app").Limit(100).
		Pluck("app", &runApps).Error; err == nil {
		for _, n := range runApps {
			if n != "" && !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	return dropUninstalled(userSub, names, installedAt)
}

// dropUninstalled removes apps the user has since uninstalled. Neither source
// above ever forgot an app: a done `install` intent and a run record both
// outlive an uninstall, so an uninstalled app's workflows stayed on the
// Workflows page indefinitely (admin's two e2e copies, 2026-11-28, 19 rows a
// quarter of an hour after the uninstall). An app is gone when its newest done
// `uninstall` is newer than both its newest install and its newest run; a
// reinstall, or a run after the uninstall, brings it back.
func dropUninstalled(userSub string, names []string, installedAt map[string]time.Time) []string {
	if len(names) == 0 || common.DB == nil {
		return names
	}
	var rows []models.MeAppIntent
	if err := common.DB.
		Where("user_sub = ? AND action IN ? AND status = ?", userSub, []string{"uninstall", "restore_app"}, "done").
		Order("created_at desc").Limit(400).Find(&rows).Error; err != nil || len(rows) == 0 {
		return names
	}
	return dropUninstalledRows(rows, names, installedAt)
}

// dropUninstalledRows is the decision, without the database — so it can be
// tested, and so a lifecycle action that changes "is this app gone" has one
// place to land. `rows` MUST be newest-first.
//
// A RESTORE counts as well as an uninstall (2026-12-03): an app brought back
// from .xp/.trash kept its rows dropped, so the restored bundle listed in My
// Apps with no workflow at all and its graph said "2 workflows" while showing
// nothing. The app is gone only if the newest uninstall is after BOTH the
// newest install and the newest restore, and after the last run — a reinstall,
// a restore, or a run after the uninstall each bring it back.
func dropUninstalledRows(rows []models.MeAppIntent, names []string, installedAt map[string]time.Time) []string {
	uninstalledAt := map[string]time.Time{}
	restoredAt := map[string]time.Time{}
	for i := range rows {
		var payload map[string]any
		if rows[i].Payload != "" {
			_ = json.Unmarshal([]byte(rows[i].Payload), &payload)
		}
		app, _ := payload["app"].(string)
		app = strings.TrimSpace(app)
		if app == "" {
			continue
		}
		dest := uninstalledAt
		if rows[i].Action == "restore_app" {
			dest = restoredAt
		}
		if _, ok := dest[app]; !ok { // newest wins (rows are newest first)
			dest[app] = rows[i].CreatedAt
		}
	}
	userSub := ""
	if len(rows) > 0 {
		userSub = rows[0].UserSub
	}
	kept := names[:0:0]
	for _, n := range names {
		at, gone := uninstalledAt[n]
		if !gone {
			kept = append(kept, n)
			continue
		}
		if r, ok := restoredAt[n]; ok && r.After(at) {
			kept = append(kept, n)
			continue
		}
		if at.After(installedAt[n]) && at.After(lastRunAt(userSub, n)) {
			continue
		}
		kept = append(kept, n)
	}
	return kept
}

// lastRunAt is the newest recorded run of one app for one user (zero if none).
func lastRunAt(userSub, app string) time.Time {
	if common.DB == nil { // unit tests, and a boot without a database
		return time.Time{}
	}
	var ts int64
	if err := common.DB.Model(&models.MeAppRun{}).
		Where("user_sub = ? AND app = ?", userSub, app).
		Select("COALESCE(MAX(run_ts), 0)").Scan(&ts).Error; err != nil || ts <= 0 {
		return time.Time{}
	}
	return time.Unix(ts, 0)
}

// visualWorkflows hits the n8n REST API and maps the result to
// WorkflowRow. Returns an empty slice on auth failure (W1 norm).
func visualWorkflows(ctx context.Context, c *gin.Context) []WorkflowRow {
	cli := common.NewN8nClient()
	// Forward the user's n8n session cookie if the browser sent one.
	// Pre-W2 SSO this is typically empty; n8n returns 401 → soft-fail.
	cookie, _ := c.Cookie("n8n-auth")
	wfs, err := cli.ListWorkflows(ctx, cookie)
	if err != nil {
		return nil
	}
	out := make([]WorkflowRow, 0, len(wfs))
	for _, w := range wfs {
		trigger := "manual"
		// Heuristic: an n8n workflow with a Cron node trigger is
		// scheduled; otherwise treat as manual/webhook.
		for _, n := range w.Nodes {
			if strings.Contains(strings.ToLower(n.Type), "cron") ||
				strings.Contains(strings.ToLower(n.Type), "schedule") {
				trigger = "cron"
				break
			}
			if strings.Contains(strings.ToLower(n.Type), "webhook") {
				trigger = "webhook"
				break
			}
		}
		out = append(out, WorkflowRow{
			Slug:      "n8n:" + w.ID,
			Kind:      "visual",
			Name:      w.Name,
			Trigger:   trigger,
			Enabled:   w.Active,
			Tenant:    true,
			StepCount: len(w.Nodes),
			N8nID:     w.ID,
		})
	}
	return out
}

// fetchCostsByEndpoint returns a map of "<app>.<loop>" → month-to-date
// cost in cents for one user. One SQL aggregation. Empty map on error
// (don't fail the whole /me/workflows response on a missing usage_events
// table or no rows).
func fetchCostsByEndpoint(userSub string) map[string]int {
	out := map[string]int{}
	if common.DB == nil {
		return out
	}
	now := time.Now().UTC()
	mtd := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	rows := []struct {
		Endpoint string
		Cents    int
	}{}
	err := common.DB.Raw(`
		SELECT endpoint AS endpoint,
		       COALESCE(SUM(cost_cents), 0) AS cents
		FROM   usage_events
		WHERE  user_sub = ?
		  AND  ts >= ?
		  AND  kind = 'cycle_llm'
		  AND  endpoint IS NOT NULL
		  AND  endpoint <> ''
		GROUP  BY endpoint`, userSub, mtd).Scan(&rows).Error
	if err != nil {
		return out
	}
	for _, r := range rows {
		out[r.Endpoint] = r.Cents
	}
	return out
}

// buildRunSpark scans the per-app journal for entries matching `loop`,
// and returns a compact string (oldest→newest, max `limit` chars) where
// each character encodes one run's state. The UI renders this as a row
// of state-colored squares (a sparkline) for "how has this gone lately".
// lastRunFromJournal returns the unix ts + ok of the most recent journal
// entry for `loop`, and whether any was found. Source of truth for "when
// did this actually last run" (the scheduler state file is operator-scoped
// and stale for tenant loops).
// loopRunning reports whether a cycle is in-progress: the loop's newest
// cycle dir (created at cycle start) is newer than its last completed
// journal entry (written at cycle end). The recency cap avoids reporting
// a crashed-cycle leftover dir as "running" forever.
func loopRunning(cyclesRoot, loop string, lastJTS float64) bool {
	ents, err := os.ReadDir(filepath.Join(cyclesRoot, loop))
	if err != nil {
		return false
	}
	var newest float64
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			if m := float64(info.ModTime().Unix()); m > newest {
				newest = m
			}
		}
	}
	if newest == 0 {
		return false
	}
	now := float64(time.Now().Unix())
	return newest > lastJTS+5 && now-newest < 1800
}

// lastRunRecovered reports whether the most recent COMPLETED run of loop
// self-healed (recovered=true) — succeeded only via a retry/fallback. Drives
// the amber "recovered" dot, distinct from clean green.
func lastRunRecovered(journalPath, loop string) bool {
	f, err := os.Open(journalPath)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	rec := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		if lp, _ := row["loop"].(string); lp != loop {
			continue
		}
		if _, hasOk := row["ok"]; !hasOk {
			continue // intermediate/stage entry, not a completed run
		}
		r, _ := row["recovered"].(bool)
		rec = r // keep the last completed run's flag
	}
	return rec
}

func lastRunFromJournal(journalPath, loop string) (float64, bool, string, bool) {
	f, err := os.Open(journalPath)
	if err != nil {
		return 0, false, "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var bestTs float64
	var bestOk bool
	bestVer := ""
	found := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		if lp, _ := row["loop"].(string); lp != loop {
			continue
		}
		ts := rowUnixTs(row)
		if ts >= bestTs {
			bestTs = ts
			ok, _ := row["ok"].(bool)
			bestOk = ok
			bestVer = runVersionOf(row)
			found = true
		}
	}
	return bestTs, bestOk, bestVer, found
}

// buildRunSpark returns just the char string (back-compat shim).
func buildRunSpark(journalPath, loop string, limit int) string {
	spark, _ := buildRunSparkDetailed(journalPath, "", loop, limit)
	return spark
}

// buildRunSparkDetailed returns the char string AND a per-dot SparkRun
// slice (same order) carrying each run's cycle dir-id, so the UI can make
// dots clickable. `cyclesLoopDir` is data/cycles/<loop> (pass "" to skip
// dir resolution — runs[] then carry empty Ts). Matching: the journal logs
// completion ts; the cycle dir is named from start (~seconds earlier), so
// each run maps to the dir with the largest start ≤ completion within a 6h
// window.
func buildRunSparkDetailed(journalPath, cyclesLoopDir, loop string, limit int) (string, []SparkRun) {
	f, err := os.Open(journalPath)
	if err != nil {
		return "", nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	type pair struct {
		ts float64
		ch byte
	}
	rows := []pair{}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		if lp, _ := row["loop"].(string); lp != loop {
			continue
		}
		ts := rowUnixTs(row)
		var ch byte = '.'
		rec, _ := row["recovered"].(bool)
		if skipped, _ := row["skipped"].(bool); skipped {
			ch = '_'
		} else if rec {
			// amber: self-fix / transient class — a run that succeeded via
			// retry/fallback, OR a past transient failure (504/no_output/
			// network) backfilled as "would-self-heal-now".
			ch = 'r'
		} else if ok, _ := row["ok"].(bool); ok {
			ch = 'o'
		} else {
			ch = 'x'
		}
		rows = append(rows, pair{ts: ts, ch: ch})
	}
	// Sort newest-first, take limit, then reverse so output is oldest→newest.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ts > rows[j].ts })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	// Resolved-failure → amber: a failure the loop later recovered from (a
	// success exists after it in the window) is past history, not a current
	// problem — show it amber ('r'), not red. Only an UNRESOLVED trailing
	// failure (no later success) stays red ('x'). Walk newest→oldest.
	seenOk := false
	for i := len(rows) - 1; i >= 0; i-- {
		switch rows[i].ch {
		case 'o', 'r':
			seenOk = true
		case 'x':
			if seenOk {
				rows[i].ch = 'r'
			}
		}
	}
	out := make([]byte, len(rows))
	for i, p := range rows {
		out[i] = p.ch
	}

	// Resolve each dot to its cycle dir-id (for clickable dots). Read the
	// loop's cycle dirs once, parse names → start unix, sort ascending,
	// then for each run pick the dir with the largest start ≤ completion.
	runs := make([]SparkRun, len(rows))
	type cdir struct {
		start float64
		id    string
	}
	var dirs []cdir
	if cyclesLoopDir != "" {
		if ents, err := os.ReadDir(cyclesLoopDir); err == nil {
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				if t, err := time.Parse("20060102T150405Z", e.Name()); err == nil {
					dirs = append(dirs, cdir{start: float64(t.Unix()), id: e.Name()})
				}
			}
			sort.Slice(dirs, func(i, j int) bool { return dirs[i].start < dirs[j].start })
		}
	}
	for i, p := range rows {
		runs[i].St = string(p.ch)
		// largest start ≤ completion, within a 6h window (skip stale mismatch).
		best := -1
		for d := range dirs {
			if dirs[d].start <= p.ts+1 {
				best = d
			} else {
				break
			}
		}
		if best >= 0 && p.ts-dirs[best].start < 6*3600 {
			runs[i].Ts = dirs[best].id
		}
	}
	return string(out), runs
}

// readEnabledOverrides — read just the per-loop `enabled` flag from
// .user-overrides.yaml. Tolerates missing file (returns empty map).
func readEnabledOverrides(path string) map[string]bool {
	out := map[string]bool{}
	overrides := readSimpleOverrides(path)
	loopsMap, _ := overrides["loops"].(map[string]any)
	for name, v := range loopsMap {
		settings, _ := v.(map[string]any)
		if en, ok := settings["enabled"].(bool); ok {
			out[name] = en
		}
	}
	return out
}

// readScheduleOverrides returns per-loop schedule overrides from
// .user-overrides.yaml (written by MeLoopPatch + the chat agent's
// patch_loop). The scheduler merges these at discovery; the workflow
// list must show the SAME effective schedule or a chat-patched
// schedule looks like it silently failed.
func readScheduleOverrides(path string) map[string]string {
	out := map[string]string{}
	overrides := readSimpleOverrides(path)
	loopsMap, _ := overrides["loops"].(map[string]any)
	for name, v := range loopsMap {
		settings, _ := v.(map[string]any)
		if s, ok := settings["schedule"].(string); ok && s != "" {
			out[name] = s
		}
	}
	return out
}

// readGoalOverrides returns per-loop goal-primary overrides from
// .user-overrides.yaml (written by MeLoopPatch when a user edits a goal).
// Merged over the declared xpcloud.yaml goal so an edit shows immediately.
func readGoalOverrides(path string) map[string]string {
	out := map[string]string{}
	overrides := readSimpleOverrides(path)
	loopsMap, _ := overrides["loops"].(map[string]any)
	for name, v := range loopsMap {
		settings, _ := v.(map[string]any)
		if g, ok := settings["goal"].(string); ok && g != "" {
			out[name] = g
		}
	}
	return out
}

// MeWorkflowDetail — GET /me/workflows/:slug
//
// Returns the full definition + last N runs + step metadata. Slug
// shape: "<app>:<loop>" for scheduled, "n8n:<id>" for visual.
func MeWorkflowDetail(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	slug := c.Param("slug")
	parts := strings.SplitN(slug, ":", 2)
	if len(parts) != 2 {
		fail(c, http.StatusBadRequest, 1400, "invalid slug")
		return
	}

	if parts[0] == "n8n" {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 6*time.Second)
		defer cancel()
		cli := common.NewN8nClient()
		cookie, _ := c.Cookie("n8n-auth")
		wf, err := cli.GetWorkflow(ctx, parts[1], cookie)
		if err != nil {
			fail(c, http.StatusBadGateway, 1500, "n8n: "+err.Error())
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "ok",
			"data": gin.H{
				"slug":       slug,
				"kind":       "visual",
				"definition": wf,
			},
		})
		return
	}

	// scheduled: parts[0] = app, parts[1] = loop
	app, loop := parts[0], parts[1]
	// Read the app's xpcloud.yaml from tenant tree (or operator-shared
	// as fallback) and surface the matching loop entry verbatim.
	loops, src := readLoopsForDetail(userID, app)
	for _, L := range loops {
		if L.Name == loop {
			c.JSON(http.StatusOK, gin.H{
				"ret_code": 0, "message": "ok",
				"data": gin.H{
					"slug":       slug,
					"kind":       "scheduled",
					"app":        app,
					"loop":       loop,
					"source":     src,
					"definition": L,
				},
			})
			return
		}
	}
	fail(c, http.StatusNotFound, 1404, "workflow not found")
}

// MeImportFromN8n — POST /me/workflows/import-from-n8n
//
// Best-effort translator: given an n8n workflow ID, fetch its JSON
// via the n8n client and translate to a tenant xpcloud.yaml. Unknown
// node types become TODO shells in skill_imports[] so the user can
// fix them up in the YAML editor.
//
// Body: {n8n_id: string, target_slug?: string}
//
// Returns: {draft_slug, draft_dir, n8n_id, unsupported_nodes[]}
func MeImportFromN8n(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body struct {
		N8nID      string `json:"n8n_id"`
		TargetSlug string `json:"target_slug"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.N8nID == "" {
		fail(c, http.StatusBadRequest, 1400, "n8n_id required")
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 6*time.Second)
	defer cancel()
	cli := common.NewN8nClient()
	cookie, _ := c.Cookie("n8n-auth")
	wf, err := cli.GetWorkflow(ctx, body.N8nID, cookie)
	if err != nil {
		fail(c, http.StatusBadGateway, 1500, "n8n: "+err.Error())
		return
	}

	slug := body.TargetSlug
	if slug == "" {
		slug = "n8n-" + body.N8nID
	}
	// The slug becomes a directory name in the tenant tree — it was joined
	// unvalidated before.
	if !validAppSlug(slug) {
		fail(c, http.StatusBadRequest, 1400, "invalid target_slug")
		return
	}
	// Never overwrite an installed app with an import. The stage_app picker
	// refuses too, but only after the fact; this answers now.
	if common.DB != nil {
		for _, n := range tenantInstalledAppNames(userID) {
			if n == slug {
				fail(c, http.StatusConflict, 1409, "an installed app is already named "+slug+" — pick another target_slug")
				return
			}
		}
	}

	yaml, unsupported := translateN8nToXpcloud(wf, slug)
	manifest := map[string]any{
		"name": slug, "kind": "app", "version": "0.1.0",
		"description": "Promoted from n8n workflow " + body.N8nID,
		"fork_of":     "n8n:" + body.N8nID,
	}

	// Direct when this identity mounts the tenant tree, else a stage_app
	// intent (see stageDraftApp) — identity mounts no tenant volume; the
	// scheduler can see the disk.
	draftDir, intentID, err := stageDraftApp(userID, slug, yaml, manifest, false)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, err.Error())
		return
	}
	data := gin.H{
		"draft_slug":        slug,
		"draft_dir":         draftDir,
		"n8n_id":            body.N8nID,
		"unsupported_nodes": unsupported,
		"note":              "Promoted as a draft. Open /studio/workflows to install + adjust.",
	}
	if intentID != "" {
		data["note"] = "Promotion QUEUED for the scheduler (a few seconds). Open /studio/workflows to install + adjust."
		respondQueued(c, intentID, data)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": data})
}

// translateN8nToXpcloud — best-effort node-type mapping. Returns the
// generated YAML + a list of unsupported node names (rendered as
// TODO shells in skill_imports[] so the user can fix them up).
//
// v1 supports: HTTP Request, Code, Schedule trigger, Webhook trigger,
// Slack, Gmail. Anything else becomes a TODO marker.
func translateN8nToXpcloud(wf *common.N8nWorkflow, slug string) (string, []string) {
	unsupported := []string{}
	skillImports := []string{}
	steps := []string{}
	schedule := "@trigger"
	for _, n := range wf.Nodes {
		t := strings.ToLower(n.Type)
		switch {
		case strings.Contains(t, "schedule") || strings.Contains(t, "cron"):
			// Best-effort: keep @trigger; the user can paste a real
			// cron via the YAML editor.
			schedule = "@trigger  # imported from n8n schedule trigger; edit to a real cron"
		case strings.Contains(t, "webhook"):
			schedule = "@trigger  # n8n webhook → manual trigger for now"
		case strings.Contains(t, "httprequest") || strings.Contains(t, "http.request"):
			skillImports = appendUnique(skillImports, "community/fetch")
			steps = append(steps, "      - "+n.Name+"  # fetch (was n8n HTTP Request)")
		case strings.Contains(t, "code") || strings.Contains(t, "function"):
			skillImports = appendUnique(skillImports, "community/python-repl")
			steps = append(steps, "      - "+n.Name+"  # python-repl (was n8n Code node)")
		case strings.Contains(t, "slack"):
			skillImports = appendUnique(skillImports, "community/slack-mcp")
			steps = append(steps, "      - "+n.Name+"  # slack-mcp")
		case strings.Contains(t, "gmail"):
			skillImports = appendUnique(skillImports, "community/gmail-mcp")
			steps = append(steps, "      - "+n.Name+"  # gmail-mcp")
		default:
			unsupported = append(unsupported, n.Type)
			steps = append(steps, "      - TODO  # n8n node \""+n.Type+"\" — no direct skill mapping yet")
		}
	}

	var sb strings.Builder
	sb.WriteString("# Promoted from n8n — review + edit before installing.\n")
	sb.WriteString("# Best-effort node→skill mapping; TODO shells need a hand-pick.\n\n")
	fmt.Fprintf(&sb, "name: %s\n", slug)
	sb.WriteString("kind: app\n")
	sb.WriteString("version: 0.1.0\n\n")
	if len(skillImports) > 0 {
		sb.WriteString("skill_imports:\n")
		for _, s := range skillImports {
			fmt.Fprintf(&sb, "  - %s\n", s)
		}
		sb.WriteString("\n")
	}
	sb.WriteString("workflows:\n")
	fmt.Fprintf(&sb, "  - name: %s\n", slug)
	fmt.Fprintf(&sb, "    schedule: \"%s\"\n", schedule)
	sb.WriteString("    skills:\n")
	for _, st := range steps {
		sb.WriteString(st + "\n")
	}
	return sb.String(), unsupported
}

func appendUnique(arr []string, s string) []string {
	for _, e := range arr {
		if e == s {
			return arr
		}
	}
	return append(arr, s)
}

// readLoopsFromAnywhere tries the user's tenant copy first, then the
// operator-shared copy. Returns the loops list + a label describing
// where it came from ("tenant" | "operator-shared").
// readLoopsForDetail is readLoopsFromAnywhere plus the cross-node fallbacks a
// tenant app needs: identity can't read a tenant kind=agent app's PVC, so the
// local read is empty even though the loop exists. Then read the caller's
// stored spec (Studio edits and drafts land in me_app_specs), then the
// PUBLISHED xp.io spec. Shared by the workflow detail page and the chat's
// workflow_detail tool, which used to answer "workflow not found" for every
// tenant workflow (the chat then said it had no way to read a run history).
func readLoopsForDetail(userID, app string) ([]rawLoop, string) {
	loops, src := readLoopsFromAnywhere(userID, app)
	if len(loops) == 0 {
		if row := storedAppSpec(userID, app); row != nil {
			if pl, err := readYamlLoopsBytes([]byte(row.SpecYAML)); err == nil && len(pl) > 0 {
				loops, src = pl, "installed"
			}
		}
	}
	if len(loops) == 0 {
		if spec, okf := fetchRepoSpecForParse(userID, app); okf {
			if pl, err := readYamlLoopsBytes(spec); err == nil {
				loops, src = pl, "xpcloud"
			}
		}
	}
	return loops, src
}

func readLoopsFromAnywhere(userID, app string) ([]rawLoop, string) {
	tenantSpec, _ := ResolveSpecPath(filepath.Join(tenantAppsDir(userID), app))
	operatorSpec, _ := ResolveSpecPath(filepath.Join(operatorHome(), ".xp", "apps", app))
	for _, candidate := range []struct {
		path  string
		label string
	}{
		{tenantSpec, "tenant"},
		{operatorSpec, "operator-shared"},
	} {
		loops, err := readYamlLoops(candidate.path)
		if err == nil && len(loops) > 0 {
			return loops, candidate.label
		}
	}
	return nil, ""
}

// debug helper — included so the request-trace JSON encoding is sane;
// remove if mypy/staticcheck flags it as unused.
var _ = json.RawMessage{}
