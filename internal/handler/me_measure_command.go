package handler

// app-command — a command service (round 12, contract C6, 2026-12-14).
//
// An app an ADMIN published may offer one of its own commands as a service:
//
//	modules:
//	- id: evaluate
//	  title: Evaluate an analyst
//	  command: commands/evaluate.py:evaluate   # a path in the app's bundle (+ optional :fn)
//	  inputs: {agent: "…", scope: "…", judge: "…"}
//	  metrics: [{name: coverage, better: higher}]
//	  supply: {running: 2, per_person_running: 1, per_person_day: 20}
//	  limits: {timeout_s: 1800}
//	  public: true
//
// Publishing registers an app-tier line row "<app>.<id>" on the executor
// `app-command` (service_offers.go). A caller measures it as "<app>.<id>" or
// "<owner>/<app>.<id>" through POST /me/measure, exactly like any service:
//
//   - the offer is checked (an admin published it; the module is public or the
//     caller's own), inputs ≤ 256 KiB and only the declared input names, the
//     line's supply (capacity, per-person running and per-day), and a budget
//     precheck (today's pooled-model allowance, the caller app's budget);
//   - the content key is the offering app's published bundle (its xp.io
//     commit, head_sha) + the command + the canonical inputs, so an identical
//     request is answered free, and an edit to the command's code that did not
//     bump `version:` is still a new key (the claim carries `bundle`, so the
//     scheduler can refuse to run another bundle than the one keyed);
//   - once admitted, a `service_command` intent is queued for the home
//     scheduler (the me-intents claim path). The claim hands the scheduler a
//     bearer minted at claim time for the CALLER (aud "lumid-measure": the
//     measure routes only; one run's worth), never stored, never logged. Every pooled-llm call the command makes with
//     it is charged to the caller, labelled with the caller's app and workflow
//     and run_id "cmd:<measurement key>" — so the caller waits in the LLM line
//     and pays, and the cost of this measurement is the sum of those calls;
//   - the scheduler posts the result to /internal/me-intents/:id/result (the
//     same path as every intent), which settles the measurement: metrics,
//     outputs (C3 items/patterns/judge; items over 1 MiB are kept in
//     measure_items and the output says items_file), cost, error in words.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	appCommandExecutor    = "app-command"
	serviceCommandAction  = "service_command"
	appCommandDefTimeoutS = 1800
	appCommandMaxTimeoutS = 4 * 3600  // LumidOS runs a service_command for at most 4 h
	appCommandOutputMax   = 1 << 20   // outputs other than items, as for a module
	appCommandItemsInline = 200 << 10 // items above this (MBB's own cut) are kept in measure_items
	appCommandItemsMax    = 16 << 20  // and refused above this
	// The caller's bearer is good for the measure routes only (POST /me/measure,
	// GET /me/measure/:key, the instruments listing): an audience no other lum.id
	// route and no other service accepts, so the offering app's code holding it
	// can spend the caller's model allowance and nothing else (not their apps,
	// secrets or tokens). Long enough for one run plus its wait to start.
	appCommandBearerAudience = "lumid-measure"
	appCommandBearerGrace    = 10 * time.Minute
	appCommandMemoryWait     = 480 * time.Second // LumidOS's LUMID_RUN_NOW_MEMORY_WAIT_S default
	appCommandRunPrefix      = "cmd:"
	serviceCommandSweepAge   = time.Minute
)

// A command is a name the app's runtime resolves ("evaluate" → its
// commands/evaluate.py, as `xp app run` does) or a .py path in the bundle,
// optionally with :function.
var (
	appCommandNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
	appCommandPathRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,200}\.py([: ][A-Za-z_][A-Za-z0-9_]{0,63})?$`)
)

// ── The spec entry ───────────────────────────────────────────────────────

// parseCommandModule: a `command:` module. Its inputs, metrics, knobs and
// steps_before read as for an image module; its only limit is the wall clock.
func parseCommandModule(e map[string]any, m appModule) (appModule, error) {
	id := m.ID
	if m.Image != "" || m.Run != "" || (m.Executor != "" && m.Executor != appCommandExecutor) {
		return m, fmt.Errorf("module %s: a command service has no image or run, and its executor is %s "+
			"(the home scheduler runs the command from the app's own install)", id, appCommandExecutor)
	}
	m.Executor = "" // the offer's executor is app-command; Executor names the built-in ones
	cmd := m.Command
	if _, has := e["command"]; !has {
		cmd = id // executor: app-command alone runs the command of the module's own name
	}
	if cmd == "" {
		return m, fmt.Errorf("module %s: command is empty; name the app's command (e.g. evaluate) or the path "+
			"of a Python file in the app (e.g. commands/evaluate.py:evaluate)", id)
	}
	if !(appCommandNameRe.MatchString(cmd) || appCommandPathRe.MatchString(cmd)) || strings.HasPrefix(cmd, "/") ||
		strings.Contains(cmd, "..") || strings.Contains(cmd, "//") {
		return m, fmt.Errorf("module %s: command %q must name one of the app's commands (e.g. evaluate) or a "+
			".py file inside the app, optionally with :function (e.g. commands/evaluate.py:evaluate); no "+
			"leading /, no ..", id, cmd)
	}
	m.Command = cmd
	switch m.Share {
	case "":
		m.Share = "everyone" // the offering app's results are shared, like pooled-llm's
	case "you", "everyone":
	default:
		return m, fmt.Errorf("module %s: share is everyone or you, not %q", id, m.Share)
	}
	if v, has := e["public"]; has && v != nil {
		b, isBool := v.(bool)
		if !isBool {
			return m, fmt.Errorf("module %s: public is true or false", id)
		}
		m.Public = b
	}
	probe := map[string]any{"id": id, "image": "x@sha256:" + strings.Repeat("0", 64), "run": "x"}
	for _, k := range []string{"inputs", "metrics", "knobs", "steps_before"} {
		if v, has := e[k]; has {
			probe[k] = v
		}
	}
	pm, err := parseModuleEntry(probe)
	if err != nil {
		return m, err
	}
	m.Inputs, m.Metrics, m.Knobs, m.StepsBefore = pm.Inputs, pm.Metrics, pm.Knobs, pm.StepsBefore
	if len(m.Inputs) == 0 {
		return m, fmt.Errorf("module %s: a command service declares its inputs (inputs: {name: what it is}); "+
			"only those names are passed to the command, so one that declares none cannot be offered", id)
	}
	for k := range m.Setup {
		if _, ok := m.Inputs[k]; !ok {
			return m, fmt.Errorf("module %s: setup.%s is not one of its inputs", id, k)
		}
	}
	m.Limits = moduleLimits{TimeoutS: appCommandDefTimeoutS}
	if v, has := e["limits"]; has && v != nil {
		lm := asMap(v)
		if lm == nil {
			return m, fmt.Errorf("module %s: limits is a mapping {timeout_s}", id)
		}
		for k, x := range lm {
			if k != "timeout_s" {
				return m, fmt.Errorf("module %s: limits.%s is not a command service limit (timeout_s; it runs "+
					"with the scheduler's own CPU and memory, never a GPU)", id, k)
			}
			f, isNum := moduleNumber(x)
			if !isNum || f <= 0 {
				return m, fmt.Errorf("module %s: limits.timeout_s must be a positive number of seconds", id)
			}
			m.Limits.TimeoutS = int(math.Ceil(f))
			if m.Limits.TimeoutS > appCommandMaxTimeoutS {
				m.Notes = append(m.Notes, fmt.Sprintf("asked for %v s; a command service runs at most %d s", x,
					appCommandMaxTimeoutS))
				m.Limits.TimeoutS = appCommandMaxTimeoutS
			}
		}
	}
	return m, nil
}

// ── The offer ────────────────────────────────────────────────────────────

// commandOffer is a resolved, callable command service.
type commandOffer struct {
	Service models.ServiceCatalog
	App, ID string
	Module  appModule
	Bundle  string // the published bundle's commit (xp.io head_sha) the key covers
	// Repo: "<owner>/<name>" on xp.io the bundle is read from (a sandbox run
	// fetches its files; me_measure_dispatch.go). "" = OwnerSub/App.
	Repo string
}

// commandJob is what the scheduler needs to run one measurement (kept in the
// line's queued plan until the measurement is admitted).
type commandJob struct {
	Offer          string `json:"offer"`
	OwnerSub       string `json:"owner_sub"`
	App            string `json:"app"`
	Module         string `json:"module"`
	Version        string `json:"version"`
	Command        string `json:"command"`
	Bundle         string `json:"bundle"`
	TimeoutS       int    `json:"timeout_s"`
	CallerApp      string `json:"caller_app,omitempty"`
	CallerWorkflow string `json:"caller_workflow,omitempty"`
	CallerRunID    string `json:"run_id,omitempty"`
	Repo           string `json:"repo,omitempty"`
}

// splitOfferID: "<app>.<id>" → app, id.
func splitOfferID(id string) (string, string) {
	if i := strings.LastIndex(id, "."); i > 0 {
		return id[:i], id[i+1:]
	}
	return id, ""
}

// installedFrom: whether sub ever finished installing app (under that name) from owner's repo.
func installedFrom(sub, app, owner string) bool {
	if common.DB == nil || owner == "" {
		return false
	}
	var rows []models.MeAppIntent
	common.DB.Select("payload").Where("user_sub = ? AND action = ? AND status = ?", sub, "install", "done").
		Order("created_at DESC").Limit(500).Find(&rows)
	for _, r := range rows {
		var p struct{ Slug, As string }
		if json.Unmarshal([]byte(r.Payload), &p) != nil {
			continue
		}
		from, repo, found := strings.Cut(p.Slug, "/")
		name := p.As
		if name == "" {
			name = repo
		}
		if found && from == owner && name == app {
			return true
		}
	}
	return false
}

// commandOfferFor resolves a name to a registered command service. isCommand
// is false when the name is not one (the caller goes on as before); a refusal
// is in words with its HTTP code. callerApp is the app whose workflow asks:
// a command service from an app that is not Lumid's own (a non-admin owner)
// answers only its own app's workflows. Installing that app already runs its
// code as the installer, so this adds no new trust.
func commandOfferFor(sub, name, callerApp string) (commandOffer, *moduleRefusal, bool) {
	s, found := catalogFor(name)
	if !found || s.Executor != appCommandExecutor {
		return commandOffer{}, nil, false
	}
	app, id := splitOfferID(s.ID)
	if owner, _, _, isModule := parseModuleName(name); isModule && owner != "" && owner != s.OwnerSub {
		return commandOffer{}, &moduleRefusal{404, fmt.Sprintf("%s: that owner offers no %s; the service %s is "+
			"called %s", name, s.ID, s.Title, s.ID)}, true
	}
	if s.OwnerSub == "" {
		return commandOffer{}, &moduleRefusal{403, fmt.Sprintf("%s is not offered: it has no owner", s.Title)}, true
	}
	if !measureIsAdmin(s.OwnerSub) {
		if strings.TrimSpace(callerApp) != app {
			return commandOffer{}, &moduleRefusal{403, fmt.Sprintf("%s works only inside the %s app: its workflows "+
				"may call it, other apps may not", s.Title, app)}, true
		}
		// Offer ids are "<app>.<id>" with no owner, first come first served. Answer only the owner and people
		// who installed this app from that owner (a fork starts from such an install), so someone who
		// registers the same app name first cannot run their code with your bearer.
		if sub != s.OwnerSub && !installedFrom(sub, app, s.OwnerSub) {
			return commandOffer{}, &moduleRefusal{403, fmt.Sprintf("%s is offered by another owner's app called "+
				"%s, not the one you installed, so it does not run for you", s.Title, app)}, true
		}
	}
	mod, _, _, refusal := resolveModule(sub, s.OwnerSub+"/"+app+"."+id, "")
	if refusal != nil {
		return commandOffer{}, refusal, true
	}
	if mod.Command == "" {
		return commandOffer{}, &moduleRefusal{409, fmt.Sprintf("%s: %s no longer declares %s as a command "+
			"service; its owner has to publish it again", s.Title, app, id)}, true
	}
	if len(mod.Inputs) == 0 {
		return commandOffer{}, &moduleRefusal{409, fmt.Sprintf("%s declares no inputs, so it cannot be called "+
			"(a command service passes only its declared inputs); its owner has to declare them and publish again",
			s.Title)}, true
	}
	bundle, err := commandBundleOf(s.OwnerSub, app)
	if err != nil {
		return commandOffer{}, &moduleRefusal{503, fmt.Sprintf("%s: which published version of %s to run could "+
			"not be read from xp.io (%v); try again in a minute", s.Title, app, err)}, true
	}
	return commandOffer{Service: s, App: app, ID: id, Module: mod, Bundle: bundle, Repo: s.OwnerSub + "/" + app}, nil, true
}

// commandBundleOf: the commit the offering app's published bundle is at — xp.io's
// head_sha for <owner>/<app>, read as the owner (server side; the repo may be
// private) and kept for commandBundleTTL. The content key covers it, so changed
// code is never answered from an older bundle's results, and the claim hands it
// to the scheduler as `bundle`. A var so tests need no xp.io.
var commandBundleOf = func(owner, app string) (string, error) {
	key := owner + "/" + app
	if v, ok := commandBundles.Load(key); ok {
		if b := v.(commandBundle); time.Since(b.at) < commandBundleTTL {
			return b.sha, nil
		}
	}
	bearer, err := xpcloudUserJWT(owner)
	if err != nil {
		return "", errors.New("no credential for its publisher")
	}
	code, meta, err := xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+owner+"/"+app, bearer, nil)
	if err != nil {
		return "", errors.New("xp.io did not answer")
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("xp.io answered HTTP %d", code)
	}
	sha, _ := meta["head_sha"].(string)
	if !commandBundleRe.MatchString(sha) {
		return "", errors.New("the repo has no published commit")
	}
	commandBundles.Store(key, commandBundle{sha: sha, at: time.Now()})
	return sha, nil
}

type commandBundle struct {
	sha string
	at  time.Time
}

var (
	commandBundles   sync.Map // "<owner>/<app>" → commandBundle
	commandBundleTTL = 30 * time.Second
	commandBundleRe  = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

// commandInstrument is the measurement instrument a resolved offer is.
func commandInstrument(o commandOffer) measureInstrument {
	share := "global"
	if o.Module.Share == "you" {
		share = "tenant"
	}
	about := o.Module.About
	if about == "" {
		about = o.Service.About
	}
	return measureInstrument{Name: o.Service.ID, About: about, Share: share, Inputs: o.Module.Inputs,
		executor: appCommandExecutor, keyAs: appCommandExecutor, precheck: appCommandPrecheck,
		plan:     func(in map[string]any) (measurePlan, error) { return commandPlan(o, in) },
		versions: func() []string { return []string{o.Module.AppVersion} }}
}

// commandPlan: the key covers the offering app's version, the command and the
// canonical inputs; inputs are data only, under the declared names.
func commandPlan(o commandOffer, in map[string]any) (measurePlan, error) {
	if len(o.Module.Inputs) == 0 {
		return measurePlan{}, fmt.Errorf("%s declares no inputs, so it cannot be called (a command service "+
			"passes only its declared inputs)", o.Service.Title)
	}
	if o.Bundle == "" {
		return measurePlan{}, fmt.Errorf("%s: which published version of %s to run is not known; try again",
			o.Service.Title, o.App)
	}
	var unknown []string
	for k := range in {
		if _, ok := o.Module.Inputs[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		names := make([]string, 0, len(o.Module.Inputs))
		for k := range o.Module.Inputs {
			names = append(names, k)
		}
		sort.Strings(names)
		return measurePlan{}, fmt.Errorf("%s takes the inputs %s; not %s", o.Service.Title,
			strings.Join(names, ", "), strings.Join(unknown, ", "))
	}
	// The bundle (its commit), not the spec's `version:`, is what says the code
	// is the same: an edited commands/*.py with an unchanged version is a new key.
	material := map[string]any{"offer": o.Service.ID, "command": o.Module.Command, "bundle": o.Bundle, "inputs": in}
	timeout := o.Module.Limits.TimeoutS
	if timeout <= 0 {
		timeout = appCommandDefTimeoutS
	}
	return measurePlan{version: fleetClip(o.App+"@"+o.Module.AppVersion, 128), label: o.Module.AppVersion,
		material: material, name: fleetClip("command "+o.Service.ID, 128),
		command: &commandJob{Offer: o.Service.ID, OwnerSub: o.Service.OwnerSub, App: o.App, Module: o.ID,
			Version: o.Module.AppVersion, Command: o.Module.Command, Bundle: o.Bundle, TimeoutS: timeout,
			Repo: o.Repo}}, nil
}

// appCommandPrecheck: the command calls the pooled model as the caller, so a
// caller with today's model allowance spent (or too little left for what the
// service usually costs) is refused in words before anything is queued. The
// app's own budget is checked by budgetRefusal, as for every instrument.
func appCommandPrecheck(_ *gin.Context, sub string, plan measurePlan, _, _ string) (string, bool) {
	limit := llmEnvFloat("MEASURE_LLM_DAILY_USD", 10)
	if limit <= 0 {
		return "", false
	}
	spent := llmSpentSince(sub, time.Now().UTC().Truncate(24*time.Hour))
	left := limit - spent
	if left < 0.01 {
		return fmt.Sprintf("You have used today's $%.2f for pooled-model calls, and this service calls the model "+
			"as you. It can run again after 00:00 UTC.", limit), false
	}
	if plan.command != nil {
		if est, k := measureCostEstimate(plan.command.Offer); k > 0 && est > left {
			return fmt.Sprintf("This service usually costs about $%.2f in model calls (the median of its last %d "+
				"runs); you have $%.2f of today's $%.2f left. It resets at 00:00 UTC.", est, k, left, limit), false
		}
	}
	return "", false
}

// ── Running it ───────────────────────────────────────────────────────────

// appCommandSubmit runs the admitted measurement: in a CPU sandbox when the
// canary picks it (me_measure_dispatch.go, which falls back here on an
// infrastructure failure), else queued for the home scheduler.
func appCommandSubmit(row *models.MeasureResult, plan measurePlan) error {
	if appCommandSbxEligible(row, plan) {
		return appCommandSbxSubmit(row, plan)
	}
	return appCommandSubmitIntent(row, plan)
}

// appCommandSubmitIntent queues the admitted measurement for the home scheduler.
func appCommandSubmitIntent(row *models.MeasureResult, plan measurePlan) error {
	job := plan.command
	if job == nil {
		return errors.New("the command's job was not recorded; asking again retries it")
	}
	var material map[string]any
	dec := json.NewDecoder(strings.NewReader(row.Inputs))
	dec.UseNumber()
	_ = dec.Decode(&material)
	inputs, _ := material["inputs"].(map[string]any)
	if inputs == nil {
		inputs = map[string]any{}
	}
	payload := map[string]any{
		"measurement": row.Key, "offer": job.Offer, "owner_sub": job.OwnerSub, "app": job.App,
		"module": job.Module, "version": job.Version, "command": job.Command, "bundle": job.Bundle,
		"timeout_s": job.TimeoutS,
		"inputs":    inputs, "caller_sub": row.ExecutorSub, "caller_app": job.CallerApp,
		"caller_workflow": job.CallerWorkflow, "run_id": job.CallerRunID,
		"llm_run_id": appCommandRunPrefix + row.Key,
	}
	// The intent and the row's pointer to it commit together: the claim's sweep
	// fails a pending service_command whose row does not point at it, so a gap
	// between the two would let it fail a fresh intent.
	var ref string
	err := common.DB.Transaction(func(tx *gorm.DB) error {
		id, err := insertIntentTx(tx, serviceCommandAction, row.ExecutorSub, payload)
		if err != nil {
			return err
		}
		ref = "intent:" + id
		return tx.Model(&models.MeasureResult{}).Where("mkey = ?", row.Key).
			Updates(map[string]any{"status": "running", "executor_ref": ref}).Error
	})
	if err != nil {
		return fmt.Errorf("the command could not be queued for the scheduler: %v", err)
	}
	row.Status, row.ExecutorRef = "running", ref
	return nil
}

// commandJobOf reads a row's queued job (its timeout, its offer).
func commandJobOf(row *models.MeasureResult) *commandJob {
	var qp queuedPlan
	if json.Unmarshal([]byte(row.QueuedPlan), &qp) == nil && qp.Command != nil {
		return qp.Command
	}
	return nil
}

func appCommandTimeout(row *models.MeasureResult) time.Duration {
	if j := commandJobOf(row); j != nil && j.TimeoutS > 0 {
		return time.Duration(j.TimeoutS) * time.Second
	}
	return appCommandDefTimeoutS * time.Second
}

// appCommandAdvance: the scheduler settles the row through the intent result;
// this catches what that path cannot — an intent that failed without a body
// (a poison pill), a result whose settle was lost, a run that never ended.
func appCommandAdvance(row *models.MeasureResult) {
	if row.Status != "queued" && row.Status != "running" {
		return
	}
	if isDispatchRef(row.ExecutorRef) {
		dispatchAdvance(row, appCommandTimeout(row)+15*time.Minute)
		return
	}
	id := strings.TrimPrefix(row.ExecutorRef, "intent:")
	if row.ExecutorRef == "" || id == row.ExecutorRef {
		if time.Since(measureStartedAt(row)) > measureClaimStale {
			appCommandSettleRow(row, "failed", "", "the command was not queued; asking again retries it")
		}
		return
	}
	var in models.MeAppIntent
	if common.DB.First(&in, "id = ?", id).Error != nil {
		if time.Since(measureStartedAt(row)) > measureClaimStale {
			appCommandSettleRow(row, "failed", "", "the command's job is gone; asking again retries it")
		}
		return
	}
	switch in.Status {
	case "done", "failed":
		appCommandSettle(row.Key, id, []byte(in.Result))
	default:
		// Queued for, or claimed by, the scheduler. Past its own time limit plus
		// a margin for the wait to be picked up, it is not coming back.
		if time.Since(measureStartedAt(row)) > appCommandTimeout(row)+30*time.Minute {
			common.DB.Model(&models.MeAppIntent{}).Where("id = ? AND status = ?", id, "pending").
				Updates(map[string]any{"status": "failed", "completed_at": time.Now(),
					"result": `{"ok":false,"error":"not picked up in time"}`})
			appCommandSettleRow(row, "failed", "", fmt.Sprintf("the command did not finish within %d minutes "+
				"of starting; asking again retries it (answers it already got from the model are reused free)",
				int(appCommandTimeout(row).Minutes())+30))
		}
	}
}

// appCommandSettleRow settles a row only if it is still open (a cancelled or
// already settled row is left alone), with what its model calls cost.
func appCommandSettleRow(row *models.MeasureResult, status, result, msg string) bool {
	return appCommandSettleRowItems(row, status, result, msg, nil)
}

// appCommandSettleRowItems is appCommandSettleRow that also keeps the result's
// spilled items: in ONE transaction, and only when the guarded settle took
// the row, the key's measure_items are replaced (or just dropped when items is
// nil) — so a cancelled or already-settled row's items are never touched.
func appCommandSettleRowItems(row *models.MeasureResult, status, result, msg string, items *models.MeasureItems) bool {
	u := commandInnerUsage(row)
	now := time.Now()
	upd := map[string]any{"status": status, "result": result, "error": fleetClip(msg, 1000), "settled_at": now,
		"cost_usd": u.CostUSD, "tokens_in": u.TokensIn, "tokens_out": u.TokensOut, "metered": "measured"}
	settled := false
	err := common.DB.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&models.MeasureResult{}).
			Where("mkey = ? AND status IN ?", row.Key, []string{"queued", "running"}).Updates(upd)
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		if err := tx.Where("mkey = ?", row.Key).Delete(&models.MeasureItems{}).Error; err != nil {
			return err
		}
		if items != nil {
			items.Key = row.Key
			if err := tx.Create(items).Error; err != nil {
				return err
			}
		}
		settled = true
		return nil
	})
	if err != nil && items != nil {
		// The items could not be kept (the transaction is undone): settle it
		// failed, in words, rather than succeeded with items nobody can read.
		return appCommandSettleRowItems(row, "failed", "", "the command's items could not be stored: "+
			fleetClip(err.Error(), 300), nil)
	}
	if err != nil || !settled {
		return false
	}
	cost, tin, tout := u.CostUSD, u.TokensIn, u.TokensOut
	row.Status, row.Result, row.Error, row.SettledAt = status, result, msg, &now
	row.CostUSD, row.TokensIn, row.TokensOut, row.Metered = &cost, &tin, &tout, "measured"
	return true
}

// commandUsage: what a command's pooled-model calls used, for the caller.
type commandUsage struct {
	Calls, Reused, Running int
	CostUSD                float64
	TokensIn, TokensOut    int
}

// commandInnerUsage sums the caller's model calls made under this
// measurement's run id ("cmd:<key>") since it started. Reused answers cost 0.
func commandInnerUsage(row *models.MeasureResult) commandUsage {
	type inner struct {
		ReqID     uint     `gorm:"column:req_id"`
		Charged   uint     `gorm:"column:charged"`
		Outcome   string   `gorm:"column:outcome"`
		Status    string   `gorm:"column:status"`
		CostUSD   *float64 `gorm:"column:cost_usd"`
		TokensIn  *int     `gorm:"column:tokens_in"`
		TokensOut *int     `gorm:"column:tokens_out"`
	}
	var rows []inner
	since := measureStartedAt(row).Add(-time.Minute)
	common.DB.Table("measure_requests AS q").
		Select("q.id AS req_id, r.charged_request_id AS charged, q.outcome, r.status, r.cost_usd AS cost_usd, "+
			"r.tokens_in AS tokens_in, r.tokens_out AS tokens_out").
		Joins("JOIN measure_results AS r ON r.mkey = q.mkey").
		Where("q.user_sub = ? AND q.run_id = ? AND q.created_at >= ?", row.ExecutorSub,
			appCommandRunPrefix+row.Key, since).
		Scan(&rows)
	var u commandUsage
	for _, r := range rows {
		if r.Outcome != "submitted" && r.Outcome != "fresh" && r.Outcome != "cached" && r.Outcome != "joined" {
			continue // refused at the door: nothing was spent
		}
		u.Calls++
		charged := r.Charged == r.ReqID || (r.Charged == 0 && (r.Outcome == "submitted" || r.Outcome == "fresh"))
		if !charged {
			u.Reused++
			continue
		}
		if r.Status == "queued" || r.Status == "running" {
			u.Running++
		}
		if r.CostUSD != nil {
			u.CostUSD += *r.CostUSD
		}
		if r.TokensIn != nil {
			u.TokensIn += *r.TokensIn
		}
		if r.TokensOut != nil {
			u.TokensOut += *r.TokensOut
		}
	}
	u.CostUSD = math.Round(u.CostUSD*1e6) / 1e6
	return u
}

// ── Settling ─────────────────────────────────────────────────────────────

// appCommandSettleIntent: the scheduler posted a service_command intent's
// result; settle its measurement.
func appCommandSettleIntent(intentID string, raw []byte) {
	var in models.MeAppIntent
	if common.DB.First(&in, "id = ?", intentID).Error != nil || in.Action != serviceCommandAction {
		return
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(in.Payload), &p)
	key, _ := p["measurement"].(string)
	if measureKeyRe.MatchString(key) {
		appCommandSettle(key, intentID, raw)
	}
}

// appCommandSettle settles measurement `key` from intent `intentID`'s result:
//
//	{"ok": true,  "metrics": {name: number}, "outputs": {items?, patterns?, judge?, …}}
//	{"ok": false, "error": "words"}
//
// (also accepted nested under "data"). Returns why nothing was settled, or "".
func appCommandSettle(key, intentID string, raw []byte) string {
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", key).Error != nil {
		return "no such measurement"
	}
	if row.Executor != appCommandExecutor || row.ExecutorRef != "intent:"+intentID {
		return "this intent no longer runs that measurement"
	}
	if row.Status != "queued" && row.Status != "running" {
		return "the measurement was settled already (or cancelled)"
	}
	appCommandSettleResult(&row, raw)
	return ""
}

// appCommandSettleResult settles an open command measurement from its result
// (the scheduler's intent result, or a sandbox run's; the caller has checked
// that this run still owns the row):
//
//	{"ok": true,  "metrics": {name: number}, "outputs": {items?, patterns?, judge?, …}}
//	{"ok": false, "error": "words"}
func appCommandSettleResult(row *models.MeasureResult, raw []byte) {
	var res map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&res) != nil || res == nil {
		appCommandSettleRow(row, "failed", "", "the scheduler's result could not be read")
		return
	}
	body := res
	if d, isMap := res["data"].(map[string]any); isMap && res["metrics"] == nil && res["outputs"] == nil {
		body = d
	}
	okFlag, _ := res["ok"].(bool)
	if !okFlag {
		why, _ := res["error"].(string)
		if why == "" {
			why, _ = body["error"].(string)
		}
		if strings.TrimSpace(why) == "" {
			why = "the command failed without saying why"
		}
		appCommandSettleRow(row, "failed", "", why)
		return
	}
	metrics := map[string]any{}
	if raw, has := body["metrics"]; has && raw != nil {
		m, isMap := raw.(map[string]any)
		if !isMap {
			appCommandSettleRow(row, "failed", "", "the command's metrics must be an object of numbers")
			return
		}
		for k, v := range m {
			if _, isNum := moduleNumber(v); isNum {
				metrics[k] = v
			}
		}
	}
	outputs := map[string]any{}
	if raw, has := body["outputs"]; has && raw != nil {
		m, isMap := raw.(map[string]any)
		if !isMap {
			appCommandSettleRow(row, "failed", "", "the command's outputs must be an object")
			return
		}
		outputs = m
	}
	// Items the scheduler read from the command's items_file come beside the
	// outputs (a list, or JSON lines); they are stored as if inline.
	if _, inline := outputs["items"]; !inline {
		if list, isList := body["items"].([]any); isList {
			outputs["items"] = list
		} else if jl, isStr := body["items_jsonl"].(string); isStr && strings.TrimSpace(jl) != "" {
			list, why := parseItemsJSONL(jl)
			if why != "" {
				appCommandSettleRow(row, "failed", "", why)
				return
			}
			outputs["items"] = list
		}
	}
	value, items, why := appCommandValue(outputs, metrics)
	if why != "" {
		appCommandSettleRow(row, "failed", "", why)
		return
	}
	u := commandInnerUsage(row)
	out, _ := canonicalJSON(map[string]any{"value": value, "values": map[string]any{"command": value},
		"metrics": metrics, "llm": map[string]any{"calls": u.Calls, "reused": u.Reused}})
	appCommandSettleRowItems(row, "succeeded", out, "", items)
	return
}

// parseItemsJSONL reads items written one JSON object per line.
func parseItemsJSONL(s string) ([]any, string) {
	if len(s) > appCommandItemsMax {
		return nil, fmt.Sprintf("the command's items are %d MiB; at most 16 MiB are kept", len(s)>>20)
	}
	var out []any
	for i, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		var it map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if dec.Decode(&it) != nil || it == nil {
			return nil, fmt.Sprintf("the command's items file line %d is not one JSON object", i+1)
		}
		out = append(out, it)
	}
	return out, ""
}

// appCommandValue: the result's value — the outputs with the metrics at the top
// level (as a module's numbers are), items kept inline up to 200 KiB; above
// that the value says items_file and the items come back to be kept in
// measure_items by the settle itself (appCommandSettleRowItems). Pure.
func appCommandValue(outputs, metrics map[string]any) (map[string]any, *models.MeasureItems, string) {
	value := map[string]any{}
	for k, v := range outputs {
		value[k] = v
	}
	var spill *models.MeasureItems
	if items, has := outputs["items"]; has && items != nil {
		list, isList := items.([]any)
		if !isList {
			return nil, nil, "the command's outputs.items must be a list of items"
		}
		s, err := canonicalJSON(list)
		if err != nil {
			return nil, nil, "the command's items could not be stored: " + err.Error()
		}
		if len(s) > appCommandItemsMax {
			return nil, nil, fmt.Sprintf("the command's items are %d MiB; at most 16 MiB are kept", len(s)>>20)
		}
		if len(s) > appCommandItemsInline {
			spill = &models.MeasureItems{Items: s, Count: len(list), Bytes: len(s)}
			delete(value, "items")
			value["items_file"], value["items_count"] = "items.jsonl", len(list)
		}
	}
	rest := map[string]any{}
	for k, v := range value {
		if k != "items" {
			rest[k] = v
		}
	}
	if s, err := canonicalJSON(rest); err != nil || len(s) > appCommandOutputMax {
		return nil, nil, "the command's outputs other than items are more than 1 MiB"
	}
	for k, v := range metrics {
		value[k] = v
	}
	return value, spill, ""
}

// ── The claim ────────────────────────────────────────────────────────────

// attachServiceCommandBearer mints, at claim time, the bearer a service_command
// runs with: the CALLER's, for the measure routes only, bound by its run claims to the
// caller's app and workflow and to run_id "cmd:<key>". It goes into the claimed
// payload as `bearer` (the picker's usual field) and is never stored.
func attachServiceCommandBearer(sub string, p map[string]any) {
	key, _ := p["measurement"].(string)
	if !measureKeyRe.MatchString(key) {
		return
	}
	var u models.User
	if common.DB.First(&u, "id = ?", sub).Error != nil {
		return
	}
	// The bearer lives timeout_s + the scheduler's memory wait + 10 min:
	// timeout_s is the claim's own (the module's limits.timeout_s, default
	// 1800 s, at most 4 h — what LumidOS lets a service_command run), and
	// LumidOS may hold a claimed command up to LUMID_RUN_NOW_MEMORY_WAIT_S
	// (480 s) for memory before its clock starts. So it outlasts the run, no more.
	timeout := appCommandDefTimeoutS
	if f, ok := moduleNumber(p["timeout_s"]); ok && f > 0 {
		timeout = min(int(f), appCommandMaxTimeoutS)
	}
	app, _ := p["caller_app"].(string)
	wf, _ := p["caller_workflow"].(string)
	tok, exp, err := commandBearerFor(&u, key, timeout, app, wf)
	if err != nil {
		return
	}
	p["bearer"], p["bearer_expires_at"] = tok, exp.UTC().Format(time.RFC3339)
}

// commandBearerFor mints the caller's command bearer: aud lumid-measure (the
// measure routes, and reading the caller's own artifacts), run id "cmd:<key>",
// living the run's timeout + the scheduler's memory wait + 10 min. Never stored
// or logged.
func commandBearerFor(u *models.User, key string, timeoutS int, app, wf string) (string, time.Time, error) {
	tok, _, exp, err := common.IssueBridgeJWTWithClaims(u.ID, u.Email, u.Role, appCommandBearerAudience,
		[]string{"measure"}, time.Duration(timeoutS)*time.Second+appCommandMemoryWait+appCommandBearerGrace,
		common.RunClaims{App: app, Loop: wf, RunID: appCommandRunPrefix + key})
	return tok, exp, err
}

// sweepCancelledServiceCommands fails pending service_command intents whose
// measurement was cancelled or settled before the scheduler took it, so a
// cancelled run is never started.
func sweepCancelledServiceCommands() {
	var pending []models.MeAppIntent
	// Younger than a minute is left alone as well (belt and braces: the intent
	// and the row's executor_ref are written in one transaction).
	common.DB.Select("id, payload").Where("status = ? AND action = ? AND created_at < ?", "pending",
		serviceCommandAction, time.Now().Add(-serviceCommandSweepAge)).Limit(50).Find(&pending)
	for _, in := range pending {
		var p map[string]any
		_ = json.Unmarshal([]byte(in.Payload), &p)
		key, _ := p["measurement"].(string)
		var row models.MeasureResult
		open := common.DB.Select("status, executor_ref").First(&row, "mkey = ?", key).Error == nil &&
			(row.Status == "queued" || row.Status == "running") && row.ExecutorRef == "intent:"+in.ID
		if !open {
			common.DB.Model(&models.MeAppIntent{}).Where("id = ? AND status = ?", in.ID, "pending").
				Updates(map[string]any{"status": "failed", "completed_at": time.Now(),
					"result": `{"ok":false,"error":"the measurement was cancelled or settled before it started"}`})
		}
	}
}

// measureAudiences: who may call the measure routes — lum.id's own audiences,
// and a command service's bearer.
var measureAudiences = append(append([]string{}, common.IdentityAudiences...), appCommandBearerAudience)

// measureCaller is currentUserID for the measure routes (see measureAudiences).
func measureCaller(c *gin.Context) (string, bool) { return currentUserIDFor(c, measureAudiences...) }

// commandBearerClaims: the run claims of a command's bearer, when the request
// carries one (nil otherwise).
func commandBearerClaims(c *gin.Context) *common.RunClaims {
	tok := bearerToken(c)
	if strings.Count(tok, ".") != 2 {
		return nil
	}
	cl, err := common.VerifyJWTFor(tok, appCommandBearerAudience)
	if err != nil || !strings.HasPrefix(cl.RunID, appCommandRunPrefix) {
		return nil
	}
	rc := cl.RunClaims
	return &rc
}

// commandSpendRefusal: why a command's bearer (run id "cmd:<key>") may not
// spend any more as the caller, or "" while its measurement is queued or
// running. A cancelled, timed-out or settled command is refused in words.
func commandSpendRefusal(runID string) string {
	key := strings.TrimPrefix(runID, appCommandRunPrefix)
	var row models.MeasureResult
	if !measureKeyRe.MatchString(key) ||
		common.DB.Select("status, error, cancelled_by").First(&row, "mkey = ?", key).Error != nil {
		return "This command's measurement no longer exists, so it may not call the model as its caller any more."
	}
	switch {
	case row.Status == "queued" || row.Status == "running":
		return ""
	case row.CancelledBy != "" || row.Error == "cancelled":
		return "This command was cancelled, so it may not call the model as its caller any more; stop it."
	case row.Status == "failed":
		return fmt.Sprintf("This command's measurement already ended (%s), so it may not call the model as its "+
			"caller any more; stop it.", fleetClip(row.Error, 200))
	default:
		return "This command's measurement already ended, so it may not call the model as its caller any more."
	}
}

// commandCancelled: for the alive ping of a claimed service_command — whether
// its measurement is no longer open (cancelled, timed out, settled), and why
// in words, so LumidOS stops the command.
func commandCancelled(intentID string) (bool, string) {
	var in models.MeAppIntent
	if common.DB.Select("id, action, payload").First(&in, "id = ?", intentID).Error != nil ||
		in.Action != serviceCommandAction {
		return false, ""
	}
	var p map[string]any
	_ = json.Unmarshal([]byte(in.Payload), &p)
	key, _ := p["measurement"].(string)
	why := commandSpendRefusal(appCommandRunPrefix + key)
	if why != "" {
		return true, why
	}
	var row models.MeasureResult
	if common.DB.Select("executor_ref").First(&row, "mkey = ?", key).Error == nil && row.ExecutorRef != "intent:"+intentID {
		return true, "Another job runs this measurement now; stop this one."
	}
	return false, ""
}

// appCommandCancel stops a queued command if the scheduler has not taken it.
func appCommandCancel(row *models.MeasureResult) string {
	if isDispatchRef(row.ExecutorRef) {
		return dispatchCancel(row)
	}
	id := strings.TrimPrefix(row.ExecutorRef, "intent:")
	if row.AdmittedAt == nil || id == row.ExecutorRef {
		return "it had not started"
	}
	res := common.DB.Model(&models.MeAppIntent{}).Where("id = ? AND status = ?", id, "pending").
		Updates(map[string]any{"status": "failed", "completed_at": time.Now(),
			"result": `{"ok":false,"error":"cancelled"}`})
	if res.Error == nil && res.RowsAffected > 0 {
		return "it was stopped before the scheduler started it"
	}
	return "the command had started; the scheduler stops it at its next alive check (about two minutes), " +
		"it can call the model no more, and its result is not used"
}

// appCommandUsageBlock: a command measurement's usage — the model calls it made
// as the caller (cost and tokens), or what a reused answer saved.
func appCommandUsageBlock(row *models.MeasureResult, reused bool) gin.H {
	cost, tin, tout := 0.0, 0, 0
	if row.CostUSD != nil {
		cost = *row.CostUSD
	}
	if row.TokensIn != nil {
		tin = *row.TokensIn
	}
	if row.TokensOut != nil {
		tout = *row.TokensOut
	}
	out := gin.H{"executor": appCommandExecutor}
	var res struct {
		LLM struct {
			Calls  int `json:"calls"`
			Reused int `json:"reused"`
		} `json:"llm"`
	}
	if json.Unmarshal([]byte(row.Result), &res) == nil && res.LLM.Calls > 0 {
		out["llm_calls"], out["llm_reused"] = res.LLM.Calls, res.LLM.Reused
	}
	if reused {
		out["cost_usd"], out["tokens_in"], out["tokens_out"] = 0.0, 0, 0
		out["saved_cost_usd"], out["saved_tokens_in"], out["saved_tokens_out"] = cost, tin, tout
		out["metered"] = "reused"
		return out
	}
	out["cost_usd"], out["tokens_in"], out["tokens_out"], out["metered"] = cost, tin, tout, "measured"
	return out
}

// ── Live progress ────────────────────────────────────────────────────────
//
//	POST /internal/service-commands/progress   (X-Bridge-Secret)
//	     {measurement, intent_id, progress: {done, total, unit, text, at}}
//
// LumidOS posts it, best effort, while a service_command runs ("14 of 36
// questions"). Only the newest is kept, in Redis for runProgressTTL, like a
// run's step snapshot (run_progress.go). It is read back on the measurement's
// row in /me/runs/measurements (`progress`) and folded into the caller's live
// step for that service. A key that is not a claimed, running command is 404
// or 409; the command must never fail on this.

func commandProgressKey(mkey string) string { return "cmdprog:" + mkey }

type commandProgressBody struct {
	Measurement string         `json:"measurement"`
	IntentID    string         `json:"intent_id"`
	Progress    map[string]any `json:"progress"`
}

// InternalServiceCommandProgress: POST /internal/service-commands/progress.
func InternalServiceCommandProgress(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var b commandProgressBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return
	}
	if !measureKeyRe.MatchString(b.Measurement) || !meIntentIDRe.MatchString(b.IntentID) {
		fail(c, http.StatusNotFound, 1404, "no such command measurement")
		return
	}
	var row models.MeasureResult
	if common.DB.Select("mkey, executor, executor_ref, status").First(&row, "mkey = ?", b.Measurement).Error != nil ||
		row.Executor != appCommandExecutor || row.ExecutorRef != "intent:"+b.IntentID {
		fail(c, http.StatusNotFound, 1404, "no such command measurement")
		return
	}
	var status string
	common.DB.Model(&models.MeAppIntent{}).Where("id = ?", b.IntentID).Pluck("status", &status)
	if row.Status != "running" || status != "claimed" {
		fail(c, http.StatusConflict, 1409, "that command is not running (it settled, or was cancelled)")
		return
	}
	p := cleanStepProgress(b.Progress)
	if p == nil {
		fail(c, http.StatusBadRequest, 1400, "progress is {done, total, unit, text, at}")
		return
	}
	if _, has := p["at"]; !has {
		p["at"] = float64(time.Now().Unix())
	}
	if common.Redis == nil {
		ok(c, "", gin.H{"kept": false}) // a nicety: dropped without Redis, never an error
		return
	}
	val, _ := json.Marshal(p)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if err := common.Redis.Set(ctx, commandProgressKey(b.Measurement), val, runProgressTTL).Err(); err != nil {
		ok(c, "", gin.H{"kept": false})
		return
	}
	ok(c, "", gin.H{"kept": true})
}

// commandProgressOf: a running command's newest progress, nil when none.
func commandProgressOf(ctx context.Context, mkey string) map[string]any {
	if common.Redis == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := common.Redis.Get(ctx, commandProgressKey(mkey)).Result()
	if err != nil || raw == "" {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return nil
	}
	return v
}

// foldCommandProgress puts each running command's progress on the caller's
// live step that measures with it (by service name, else the step named for
// it, else the only running step), unless the step's own is newer.
func foldCommandProgress(steps any, byInstrument map[string]map[string]any) {
	list, _ := steps.([]any)
	if len(list) == 0 || len(byInstrument) == 0 {
		return
	}
	var running []map[string]any
	for _, s := range list {
		if m, isMap := s.(map[string]any); isMap && m["status"] == "running" {
			running = append(running, m)
		}
	}
	newer := func(step, p map[string]any) bool {
		own, _ := step["progress"].(map[string]any)
		oa, _ := own["at"].(float64)
		pa, _ := p["at"].(float64)
		return own == nil || pa >= oa
	}
	for inst, p := range byInstrument {
		var match map[string]any
		for _, st := range running {
			svc, _ := st["service"].(string)
			id, _ := st["id"].(string)
			if svc != "" && (svc == inst || strings.HasSuffix(svc, "/"+inst) || svc == moduleStageID(inst)) ||
				id == moduleStageID(inst) {
				match = st
				break
			}
		}
		if match == nil && len(running) == 1 && len(byInstrument) == 1 {
			match = running[0]
		}
		if match != nil && newer(match, p) {
			match["progress"] = p
		}
	}
}
