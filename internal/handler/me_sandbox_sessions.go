package handler

// Sandbox sessions: zero-key app sandboxes (2026-12-19, onboarding v0.2 C1).
//
//	POST   /api/v1/me/sandboxes            {kind: cpu|gpu, template?, image?, gpu_product?, timeout_s,
//	                                         app, run_id?, purpose, ports?, start_cmd?}
//	GET    /api/v1/me/sandboxes            {sandboxes: [{id, kind, app, run_id, purpose, created_at, expires_at}]}
//	POST   /api/v1/me/sandboxes/:id/exec   {cmd, background?, timeout_s? (≤600)} → {exit_code, stdout, stderr, timed_out}
//	DELETE /api/v1/me/sandboxes/:id        {ok: true}
//
// The caller is any lum.id bearer (a run's scheduler bearer, a session, a PAT);
// the sandbox is the caller's sub's. A run's bearer names its run (run claims):
// its run id, app and workflow win over the body's, so a session is charged to
// the run that asked for it, and the reaper ends it when that run ends.
//
// CPU: a sandbox on the runmesh sandbox service under the platform key
// SANDBOX_SESSION_SBX_KEY (a hand-made Secret). The answer carries the
// sandbox's envd_url + envd_access_token, and the app talks to envd directly;
// the key never leaves identity.
//
// GPU: a sandbox-control sandbox at SANDBOX_SESSION_GPU_SITE under the platform
// account (sbxctl_client.go), ports published at create. start_cmd, when given,
// is run in the background once the box is Running, with SANDBOX_SESSION_TOKEN
// set to a per-session token the answer carries once (the server should check
// it); only its sha256 is kept.
//
// Limits (by role: an admin gets twice, a super_admin none; `<NAME>_USERS`
// overrides one person, as the measure limits do): live sandboxes per kind,
// sandbox-minutes per kind per rolling 24 h, the longest a session may last;
// and its cost — device time at the notional usage rates — is charged to the
// caller's budget the way pooled-model measurement costs are: a daily dollar
// cap per person, and the app's own compute.budget (usageSpent counts sessions).
// Every refusal is in words: 429 quota, 402 budget, 503 no capacity.
//
// SANDBOX_SESSIONS=on turns it on; off (the default), the routes answer 503.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	sessionExecutorSbx    = "sbx"
	sessionExecutorSbxctl = "sandbox-control"
	sessionOutputCap      = 1 << 20
	sessionExecMaxS       = 600
	sessionReapEvery      = time.Minute
	sessionIDPrefix       = "sbs_"
)

var (
	sandboxSessionIDRe = regexp.MustCompile(`^sbs_[0-9a-f]{32}$`)
	sessionProductRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}$`)
	sessionTplRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ── Config ───────────────────────────────────────────────────────────────

func envOn(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

func envStr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func sandboxSessionsOn() bool { return envOn("SANDBOX_SESSIONS") }

// sessionSbx: the platform account sessions and the CPU measure executors use.
func sessionSbx() sbxAccount {
	return sbxAccount{API: strings.TrimRight(envStr("SANDBOX_SESSION_SBX_API", msbxDefaultAPI), "/"),
		Key: strings.TrimSpace(os.Getenv("SANDBOX_SESSION_SBX_KEY"))}
}

func sessionTemplates() []string {
	var out []string
	for _, t := range strings.Split(envStr("SANDBOX_SESSION_TEMPLATES", "common"), ",") {
		if t = strings.TrimSpace(t); sessionTplRe.MatchString(t) {
			out = append(out, t)
		}
	}
	return out
}

func sessionVCPU() float64 { return llmEnvFloat("SANDBOX_SESSION_CPU_VCPU", 2) }

func sessionGPUSite() string { return envStr("SANDBOX_SESSION_GPU_SITE", "office") }

// sessionOnlyGPUImages: images a GPU session may run that measurement must not.
// onb-chem-sim-0.1.0 (2026-12-19): the onboarding app's chemistry simulator
// (AIMNet2-rxn server, onboarding gpu/chem-sim), built and checked offline.
const sessionOnlyGPUImages = "onb-chem-sim-0.1.0=ghcr.io/mlsys-io/hello-mlsys-agent-sandbox@sha256:" +
	"c536bc9155ca53055792b14515e886b2dd87d069fdf5c3c073eb5c4cef52577a"

// sessionGPUImages: the images a GPU session may run, tag → ref
// (SANDBOX_SESSION_GPU_IMAGES "tag=ref,…"; default the accepted mlsys sandbox
// images plus the session-only ones).
func sessionGPUImages() map[string]string {
	raw := envStr("SANDBOX_SESSION_GPU_IMAGES", sandboxDefaultImages+","+sessionOnlyGPUImages)
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		tag, ref, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && strings.Contains(ref, "@sha256:") {
			out[strings.TrimSpace(tag)] = strings.TrimSpace(ref)
		}
	}
	return out
}

// sessionGPUImage resolves what the caller asked for (a tag, a ref, or nothing).
func sessionGPUImage(asked string) (string, string, bool) {
	imgs := sessionGPUImages()
	if asked == "" {
		if ref, ok := imgs[sandboxDesignTag]; ok {
			return sandboxDesignTag, ref, true
		}
		tags := make([]string, 0, len(imgs))
		for t := range imgs {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		if len(tags) == 0 {
			return "", "", false
		}
		return tags[len(tags)-1], imgs[tags[len(tags)-1]], true
	}
	if ref, ok := imgs[asked]; ok {
		return asked, ref, true
	}
	for tag, ref := range imgs {
		if ref == asked {
			return tag, ref, true
		}
	}
	return "", "", false
}

// sessionGPUTemplates: the sbx GPU templates a session may ask for by name
// (SANDBOX_SESSION_GPU_TEMPLATES). A GPU request naming one goes to the runmesh
// GPU hosts; one naming an image goes to sandbox-control, as before.
func sessionGPUTemplates() []string {
	var out []string
	for _, t := range strings.Split(envStr("SANDBOX_SESSION_GPU_TEMPLATES", "gpu-cuda,gpu-tweets-qwen35,gpu-chem-aimnet2"), ",") {
		if t = strings.TrimSpace(t); sessionTplRe.MatchString(t) {
			out = append(out, t)
		}
	}
	return out
}

// sessionGPUSize: the sandbox size a GPU template needs, if not the service's
// default (SANDBOX_SESSION_GPU_SIZES "template=size,…"). Both example
// templates load torch with CUDA, which does not fit the default 2 GiB: vLLM
// died loading (tweets), and the AIMNet2 server took the whole sandbox down on
// its first single point (chemistry, 12-19). Both ask for c4m8.
func sessionGPUSize(template string) string {
	for _, kv := range strings.Split(envStr("SANDBOX_SESSION_GPU_SIZES", "gpu-tweets-qwen35=c4m8,gpu-chem-aimnet2=c2m4"), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && strings.TrimSpace(k) == template && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// sizeVCPU: the vCPUs a size like "c4m8" names, or the default when it names none.
func sizeVCPU(size string, def float64) float64 {
	if !strings.HasPrefix(size, "c") {
		return def
	}
	n := 0
	for _, r := range size[1:] {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	if n <= 0 {
		return def
	}
	return float64(n)
}

// sessionSbxGPUCards: how many of the runmesh hosts' cards Lumid apps may hold
// at once, all people together (SANDBOX_SESSION_SBX_GPU_CARDS; the hosts are
// shared with the platform's own benchmarks, 2026-12-19).
func sessionSbxGPUCards() float64 { return llmEnvFloat("SANDBOX_SESSION_SBX_GPU_CARDS", 2) }

// sessionGPUShares: what "share" asks of the service, and how much of a card it is.
var sessionGPUShares = map[string]struct {
	gpu   map[string]any
	cards float64
}{
	"card": {map[string]any{"count": 1}, 1},
	// A third of the 23.5 GiB RTX PRO 4000: one of the service's three slices. Since 12-19 the service
	// takes slices only ({slices: N}); the older {mem_mib, sm_pct} form is refused as no_capacity.
	"third": {map[string]any{"slices": 1}, 1.0 / 3},
}

// sessionCards: how much of a card a session holds (a third counts 1/3).
func sessionCards(s *models.SandboxSession) float64 {
	if s.GPUShare > 0 {
		return s.GPUShare
	}
	return float64(s.GPUs)
}

// sessionSbxCardsInUse: the runmesh GPU cards open sessions hold, everyone's.
func sessionSbxCardsInUse() float64 {
	var rows []models.SandboxSession
	common.DB.Select("gpus, gpu_share").Where("kind = ? AND executor = ? AND ended_at IS NULL", "gpu",
		sessionExecutorSbx).Find(&rows)
	n := 0.0
	for i := range rows {
		n += sessionCards(&rows[i])
	}
	return n
}

func sessionGPUURL(port int) string {
	tpl := envStr("SANDBOX_SESSION_GPU_PUBLIC_URL", "http://lum.id:{port}")
	return strings.ReplaceAll(tpl, "{port}", strconv.Itoa(port))
}

// sessionLimit: a per-person limit by role (0 = none).
func sessionLimit(sub, name string, def int) int {
	return personLimit(sub, perUserLimit(sub, name, def))
}

func sessionMaxTimeout(kind string) int {
	if kind == "gpu" {
		return measureLimit("SANDBOX_SESSION_GPU_MAX_TIMEOUT_S", 4*3600)
	}
	return measureLimit("SANDBOX_SESSION_CPU_MAX_TIMEOUT_S", 3600)
}

func kindUpper(kind string) string { return strings.ToUpper(kind) }

// ── Spend ────────────────────────────────────────────────────────────────

// sessionUse: what one session used up to `now` (or its end), at the usage rates.
func sessionUse(s *models.SandboxSession, now time.Time) (cpuS, gpuS, usd float64) {
	end := now
	if s.EndedAt != nil {
		end = *s.EndedAt
	}
	wall := math.Max(0, end.Sub(s.CreatedAt).Seconds())
	cpuS, gpuS = wall*s.VCPU, wall*sessionCards(s)
	return cpuS, gpuS, currentRates().cost(gpuS, cpuS, s.GPUType)
}

// sessionSpent: the caller's own sessions (not a measurement's) created since t,
// for app/workflow when given. Live ones count up to now.
func sessionSpent(sub, app, workflow string, t time.Time) (cpuS, gpuS, usd float64) {
	if common.DB == nil {
		return 0, 0, 0
	}
	q := common.DB.Model(&models.SandboxSession{}).Where("user_sub = ? AND measure = ''", sub)
	if !t.IsZero() {
		q = q.Where("created_at >= ?", t)
	}
	if app != "" {
		q = q.Where("app = ?", app)
	}
	if workflow != "" {
		q = q.Where("workflow = ?", workflow)
	}
	var rows []models.SandboxSession
	q.Find(&rows)
	now := time.Now()
	for i := range rows {
		c, g, u := sessionUse(&rows[i], now)
		cpuS, gpuS, usd = cpuS+c, gpuS+g, usd+u
	}
	return
}

// sessionMinutesToday: the caller's sandbox-minutes of one kind in the last 24 h.
func sessionMinutesToday(sub, kind string) float64 {
	var rows []models.SandboxSession
	common.DB.Where("user_sub = ? AND kind = ? AND measure = '' AND created_at > ?", sub, kind,
		time.Now().Add(-24*time.Hour)).Find(&rows)
	now, m := time.Now(), 0.0
	for _, r := range rows {
		end := now
		if r.EndedAt != nil {
			end = *r.EndedAt
		}
		m += math.Max(0, end.Sub(r.CreatedAt).Minutes())
	}
	return m
}

// sessionQuotaRefusal: why the caller may not open another session of kind
// now (429), "" when they may. Also returns the minutes they have left today
// (0 = no daily cap), which bounds the session's length.
//
// Operator 2026-12-20: sandboxes, CPU or GPU, are limited by money only (sessionBudgetRefusal). The
// count and minute caps are off unless SANDBOX_SESSION_<KIND>_LIVE / _DAILY_MIN (or their _USERS
// forms) are set.
func sessionQuotaRefusal(sub, kind string) (string, float64) {
	live := sessionLimit(sub, "SANDBOX_SESSION_"+kindUpper(kind)+"_LIVE", 0)
	if live > 0 {
		var n int64
		common.DB.Model(&models.SandboxSession{}).Where("user_sub = ? AND kind = ? AND measure = '' AND ended_at IS NULL",
			sub, kind).Count(&n)
		if n >= int64(live) {
			return fmt.Sprintf("You have %d %s sandboxes open, the most your account may have at once. Close one "+
				"(DELETE /me/sandboxes/<id>) or wait for one to end.", n, kindUpper(kind)), 0
		}
	}
	daily := sessionLimit(sub, "SANDBOX_SESSION_"+kindUpper(kind)+"_DAILY_MIN", 0)
	if daily <= 0 {
		return "", 0
	}
	left := float64(daily) - sessionMinutesToday(sub, kind)
	if left < 1 {
		return fmt.Sprintf("You have used your %d %s sandbox minutes for the last 24 hours. Minutes free up as "+
			"your older sandboxes age past 24 hours.", daily, kindUpper(kind)), 0
	}
	return "", left
}

// sessionEstimate: what a session of kind would use if it lived timeoutS
// seconds, holding `cards` of a card when it is a GPU one (1 = a whole card, a
// third = 1/3; 0 counts as one card). gpuType prices it ("" = the default rate).
func sessionEstimate(kind string, timeoutS int, cards float64, gpuType string) budgetEstimate {
	var e budgetEstimate
	if kind == "gpu" {
		if cards <= 0 {
			cards = 1
		}
		e.GPUS = float64(timeoutS) * cards
	} else {
		e.CPUS = float64(timeoutS) * sessionVCPU()
	}
	e.USD = currentRates().cost(e.GPUS, e.CPUS, gpuType)
	return e
}

// sessionRequestCards: how much of a card a GPU request holds, and its card type
// when known (a template runs on the runmesh hosts' card; an image on sandbox-control
// takes a whole card of a type chosen later). 0 for a CPU request.
func sessionRequestCards(b sessionCreateBody) (float64, string) {
	if b.Kind != "gpu" {
		return 0, ""
	}
	if strings.TrimSpace(b.Template) == "" {
		return 1, ""
	}
	share := strings.ToLower(strings.TrimSpace(b.Share))
	if share == "" {
		share = "card"
	}
	if sh, ok := sessionGPUShares[share]; ok {
		return sh.cards, envStr("SANDBOX_SESSION_SBX_GPU_TYPE", "RTX PRO 4000")
	}
	return 1, ""
}

// sessionReserved: what the caller's open sessions will still cost if each lives
// to its expiry. The money cap counts it as spent, so several sessions open at
// once cannot each be given the whole of what is left; it is released when a
// session ends early.
func sessionReserved(sub string, now time.Time) float64 {
	var rows []models.SandboxSession
	common.DB.Where("user_sub = ? AND measure = '' AND ended_at IS NULL AND expires_at > ?", sub, now).Find(&rows)
	usd := 0.0
	for i := range rows {
		r := &rows[i]
		left := r.ExpiresAt.Sub(now).Seconds()
		usd += currentRates().cost(left*sessionCards(r), left*r.VCPU, r.GPUType)
	}
	return usd
}

// sessionBudgetRefusal: why the caller's budget cannot pay for another session
// (402), "" when it can, and the timeout it may have. A daily dollar cap per
// person (by role) bounds the session's length to what is left of it, as the
// daily minutes do; the app's and the workflow's own compute.budget are checked
// against the session's whole length, in the same words as a measurement.
//
// A caller with no run claim names the app itself, so it chooses which app's
// budget is checked. That is the person's own limit on their own app; app code
// always runs with a run claim, so an app cannot step around its own budget.
func sessionBudgetRefusal(sub, app, workflow, kind string, timeoutS int, cards float64, gpuType string) (string, int) {
	if scale := lineScale(sub); scale > 0 {
		if limit := llmEnvFloat("SANDBOX_SESSION_DAILY_USD", 5) * float64(scale); limit > 0 {
			now := time.Now()
			_, _, spent := sessionSpent(sub, "", "", now.UTC().Truncate(24*time.Hour))
			held := sessionReserved(sub, now)
			spent += held
			// Words for a refusal: open sandboxes hold money until they end, so closing one frees it.
			holding := ""
			if held > 0 {
				holding = fmt.Sprintf(" Your open sandboxes hold %s of it until they end; closing one "+
					"(DELETE /me/sandboxes/<id>) frees what it has not used.", fmtBudgetUSD(held))
			}
			if spent >= limit {
				return fmt.Sprintf("You have used today's %s for sandboxes. It resets at 00:00 UTC.%s",
					fmtBudgetUSD(limit), holding), 0
			}
			if perS := sessionEstimate(kind, 3600, cards, gpuType).USD / 3600; perS > 0 {
				if fit := (limit - spent) / perS; fit < float64(timeoutS) {
					if fit < 60 {
						return fmt.Sprintf("You have %s of today's %s for sandboxes left, less than a minute of a %s "+
							"sandbox. It resets at 00:00 UTC.%s", fmtBudgetUSD(limit-spent), fmtBudgetUSD(limit),
							kindUpper(kind), holding), 0
					}
					timeoutS = int(fit) // what is left of today's dollars bounds it
				}
			}
		}
	}
	if app == "" {
		return "", timeoutS
	}
	est := sessionEstimate(kind, timeoutS, cards, gpuType)
	sb := appBudgets(sub, app)
	check := func(b computeBudget, scope, wf string) string {
		if b.empty() {
			return ""
		}
		s := usageSpent(sub, app, wf, b.since(time.Now()))
		return budgetWords(b, budgetSpend{GPUS: s.GPUS, CPUS: s.CPUS, USD: s.USD}, est, scope)
	}
	if why := check(sb.App, budgetScope(app), ""); why != "" {
		return why + ". Ask for a shorter timeout_s, or raise the budget.", 0
	}
	if wb, ok := sb.Workflows[workflow]; ok && workflow != "" {
		if why := check(wb, "The "+workflow+" workflow's budget", workflow); why != "" {
			return why + ". Ask for a shorter timeout_s, or raise the budget.", 0
		}
	}
	return "", timeoutS
}

// sessionUsageInto adds the caller's sessions to a usage summary (usageSpent).
func sessionUsageInto(s *spent, sub, app, workflow string, t time.Time) {
	if !sandboxSessionsOn() {
		return
	}
	cpu, gpu, usd := sessionSpent(sub, app, workflow, t)
	if cpu == 0 && gpu == 0 {
		return
	}
	s.CPUS, s.GPUS, s.USD = s.CPUS+cpu, s.GPUS+gpu, s.USD+usd
	if gpu > 0 {
		s.ByDevice["GPU"] += gpu
	}
	if cpu > 0 {
		s.ByDevice["CPU"] += cpu
	}
	s.ByInstrument["sandbox sessions"] = gin.H{"gpu_s": gpu, "cpu_s": cpu,
		"cost_usd": math.Round(usd*1e6) / 1e6, "runs": 0}
}

// ── Ending ───────────────────────────────────────────────────────────────

// endSession ends a session once (a guarded update: of two replicas, one wins),
// charges it, and deletes its sandbox. false: it had ended already.
func endSession(s *models.SandboxSession, reason string) bool {
	now := time.Now()
	upd := map[string]any{"ended_at": now, "end_reason": fleetClip(reason, 300), "status": "ended"}
	if s.Measure == "" {
		ended := *s
		ended.EndedAt = &now
		cpu, gpu, usd := sessionUse(&ended, now)
		usd = math.Round(usd*1e6) / 1e6
		upd["cpu_s"], upd["gpu_s"], upd["cost_usd"] = cpu, gpu, usd
		s.CPUS, s.GPUS, s.CostUSD = &cpu, &gpu, &usd
	}
	res := common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", s.ID).Updates(upd)
	if res.Error != nil || res.RowsAffected == 0 {
		return false
	}
	s.EndedAt, s.EndReason, s.Status = &now, reason, "ended"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sessionKillNative(ctx, s); err != nil {
		log.Printf("[sandbox-session] %s: delete: %v (retrying)", s.ID, err)
		go sessionKillRetry(*s)
	}
	return true
}

// sessionKillRetryAfter: the waits between further delete attempts. The row is
// already ended and charged, so a box that outlives it runs on lum.id's
// account until the service's own lifetime (the session's timeout + 60 s)
// reaps it; the retries keep that window short. A var so tests need not wait.
var sessionKillRetryAfter = []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute}

func sessionKillRetry(s models.SandboxSession) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[sandbox-session] %s: delete retry panicked: %v", s.ID, r)
		}
	}()
	for i, wait := range sessionKillRetryAfter {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := sessionKillNative(ctx, &s)
		cancel()
		if err == nil {
			log.Printf("[sandbox-session] %s: deleted on retry %d", s.ID, i+1)
			return
		}
		log.Printf("[sandbox-session] %s: delete retry %d: %v", s.ID, i+1, err)
	}
	log.Printf("[sandbox-session] %s: delete gave up; its own lifetime reaps it", s.ID)
}

// sessionLive: whether a session row is still open (unknown counts as not: the caller then cleans up).
func sessionLive(id string) bool {
	var n int64
	if err := common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", id).Count(&n).Error; err != nil {
		return false
	}
	return n > 0
}

func sessionKillNative(ctx context.Context, s *models.SandboxSession) error {
	if s.Native == "" {
		return nil
	}
	if s.Executor == sessionExecutorSbxctl {
		site, ok := sbxctlSiteFor(s.Site)
		if !ok {
			return fmt.Errorf("site %s is not configured", s.Site)
		}
		return site.del(ctx, s.Native)
	}
	return sessionSbx().killNow(ctx, s.Native)
}

// runEnded: whether the run a session was opened for is over. A scheduler run
// is its run credential (revoked when the run hands it back, or expired); a
// command measurement's run ("cmd:<key>") is its measurement. Unknown = no.
func runEnded(runID string) bool {
	if runID == "" {
		return false
	}
	if key := strings.TrimPrefix(runID, appCommandRunPrefix); key != runID {
		var row models.MeasureResult
		if common.DB.Select("status").First(&row, "mkey = ?", key).Error != nil {
			return false
		}
		return row.Status != "queued" && row.Status != "running"
	}
	var rc models.RunCredential
	if common.DB.Select("revoked_at, expires_at").First(&rc, "id = ?", runID).Error != nil {
		return false
	}
	return rc.RevokedAt != nil || time.Now().After(rc.ExpiresAt)
}

// sessionReap ends what is past its time or whose run ended: every open
// session, or one person's (sub != "") — the sweep on their own reads.
func sessionReap(sub string) int {
	q := common.DB.Where("ended_at IS NULL")
	if sub != "" {
		q = q.Where("user_sub = ?", sub)
	}
	var open []models.SandboxSession
	q.Limit(500).Find(&open)
	n, now := 0, time.Now()
	for i := range open {
		s := &open[i]
		switch {
		case now.After(s.ExpiresAt):
			if endSession(s, "its time ran out") {
				n++
			}
		case s.Measure == "" && runEnded(s.RunID):
			if endSession(s, "the run it was made for ended") {
				n++
			}
		}
	}
	return n
}

// StartSandboxSessionReaper: every minute, on every replica (endSession's
// guarded update makes two replicas agree). Off with the feature.
func StartSandboxSessionReaper() {
	if !sandboxSessionsOn() && !measureDispatchConfigured() {
		return
	}
	go func() {
		for {
			time.Sleep(sessionReapEvery)
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[sandbox-session] reaper panicked: %v", r)
					}
				}()
				if n := sessionReap(""); n > 0 {
					log.Printf("[sandbox-session] reaped %d", n)
				}
			}()
		}
	}()
	log.Printf("[sandbox-session] reaper every %v", sessionReapEvery)
}

// ── Routes ───────────────────────────────────────────────────────────────

// refuse: a refusal in words, in the usual envelope plus {error, words}.
func refuse(c *gin.Context, status int, slug, words string) {
	c.JSON(status, gin.H{"ret_code": 1000 + status, "message": words, "error": slug, "words": words})
}

// sessionsGate: the caller, or a refusal already sent. A command service's
// bearer (aud lumid-measure: a grader running AS the caller) is let in too, but
// only while its measurement is queued or running, and only to its own
// sandboxes (commandRunOf): a grader that must run untrusted work, such as the
// patch it scores, does so in a sandbox of the caller's, never on the
// scheduler. Its sandboxes carry run id "cmd:<key>", so the reaper ends them
// once the measurement settles (runEnded).
func sessionsGate(c *gin.Context) (string, bool) {
	sub, authed := measureCaller(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return "", false
	}
	run := commandRunOf(c)
	if run == "" && !isIdentityCaller(c) {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return "", false
	}
	if run != "" {
		if why := commandSpendRefusal(run); why != "" {
			refuse(c, http.StatusUnauthorized, "ended", "This command's measurement has ended, so it may not use "+
				"sandboxes as its caller any more.")
			return "", false
		}
	}
	if !sandboxSessionsOn() {
		refuse(c, http.StatusServiceUnavailable, "disabled", "Sandbox sessions are not turned on here yet.")
		return "", false
	}
	return sub, true
}

type sessionCreateBody struct {
	Kind       string `json:"kind"`
	Template   string `json:"template"`
	Image      string `json:"image"`
	GPUProduct string `json:"gpu_product"`
	TimeoutS   int    `json:"timeout_s"`
	App        string `json:"app"`
	RunID      string `json:"run_id"`
	Purpose    string `json:"purpose"`
	Ports      []int  `json:"ports"`
	StartCmd   string `json:"start_cmd"`
	Share      string `json:"share"` // a GPU template's: card (default) | third
}

// callerRunClaims: the run claims of the request's bearer (a run's scheduler
// bearer names its run), or nil.
func callerRunClaims(c *gin.Context) *common.RunClaims {
	tok := bearerToken(c)
	if strings.Count(tok, ".") != 2 {
		return nil
	}
	cl, err := common.VerifyIdentityJWT(tok)
	if err != nil || (cl.RunID == "" && cl.App == "") {
		return nil
	}
	rc := cl.RunClaims
	return &rc
}

func newSessionID() string {
	h, err := randHex(16)
	if err != nil {
		h = fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return sessionIDPrefix + h
}

// MeSandboxCreate: POST /me/sandboxes.
func MeSandboxCreate(c *gin.Context) {
	sub, okGate := sessionsGate(c)
	if !okGate {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var b sessionCreateBody
	if err := c.ShouldBindJSON(&b); err != nil {
		refuse(c, http.StatusBadRequest, "bad_request", "The request is not a sandbox request: "+fleetClip(err.Error(), 200))
		return
	}
	workflow := ""
	if cl := commandBearerClaims(c); cl != nil {
		// A grader's sandbox is its measurement's: run id "cmd:<key>" (the reaper
		// ends it with the measurement), on the caller's app and workflow budget.
		b.RunID, b.App, workflow = cl.RunID, cl.App, cl.Loop
	} else if rc := callerRunClaims(c); rc != nil {
		// The run's own bearer: the session is that run's, whatever the body says.
		if rc.RunID != "" {
			b.RunID = rc.RunID
		}
		if rc.App != "" {
			b.App = rc.App
		}
		workflow = rc.Loop
	}
	b.Kind = strings.ToLower(strings.TrimSpace(b.Kind))
	if b.Kind != "cpu" && b.Kind != "gpu" {
		refuse(c, http.StatusBadRequest, "bad_request", "kind is cpu or gpu.")
		return
	}
	if b.App == "" || !fleetLabelRe.MatchString(b.App) {
		refuse(c, http.StatusBadRequest, "bad_request", "app names the app the sandbox is for (letters, digits, - _ .).")
		return
	}
	if len(b.RunID) > 200 || len(b.Purpose) > 300 || len(b.StartCmd) > 64<<10 {
		refuse(c, http.StatusBadRequest, "bad_request", "run_id, purpose or start_cmd is too long.")
		return
	}
	maxT := sessionMaxTimeout(b.Kind)
	if b.TimeoutS <= 0 {
		refuse(c, http.StatusBadRequest, "bad_request", fmt.Sprintf("timeout_s is how long the sandbox may "+
			"live, in seconds (60 to %d).", maxT))
		return
	}
	timeout := min(max(b.TimeoutS, 60), maxT)

	sessionReap(sub)
	why, minutesLeft := sessionQuotaRefusal(sub, b.Kind)
	if why != "" {
		refuse(c, http.StatusTooManyRequests, "quota", why)
		return
	}
	if minutesLeft > 0 && float64(timeout) > minutesLeft*60 {
		timeout = int(minutesLeft * 60) // what is left of today's minutes bounds it
	}
	cards, gpuType := sessionRequestCards(b)
	why, timeout = sessionBudgetRefusal(sub, b.App, workflow, b.Kind, timeout, cards, gpuType)
	if why != "" {
		refuse(c, http.StatusPaymentRequired, "budget", why)
		return
	}
	row := models.SandboxSession{ID: newSessionID(), UserSub: sub, Kind: b.Kind, App: b.App,
		Workflow: fleetClip(workflow, 128), RunID: b.RunID, Purpose: b.Purpose, Status: "starting",
		ExpiresAt: time.Now().Add(time.Duration(timeout) * time.Second)}
	if b.Kind == "cpu" {
		sessionCreateCPU(c, &row, b)
		return
	}
	sessionCreateGPU(c, &row, b)
}

func sessionCreateCPU(c *gin.Context, row *models.SandboxSession, b sessionCreateBody) {
	tpls := sessionTemplates()
	if b.Template == "" && len(tpls) > 0 {
		b.Template = tpls[0]
	}
	allowed := false
	for _, t := range tpls {
		allowed = allowed || t == b.Template
	}
	if !allowed {
		refuse(c, http.StatusBadRequest, "bad_request", fmt.Sprintf("template %q is not offered; the templates "+
			"are: %s.", b.Template, strings.Join(tpls, ", ")))
		return
	}
	acct := sessionSbx()
	if acct.Key == "" {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "CPU sandboxes are not set up here yet.")
		return
	}
	row.Executor, row.Template, row.VCPU = sessionExecutorSbx, b.Template, sessionVCPU()
	if err := common.DB.Create(row).Error; err != nil {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "The sandbox could not be recorded; try again.")
		return
	}
	ctx, cancel := context.WithTimeout(createContext(c), 90*time.Second)
	defer cancel()
	life := int(time.Until(row.ExpiresAt).Seconds()) + 60 // the service reaps it even if lum.id does not
	box, err := acct.create(ctx, b.Template, life, map[string]string{"lumid_session": row.ID, "app": row.App})
	if err != nil {
		words := "No CPU sandbox could be started right now (the sandbox service did not answer). Try again in a minute."
		if e, isCode := err.(*sbxCreateError); isCode {
			words = fmt.Sprintf("The sandbox service refused to start a CPU sandbox right now (HTTP %d). Try again "+
				"in a few minutes.", e.Code)
		}
		endSession(row, "it could not be started")
		go sessionSweepUnrecorded(acct, row.ID)
		refuse(c, http.StatusServiceUnavailable, "no_capacity", words)
		return
	}
	sessionSbxReady(c, acct, row, box, nil)
}

// sessionSweepAfter: when a failed create's session is looked for again. A
// create lum.id gave up on (its own bound ran out while a cold host loaded the
// template) can still start the box minutes later, tagged with the session's id
// but recorded nowhere; each sweep kills any such box. It would otherwise hold
// a card, unbilled and outside the lent-card count, until its own timeout.
var sessionSweepAfter = []time.Duration{30 * time.Second, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

func sessionSweepUnrecorded(acct sbxAccount, sessionID string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[sandbox-session] %s: sweep panicked: %v", sessionID, r)
		}
	}()
	start := time.Now()
	for _, at := range sessionSweepAfter {
		time.Sleep(time.Until(start.Add(at)))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		ids, err := acct.findByTag(ctx, "lumid_session", sessionID)
		for _, id := range ids {
			if kerr := acct.killNow(ctx, id); kerr == nil {
				log.Printf("[sandbox-session] %s: killed box %s that started after its create was given up", sessionID, id)
			}
		}
		cancel()
		if err != nil {
			log.Printf("[sandbox-session] %s: sweep: %v", sessionID, err)
		}
	}
}

// createContext: a runmesh create outlives the caller hanging up. A client
// that gives up (the onboarding app waits 90 s for a GPU) would otherwise
// abort the call after runmesh had started the box, and the row would end
// with no box id to kill: a card held, unbilled and outside the lent-card
// count, until the box's own timeout. Finished, the box is recorded on its
// row, and the reaper ends it with its run or its time.
func createContext(c *gin.Context) context.Context {
	return context.WithoutCancel(c.Request.Context())
}

// sessionSbxReady records a runmesh sandbox on its session and answers the
// creator with envd's address and token (the only time the token leaves).
func sessionSbxReady(c *gin.Context, acct sbxAccount, row *models.SandboxSession, box sbxBox, more gin.H) {
	enc, encErr := common.EncryptGrant(box.Token)
	if encErr != nil {
		enc = "" // POST …/exec then says it cannot run commands; the app still has envd
	}
	row.Native, row.EnvdURL, row.EnvdToken, row.Status = box.ID, box.EnvdURL, enc, "ready"
	// Guarded: a DELETE while create was in flight ended the row with no box to kill. Then this box is
	// nobody's, so it goes now rather than living, unbilled and outside every limit, until its timeout.
	res := common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", row.ID).Updates(map[string]any{
		"native": box.ID, "envd_url": box.EnvdURL, "envd_token": enc, "status": "ready"})
	if res.Error != nil || res.RowsAffected == 0 {
		acct.kill(box)
		refuse(c, http.StatusConflict, "gone", "This sandbox was ended while it was starting, so it was not kept.")
		return
	}
	out := gin.H{"id": row.ID, "kind": row.Kind, "executor": sessionExecutorSbx,
		"expires_at": row.ExpiresAt.UTC().Format(time.RFC3339), "envd_url": box.EnvdURL,
		"envd_access_token": box.Token}
	for k, v := range more {
		out[k] = v
	}
	ok(c, "", out)
}

// sessionCreateGPUSbx: a GPU session on the runmesh GPU hosts, by template.
// Same shape as a CPU session (envd address + token; exec and DELETE as CPU).
// Its card is a whole one or a third; at most sessionSbxGPUCards cards are
// lent to Lumid apps at once. No ports are published yet, so the work runs
// in batch inside the sandbox.
func sessionCreateGPUSbx(c *gin.Context, row *models.SandboxSession, b sessionCreateBody) {
	tpls := sessionGPUTemplates()
	allowed := false
	for _, t := range tpls {
		allowed = allowed || t == b.Template
	}
	if !allowed {
		refuse(c, http.StatusBadRequest, "bad_request", fmt.Sprintf("GPU template %q is not offered; the GPU "+
			"templates are: %s.", b.Template, strings.Join(tpls, ", ")))
		return
	}
	if len(b.Ports) > 0 || strings.TrimSpace(b.StartCmd) != "" {
		refuse(c, http.StatusBadRequest, "bad_request", "GPU sandboxes made from a template publish no ports yet, "+
			"so they start no server: run the work in batch with POST /me/sandboxes/<id>/exec.")
		return
	}
	if strings.TrimSpace(b.Image) != "" || strings.TrimSpace(b.GPUProduct) != "" {
		refuse(c, http.StatusBadRequest, "bad_request", "Ask for a GPU template or an image, not both "+
			"(a template runs on the runmesh GPU hosts, an image on sandbox-control).")
		return
	}
	share := strings.ToLower(strings.TrimSpace(b.Share))
	if share == "" {
		share = "card"
	}
	sh, known := sessionGPUShares[share]
	if !known {
		refuse(c, http.StatusBadRequest, "bad_request", "share is card (a whole GPU) or third (a third of one).")
		return
	}
	acct := sessionSbx()
	if acct.Key == "" {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "GPU sandboxes are not set up here yet.")
		return
	}
	cards := sessionSbxGPUCards()
	busy := func() string {
		return fmt.Sprintf("All %s GPU cards lent to Lumid apps are busy; try again in a few minutes.",
			strconv.FormatFloat(cards, 'f', -1, 64))
	}
	size := sessionGPUSize(b.Template)
	row.Executor, row.Template, row.VCPU = sessionExecutorSbx, b.Template, sizeVCPU(size, sessionVCPU())
	row.GPUs, row.GPUShare = 1, sh.cards
	row.GPUType = envStr("SANDBOX_SESSION_SBX_GPU_TYPE", "RTX PRO 4000")
	if err := common.DB.Create(row).Error; err != nil {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "The sandbox could not be recorded; try again.")
		return
	}
	// Counted with this row in it, so two replicas creating at once cannot both fit past the cap.
	if sessionSbxCardsInUse() > cards+1e-9 {
		endSession(row, "every lent GPU card was busy")
		refuse(c, http.StatusServiceUnavailable, "no_capacity", busy())
		return
	}
	ctx, cancel := context.WithTimeout(createContext(c), 3*time.Minute)
	defer cancel()
	life := int(time.Until(row.ExpiresAt).Seconds()) + 60 // the service reaps it even if lum.id does not
	box, err := acct.createWith(ctx, b.Template, life, map[string]string{"lumid_session": row.ID, "app": row.App},
		gpuCreateExtra(sh.gpu, size))
	if err != nil {
		words := "No GPU sandbox could be started right now (the sandbox service did not answer). Try again in a minute."
		if e, isCode := err.(*sbxCreateError); isCode {
			switch {
			case e.Slug == "no_capacity" || e.Code == http.StatusServiceUnavailable:
				// The service's own refusal, not lum.id's lent cards (that one comes before the create): a host
				// had no room, or a cold host could not load the template inside the service's start limit.
				words = "No GPU host could start this sandbox right now (none had room, or the host could not load " +
					"it in time). Try again in a few minutes."
			case e.Code == http.StatusForbidden:
				words = "GPU sandboxes are not allowed for this platform account yet; tell the operator."
			default:
				words = fmt.Sprintf("The sandbox service refused to start a GPU sandbox right now (HTTP %d). Try "+
					"again in a few minutes.", e.Code)
			}
		}
		endSession(row, "it could not be started")
		go sessionSweepUnrecorded(acct, row.ID)
		refuse(c, http.StatusServiceUnavailable, "no_capacity", words)
		return
	}
	sessionSbxReady(c, acct, row, box, gin.H{"template": b.Template, "share": share})
}

func gpuCreateExtra(gpu map[string]any, size string) map[string]any {
	extra := map[string]any{"gpu": gpu}
	if size != "" {
		extra["size"] = size
	}
	return extra
}

func sessionCreateGPU(c *gin.Context, row *models.SandboxSession, b sessionCreateBody) {
	if strings.TrimSpace(b.Template) != "" {
		sessionCreateGPUSbx(c, row, b)
		return
	}
	site, configured := sbxctlSiteFor(sessionGPUSite())
	if !configured {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "GPU sandboxes are not set up here yet.")
		return
	}
	tag, ref, found := sessionGPUImage(strings.TrimSpace(b.Image))
	if !found {
		tags := make([]string, 0)
		for t := range sessionGPUImages() {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		refuse(c, http.StatusBadRequest, "bad_request", fmt.Sprintf("image %q is not one a GPU sandbox may run; "+
			"the images are: %s.", b.Image, strings.Join(tags, ", ")))
		return
	}
	if b.GPUProduct != "" && !sessionProductRe.MatchString(b.GPUProduct) {
		refuse(c, http.StatusBadRequest, "bad_request", "gpu_product names a card, e.g. RTX 5080.")
		return
	}
	if len(b.Ports) > 4 {
		refuse(c, http.StatusBadRequest, "bad_request", "A GPU sandbox publishes at most 4 ports.")
		return
	}
	seen := map[int]bool{}
	for _, p := range b.Ports {
		if p < 1 || p > 65535 || p == 22 || seen[p] {
			refuse(c, http.StatusBadRequest, "bad_request", fmt.Sprintf("port %d cannot be published (1-65535, "+
				"not 22, each once).", p))
			return
		}
		seen[p] = true
	}
	token, err := randHex(32)
	if err != nil {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "The sandbox could not be prepared; try again.")
		return
	}
	sum := sha256.Sum256([]byte(token))
	row.Executor, row.Site, row.Image, row.GPUs, row.GPUType = sessionExecutorSbxctl, site.Site, ref, 1, b.GPUProduct
	row.VCPU = float64(measureLimit("SANDBOX_SESSION_GPU_CPU", 4))
	row.Native, row.TokenHash = "sbs-"+row.ID[len(sessionIDPrefix):len(sessionIDPrefix)+16], hex.EncodeToString(sum[:])
	if err := common.DB.Create(row).Error; err != nil {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "The sandbox could not be recorded; try again.")
		return
	}
	spec := map[string]any{"name": row.Native, "image": ref, "cpu": int(row.VCPU),
		"memory_gi": measureLimit("SANDBOX_SESSION_GPU_MEMORY_GI", 16), "gpu": 1,
		"ttl_hours": int(math.Ceil(time.Until(row.ExpiresAt).Hours())), "ports": b.Ports}
	if b.GPUProduct != "" {
		spec["gpu_product"] = b.GPUProduct
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	out, err := site.create(ctx, spec)
	if err != nil {
		endSession(row, "it could not be started")
		card := "GPU"
		if b.GPUProduct != "" {
			card = b.GPUProduct
		}
		words := fmt.Sprintf("No %s could be started at %s right now (%s). Try again in a few minutes.", card,
			site.Site, sessionErrWords(err))
		refuse(c, http.StatusServiceUnavailable, "no_capacity", words)
		return
	}
	urls := map[string]string{}
	if ports, isList := out["ports"].([]any); isList {
		for _, p := range ports {
			m, _ := p.(map[string]any)
			cp, _ := m["container_port"].(float64)
			np, _ := m["node_port"].(float64)
			if cp > 0 && np > 0 {
				urls[strconv.Itoa(int(cp))] = sessionGPUURL(int(np))
			}
		}
	}
	uj, _ := json.Marshal(urls)
	row.URLs = string(uj)
	common.DB.Model(&models.SandboxSession{}).Where("id = ?", row.ID).Update("urls", row.URLs)
	// A DELETE while create was in flight found no box yet (404 = gone). Once create has answered, a later
	// DELETE finds it, so this one check closes the window.
	if !sessionLive(row.ID) {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := site.del(dctx, row.Native); err != nil {
			log.Printf("[sandbox-session] %s: delete after an end during create: %v", row.ID, err)
		}
		refuse(c, http.StatusConflict, "gone", "This sandbox was ended while it was starting, so it was not kept.")
		return
	}
	go sessionGPUStart(*row, site, b.StartCmd, token)
	ok(c, "", gin.H{"id": row.ID, "kind": "gpu", "executor": sessionExecutorSbxctl, "status": "starting",
		"expires_at": row.ExpiresAt.UTC().Format(time.RFC3339), "urls": urls, "token": token, "image": tag})
}

// sessionErrWords: sandbox-control's own words for a refusal, else a short reason.
func sessionErrWords(err error) string {
	if e, isCtl := err.(*sbxctlError); isCtl {
		if e.Detail != "" {
			return e.Detail
		}
		return fmt.Sprintf("HTTP %d", e.Code)
	}
	return "the GPU sandbox service did not answer"
}

// sessionGPUReady: how long a GPU box may take to start (an image pull).
func sessionGPUReady() time.Duration {
	return time.Duration(measureLimit("SANDBOX_SESSION_GPU_READY_S", 900)) * time.Second
}

// sessionGPUStart waits for the box, then starts the server (when asked) with
// the session's token in its env. A box that never starts is ended.
func sessionGPUStart(row models.SandboxSession, site sbxctlSite, startCmd, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), sessionGPUReady()+time.Minute)
	defer cancel()
	if err := site.waitRunning(ctx, row.Native, sessionGPUReady()); err != nil {
		common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", row.ID).Update("status", "failed")
		endSession(&row, "it did not start: "+fleetClip(sessionErrWords(err), 200))
		return
	}
	if strings.TrimSpace(startCmd) != "" {
		cmd := "export SANDBOX_SESSION_TOKEN=" + shQuote(token) + "; cd ~ 2>/dev/null; " + startCmd
		if _, err := site.exec(ctx, row.Native, cmd, true, 60); err != nil {
			common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", row.ID).Update("status", "failed")
			endSession(&row, "its server could not be started: "+fleetClip(sessionErrWords(err), 200))
			return
		}
	}
	common.DB.Model(&models.SandboxSession{}).Where("id = ? AND ended_at IS NULL", row.ID).Update("status", "ready")
}

// commandRunOf: "cmd:<key>" when the request carries a command service's
// bearer, else "". Such a bearer reaches only the sandboxes it made.
func commandRunOf(c *gin.Context) string {
	if cl := commandBearerClaims(c); cl != nil {
		return cl.RunID
	}
	return ""
}

// isIdentityCaller: the bearer is one of lum.id's own credentials (session,
// JWT of an identity audience, PAT) — what these routes took before graders.
func isIdentityCaller(c *gin.Context) bool {
	_, ok := currentUserID(c)
	return ok
}

// sessionOwned: the caller's own session by id (a measurement's is nobody's here).
// A command bearer's: only one it made.
func sessionOwned(c *gin.Context, sub string) (*models.SandboxSession, bool) {
	id := c.Param("id")
	var row models.SandboxSession
	q := common.DB.Where("id = ? AND user_sub = ? AND measure = ''", id, sub)
	if run := commandRunOf(c); run != "" {
		q = q.Where("run_id = ?", run)
	}
	if !sandboxSessionIDRe.MatchString(id) || q.First(&row).Error != nil {
		refuse(c, http.StatusNotFound, "not_found", "You have no sandbox with that id.")
		return nil, false
	}
	return &row, true
}

// MeSandboxList: GET /me/sandboxes — the caller's open sessions.
func MeSandboxList(c *gin.Context) {
	sub, okGate := sessionsGate(c)
	if !okGate {
		return
	}
	sessionReap(sub)
	var rows []models.SandboxSession
	q := common.DB.Where("user_sub = ? AND measure = '' AND ended_at IS NULL", sub)
	if run := commandRunOf(c); run != "" {
		q = q.Where("run_id = ?", run)
	}
	q.Order("created_at").Find(&rows)
	out := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		out = append(out, gin.H{"id": r.ID, "kind": r.Kind, "app": r.App, "run_id": r.RunID, "purpose": r.Purpose,
			"status": r.Status, "created_at": r.CreatedAt.UTC().Format(time.RFC3339),
			"expires_at": r.ExpiresAt.UTC().Format(time.RFC3339)})
	}
	ok(c, "", gin.H{"sandboxes": out})
}

// MeSandboxDelete: DELETE /me/sandboxes/:id.
func MeSandboxDelete(c *gin.Context) {
	sub, okGate := sessionsGate(c)
	if !okGate {
		return
	}
	row, found := sessionOwned(c, sub)
	if !found {
		return
	}
	endSession(row, "closed by its owner")
	ok(c, "", gin.H{"ok": true})
}

type sessionExecBody struct {
	Cmd        string `json:"cmd"`
	Background bool   `json:"background"`
	TimeoutS   int    `json:"timeout_s"`
}

// MeSandboxExec: POST /me/sandboxes/:id/exec.
func MeSandboxExec(c *gin.Context) {
	sub, okGate := sessionsGate(c)
	if !okGate {
		return
	}
	row, found := sessionOwned(c, sub)
	if !found {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20+4096)
	var b sessionExecBody
	if err := c.ShouldBindJSON(&b); err != nil || strings.TrimSpace(b.Cmd) == "" {
		refuse(c, http.StatusBadRequest, "bad_request", "cmd is the shell command to run (at most 1 MiB).")
		return
	}
	if b.TimeoutS <= 0 {
		b.TimeoutS = 120
	}
	if b.TimeoutS > sessionExecMaxS {
		refuse(c, http.StatusBadRequest, "bad_request", "timeout_s is at most 600; run a longer command with background: true.")
		return
	}
	if row.EndedAt == nil && time.Now().After(row.ExpiresAt) {
		endSession(row, "its time ran out")
	}
	if row.EndedAt != nil {
		refuse(c, http.StatusConflict, "ended", "That sandbox has ended ("+row.EndReason+"); make a new one.")
		return
	}
	if row.Executor == sessionExecutorSbxctl {
		sessionExecGPU(c, row, b)
		return
	}
	sessionExecCPU(c, row, b)
}

func sessionExecGPU(c *gin.Context, row *models.SandboxSession, b sessionExecBody) {
	site, configured := sbxctlSiteFor(row.Site)
	if !configured {
		refuse(c, http.StatusServiceUnavailable, "no_capacity", "GPU sandboxes are not set up here any more.")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Duration(b.TimeoutS+60)*time.Second)
	defer cancel()
	r, err := site.exec(ctx, row.Native, b.Cmd, b.Background, b.TimeoutS)
	if err != nil {
		if sbxctlNotRunningYet(err) {
			refuse(c, http.StatusConflict, "starting", "The GPU sandbox is still starting; try again in a minute.")
			return
		}
		refuse(c, http.StatusBadGateway, "exec_failed", "The command could not be run: "+sessionErrWords(err))
		return
	}
	if b.Background {
		ok(c, "", gin.H{"pid": r.PID, "started": true})
		return
	}
	ok(c, "", gin.H{"exit_code": r.ExitCode, "stdout": r.Stdout, "stderr": r.Stderr, "timed_out": r.TimedOut})
}

func sessionExecCPU(c *gin.Context, row *models.SandboxSession, b sessionExecBody) {
	token, err := common.DecryptGrant(row.EnvdToken)
	if row.EnvdToken == "" || err != nil || row.EnvdURL == "" {
		refuse(c, http.StatusServiceUnavailable, "exec_unavailable", "lum.id cannot run commands in this sandbox; "+
			"use its envd_url with the token you were given.")
		return
	}
	box := sbxBox{ID: row.Native, EnvdURL: row.EnvdURL, Token: token}
	acct := sessionSbx()
	if b.Background {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
		defer cancel()
		log := fmt.Sprintf("/tmp/bg-%d.log", time.Now().UnixMilli())
		r, err := acct.exec(ctx, box, "nohup bash -c "+shQuote(b.Cmd)+" >"+log+" 2>&1 </dev/null & echo $!",
			nil, "", 4096)
		pid, perr := strconv.Atoi(strings.TrimSpace(r.Stdout))
		if err != nil || perr != nil || r.Exit != 0 {
			refuse(c, http.StatusBadGateway, "exec_failed", "The command could not be started in the background.")
			return
		}
		ok(c, "", gin.H{"pid": pid, "started": true, "log": log})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Duration(b.TimeoutS+20)*time.Second)
	defer cancel()
	t0 := time.Now()
	r, err := acct.exec(ctx, box, fmt.Sprintf("timeout -k 5 %d bash -c %s", b.TimeoutS, shQuote(b.Cmd)), nil, "",
		sessionOutputCap)
	if err != nil {
		refuse(c, http.StatusBadGateway, "exec_failed", "The command could not be run in the sandbox (it may have ended).")
		return
	}
	timedOut := r.TimedOut || ((r.Exit == 124 || r.Exit == 137) && time.Since(t0).Seconds() >= float64(b.TimeoutS)-0.5)
	var code any = r.Exit
	if r.Exit < 0 || r.TimedOut {
		code = nil
	}
	ok(c, "", gin.H{"exit_code": code, "stdout": r.Stdout, "stderr": r.Stderr, "timed_out": timedOut,
		"stdout_truncated": r.StdoutOver, "stderr_truncated": r.StderrOver})
}
