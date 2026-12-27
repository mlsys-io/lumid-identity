package handler

// Every sandbox run, on lum.id/code:
//
//	GET /api/v1/me/code/sandbox-runs?limit=&cursor=&sort=&order=&type=&state=&site=&started_by=&q=
//	GET /api/v1/me/code/sandbox-stats
//
// A person sees their own; a lum.id admin (isAdminRole, the role /code already
// uses) sees everyone's. The broker filters, searches and sorts the rows in
// that scope; only identity knows emails, so for an admin who searches or sorts
// by person it sends them along. The rows come from the broker's read-only view
// (lumid-broker docs/sbx/runs-view.md) with SBX_RUNS_VIEW_TOKEN, a token that
// opens nothing else; the broker applies the scope we ask for. Identity adds
// what only it knows: which person each sandbox it made under a service
// account was for (sandbox_sessions), and names for user ids.
//
// The answer is built field by field from typed structs: nothing the broker
// might add later reaches a browser by accident.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	sbxRunsTimeout = 20 * time.Second
	sbxRunsMaxBody = 8 << 20
)

type sbxRunsSession struct {
	Native, UserSub, Measure string
}

// sbxRunsSessionsFn reads the sandboxes identity made for people; sub "" =
// everyone's. A variable so tests run without a database.
var sbxRunsSessionsFn = func(ctx context.Context, sub string) ([]sbxRunsSession, error) {
	q := common.DB.WithContext(ctx).Model(&models.SandboxSession{}).
		Select("native", "user_sub", "measure").
		Where("executor = ? AND native <> ''", sessionExecutorSbx)
	if sub != "" {
		q = q.Where("user_sub = ?", sub)
	}
	var out []sbxRunsSession
	err := q.Order("created_at DESC").Limit(100_000).Scan(&out).Error
	return out, err
}

// sbxRunsNamesFn maps user ids without dashes to emails.
var sbxRunsNamesFn = func(ctx context.Context, hexSubs []string) (map[string]string, error) {
	out := map[string]string{}
	if len(hexSubs) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(hexSubs))
	for _, h := range hexSubs {
		ids = append(ids, dashedSub(h))
	}
	var users []models.User
	if err := common.DB.WithContext(ctx).Select("id", "email").Where("id IN ?", ids).Find(&users).Error; err != nil {
		return nil, err
	}
	for _, u := range users {
		out[strings.ReplaceAll(u.ID, "-", "")] = u.Email
	}
	return out, nil
}

// sbxRunsEmailsFn maps every user id without dashes to its email, for an
// admin's search and sort by person. A variable so tests run without a database.
var sbxRunsEmailsFn = func(ctx context.Context) (map[string]string, error) {
	var users []models.User
	if err := common.DB.WithContext(ctx).Select("id", "email").Limit(100_000).Find(&users).Error; err != nil {
		return nil, err
	}
	out := make(map[string]string, len(users))
	for _, u := range users {
		out[strings.ReplaceAll(u.ID, "-", "")] = u.Email
	}
	return out, nil
}

// sbxRunsQuery is the list's filter and order params and what each may hold;
// nil = free text. The broker checks them again.
var sbxRunsQuery = map[string][]string{
	"sort":       {"created", "who", "started_by", "type", "size", "where", "duration", "state", "cost", "sandbox"},
	"order":      {"asc", "desc"},
	"type":       {"cpu", "gpu", "docker"},
	"state":      {"running", "paused", "ok", "failed", "waiting", "never_started"},
	"started_by": {"job", "evaluation", "app_session", "app_cycle", "chat", "lumid", "api_key", "console", "ssh", "test", "service"},
	"site":       nil,
	"q":          nil,
}

// errSbxRunsBadQuery is the broker refusing what was asked (an unreadable
// cursor, or one made under another sort): the caller's error, not an outage.
var errSbxRunsBadQuery = errors.New("bad query")

// dashedSub puts a UUID's dashes back.
func dashedSub(h string) string {
	if len(h) != 32 {
		return h
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type sbxRun struct {
	ID        string   `json:"id"`
	CreatedAt string   `json:"created_at"`
	StartedAt *string  `json:"started_at"`
	EndedAt   *string  `json:"ended_at"`
	State     string   `json:"state"`
	EndReason string   `json:"end_reason,omitempty"`
	Outcome   string   `json:"outcome"`
	JobStatus string   `json:"job_status,omitempty"`
	ExitCode  *int     `json:"exit_code,omitempty"`
	AccountID string   `json:"account_id,omitempty"` // admins only
	OwnerSub  string   `json:"owner_sub,omitempty"`  // never sent on; see Who
	Who       string   `json:"who"`                  // email, or "" = no person known
	StartedBy string   `json:"started_by"`
	Job       string   `json:"job,omitempty"`
	App       string   `json:"app,omitempty"`
	Template  string   `json:"template"`
	VCPU      int      `json:"vcpu"`
	MemMiB    int64    `json:"mem_mib"`
	GPUCards  float64  `json:"gpu_cards"`
	GPUModel  string   `json:"gpu_model,omitempty"`
	Site      string   `json:"site,omitempty"`
	Server    string   `json:"server,omitempty"`
	Seconds   float64  `json:"seconds"`
	CostMicro int64    `json:"cost_micro"`
	StartMS   *float64 `json:"start_ms,omitempty"`
	Docker    bool     `json:"docker,omitempty"`    // it was asked to run Docker
	BesideOf  string   `json:"beside_of,omitempty"` // the sandbox it was started beside
	Stack     string   `json:"stack,omitempty"`     // the stack it is a service of
	// Outcome waiting: refused for lack of room; the request and its retries are one entry.
	Tries       int     `json:"tries,omitempty"`
	WaitSeconds float64 `json:"wait_seconds,omitempty"`
}

type sbxBucket struct {
	Key          string  `json:"key"`
	Label        string  `json:"label,omitempty"`
	Runs         int     `json:"runs"`
	Running      int     `json:"running"`
	OK           int     `json:"ok"`
	Failed       int     `json:"failed"`
	SandboxHours float64 `json:"sandbox_hours"`
	VCPUHours    float64 `json:"vcpu_hours"`
	GPUHours     float64 `json:"gpu_hours"`
	CostMicro    int64   `json:"cost_micro"`
}

type sbxWindow struct {
	// Sandboxes that never started, in no other figure. Absent from an older
	// broker, which counts them in Total.
	NeverStarted *int        `json:"never_started,omitempty"`
	Waits        *int        `json:"waits,omitempty"` // waited for room; absent from an older broker
	WaitTries    *int        `json:"wait_tries,omitempty"`
	Total        sbxBucket   `json:"total"`
	ByStarted    []sbxBucket `json:"by_started"`
	BySite       []sbxBucket `json:"by_site"`
	ByServer     []sbxBucket `json:"by_server"`
	ByPerson     []sbxBucket `json:"by_person,omitempty"`
	StartP50MS   *float64    `json:"start_p50_ms"`
	StartP95MS   *float64    `json:"start_p95_ms"`
}

type sbxRunsCaller struct {
	sub    string
	all    bool
	token  string
	owners map[string]string
	// evaluation: sandboxes identity made to measure something.
	evaluation map[string]bool
}

// sbxRunsGate authenticates the caller and decides the scope.
func sbxRunsGate(c *gin.Context) (sbxRunsCaller, bool) {
	who, authed := sbxRosterCallerFn(c)
	if !authed || who.Sub == "" {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return sbxRunsCaller{}, false
	}
	out := sbxRunsCaller{sub: who.Sub, all: who.Admin, owners: map[string]string{}, evaluation: map[string]bool{},
		token: strings.TrimSpace(os.Getenv("SBX_RUNS_VIEW_TOKEN"))}
	// Seeing everyone's is an admin surface: a PAT without an admin scope gets
	// its own only, once that rule is enforced (gateAdminScope).
	if out.all && requireAdminScope() {
		if isPAT, lacks, _ := callerPATLacksAdminScope(c); isPAT && lacks {
			out.all = false
		}
	}
	if out.token == "" {
		fail(c, http.StatusServiceUnavailable, 1503, "sandbox runs are not set up here yet")
		return sbxRunsCaller{}, false
	}
	only := who.Sub
	if out.all {
		only = ""
	}
	sessions, err := sbxRunsSessionsFn(ginReqCtx(c), only)
	if err != nil {
		log.Printf("[sandbox-runs] sessions: %v", err)
		fail(c, http.StatusInternalServerError, 1500, "could not read the sandbox runs")
		return sbxRunsCaller{}, false
	}
	for _, s := range sessions {
		out.owners[s.Native] = s.UserSub
		if s.Measure != "" {
			out.evaluation[s.Native] = true
		}
	}
	return out, true
}

func (who sbxRunsCaller) fetch(ctx context.Context, req map[string]any, out any) error {
	req["viewer_sub"], req["all"], req["owners"] = who.sub, who.all, who.owners
	evaluation := make([]string, 0, len(who.evaluation))
	for id := range who.evaluation {
		evaluation = append(evaluation, id)
	}
	req["evaluation"] = evaluation
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sbxRunsTimeout)
	defer cancel()
	base := strings.TrimRight(envStr("SBX_BROKER_URL", sbxRosterDefaultBase), "/")
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/lumid/sandbox-runs", bytes.NewReader(body))
	if err != nil {
		return errors.New("bad broker url")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Sbx-Runs-Token", who.token)
	resp, err := (&http.Client{}).Do(r)
	if err != nil {
		return err // names the URL only
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest {
		return errSbxRunsBadQuery
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("broker answered " + resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, sbxRunsMaxBody)).Decode(out)
}

func sbxRunsUpstreamFail(c *gin.Context, err error) {
	if errors.Is(err, errSbxRunsBadQuery) {
		fail(c, http.StatusBadRequest, 1001, "bad query or cursor")
		return
	}
	if !errors.Is(err, context.Canceled) {
		log.Printf("[sandbox-runs] broker: %v", err)
	}
	fail(c, http.StatusBadGateway, 1502, "sandbox runs are unavailable right now")
}

// MeCodeSandboxRuns is one page of runs, newest first unless asked otherwise.
func MeCodeSandboxRuns(c *gin.Context) {
	who, okk := sbxRunsGate(c)
	if !okk {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	cursor := c.Query("cursor")
	if len(cursor) > 2048 {
		fail(c, http.StatusBadRequest, 1001, "cursor is too long")
		return
	}
	req := map[string]any{"view": "list", "limit": limit, "cursor": cursor}
	for name, allowed := range sbxRunsQuery {
		v := strings.TrimSpace(c.Query(name))
		if v == "" {
			continue
		}
		if len(v) > 200 || (allowed != nil && !slices.Contains(allowed, v)) {
			fail(c, http.StatusBadRequest, 1001, "bad "+name)
			return
		}
		req[name] = v
	}
	if !who.all && req["sort"] == "who" {
		fail(c, http.StatusBadRequest, 1001, "bad sort")
		return
	}
	if who.all && (req["q"] != nil || req["sort"] == "who") {
		emails, err := sbxRunsEmailsFn(ginReqCtx(c))
		if err != nil {
			log.Printf("[sandbox-runs] emails: %v", err)
			fail(c, http.StatusInternalServerError, 1500, "could not read the sandbox runs")
			return
		}
		req["names"] = emails
	}
	var got struct {
		Runs []sbxRun `json:"runs"`
		Next string   `json:"next"`
		// Absent from a broker that cannot filter; passed on only when present.
		Total  *int `json:"total"`
		Facets *struct {
			Sites     []string `json:"sites"`
			StartedBy []string `json:"started_by"`
		} `json:"facets"`
	}
	if err := who.fetch(ginReqCtx(c), req, &got); err != nil {
		sbxRunsUpstreamFail(c, err)
		return
	}
	var subs []string
	for _, r := range got.Runs {
		if r.OwnerSub != "" {
			subs = append(subs, r.OwnerSub)
		}
	}
	names, err := sbxRunsNamesFn(ginReqCtx(c), subs)
	if err != nil {
		log.Printf("[sandbox-runs] names: %v", err)
		names = map[string]string{}
	}
	me := strings.ReplaceAll(who.sub, "-", "")
	runs := make([]sbxRun, 0, len(got.Runs))
	for _, r := range got.Runs {
		// The broker scopes; a row that is not the caller's never leaves even so.
		if !who.all && r.OwnerSub != me {
			log.Printf("[sandbox-runs] broker returned another person's run %s; dropped", r.ID)
			continue
		}
		if r.OwnerSub != "" {
			if r.Who = names[r.OwnerSub]; r.Who == "" {
				r.Who = "user " + r.OwnerSub[:min(8, len(r.OwnerSub))]
			}
		}
		r.OwnerSub = ""
		if !who.all {
			r.AccountID = ""
		}
		if who.evaluation[r.ID] {
			r.StartedBy = "evaluation"
		}
		runs = append(runs, r)
	}
	c.Header("Cache-Control", "no-store")
	out := gin.H{"runs": runs, "next": got.Next, "all": who.all}
	if got.Total != nil && got.Facets != nil {
		out["total"], out["facets"] = *got.Total, got.Facets
	}
	ok(c, "ok", out)
}

// MeCodeSandboxStats is the statistics over 24 h, 7 d and all time.
func MeCodeSandboxStats(c *gin.Context) {
	who, okk := sbxRunsGate(c)
	if !okk {
		return
	}
	var got struct {
		Windows map[string]sbxWindow `json:"windows"`
		AsOf    string               `json:"as_of"`
	}
	if err := who.fetch(ginReqCtx(c), map[string]any{"view": "stats"}, &got); err != nil {
		sbxRunsUpstreamFail(c, err)
		return
	}
	var subs []string
	for _, w := range got.Windows {
		for _, b := range w.ByPerson {
			if !strings.HasPrefix(b.Key, "acct_") {
				subs = append(subs, b.Key)
			}
		}
	}
	names, err := sbxRunsNamesFn(ginReqCtx(c), subs)
	if err != nil {
		log.Printf("[sandbox-runs] names: %v", err)
		names = map[string]string{}
	}
	for k, w := range got.Windows {
		if !who.all {
			w.ByPerson = nil
		}
		for i, b := range w.ByPerson {
			switch {
			case strings.HasPrefix(b.Key, "acct_"):
				w.ByPerson[i].Label = "Not attributed (" + strings.TrimPrefix(b.Key, "acct_") + ")"
			case names[b.Key] != "":
				w.ByPerson[i].Label = names[b.Key]
			default:
				w.ByPerson[i].Label = "user " + b.Key[:min(8, len(b.Key))]
			}
		}
		got.Windows[k] = w
	}
	c.Header("Cache-Control", "no-store")
	ok(c, "ok", gin.H{"windows": got.Windows, "as_of": got.AsOf, "all": who.all})
}
