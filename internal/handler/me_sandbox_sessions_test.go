package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// ── Fakes: the sandbox service (sbx) and sandbox-control, both running the
// commands they are given for real, in a temp dir per sandbox. ──────────

const (
	testSbxKey   = "plat-key-0123456789"
	testCtlToken = "plat-token-0123456789"
)

type localSbx struct {
	srv      *httptest.Server
	root     string
	mu       sync.Mutex
	creates  int
	kills    int
	refuse   int    // answer creates with this status
	onCreate func() // runs while a create is in flight
	failDels int    // answer this many deletes with 500 first
	lastEnvs map[string]string
	lastCmd  string
	// lastCreate: the body of the newest create; refuseSlug: the code a refusal names.
	lastCreate map[string]any
	refuseSlug string
	// live: boxes the service runs, id -> metadata (listed by GET, removed by DELETE);
	// startAnyway: a refused create still starts its box (a cold host finishing late).
	live        map[string]map[string]string
	startAnyway bool
	lists       int
}

func newLocalSbx(t *testing.T) *localSbx {
	f := &localSbx{root: t.TempDir()}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != testSbxKey {
			w.WriteHeader(403)
			return
		}
		if r.Method == http.MethodGet {
			f.mu.Lock()
			f.lists++
			out := []map[string]any{}
			for id, md := range f.live {
				out = append(out, map[string]any{"id": id, "state": "running", "metadata": md})
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": out})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.creates++
		f.lastCreate = body
		n, refuse, during, slug := f.creates, f.refuse, f.onCreate, f.refuseSlug
		f.mu.Unlock()
		if during != nil {
			during()
		}
		md := map[string]string{}
		if m, isMap := body["metadata"].(map[string]any); isMap {
			for k, v := range m {
				md[k] = fmt.Sprint(v)
			}
		}
		f.mu.Lock()
		if f.live == nil {
			f.live = map[string]map[string]string{}
		}
		if refuse == 0 || f.startAnyway {
			f.live[fmt.Sprintf("sb%d", n)] = md
		}
		f.mu.Unlock()
		if refuse != 0 {
			w.WriteHeader(refuse)
			if slug != "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": slug, "message": "no GPU free"})
			}
			return
		}
		id := fmt.Sprintf("sb%d", n)
		_ = os.MkdirAll(filepath.Join(f.root, id, "home", "user"), 0o755)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "envd_url": f.srv.URL + "/envd/" + id,
			"envd_access_token": "envd-tok-" + id + "-secret"})
	})
	mux.HandleFunc("/api/v1/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.Header.Get("X-API-Key") == testSbxKey {
			f.mu.Lock()
			fail := f.failDels > 0
			if fail {
				f.failDels--
			} else {
				f.kills++
				delete(f.live, strings.TrimPrefix(r.URL.Path, "/api/v1/sandboxes/"))
			}
			f.mu.Unlock()
			if fail {
				w.WriteHeader(500)
				return
			}
		}
		w.WriteHeader(200)
	})
	mux.HandleFunc("/envd/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/envd/")
		id, op, _ := strings.Cut(rest, "/")
		if r.Header.Get("X-Access-Token") != "envd-tok-"+id+"-secret" {
			w.WriteHeader(401)
			return
		}
		home := filepath.Join(f.root, id, "home", "user")
		mapPath := func(p string) string { return strings.ReplaceAll(p, "/home/user", home) }
		switch op {
		case "files":
			p := mapPath(r.URL.Query().Get("path"))
			if r.Method == http.MethodGet {
				b, err := os.ReadFile(p)
				if err != nil {
					w.WriteHeader(404)
					return
				}
				_, _ = w.Write(b)
				return
			}
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			b, _ := io.ReadAll(r.Body)
			_ = os.WriteFile(p, b, 0o644)
			w.WriteHeader(200)
		case "process.Process/Start":
			raw, _ := io.ReadAll(r.Body)
			var start struct {
				Process struct {
					Args []string          `json:"args"`
					Envs map[string]string `json:"envs"`
				} `json:"process"`
			}
			_ = json.Unmarshal(raw[5:], &start)
			cmdText := mapPath(start.Process.Args[1])
			env := []string{"PATH=" + os.Getenv("PATH")}
			envs := map[string]string{}
			for k, v := range start.Process.Envs {
				envs[k] = v
				env = append(env, k+"="+mapPath(v))
			}
			f.mu.Lock()
			f.lastEnvs, f.lastCmd = envs, start.Process.Args[1]
			f.mu.Unlock()
			cmd := exec.CommandContext(r.Context(), "/bin/bash", "-c", cmdText)
			cmd.Env, cmd.Dir = env, home
			var so, se bytes.Buffer
			cmd.Stdout, cmd.Stderr = &so, &se
			_ = cmd.Run()
			w.WriteHeader(200)
			for b := so.Bytes(); len(b) > 0; {
				n := min(len(b), 64<<10)
				w.Write(connectFrame(0, map[string]any{"event": map[string]any{"data": map[string]any{
					"stdout": base64.StdEncoding.EncodeToString(b[:n])}}}))
				b = b[n:]
			}
			if se.Len() > 0 {
				w.Write(connectFrame(0, map[string]any{"event": map[string]any{"data": map[string]any{
					"stderr": base64.StdEncoding.EncodeToString(se.Bytes())}}}))
			}
			code := -1
			if cmd.ProcessState != nil {
				code = cmd.ProcessState.ExitCode()
			}
			w.Write(connectFrame(0, map[string]any{"event": map[string]any{"end": map[string]any{
				"status": "exit status " + strconv.Itoa(code)}}}))
			w.Write(connectFrame(2, map[string]any{}))
		default:
			w.WriteHeader(404)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	t.Setenv("SANDBOX_SESSION_SBX_KEY", testSbxKey)
	t.Setenv("SANDBOX_SESSION_SBX_API", f.srv.URL)
	return f
}

func (f *localSbx) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates, f.kills
}

type localCtl struct {
	srv        *httptest.Server
	root       string
	mu         sync.Mutex
	refuse     int
	notRunning int // the first N execs per box answer 409 "not running yet"
	execs      map[string]int
	commands   []string
	specs      []map[string]any
	deletes    []string
}

func newLocalCtl(t *testing.T, site string) *localCtl {
	f := &localCtl{root: t.TempDir(), execs: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testCtlToken {
			w.WriteHeader(401)
			return
		}
		var spec map[string]any
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.mu.Lock()
		f.specs = append(f.specs, spec)
		refuse := f.refuse
		f.mu.Unlock()
		if refuse != 0 {
			w.WriteHeader(refuse)
			_ = json.NewEncoder(w).Encode(map[string]any{"detail": "no free RTX 5080 at this site"})
			return
		}
		name, _ := spec["name"].(string)
		_ = os.MkdirAll(filepath.Join(f.root, name), 0o755)
		var ports []any
		if ps, ok := spec["ports"].([]any); ok {
			for i, p := range ps {
				ports = append(ports, map[string]any{"container_port": p, "node_port": 30000 + i})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "ports": ports})
	})
	mux.HandleFunc("/api/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testCtlToken {
			w.WriteHeader(401)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/api/sandboxes/")
		name, op, _ := strings.Cut(rest, "/")
		if r.Method == http.MethodDelete {
			f.mu.Lock()
			f.deletes = append(f.deletes, name)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": name})
			return
		}
		if op != "exec" {
			w.WriteHeader(404)
			return
		}
		var b struct {
			Command    string `json:"command"`
			Background bool   `json:"background"`
			TimeoutS   int    `json:"timeout_s"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		f.execs[name]++
		n := f.execs[name]
		f.commands = append(f.commands, b.Command)
		f.mu.Unlock()
		if n <= f.notRunning {
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]any{"detail": name + " is not running yet (it is Pending); run the command once it is Running"})
			return
		}
		dir := filepath.Join(f.root, name)
		cmdText := strings.ReplaceAll(b.Command, "/tmp/lumid", filepath.Join(dir, "tmp", "lumid"))
		if b.Background {
			// Like sandbox-control (C2): the command goes in on stdin, not argv.
			cmd := exec.Command("sh", "-s")
			cmd.Dir, cmd.Stdin = dir, strings.NewReader(cmdText)
			_ = cmd.Start()
			go func() { _ = cmd.Wait() }()
			_ = json.NewEncoder(w).Encode(map[string]any{"pid": cmd.Process.Pid, "started": true, "log": "/tmp/bg.log"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(b.TimeoutS)*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-s")
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(cmdText)
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		_ = cmd.Run()
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"exit_code": code, "stdout": so.String(),
			"stderr": se.String(), "timed_out": ctx.Err() != nil})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	t.Setenv("SANDBOX_SESSION_SBXCTL_URLS", site+"="+f.srv.URL)
	t.Setenv("SANDBOX_SESSION_SBXCTL_TOKEN", testCtlToken)
	old, oldGPU := sbxctlPoll, gpuDispatchPoll
	sbxctlPoll, gpuDispatchPoll = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { sbxctlPoll, gpuDispatchPoll = old, oldGPU })
	return f
}

// captureLog collects everything the process logs during a test.
func captureLog(t *testing.T) *syncBuf {
	b := &syncBuf{}
	prev := log.Writer()
	log.SetOutput(io.MultiWriter(b, prev))
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// ── Setup ────────────────────────────────────────────────────────────────

func sessionRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/me/sandboxes", MeSandboxCreate)
	r.GET("/api/v1/me/sandboxes", MeSandboxList)
	r.POST("/api/v1/me/sandboxes/:id/exec", MeSandboxExec)
	r.DELETE("/api/v1/me/sandboxes/:id", MeSandboxDelete)
	return r
}

// sessionTestSetup: the DB, two users with PATs, sessions on.
func sessionTestSetup(t *testing.T) (ownerPAT, otherPAT, owner, other string) {
	t.Helper()
	_, ownerPAT, otherPAT = fleetTestSetup(t)
	owner, other = subOf(t, ownerPAT), subOf(t, otherPAT)
	t.Setenv("SANDBOX_SESSIONS", "on")
	t.Cleanup(func() { common.DB.Where("user_sub IN ?", []string{owner, other}).Delete(&models.SandboxSession{}) })
	return
}

func sessionCall(t *testing.T, method, path, body, tok string) (int, map[string]any, map[string]any) {
	t.Helper()
	w := fleetServe(t, sessionRouter(), method, path, body, tok)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	return w.Code, data, env
}

// ── C1 tests ─────────────────────────────────────────────────────────────

func TestSandboxSessionsAreOffByDefault(t *testing.T) {
	ownerPAT, _, _, _ := sessionTestSetup(t)
	t.Setenv("SANDBOX_SESSIONS", "")
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300,"app":"a"}`, ownerPAT)
	if code != http.StatusServiceUnavailable || env["error"] != "disabled" {
		t.Fatalf("code=%d env=%v", code, env)
	}
}

func TestCPUSandboxSessionLifecycle(t *testing.T) {
	ownerPAT, otherPAT, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	logs := captureLog(t)

	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"cpu","timeout_s":300,"app":"onboarding","run_id":"r1","purpose":"act"}`, ownerPAT)
	if code != 200 || data["executor"] != "sbx" || data["envd_url"] == "" || data["envd_access_token"] != "envd-tok-sb1-secret" {
		t.Fatalf("create: %d %v %v", code, data, env)
	}
	id, _ := data["id"].(string)
	if !sandboxSessionIDRe.MatchString(id) {
		t.Fatalf("id %q", id)
	}
	if raw, _ := json.Marshal(env); strings.Contains(string(raw), testSbxKey) {
		t.Fatal("the platform key reached the caller")
	}
	var row models.SandboxSession
	common.DB.First(&row, "id = ?", id)
	if row.UserSub != owner || row.EnvdToken == "" || strings.Contains(row.EnvdToken, "secret") {
		t.Fatalf("row = %+v (the envd token must be stored encrypted)", row)
	}

	// Listed for its owner only.
	_, list, _ := sessionCall(t, "GET", "/api/v1/me/sandboxes", "", ownerPAT)
	if l, _ := list["sandboxes"].([]any); len(l) != 1 {
		t.Fatalf("list = %v", list)
	}
	_, list, _ = sessionCall(t, "GET", "/api/v1/me/sandboxes", "", otherPAT)
	if l, _ := list["sandboxes"].([]any); len(l) != 0 {
		t.Fatalf("another user's list = %v", list)
	}

	// Exec runs in it.
	code, out, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"echo hi; echo err >&2; exit 3"}`, ownerPAT)
	if code != 200 || out["stdout"] != "hi\n" || out["stderr"] != "err\n" || out["exit_code"] != float64(3) || out["timed_out"] != false {
		t.Fatalf("exec: %d %v", code, out)
	}
	// A timeout is reported as one.
	code, out, _ = sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"sleep 5","timeout_s":1}`, ownerPAT)
	if code != 200 || out["timed_out"] != true {
		t.Fatalf("exec timeout: %d %v", code, out)
	}
	// Output over 1 MiB is cut at 1 MiB and says so.
	code, out, _ = sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec",
		`{"cmd":"head -c 1500000 /dev/zero | tr '\\0' a"}`, ownerPAT)
	if s, _ := out["stdout"].(string); code != 200 || len(s) != sessionOutputCap || out["stdout_truncated"] != true {
		t.Fatalf("big exec: %d len=%d %v", code, len(s), out["stdout_truncated"])
	}

	// Another user's id is 404, for exec and delete alike.
	for _, m := range []string{"POST /exec", "DELETE "} {
		method, suffix, _ := strings.Cut(m, " ")
		code, _, env := sessionCall(t, method, "/api/v1/me/sandboxes/"+id+suffix, `{"cmd":"true"}`, otherPAT)
		if code != 404 || env["error"] != "not_found" {
			t.Fatalf("%s by another user: %d %v", m, code, env)
		}
	}

	// Delete ends it, kills it, charges it.
	code, out, _ = sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+id, "", ownerPAT)
	if code != 200 || out["ok"] != true {
		t.Fatalf("delete: %d %v", code, out)
	}
	common.DB.First(&row, "id = ?", id)
	if row.EndedAt == nil || row.CostUSD == nil || row.CPUS == nil || *row.CPUS <= 0 {
		t.Fatalf("ended row = %+v", row)
	}
	if _, kills := fake.counts(); kills != 1 {
		t.Fatalf("kills = %d", kills)
	}
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"true"}`, ownerPAT)
	if code != 409 || env["error"] != "ended" {
		t.Fatalf("exec after delete: %d %v", code, env)
	}
	for _, secret := range []string{testSbxKey, "envd-tok-sb1-secret", ownerPAT} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("a secret was logged")
		}
	}
}

func TestCPUSandboxCreateRefused(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	fake.refuse = 402
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300,"app":"a"}`, ownerPAT)
	words, _ := env["words"].(string)
	if code != 503 || env["error"] != "no_capacity" || !strings.Contains(words, "HTTP 402") {
		t.Fatalf("code=%d env=%v", code, env)
	}
	var n int64
	common.DB.Model(&models.SandboxSession{}).Where("user_sub = ? AND ended_at IS NULL", owner).Count(&n)
	if n != 0 {
		t.Fatal("a refused create left an open session")
	}
}

// A DELETE while the create is in flight ends the row with no box to kill. The box that create then
// returns must go too, not live unbilled outside every limit (review of #364, 12-19).
func TestCPUSandboxEndedWhileStartingIsKilled(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	fake.onCreate = func() {
		var open []models.SandboxSession
		common.DB.Where("user_sub = ? AND ended_at IS NULL", owner).Find(&open)
		for i := range open {
			endSession(&open[i], "you ended it")
		}
	}
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300,"app":"a"}`, ownerPAT)
	if code != http.StatusConflict || env["error"] != "gone" || env["envd_access_token"] != nil {
		t.Fatalf("code=%d env=%v", code, env)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fake.mu.Lock()
		kills := fake.kills
		fake.mu.Unlock()
		if kills == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the box create returned was not killed (kills=%d)", kills)
		}
		time.Sleep(20 * time.Millisecond)
	}
	var n int64
	common.DB.Model(&models.SandboxSession{}).Where("user_sub = ? AND (ended_at IS NULL OR status = 'ready')", owner).Count(&n)
	if n != 0 {
		t.Fatal("the ended session was brought back to ready")
	}
}

func TestSandboxQuotaAndBudgetRefusals(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	t.Setenv("SANDBOX_SESSION_CPU_LIVE", "1")
	body := `{"kind":"cpu","timeout_s":300,"app":"a"}`
	if code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT); code != 200 {
		t.Fatalf("first: %d %v", code, env)
	}
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT)
	if words, _ := env["words"].(string); code != 429 || env["error"] != "quota" || !strings.Contains(words, "1 CPU sandboxes open") {
		t.Fatalf("over the live cap: %d %v", code, env)
	}
	// Daily minutes: an hour already used today, a 30-minute cap.
	t.Setenv("SANDBOX_SESSION_CPU_LIVE", "10")
	t.Setenv("SANDBOX_SESSION_CPU_DAILY_MIN", "30")
	past := time.Now().Add(-90 * time.Minute)
	ended := time.Now().Add(-30 * time.Minute)
	common.DB.Create(&models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		VCPU: 2, Status: "ended", CreatedAt: past, ExpiresAt: ended, EndedAt: &ended})
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT)
	if words, _ := env["words"].(string); code != 429 || !strings.Contains(words, "30 CPU sandbox minutes") {
		t.Fatalf("over the daily minutes: %d %v", code, env)
	}
	// Budget: today's sandbox dollars are spent. The budget counts sessions made since UTC
	// midnight, so the session above (90 min ago) is yesterday's between 00:00 and 01:30 UTC
	// (CI failed there on 2026-12-20). Seed one that is always today's, and a cap it exceeds.
	now := time.Now()
	start := now.Add(-30 * time.Minute)
	if day := now.UTC().Truncate(24 * time.Hour); start.Before(day) {
		start = day
	}
	common.DB.Create(&models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		VCPU: 2, Status: "ended", CreatedAt: start, ExpiresAt: now, EndedAt: &now})
	t.Setenv("SANDBOX_SESSION_CPU_DAILY_MIN", "100000")
	t.Setenv("SANDBOX_SESSION_DAILY_USD", "0.000000001")
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT)
	if words, _ := env["words"].(string); code != 402 || env["error"] != "budget" || !strings.Contains(words, "today's") {
		t.Fatalf("over the daily budget: %d %v", code, env)
	}
}

// The daily dollar cap bounds a session's length to what is left of it, and
// refuses one that could not run a minute.
func TestSessionDollarCapBoundsTimeout(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	perS := sessionEstimate("cpu", 3600, 0, "").USD / 3600
	if perS <= 0 {
		t.Skip("no CPU rate configured")
	}
	scale := float64(lineScale(owner))
	if scale <= 0 {
		t.Skip("no per-person cap for this role")
	}
	t.Setenv("SANDBOX_SESSION_DAILY_USD", fmt.Sprint(perS*600/scale))
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":3600,"app":"a"}`, ownerPAT)
	if code != 200 {
		t.Fatalf("create: %d %v", code, env)
	}
	var row models.SandboxSession
	common.DB.Where("user_sub = ?", owner).Order("created_at DESC").First(&row)
	if left := time.Until(row.ExpiresAt); left > 11*time.Minute || left < 8*time.Minute {
		t.Fatalf("a 600 s budget gave a session %v", left)
	}
	// Almost nothing left: refused in words, not started.
	t.Setenv("SANDBOX_SESSION_DAILY_USD", fmt.Sprint(perS*30/scale))
	// The first session ended two days ago: neither today's spend nor held by an open session.
	common.DB.Model(&models.SandboxSession{}).Where("user_sub = ?", owner).Updates(map[string]any{
		"created_at": time.Now().Add(-48 * time.Hour), "ended_at": time.Now().Add(-47 * time.Hour)})
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":3600,"app":"a"}`, ownerPAT)
	if words, _ := env["words"].(string); code != 402 || !strings.Contains(words, "less than a minute") {
		t.Fatalf("under a minute left: %d %v", code, env)
	}
}

// A failed delete is retried, so the box does not live to its timeout.
func TestSessionDeleteIsRetried(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	old := sessionKillRetryAfter
	sessionKillRetryAfter = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() { sessionKillRetryAfter = old })
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300,"app":"a"}`, ownerPAT)
	if code != 200 {
		t.Fatalf("create: %d %v", code, env)
	}
	fake.mu.Lock()
	fake.failDels = 2
	fake.mu.Unlock()
	var row models.SandboxSession
	common.DB.Where("user_sub = ? AND ended_at IS NULL", owner).First(&row)
	if code, _, env := sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+row.ID, "", ownerPAT); code != 200 {
		t.Fatalf("delete: %d %v", code, env)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fake.mu.Lock()
		kills := fake.kills
		fake.mu.Unlock()
		if kills == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the box was not deleted on retry (kills=%d)", kills)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRepoSlugOK(t *testing.T) {
	for _, ok := range []string{"4886ae45-8471-4e6d-87a5-b8e8257ad112/onboarding", "a/b.c", "Owner_1/app-2"} {
		if !repoSlugOK(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "onboarding", "a/..", "../b", "a/b/c", "a/.hidden", "a/b..c", "a/b?x", "/a/b"} {
		if repoSlugOK(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSandboxReaper(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	past := time.Now().Add(-time.Minute)
	expired := models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		Native: "sb-old", VCPU: 2, Status: "ready", ExpiresAt: past}
	common.DB.Create(&expired)
	// A session of a run whose credential was handed back.
	rc := models.RunCredential{ID: fmt.Sprintf("run-%d", time.Now().UnixNano()), TokenHash: fmt.Sprintf("%064d", time.Now().UnixNano()),
		UserID: owner, ExpiresAt: time.Now().Add(time.Hour)}
	common.DB.Create(&rc)
	t.Cleanup(func() { common.DB.Delete(&models.RunCredential{}, "id = ?", rc.ID) })
	ofRun := models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		Native: "sb-run", VCPU: 2, Status: "ready", RunID: rc.ID, ExpiresAt: time.Now().Add(time.Hour)}
	live := models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		Native: "sb-live", VCPU: 2, Status: "ready", ExpiresAt: time.Now().Add(time.Hour)}
	common.DB.Create(&ofRun)
	common.DB.Create(&live)
	if n := sessionReap(owner); n != 1 {
		t.Fatalf("reaped %d, want only the expired one", n)
	}
	now := time.Now()
	common.DB.Model(&models.RunCredential{}).Where("id = ?", rc.ID).Update("revoked_at", now)
	if n := sessionReap(owner); n != 1 {
		t.Fatalf("reaped %d, want the ended run's", n)
	}
	var got models.SandboxSession
	common.DB.First(&got, "id = ?", live.ID)
	if got.EndedAt != nil {
		t.Fatal("a live session was reaped")
	}
	got = models.SandboxSession{}
	common.DB.First(&got, "id = ?", ofRun.ID)
	if got.EndedAt == nil || !strings.Contains(got.EndReason, "run") {
		t.Fatalf("run's session = %+v", got)
	}
	if _, kills := fake.counts(); kills != 2 {
		t.Fatalf("kills = %d", kills)
	}
}

func TestGPUSandboxSession(t *testing.T) {
	ownerPAT, otherPAT, _, _ := sessionTestSetup(t)
	ctl := newLocalCtl(t, "office")
	ctl.notRunning = 2
	logs := captureLog(t)
	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"gpu","gpu_product":"RTX 5080","timeout_s":1800,"app":"onboarding","purpose":"chem server",`+
			`"ports":[8000],"start_cmd":"echo $SANDBOX_SESSION_TOKEN > /tmp/lumid-token-seen"}`, ownerPAT)
	if code != 200 || data["executor"] != "sandbox-control" || data["status"] != "starting" {
		t.Fatalf("create: %d %v", code, env)
	}
	token, _ := data["token"].(string)
	urls, _ := data["urls"].(map[string]any)
	if len(token) != 64 || urls["8000"] != "http://lum.id:30000" {
		t.Fatalf("token/urls = %d %v", len(token), urls)
	}
	id, _ := data["id"].(string)
	var row models.SandboxSession
	common.DB.First(&row, "id = ?", id)
	if row.TokenHash == "" || row.TokenHash == token || row.GPUs != 1 || row.GPUType != "RTX 5080" {
		t.Fatalf("row = %+v", row)
	}
	spec := ctl.specs[0]
	if spec["gpu"] != float64(1) || spec["gpu_product"] != "RTX 5080" || !strings.Contains(spec["image"].(string), "@sha256:") {
		t.Fatalf("spec = %v", spec)
	}
	// It becomes ready once the box runs, and the server started with the token.
	deadline := time.Now().Add(10 * time.Second)
	for row.Status != "ready" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		common.DB.First(&row, "id = ?", id)
	}
	if row.Status != "ready" {
		t.Fatalf("status = %s", row.Status)
	}
	ctl.mu.Lock()
	last := ctl.commands[len(ctl.commands)-1]
	ctl.mu.Unlock()
	if !strings.Contains(last, "SANDBOX_SESSION_TOKEN="+shQuote(token)) {
		t.Fatalf("the start command did not get the token: %q", last)
	}
	code, out, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"echo gpu"}`, ownerPAT)
	if code != 200 || out["stdout"] != "gpu\n" || out["exit_code"] != float64(0) {
		t.Fatalf("exec: %d %v", code, out)
	}
	if code, _, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"true"}`, otherPAT); code != 404 {
		t.Fatalf("another user's exec: %d", code)
	}
	if code, _, _ := sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+id, "", ownerPAT); code != 200 || len(ctl.deletes) != 1 {
		t.Fatalf("delete: %d %v", code, ctl.deletes)
	}
	for _, secret := range []string{token, testCtlToken} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("a secret was logged")
		}
	}
	// No card free: 503 in sandbox-control's words.
	ctl.refuse = 409
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","timeout_s":600,"app":"a"}`, ownerPAT)
	if words, _ := env["words"].(string); code != 503 || !strings.Contains(words, "no free RTX 5080") {
		t.Fatalf("refused: %d %v", code, env)
	}
	// An image off the list is refused.
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","timeout_s":600,"app":"a","image":"ubuntu:latest"}`, ownerPAT)
	if code != 400 {
		t.Fatalf("image: %d %v", code, env)
	}
}

func TestSessionRunClaimsWin(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	var u models.User
	common.DB.First(&u, "id = ?", owner)
	tok, _, _, err := common.IssueBridgeJWTWithClaims(u.ID, u.Email, u.Role, common.AudienceEcosystem, nil, time.Minute,
		common.RunClaims{App: "onboarding", Loop: "solve_case", RunID: "run-claims-1"})
	if err != nil {
		t.Fatal(err)
	}
	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":120,"app":"other","run_id":"x"}`, tok)
	if code != 200 {
		t.Fatalf("%d %v", code, env)
	}
	var row models.SandboxSession
	common.DB.First(&row, "id = ?", data["id"])
	if row.App != "onboarding" || row.RunID != "run-claims-1" || row.Workflow != "solve_case" {
		t.Fatalf("row = %+v", row)
	}
}

// The usage summary counts sessions (only while they are on).
func TestSessionSpendCountsInUsage(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	start, end := time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	common.DB.Create(&models.SandboxSession{ID: newSessionID(), UserSub: owner, Kind: "cpu", Executor: "sbx",
		App: "spend-app", VCPU: 2, Status: "ended", CreatedAt: start, ExpiresAt: end, EndedAt: &end})
	s := usageSpent(owner, "spend-app", "", time.Now().Add(-24*time.Hour))
	if s.CPUS < 7100 || s.CPUS > 7300 || s.USD <= 0 {
		t.Fatalf("spent = %+v", s)
	}
	t.Setenv("SANDBOX_SESSIONS", "")
	if s := usageSpent(owner, "spend-app", "", time.Now().Add(-24*time.Hour)); s.CPUS != 0 {
		t.Fatalf("off: spent = %+v", s)
	}
}

func TestSbxDecodeCapsOutput(t *testing.T) {
	var raw []byte
	for i := 0; i < 3; i++ {
		raw = append(raw, connectFrame(0, map[string]any{"event": map[string]any{"data": map[string]any{
			"stdout": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 1000))}}})...)
	}
	raw = append(raw, connectFrame(0, map[string]any{"event": map[string]any{"end": map[string]any{"status": "exit status 0"}}})...)
	var so, se capBuffer
	so.cap, se.cap = 1500, 10
	status, ended, err := sbxDecode(bytes.NewReader(raw), &so, &se)
	if err != nil || !ended || status != "exit status 0" || so.Len() != 1500 || !so.over || se.over {
		t.Fatalf("status=%q ended=%v err=%v len=%d over=%v", status, ended, err, so.Len(), so.over)
	}
	// A length past the bound is refused, not allocated.
	bad := make([]byte, 5)
	binary.BigEndian.PutUint32(bad[1:], 1<<31)
	if _, _, err := sbxDecode(bytes.NewReader(bad), &so, &se); err == nil {
		t.Fatal("an absurd envelope length must be an error")
	}
}

// A grader's command bearer (aud lumid-measure) may use sandboxes as its caller while its
// measurement is open, and only the ones it made; they end with the measurement.
func TestCommandBearerUsesOnlyItsOwnSandboxes(t *testing.T) {
	ownerPAT, otherPAT, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	var u models.User
	common.DB.First(&u, "id = ?", owner)
	row := dispatchRow(t, owner, "onboarding.grade_polar", appCommandExecutor, map[string]any{"offer": "onboarding.grade_polar"})
	bearer, _, err := commandBearerFor(&u, row.Key, 60, "onboarding", "speed_up_polar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { common.DB.Where("run_id = ?", appCommandRunPrefix+row.Key).Delete(&models.SandboxSession{}) })

	// The owner's own sandbox, made with their PAT.
	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300,"app":"onboarding"}`, ownerPAT)
	if code != 200 {
		t.Fatalf("owner create: %d %v", code, env)
	}
	ownID, _ := data["id"].(string)

	// The grader's: its run id and the caller's app and workflow, whatever the body says.
	code, data, env = sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"cpu","timeout_s":300,"app":"other","run_id":"x"}`, bearer)
	if code != 200 {
		t.Fatalf("grader create: %d %v", code, env)
	}
	gradID, _ := data["id"].(string)
	var s models.SandboxSession
	common.DB.First(&s, "id = ?", gradID)
	if s.UserSub != owner || s.RunID != appCommandRunPrefix+row.Key || s.App != "onboarding" ||
		s.Workflow != "speed_up_polar" || s.Measure != "" {
		t.Fatalf("grader's row = %+v", s)
	}

	// It lists, runs in and could end only its own.
	_, list, _ := sessionCall(t, "GET", "/api/v1/me/sandboxes", "", bearer)
	if l, _ := list["sandboxes"].([]any); len(l) != 1 || l[0].(map[string]any)["id"] != gradID {
		t.Fatalf("grader's list = %v", list)
	}
	if code, out, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+gradID+"/exec", `{"cmd":"echo ok"}`, bearer); code != 200 || out["stdout"] != "ok\n" {
		t.Fatalf("grader exec: %d %v", code, out)
	}
	for _, m := range []string{"POST /exec", "DELETE "} {
		method, suffix, _ := strings.Cut(m, " ")
		if code, _, env := sessionCall(t, method, "/api/v1/me/sandboxes/"+ownID+suffix, `{"cmd":"true"}`, bearer); code != 404 {
			t.Fatalf("%s on the owner's own sandbox with the bearer: %d %v", m, code, env)
		}
	}
	// The owner still sees both; another user sees neither.
	_, list, _ = sessionCall(t, "GET", "/api/v1/me/sandboxes", "", ownerPAT)
	if l, _ := list["sandboxes"].([]any); len(l) != 2 {
		t.Fatalf("owner's list = %v", list)
	}
	if code, _, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+gradID+"/exec", `{"cmd":"true"}`, otherPAT); code != 404 {
		t.Fatalf("another user on the grader's sandbox: %d", code)
	}

	// Once the measurement settles, the bearer is refused and the reaper ends its sandbox (not the owner's).
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", row.Key).Update("status", "succeeded")
	if code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":300}`, bearer); code != http.StatusUnauthorized || env["error"] != "ended" {
		t.Fatalf("a settled command's bearer: %d %v", code, env)
	}
	if code, _, _ := sessionCall(t, "GET", "/api/v1/me/sandboxes", "", bearer); code != http.StatusUnauthorized {
		t.Fatalf("a settled command's list: %d", code)
	}
	if n := sessionReap(owner); n != 1 {
		t.Fatalf("reaped %d, want the grader's", n)
	}
	common.DB.First(&s, "id = ?", gradID)
	var own models.SandboxSession
	common.DB.First(&own, "id = ?", ownID)
	if s.EndedAt == nil || own.EndedAt != nil {
		t.Fatalf("grader's ended=%v owner's ended=%v", s.EndedAt, own.EndedAt)
	}
	if _, kills := fake.counts(); kills != 1 {
		t.Fatalf("kills = %d", kills)
	}
}

// A lumid-measure JWT that is not a command's (no "cmd:" run) opens no sandbox route.
func TestMeasureAudienceWithoutCommandIsRefused(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	var u models.User
	common.DB.First(&u, "id = ?", owner)
	tok, _, _, err := common.IssueBridgeJWTWithClaims(u.ID, u.Email, u.Role, appCommandBearerAudience, []string{"measure"},
		time.Minute, common.RunClaims{App: "onboarding", Loop: "x", RunID: "run-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":120,"app":"onboarding"}`},
		{"GET", "/api/v1/me/sandboxes", ""}} {
		if code, _, _ := sessionCall(t, c[0], c[1], c[2], tok); code != http.StatusUnauthorized {
			t.Fatalf("%s %s: %d", c[0], c[1], code)
		}
	}
}

// ── GPU sessions on the runmesh GPU hosts (by template) ──────────────────

func TestGPUSandboxFromTemplateRunsOnSbx(t *testing.T) {
	ownerPAT, otherPAT, owner, other := sessionTestSetup(t)
	fake := newLocalSbx(t)
	logs := captureLog(t)
	t.Setenv("SANDBOX_SESSION_GPU_LIVE", "3")

	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"gpu","template":"gpu-cuda","share":"third","timeout_s":300,"app":"onboarding","purpose":"tweets"}`, ownerPAT)
	if code != 200 || data["executor"] != "sbx" || data["kind"] != "gpu" || data["share"] != "third" ||
		data["envd_url"] == "" || data["envd_access_token"] == "" {
		t.Fatalf("create: %d %v %v", code, data, env)
	}
	fake.mu.Lock()
	body := fake.lastCreate
	fake.mu.Unlock()
	gpu, _ := body["gpu"].(map[string]any)
	if body["template"] != "gpu-cuda" || gpu["slices"] != float64(1) || gpu["mem_mib"] != nil {
		t.Fatalf("create body = %v", body)
	}
	if ts, _ := body["timeout_s"].(float64); ts < 300 || ts > 400 {
		t.Fatalf("timeout_s = %v", body["timeout_s"])
	}
	id, _ := data["id"].(string)
	var row models.SandboxSession
	common.DB.First(&row, "id = ?", id)
	if row.Kind != "gpu" || row.Executor != sessionExecutorSbx || row.GPUShare < 0.33 || row.GPUShare > 0.34 ||
		row.EnvdToken == "" || strings.Contains(row.EnvdToken, "secret") {
		t.Fatalf("row = %+v", row)
	}
	// Exec goes through envd, as for CPU.
	if code, out, _ := sessionCall(t, "POST", "/api/v1/me/sandboxes/"+id+"/exec", `{"cmd":"echo gpu"}`, ownerPAT); code != 200 || out["stdout"] != "gpu\n" {
		t.Fatalf("exec: %d %v", code, out)
	}
	// A whole card asks for count 1.
	code, data, env = sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"gpu","template":"gpu-cuda","timeout_s":120,"app":"onboarding"}`, ownerPAT)
	if code != 200 || data["share"] != "card" {
		t.Fatalf("card create: %d %v", code, env)
	}
	fake.mu.Lock()
	gpu, _ = fake.lastCreate["gpu"].(map[string]any)
	fake.mu.Unlock()
	if gpu["count"] != float64(1) || fake.lastCreate["size"] != nil {
		t.Fatalf("card body gpu = %v, size = %v", gpu, fake.lastCreate["size"])
	}
	cardID, _ := data["id"].(string)

	// 1/3 + 1 held of 2: another whole card does not fit, for anyone; a third still does.
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","template":"gpu-cuda","timeout_s":120,"app":"a"}`, otherPAT)
	if code != 503 || env["error"] != "no_capacity" || !strings.Contains(fmt.Sprint(env["words"]), "All 2 GPU cards") {
		t.Fatalf("over the lent cards: %d %v", code, env)
	}
	creates, _ := fake.counts()
	if creates != 2 {
		t.Fatalf("a refused create reached the service: %d creates", creates)
	}
	code, data, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","template":"gpu-cuda","share":"third","timeout_s":120,"app":"a"}`, otherPAT)
	if code != 200 {
		t.Fatalf("a third that fits: %d %v", code, env)
	}
	otherID, _ := data["id"].(string)

	// DELETE kills it; the card is free again.
	for _, c := range [][2]string{{cardID, ownerPAT}, {otherID, otherPAT}} {
		if code, out, _ := sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+c[0], "", c[1]); code != 200 || out["ok"] != true {
			t.Fatalf("delete: %d %v", code, out)
		}
	}
	if _, kills := fake.counts(); kills != 2 {
		t.Fatalf("kills = %d", kills)
	}
	// The third bills a third of a card.
	row = models.SandboxSession{}
	common.DB.First(&row, "id = ?", otherID)
	if row.EndedAt == nil || row.GPUS == nil || row.CPUS == nil {
		t.Fatalf("ended row not charged: %+v", row)
	}
	wall := row.EndedAt.Sub(row.CreatedAt).Seconds()
	if got := *row.GPUS; got > wall/3+0.01 || got < wall/3-0.01 {
		t.Fatalf("gpu_s = %v for %v s of a third", got, wall)
	}
	_ = other
	_ = owner
	for _, secret := range []string{testSbxKey, "envd-tok-sb1-secret", ownerPAT} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("a secret was logged")
		}
	}
}

// A caller that hangs up mid-create (the app's own wait ran out during a cold
// pull) must not leave a box nobody can kill: the create finishes, the box is
// recorded on its row, and the reaper ends it.
func TestGPUCreateOutlivesTheCallerHangingUp(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	fake.onCreate = func() { hangUp(); time.Sleep(50 * time.Millisecond) }

	r := httptest.NewRequest("POST", "/api/v1/me/sandboxes", strings.NewReader(
		`{"kind":"gpu","template":"gpu-cuda","timeout_s":300,"app":"onboarding"}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+ownerPAT)
	sessionRouter().ServeHTTP(httptest.NewRecorder(), r)

	var row models.SandboxSession
	if err := common.DB.Where("user_sub = ?", owner).Order("created_at DESC").First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Native != "sb1" || row.EndedAt != nil || row.Status != "ready" {
		t.Fatalf("the box was not recorded: %+v", row)
	}
	common.DB.Model(&models.SandboxSession{}).Where("id = ?", row.ID).Update("expires_at", time.Now().Add(-time.Minute))
	if n := sessionReap(owner); n != 1 {
		t.Fatalf("reaped %d", n)
	}
	if _, kills := fake.counts(); kills != 1 {
		t.Fatalf("kills = %d", kills)
	}
}

// A create lum.id gave up on can still start its box later (a cold host loading
// the template past the service's own deadline). Nothing records that box, so a
// sweep finds it by its session tag and kills it; other boxes are left alone.
func TestARefusedCreateThatStartsAnywayIsSwept(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	old := sessionSweepAfter
	sessionSweepAfter = []time.Duration{20 * time.Millisecond, 60 * time.Millisecond}
	t.Cleanup(func() { sessionSweepAfter = old })
	fake.mu.Lock()
	fake.live = map[string]map[string]string{"other": {"lumid_session": "sbs_someone_else"}, "untagged": {}}
	fake.refuse, fake.refuseSlug, fake.startAnyway = 503, "no_capacity", true
	fake.mu.Unlock()

	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","template":"gpu-cuda","timeout_s":120,"app":"a"}`, ownerPAT)
	if code != 503 || env["error"] != "no_capacity" {
		t.Fatalf("create: %d %v", code, env)
	}
	var row models.SandboxSession
	common.DB.Where("user_sub = ?", owner).Order("created_at DESC").First(&row)
	if row.EndedAt == nil || row.Native != "" {
		t.Fatalf("row = %+v", row)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		fake.mu.Lock()
		_, still := fake.live["sb1"]
		lists, others := fake.lists, len(fake.live)
		fake.mu.Unlock()
		if !still && lists >= 2 {
			if others != 2 {
				t.Fatalf("the sweep touched other boxes: %d left", others)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the late box was not swept (still=%v lists=%d)", still, lists)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGPUTemplateRefusals(t *testing.T) {
	ownerPAT, _, _, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	for body, want := range map[string]string{
		`{"kind":"gpu","template":"nope","timeout_s":120,"app":"a"}`:                              "not offered",
		`{"kind":"gpu","template":"gpu-cuda","ports":[8000],"timeout_s":120,"app":"a"}`:           "no ports",
		`{"kind":"gpu","template":"gpu-cuda","start_cmd":"vllm serve","timeout_s":120,"app":"a"}`: "no ports",
		`{"kind":"gpu","template":"gpu-cuda","image":"sandbox-v0.2.3","timeout_s":120,"app":"a"}`: "not both",
		`{"kind":"gpu","template":"gpu-cuda","share":"half","timeout_s":120,"app":"a"}`:           "share is card",
	} {
		code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT)
		if code != 400 || !strings.Contains(fmt.Sprint(env["words"]), want) {
			t.Fatalf("%s: %d %v", body, code, env)
		}
	}
	// The service's own no_capacity: said in words, asked once, the row ended.
	fake.refuse, fake.refuseSlug = 503, "no_capacity"
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","template":"gpu-cuda","timeout_s":120,"app":"a"}`, ownerPAT)
	if w := fmt.Sprint(env["words"]); code != 503 || env["error"] != "no_capacity" || !strings.Contains(w, "No GPU host could start") ||
		strings.Contains(w, "lent to Lumid apps") {
		t.Fatalf("no_capacity: %d %v", code, env)
	}
	if creates, _ := fake.counts(); creates != 1 {
		t.Fatalf("no_capacity was retried: %d creates", creates)
	}
	// A 403: the account is not allowed GPU templates yet.
	fake.refuse, fake.refuseSlug = 403, ""
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"gpu","template":"gpu-cuda","timeout_s":120,"app":"a"}`, ownerPAT)
	if code != 503 || !strings.Contains(fmt.Sprint(env["words"]), "not allowed") {
		t.Fatalf("403: %d %v", code, env)
	}
	if sessionSbxCardsInUse() != 0 {
		t.Fatal("a refused create holds a card")
	}
}

func TestGPUTweetsTemplateAsksForItsSize(t *testing.T) {
	ownerPAT, _, _, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	t.Setenv("SANDBOX_SESSION_GPU_LIVE", "3")
	code, data, env := sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"gpu","template":"gpu-tweets-qwen35","timeout_s":120,"app":"onboarding"}`, ownerPAT)
	if code != 200 {
		t.Fatalf("create: %d %v", code, env)
	}
	fake.mu.Lock()
	body := fake.lastCreate
	fake.mu.Unlock()
	if body["template"] != "gpu-tweets-qwen35" || body["size"] != "c4m8" {
		t.Fatalf("create body = %v", body)
	}
	id, _ := data["id"].(string)
	var row models.SandboxSession
	common.DB.First(&row, "id = ?", id)
	if row.VCPU != 4 {
		t.Fatalf("vcpu = %v", row.VCPU)
	}
	// The old name is not offered.
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes",
		`{"kind":"gpu","template":"gpu-tweets-qwen3","timeout_s":120,"app":"onboarding"}`, ownerPAT)
	if code != 400 || !strings.Contains(fmt.Sprint(env["words"]), "not offered") {
		t.Fatalf("old name: %d %v", code, env)
	}
	if sessionGPUSize("gpu-chem-aimnet2") != "c2m4" || sessionGPUSize("gpu-cuda") != "" {
		t.Fatal("sessionGPUSize defaults")
	}
	if sizeVCPU("c2m2", 2) != 2 || sizeVCPU("", 2) != 2 || sizeVCPU("c16m32", 2) != 16 || sizeVCPU("cxm", 2) != 2 {
		t.Fatal("sizeVCPU")
	}
}

// Operator 2026-12-20: sandboxes are limited by money only. With no count or
// minute caps set, a person may open several; an open session holds the money
// for the rest of its life, so a second one cannot be given the same dollars,
// and closing the first frees them.
func TestSandboxesAreLimitedByMoneyOnly(t *testing.T) {
	ownerPAT, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	body := `{"kind":"cpu","timeout_s":300,"app":"a"}`
	var ids []string
	for i := 0; i < 4; i++ {
		code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", body, ownerPAT)
		if code != 200 {
			t.Fatalf("session %d with no count cap: %d %v", i+1, code, env)
		}
		ids = append(ids, env["data"].(map[string]any)["id"].(string))
	}
	for _, id := range ids {
		sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+id, "", ownerPAT)
	}
	common.DB.Model(&models.SandboxSession{}).Where("user_sub = ?", owner).Updates(map[string]any{
		"created_at": time.Now().Add(-48 * time.Hour), "ended_at": time.Now().Add(-47 * time.Hour)})

	perS := sessionEstimate("cpu", 3600, 0, "").USD / 3600
	scale := float64(lineScale(owner))
	if perS <= 0 || scale <= 0 {
		t.Skip("no CPU rate or no per-person cap")
	}
	t.Setenv("SANDBOX_SESSION_DAILY_USD", fmt.Sprint(perS*600/scale))
	code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":3600,"app":"a"}`, ownerPAT)
	if code != 200 {
		t.Fatalf("first: %d %v", code, env)
	}
	first := env["data"].(map[string]any)["id"].(string)
	code, _, env = sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":3600,"app":"a"}`, ownerPAT)
	if words, _ := env["words"].(string); code != 402 || !strings.Contains(words, "open sandboxes hold") {
		t.Fatalf("the first session holds today's money: %d %v", code, env)
	}
	sessionCall(t, "DELETE", "/api/v1/me/sandboxes/"+first, "", ownerPAT)
	if code, _, env := sessionCall(t, "POST", "/api/v1/me/sandboxes", `{"kind":"cpu","timeout_s":3600,"app":"a"}`, ownerPAT); code != 200 {
		t.Fatalf("closing the first frees its money: %d %v", code, env)
	}
}

// A third of a card is priced as a third, so it fits three times where a card fits once.
func TestASessionEstimateCountsItsShareOfACard(t *testing.T) {
	whole := sessionEstimate("gpu", 3600, 1, "RTX PRO 4000").USD
	third := sessionEstimate("gpu", 3600, 1.0/3, "RTX PRO 4000").USD
	if whole <= 0 || third*3 < whole*0.999 || third*3 > whole*1.001 {
		t.Fatalf("whole %v, third %v", whole, third)
	}
	if c, typ := sessionRequestCards(sessionCreateBody{Kind: "gpu", Template: "x", Share: "third"}); c != 1.0/3 || typ == "" {
		t.Fatalf("third: %v %q", c, typ)
	}
	if c, _ := sessionRequestCards(sessionCreateBody{Kind: "gpu", Image: "y"}); c != 1 {
		t.Fatalf("image: %v", c)
	}
	if c, _ := sessionRequestCards(sessionCreateBody{Kind: "cpu"}); c != 0 {
		t.Fatalf("cpu: %v", c)
	}
}
