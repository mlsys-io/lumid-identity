package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/internal/config"
	"lumid_identity/models"
)

const testSimImage = "ghcr.io/mlsys-io/hello-mlsys-agent@sha256:" +
	"1111111111111111111111111111111111111111111111111111111111111111"

func decodeInputs(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decode %s: %v", s, err)
	}
	return m
}

func TestMeasureKeyIsTheContentNotTheSpelling(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	a := `{"image":"` + testSimImage + `","job":"evaluate","payload":{"task":"9.2","seeds":[42],"candidates":[{"id":"c32","x":1}]}}`
	b := `{"payload":{"candidates":[{"x":1,"id":"c32"}],"seeds":[42],"task":"9.2"},"job":"evaluate","site":"home","timeout_s":900,"image":"` + testSimImage + `"}`
	pa, err := mlsysSimulatorPlan(decodeInputs(t, a))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := mlsysSimulatorPlan(decodeInputs(t, b))
	if err != nil {
		t.Fatal(err)
	}
	ka, kb := measureKey("mlsys-simulator", pa.version, pa.material), measureKey("mlsys-simulator", pb.version, pb.material)
	if ka != kb {
		t.Fatalf("key order / site / timeout changed the key: %s vs %s", ka, kb)
	}
	// A different seed is a different measurement.
	c := strings.Replace(a, "[42]", "[43]", 1)
	pc, _ := mlsysSimulatorPlan(decodeInputs(t, c))
	if measureKey("mlsys-simulator", pc.version, pc.material) == ka {
		t.Fatal("a different seed produced the same key")
	}
	// A different image (the instrument's version) is a different measurement.
	other := strings.Replace(testSimImage, "1111", "2222", 1)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage+",vu="+other)
	pd, err := mlsysSimulatorPlan(decodeInputs(t, strings.Replace(a, testSimImage, other, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if measureKey("mlsys-simulator", pd.version, pd.material) == ka {
		t.Fatal("a different image produced the same key")
	}
	if pa.site != "auto" || pb.site != "home" {
		t.Errorf("sites = %q, %q; want auto (picked at submit) and the explicit home", pa.site, pb.site)
	}
}

func TestMeasureNumbersKeepTheirText(t *testing.T) {
	// 42 and 42.0 are the same float but not the same input text: canonical
	// JSON must not reformat (UseNumber), or two spellings collide silently.
	s, err := canonicalJSON(decodeInputs(t, `{"b":42,"a":0.10}`))
	if err != nil || s != `{"a":0.10,"b":42}` {
		t.Fatalf("canonical = %q (%v)", s, err)
	}
}

func TestMlsysPlanRefusesWhatIsNotTheInstrument(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	for name, in := range map[string]string{
		"unpinned image": `{"image":"ghcr.io/mlsys-io/hello-mlsys-agent:latest","job":"evaluate","payload":{"a":1}}`,
		"other job":      `{"image":"` + testSimImage + `","job":"sandbox","payload":{"a":1}}`,
		"empty payload":  `{"image":"` + testSimImage + `","job":"evaluate","payload":{}}`,
		"bad site":       `{"image":"` + testSimImage + `","job":"evaluate","payload":{"a":1},"site":"../x"}`,
	} {
		if _, err := mlsysSimulatorPlan(decodeInputs(t, in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMlsysWorkflowIsTheAppsGraph(t *testing.T) {
	wf, err := mlsysWorkflow(testSimImage, "vt", "evaluate", map[string]any{"task": "9.2", "note": "it's \"quoted\"\n✓"}, "measure-x", 600)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]any
	if err := json.Unmarshal([]byte(wf), &g); err != nil {
		t.Fatalf("graph is not JSON (so not YAML either): %v", err)
	}
	stage := g["spec"].(map[string]any)["stages"].([]any)[0].(map[string]any)["spec"].(map[string]any)
	if stage["image"] != testSimImage || stage["network"] != "none" || stage["taskType"] != "python" ||
		stage["entrypoint"] != "main" {
		t.Fatalf("stage = %v", stage)
	}
	code := stage["code"].(string)
	if !strings.Contains(code, "from mlab.jobs import run") || !strings.Contains(code, `run("evaluate", PAYLOAD)`) {
		t.Fatalf("code = %s", code)
	}
	// The payload literal must be valid Python and decode back to the JSON.
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	cmd := exec.Command(py, "-c", "import json,sys\nns={}\nexec(sys.stdin.read().split('def main')[0], ns)\n"+
		"print(json.loads(ns['PAYLOAD'])['note'])")
	cmd.Stdin = strings.NewReader(code)
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "it's \"quoted\"\n✓" {
		t.Fatalf("python read %q (%v)", out, err)
	}
}

// ── The full flow against the fake fleet (needs TEST_MYSQL_DSN) ─────────

func measureRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/me/measure", MeMeasure)
	r.GET("/api/v1/me/measure/instruments", MeMeasureInstruments)
	r.GET("/api/v1/me/measure/:key", MeMeasureGet)
	r.GET("/api/v1/me/usage", MeUsage)
	r.GET("/api/v1/me/usage/rates", MeUsageRates)
	r.GET("/api/v1/me/services", MeServices)
	r.GET("/api/v1/me/services/detail", MeServiceDetail)
	r.GET("/api/v1/me/services/mine", MeServicesMine)
	r.GET("/api/v1/me/services/queue", MeServicesQueue)
	r.POST("/api/v1/me/services/cancel", MeServicesCancel)
	r.PATCH("/api/v1/me/services", MePatchService)
	return r
}

func measureCall(t *testing.T, method, path, body, tok string) (int, map[string]any) {
	t.Helper()
	w := fleetServe(t, measureRouter(), method, path, body, tok)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	if data == nil {
		data = map[string]any{"_message": env["message"]}
	}
	return w.Code, data
}

func measureBodyFor(payload string) string {
	var b bytes.Buffer
	b.WriteString(`{"instrument":"mlsys-simulator","app":"mlsys-research","inputs":{"image":"` + testSimImage +
		`","job":"evaluate","site":"home","payload":` + payload + `}}`)
	return b.String()
}

func measureCleanup(t *testing.T, subs ...string) {
	// The service catalog at its seeded limits (an earlier run or test may
	// have changed a row), and no cached copy of an older one.
	common.DB.Model(&models.ServiceCatalog{}).Where("tier = ?", "app").Update("edited", false)
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	serviceCatalogCache.drop()
	t.Cleanup(func() {
		common.DB.Where("executor_sub IN ?", subs).Delete(&models.MeasureResult{})
		common.DB.Where("user_sub IN ?", subs).Delete(&models.MeasureRequest{})
	})
}

func subOf(t *testing.T, tok string) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = r
	sub, ok := currentUserID(c)
	if !ok {
		t.Fatal("token did not resolve")
	}
	return sub
}

func TestMeasureRunsOnceAndServesEveryoneAfter(t *testing.T) {
	fake, owner, other := fleetTestSetup(t)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	measureCleanup(t, subOf(t, owner), subOf(t, other))
	payload := `{"task":"9.2","seeds":[42],"candidates":[{"id":"c32-once"}]}`

	code, first := measureCall(t, "POST", "/api/v1/me/measure", measureBodyFor(payload), owner)
	if code != http.StatusAccepted || first["status"] != "running" || first["executor_ref"] != "home:fm:wfl-abc123" {
		t.Fatalf("first = %d %v", code, first)
	}
	posts := 0
	for i, call := range fake.calls {
		if call == "POST /fm/home/api/v1/workflows" {
			posts++
			if !strings.Contains(fake.body[i], testSimImage) || !strings.Contains(fake.body[i], `"network":"none"`) {
				t.Errorf("submitted graph lacks the pinned image / no-network: %s", fake.body[i])
			}
		}
	}
	if posts != 1 {
		t.Fatalf("upstream submits = %d, want 1", posts)
	}
	key := first["key"].(string)

	// Reading it advances it: the fake job is DONE and tsk-1 carries a value.
	code, got := measureCall(t, "GET", "/api/v1/me/measure/"+key, "", owner)
	res, _ := got["result"].(map[string]any)
	if code != 200 || got["status"] != "succeeded" || res == nil || res["reused"] != false {
		t.Fatalf("get = %d %v", code, got)
	}
	if v, _ := res["value"].(map[string]any); v["ok"] == nil {
		t.Fatalf("value = %v", res["value"])
	}
	if res["measured_on"] != "mlsys-simulator vt" {
		t.Errorf("measured_on = %v", res["measured_on"])
	}

	// Another user, same content: served from the row, no new job, and
	// nothing that names the first runner's job.
	code, again := measureCall(t, "POST", "/api/v1/me/measure", measureBodyFor(
		`{"candidates":[{"id":"c32-once"}],"seeds":[42],"task":"9.2"}`), other)
	ares, _ := again["result"].(map[string]any)
	if code != 200 || again["key"] != key || again["status"] != "succeeded" || ares["reused"] != true {
		t.Fatalf("second user = %d %v", code, again)
	}
	if _, leaked := again["executor_ref"]; leaked {
		t.Errorf("the second user sees the first runner's job id")
	}
	posts = 0
	for _, call := range fake.calls {
		if call == "POST /fm/home/api/v1/workflows" {
			posts++
		}
	}
	if posts != 1 {
		t.Fatalf("a cache hit submitted again (%d submits)", posts)
	}
	var row models.MeasureResult
	common.DB.First(&row, "mkey = ?", key)
	if row.Hits != 1 {
		t.Errorf("hits = %d, want 1", row.Hits)
	}
}

func TestMeasureAFailedRunSaysWhyAndIsRetried(t *testing.T) {
	fake, owner, _ := fleetTestSetup(t)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	measureCleanup(t, subOf(t, owner))
	// "will-fail" in the body routes the fake to a FAILED workflow.
	body := measureBodyFor(`{"task":"will-fail","seeds":[1]}`)
	code, first := measureCall(t, "POST", "/api/v1/me/measure", body, owner)
	if code != http.StatusAccepted {
		t.Fatalf("first = %d %v", code, first)
	}
	code, got := measureCall(t, "GET", "/api/v1/me/measure/"+first["key"].(string), "", owner)
	if code != 200 || got["status"] != "failed" || !strings.Contains(got["error"].(string), "ValueError: boom") {
		t.Fatalf("failed get = %d %v", code, got)
	}
	before := len(fake.calls)
	code, retry := measureCall(t, "POST", "/api/v1/me/measure", body, owner)
	if code != http.StatusAccepted || retry["status"] != "running" {
		t.Fatalf("retry = %d %v", code, retry)
	}
	if !strings.Contains(strings.Join(fake.calls[before:], ","), "POST /fm/home/api/v1/workflows") {
		t.Fatal("a failed measurement was not resubmitted")
	}
}

func TestMeasureRunningCapSaysNotMeasured(t *testing.T) {
	_, owner, _ := fleetTestSetup(t)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	t.Setenv("MEASURE_RUNNING_CAP", "1")
	// The simulator is a line service; its own limits replace this cap there
	// (me_services_test.go). Off, the platform cap still refuses.
	t.Setenv("SERVICE_LINE", "off")
	measureCleanup(t, subOf(t, owner))
	if code, _ := measureCall(t, "POST", "/api/v1/me/measure", measureBodyFor(`{"task":"9.1","seeds":[7]}`), owner); code != http.StatusAccepted {
		t.Fatalf("first = %d", code)
	}
	code, refused := measureCall(t, "POST", "/api/v1/me/measure", measureBodyFor(`{"task":"9.1","seeds":[8]}`), owner)
	if code != http.StatusTooManyRequests || refused["status"] != "not_measured" || refused["retry_after"] == nil {
		t.Fatalf("over cap = %d %v", code, refused)
	}
}

func TestMeasureUnknownKeyAndInstrument(t *testing.T) {
	_, owner, _ := fleetTestSetup(t)
	if code, _ := measureCall(t, "GET", "/api/v1/me/measure/"+strings.Repeat("a", 64), "", owner); code != 404 {
		t.Errorf("unknown key = %d", code)
	}
	if code, _ := measureCall(t, "GET", "/api/v1/me/measure/not-a-key", "", owner); code != 404 {
		t.Errorf("malformed key = %d", code)
	}
	if code, _ := measureCall(t, "POST", "/api/v1/me/measure", `{"instrument":"nope","inputs":{}}`, owner); code != 400 {
		t.Errorf("unknown instrument = %d", code)
	}
	code, list := measureCall(t, "GET", "/api/v1/me/measure/instruments", "", owner)
	if ins, _ := list["instruments"].([]any); code != 200 || len(ins) == 0 {
		t.Errorf("instruments = %d %v", code, list)
	}
}

func TestMlsysKeyIsTheDesignNotItsName(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	mk := func(id, conc string) string {
		in := decodeInputs(t, `{"image":"`+testSimImage+`","job":"evaluate","payload":{"task":"9.2","seeds":[42],`+
			`"candidates":[{"id":"`+id+`","infra":{"gpu":"x"},"strategy":{"serving":{"max_concurrency":`+conc+`}}}]}}`)
		p, err := mlsysSimulatorPlan(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := candidateIDs(p.material); len(got) != 1 || got[0] != id {
			t.Fatalf("stored material lost the requester's id: %v", got)
		}
		return measureKey("mlsys-simulator", p.version, p.keyed())
	}
	if mk("c32", "32") != mk("my-renamed-copy", "32") {
		t.Fatal("the same design under another name is a different measurement")
	}
	if mk("c32", "32") == mk("c32", "16") {
		t.Fatal("a different design shares a key")
	}
}

func TestRenameCandidatesGivesTheRequesterTheirNames(t *testing.T) {
	stored := `{"job":"evaluate","payload":{"candidates":[{"id":"c32"},{"id":"c16"}]}}`
	requested := map[string]any{"payload": map[string]any{"candidates": []any{
		map[string]any{"id": "mine-a"}, map[string]any{"id": "mine-b"}}}}
	result := `{"value":{"results":[{"candidate_id":"c32","objective":{"value":22.4}},{"candidate_id":"c16"}]}}`
	got := renameCandidates(result, stored, requested)
	if !strings.Contains(got, `"candidate_id":"mine-a"`) || !strings.Contains(got, `"candidate_id":"mine-b"`) ||
		strings.Contains(got, `"c32"`) || !strings.Contains(got, `22.4`) {
		t.Fatalf("renamed = %s", got)
	}
	// Mismatched candidate counts: nothing is guessed.
	one := map[string]any{"payload": map[string]any{"candidates": []any{map[string]any{"id": "x"}}}}
	if renameCandidates(result, stored, one) != result {
		t.Error("renamed despite a different number of candidates")
	}
	// Same names: unchanged.
	same := map[string]any{"payload": map[string]any{"candidates": []any{map[string]any{"id": "c32"}, map[string]any{"id": "c16"}}}}
	if renameCandidates(result, stored, same) != result {
		t.Error("rewrote a result whose names already match")
	}
}

func TestPickSiteTakesTheMostIdleAndBreaksTiesInOrder(t *testing.T) {
	order := []string{"office", "home", "nus"}
	for _, tc := range []struct {
		idle map[string]int
		want string
	}{
		{map[string]int{"office": 2, "home": 7, "nus": 12}, "nus"},
		{map[string]int{"office": 5, "home": 5}, "office"},
		{map[string]int{"home": 0}, "home"},
		{map[string]int{}, "office"},
	} {
		if got := pickSite(order, tc.idle); got != tc.want {
			t.Errorf("%v -> %s, want %s", tc.idle, got, tc.want)
		}
	}
	if got := splitSites(" office, ../x ,home ", ""); len(got) != 2 || got[0] != "office" || got[1] != "home" {
		t.Errorf("splitSites kept a bad name or lost order: %v", got)
	}
}

func TestMeasureNusIsAdminsOnly(t *testing.T) {
	_, owner, _ := fleetTestSetup(t)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	measureCleanup(t, subOf(t, owner))
	body := strings.Replace(measureBodyFor(`{"task":"9.2","seeds":[5]}`), `"site":"home"`, `"site":"nus"`, 1)
	code, got := measureCall(t, "POST", "/api/v1/me/measure", body, owner)
	if code != http.StatusForbidden {
		t.Fatalf("a user's NUS measurement = %d %v, want 403", code, got)
	}
}

func TestAuthCheckAdminRefusesUsersAndAcceptsAdmins(t *testing.T) {
	sub := runNowTestUser(t, "user")
	admin := runNowTestUser(t, "admin")
	if config.G == nil {
		config.G = &config.Config{}
		t.Cleanup(func() { config.G = nil })
	}
	call := func(tok string) int {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		r.GET("/api/v1/auth-check/admin", AuthCheckAdminHandler)
		w := fleetServe(t, r, "GET", "/api/v1/auth-check/admin", "", tok)
		return w.Code
	}
	userTok, _, _ := mintPATForUser(sub, "cli", []string{"*"}, nil, "native")
	adminTok, _, _ := mintPATForUser(admin, "cli", []string{"*"}, nil, "native")
	if code := call(userTok); code != http.StatusForbidden {
		t.Errorf("user = %d, want 403", code)
	}
	if code := call(adminTok); code != http.StatusOK {
		t.Errorf("admin = %d, want 200", code)
	}
	if code := call(""); code != http.StatusUnauthorized {
		t.Errorf("no credential = %d, want 401", code)
	}
}

func TestMeasuredOnWords(t *testing.T) {
	own := map[string]any{"value": map[string]any{"measured_on": "MLSys simulator 1.24.0 · protocol-v1.21 · task 9.2"}}
	if got := measuredOnWords("a3f48236-ffe9/mlsys-research.simulate", "sha256:3c9b", own); got != "MLSys simulator 1.24.0 · protocol-v1.21 · task 9.2" {
		t.Fatalf("the module's own words win: %q", got)
	}
	if got := measuredOnWords("a3f48236-ffe9/mlsys-research.simulate", "", map[string]any{"value": map[string]any{"x": 1}}); got != "mlsys-research.simulate" {
		t.Fatalf("no account id on the screen: %q", got)
	}
	if got := measuredOnWords("mlsys-simulator", "v0.1.5", map[string]any{}); got != "mlsys-simulator v0.1.5" {
		t.Fatalf("instrument + version: %q", got)
	}
	bad := map[string]any{"value": map[string]any{"measured_on": "two\nlines"}}
	if got := measuredOnWords("app.mod", "", bad); got != "app.mod" {
		t.Fatalf("multi-line words are refused: %q", got)
	}
	long := map[string]any{"value": map[string]any{"measured_on": strings.Repeat("x", 400)}}
	if got := measuredOnWords("app.mod", "", long); len(got) > 310 {
		t.Fatalf("capped: %d", len(got))
	}
}

// job design: one design in the service's own input names; the payload is
// those inputs (unset dropped), the key covers the job and them, and the stage
// runs mlab.service.design, which answers flat metrics + measured_on.
func TestMlsysDesignPlan(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	base := `{"image":"` + testSimImage + `","job":"design","task":"9.2","base":"baseline",` +
		`"overrides":{"serving.max_concurrency":16},"workload":"","profile":null,"seed":42}`
	p, err := mlsysSimulatorPlan(decodeInputs(t, base))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := p.material["payload"].(map[string]any)
	if p.material["job"] != "design" || len(payload) != 4 || payload["task"] != "9.2" || payload["seed"] != json.Number("42") {
		t.Fatalf("material = %v", p.material)
	}
	if _, has := payload["workload"]; has {
		t.Error("an empty input reached the payload")
	}
	key := func(s string) string {
		t.Helper()
		pp, err := mlsysSimulatorPlan(decodeInputs(t, s))
		if err != nil {
			t.Fatal(err)
		}
		return measureKey("mlsys-simulator", pp.version, pp.keyed())
	}
	k := key(base)
	if key(strings.Replace(base, `"seed":42`, `"seed":42,"site":"home","timeout_s":900`, 1)) != k {
		t.Error("site / timeout changed the key")
	}
	if key(strings.Replace(base, `:16}`, `:32}`, 1)) == k {
		t.Error("other overrides share a key")
	}
	if key(strings.Replace(base, `"seed":42`, `"seed":43`, 1)) == k {
		t.Error("another seed shares a key")
	}
	// A numeric task is its text: 9.2 and "9.2" are the same exercise.
	if key(strings.Replace(base, `"task":"9.2"`, `"task":9.2`, 1)) != k {
		t.Error("task 9.2 as a number keyed differently")
	}
	// The same inputs under job evaluate (with a payload) are another measurement.
	ev := `{"image":"` + testSimImage + `","job":"evaluate","payload":{"task":"9.2","base":"baseline","overrides":{"serving.max_concurrency":16},"seed":42}}`
	if key(ev) == k {
		t.Error("evaluate and design share a key")
	}
	for name, in := range map[string]string{
		"seed not an integer": strings.Replace(base, `"seed":42`, `"seed":4.5`, 1),
		"seed as text":        strings.Replace(base, `"seed":42`, `"seed":"42"`, 1),
		"overrides a list":    strings.Replace(base, `{"serving.max_concurrency":16}`, `[1]`, 1),
	} {
		if _, err := mlsysSimulatorPlan(decodeInputs(t, in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No inputs at all is a valid design (mlab.service's defaults).
	if _, err := mlsysSimulatorPlan(decodeInputs(t, `{"image":"`+testSimImage+`","job":"design"}`)); err != nil {
		t.Errorf("a bare design refused: %v", err)
	}

	var g map[string]any
	if err := json.Unmarshal([]byte(p.workflow), &g); err != nil {
		t.Fatal(err)
	}
	stage := g["spec"].(map[string]any)["stages"].([]any)[0].(map[string]any)["spec"].(map[string]any)
	code := stage["code"].(string)
	if stage["image"] != testSimImage || stage["network"] != "none" ||
		!strings.Contains(code, "from mlab.service import design") || !strings.Contains(code, "return design(json.loads(PAYLOAD))") {
		t.Fatalf("stage = %v", stage)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	cmd := exec.Command(py, "-c", "import json,sys\nns={}\nexec(sys.stdin.read().split('def main')[0], ns)\n"+
		"d=json.loads(ns['PAYLOAD']);print(d['overrides']['serving.max_concurrency'], type(d['seed']).__name__)")
	cmd.Stdin = strings.NewReader(code)
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "16 int" {
		t.Fatalf("python read %q (%v)", out, err)
	}
}

// The image MLSys Research's `simulate` module pins (mlab.service, v0.1.6) is
// an accepted version by default.
func TestMlsysDefaultImagesAcceptTheServiceImage(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "")
	ref := "ghcr.io/mlsys-io/hello-mlsys-agent@sha256:3c9bbf55f6d9a69b929d3bfa6b614f9b60afa9c01ca604e5195e207305eedb46"
	if mlsysImages()[ref] != "v0.1.6" {
		t.Fatalf("images = %v", mlsysImages())
	}
}
