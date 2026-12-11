package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// bindRecorder sits in front of the FlowMesh fake and keeps each submit.
type bindRecorder struct {
	mu   sync.Mutex
	subs []bindSubmit
}

type bindSubmit struct {
	contentType, bearer string
	body                []byte
}

func (rec *bindRecorder) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/api/v1/workflows") {
			b, _ := io.ReadAll(r.Body)
			rec.mu.Lock()
			rec.subs = append(rec.subs, bindSubmit{r.Header.Get("Content-Type"),
				strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), b})
			rec.mu.Unlock()
			r.Body = io.NopCloser(strings.NewReader(string(b)))
		}
		next(w, r)
	}
}

func (rec *bindRecorder) last(t *testing.T) bindSubmit {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.subs) == 0 {
		t.Fatal("nothing was submitted upstream")
	}
	return rec.subs[len(rec.subs)-1]
}

func bindScopes(t *testing.T, tok, audience string) string {
	t.Helper()
	claims, err := common.VerifyJWTFor(tok, audience)
	if err != nil {
		t.Fatalf("upstream credential is not a %s JWT: %v", audience, err)
	}
	return claims.Scopes
}

func bindPost(t *testing.T, body, tok, secret string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/v1/me/fleet/jobs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	if secret != "" {
		r.Header.Set("X-Bridge-Secret", secret)
	}
	w := httptest.NewRecorder()
	fleetRouter().ServeHTTP(w, r)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	if data == nil {
		data = env
	}
	return w.Code, data
}

// A hub's binding is taken only with the bridge secret, goes upstream as
// `lumid_job` on a credential carrying lumid-job:bind — at once, and again
// when a waiting job's turn comes — and a plain job is unchanged.
func TestFleetHubBindingForwarded(t *testing.T) {
	fake, owner, _, s := fleetLineSetup(t, 1, 2, 10)
	rec := &bindRecorder{}
	srv := httptest.NewServer(rec.wrap(fake.handler))
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_BASE_URL", srv.URL)
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "hub-secret-test")

	job := func(id string) string {
		return `{"workflow":"` + gpuGraphJSON + `","site":"home","lumid_job":"` + id + `"`
	}
	binding := func(id string) string {
		return `,"lumid_binding":{"job_id":"` + id + `","data_url":"https://hub/x","site":"home","sources":[]}}`
	}

	// Not from a hub: refused, whatever the token.
	if code, out := bindPost(t, job("job-a")+binding("job-a"), owner, ""); code != http.StatusForbidden {
		t.Fatalf("no secret = %d %v", code, out)
	}
	if code, _ := bindPost(t, job("job-a")+binding("job-a"), owner, "wrong"); code != http.StatusForbidden {
		t.Fatalf("wrong secret = %d", code)
	}
	// The binding must be for the job it names.
	if code, _ := bindPost(t, job("job-a")+binding("job-b"), owner, "hub-secret-test"); code != http.StatusBadRequest {
		t.Fatalf("mismatched job_id = %d", code)
	}
	if code, _ := bindPost(t, job("job-a")+`,"lumid_binding":[1]}`, owner, "hub-secret-test"); code != http.StatusBadRequest {
		t.Fatalf("binding not an object = %d", code)
	}

	// From the hub, a free slot: submitted at once, bound.
	code, a := bindPost(t, job("job-a")+binding("job-a"), owner, "hub-secret-test")
	if code != http.StatusAccepted || a["waiting"] == true || a["lumid_job"] != "job-a" {
		t.Fatalf("bound run = %d %v", code, a)
	}
	got := rec.last(t)
	var sent map[string]any
	if got.contentType != "application/json" || json.Unmarshal(got.body, &sent) != nil {
		t.Fatalf("bound FlowMesh submit = %q %s", got.contentType, got.body)
	}
	lj, _ := sent["lumid_job"].(map[string]any)
	if sent["yaml"] == nil || lj["job_id"] != "job-a" || lj["data_url"] != "https://hub/x" {
		t.Fatalf("bound body = %v", sent)
	}
	if sc := bindScopes(t, got.bearer, "flowmesh"); !strings.Contains(sc, fleetJobBindScope) ||
		!strings.Contains(sc, "flowmesh:workflows:write") {
		t.Fatalf("bound credential scopes = %q", sc)
	}

	// The slot is taken: the next bound job waits, keeps its binding, and is
	// sent bound when its turn comes.
	code, b := bindPost(t, job("job-b")+binding("job-b"), owner, "hub-secret-test")
	if code != http.StatusAccepted || b["waiting"] != true {
		t.Fatalf("second bound run should wait = %d %v", code, b)
	}
	fake.set("wfl-gpu001", "DONE")
	common.DB.Model(&models.MeFleetJob{}).Where("native_id = ?", "wfl-gpu001").
		Update("updated_at", time.Now().Add(-time.Minute))
	withServiceLock(s.ID, 2, func() { fleetLinePass(context.Background(), s) })
	got = rec.last(t)
	sent = nil
	_ = json.Unmarshal(got.body, &sent)
	if lj, _ := sent["lumid_job"].(map[string]any); lj["job_id"] != "job-b" {
		t.Fatalf("admitted job lost its binding: %q %s", got.contentType, got.body)
	}
	if sc := bindScopes(t, got.bearer, "flowmesh"); !strings.Contains(sc, fleetJobBindScope) {
		t.Fatalf("admitted job's credential scopes = %q", sc)
	}

	// A plain job is unchanged: YAML text, no bind scope.
	fake.set("wfl-gpu002", "DONE")
	common.DB.Model(&models.MeFleetJob{}).Where("native_id = ?", "wfl-gpu002").
		Update("updated_at", time.Now().Add(-time.Minute))
	withServiceLock(s.ID, 2, func() { fleetLinePass(context.Background(), s) })
	code, c := bindPost(t, job("job-c")+"}", owner, "")
	if code != http.StatusAccepted || c["waiting"] == true {
		t.Fatalf("plain run = %d %v", code, c)
	}
	got = rec.last(t)
	if got.contentType != "text/plain" || strings.Contains(string(got.body), "lumid_job") {
		t.Fatalf("plain submit = %q %s", got.contentType, got.body)
	}
	if sc := bindScopes(t, got.bearer, "flowmesh"); strings.Contains(sc, fleetJobBindScope) {
		t.Fatalf("plain credential carries the bind scope: %q", sc)
	}

	// Lumilake: the binding rides in the request, on a lumilake credential.
	sub := fleetUserSub(t, owner)
	tok, err := fleetSubmitBearer(sub, fleetKindLL, true)
	if err != nil {
		t.Fatal(err)
	}
	if sc := bindScopes(t, tok, "lumilake"); !strings.Contains(sc, fleetJobBindScope) ||
		!strings.Contains(sc, "lumilake:jobs:write") || !strings.Contains(sc, "flowmesh:workflows:write") {
		t.Fatalf("lumilake bound scopes = %q", sc)
	}
	call, why, _ := fleetPrepareCall(context.Background(), sub, fleetRunBody{
		Workflow: "inputs: {p: x}\nops: []\n", LumidJob: "job-d",
		LumidBinding: json.RawMessage(`{"job_id":"job-d"}`),
	}, "home", fleetKindLL, tok)
	if why != "" {
		t.Fatal(why)
	}
	var req map[string]any
	_ = json.Unmarshal(call.body, &req)
	if lj, _ := req["lumid_job"].(map[string]any); lj["job_id"] != "job-d" {
		t.Fatalf("lumilake body = %s", call.body)
	}
}
