package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const (
	runsAlice = "11111111-1111-1111-1111-111111111111"
	runsAHex  = "11111111111111111111111111111111"
	runsBHex  = "22222222222222222222222222222222"
)

type runsSent struct {
	ViewerSub string            `json:"viewer_sub"`
	All       bool              `json:"all"`
	Owners    map[string]string `json:"owners"`
	View      string            `json:"view"`

	Sort, Order, Type, State, Site, Q string
	StartedBy                         string            `json:"started_by"`
	Names                             map[string]string `json:"names"`
	Evaluation                        []string          `json:"evaluation"`
}

// runsSetup serves a broker that leaks on purpose: another person's run, an
// account id and fields nobody should see.
func runsSetup(t *testing.T, who sbxRosterCaller, authed bool) (*gin.Engine, *[]runsSent, *[]string) {
	t.Helper()
	var sent []runsSent
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/lumid/sandbox-runs" || r.Header.Get("X-Sbx-Runs-Token") != "runs-token" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Bridge-Secret") != "" {
			w.WriteHeader(401)
			return
		}
		var s runsSent
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &s)
		sent = append(sent, s)
		if s.View == "stats" {
			_, _ = w.Write([]byte(`{"windows":{"all":{"never_started":7,"waits":4,"wait_tries":90,"total":{"runs":2},"by_person":[{"key":"` + runsBHex +
				`","runs":1},{"key":"acct_lumid_jobs","runs":1}]}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"next":"n1","total":3,"facets":{"sites":["nus"],"started_by":["job"]},"runs":[
			{"id":"sbx_a","owner_sub":"` + runsAHex + `","account_id":"acct_lumid_sessions","started_by":"app_session",
			 "envd_access_token":"SECRET-VALUE","metadata":{"k":"SECRET-VALUE"}},
			{"id":"sbx_b","owner_sub":"` + runsBHex + `","account_id":"acct_` + runsBHex + `","started_by":"lumid"},
			{"id":"sbx_job","account_id":"acct_lumid_jobs","started_by":"job","job":"nightly","outcome":"waiting","tries":12,"wait_seconds":180.5}]}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SBX_BROKER_URL", srv.URL)
	t.Setenv("SBX_RUNS_VIEW_TOKEN", "runs-token")
	oc, os_, on := sbxRosterCallerFn, sbxRunsSessionsFn, sbxRunsNamesFn
	sbxRosterCallerFn = func(*gin.Context) (sbxRosterCaller, bool) { return who, authed }
	sbxRunsSessionsFn = func(_ context.Context, sub string) ([]sbxRunsSession, error) {
		asked = append(asked, sub)
		return []sbxRunsSession{{Native: "sbx_a", UserSub: runsAlice, Measure: "gpu"}}, nil
	}
	sbxRunsNamesFn = func(context.Context, []string) (map[string]string, error) {
		return map[string]string{runsAHex: "alice@x.io", runsBHex: "bob@x.io"}, nil
	}
	t.Cleanup(func() { sbxRosterCallerFn, sbxRunsSessionsFn, sbxRunsNamesFn = oc, os_, on })
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/runs", MeCodeSandboxRuns)
	r.GET("/stats", MeCodeSandboxStats)
	return r, &sent, &asked
}

func runsGet(r *gin.Engine, path string) (int, string) {
	w := httptest.NewRecorder()
	// A viewer's own query cannot widen the scope.
	r.ServeHTTP(w, httptest.NewRequest("GET", path+"?all=true&viewer_sub=other", nil))
	return w.Code, w.Body.String()
}

func TestSandboxRunsNeedSignIn(t *testing.T) {
	r, sent, _ := runsSetup(t, sbxRosterCaller{}, false)
	for _, p := range []string{"/runs", "/stats"} {
		if code, _ := runsGet(r, p); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if len(*sent) != 0 {
		t.Fatal("broker called for an anonymous caller")
	}
}

func TestSandboxRunsNormalUserSeesOwnOnly(t *testing.T) {
	r, sent, asked := runsSetup(t, sbxRosterCaller{Sub: runsAlice, Role: "user"}, true)
	code, body := runsGet(r, "/runs")
	if code != 200 || !strings.Contains(body, "sbx_a") || !strings.Contains(body, "alice@x.io") {
		t.Fatalf("%d %s", code, body)
	}
	for _, bad := range []string{"sbx_b", "sbx_job", "bob@x.io", "SECRET-VALUE", "account_id", "owner_sub", "metadata", runsBHex} {
		if strings.Contains(body, bad) {
			t.Fatalf("%q in %s", bad, body)
		}
	}
	if !strings.Contains(body, `"started_by":"evaluation"`) {
		t.Fatal(body)
	}
	code, body = runsGet(r, "/stats")
	if code != 200 || strings.Contains(body, "by_person") || strings.Contains(body, "bob@x.io") {
		t.Fatalf("%d %s", code, body)
	}
	for _, s := range *sent {
		if s.All || s.ViewerSub != runsAlice {
			t.Fatalf("scope sent: %+v", s)
		}
	}
	for _, sub := range *asked {
		if sub != runsAlice {
			t.Fatalf("read sessions of %q", sub)
		}
	}
}

func TestSandboxRunsAdminSeesAll(t *testing.T) {
	for _, role := range []string{"admin", "super_admin"} {
		r, sent, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice, Role: role, Admin: true}, true)
		code, body := runsGet(r, "/runs")
		if code != 200 || !strings.Contains(body, "sbx_job") || !strings.Contains(body, "bob@x.io") ||
			!strings.Contains(body, "acct_lumid_jobs") || !strings.Contains(body, `"tries":12,"wait_seconds":180.5`) || strings.Contains(body, "SECRET-VALUE") {
			t.Fatalf("%s: %d %s", role, code, body)
		}
		_, body = runsGet(r, "/stats")
		if !strings.Contains(body, `"never_started":7,"waits":4,"wait_tries":90`) {
			t.Fatal(body)
		}
		if !strings.Contains(body, "bob@x.io") || !strings.Contains(body, "Not attributed (lumid_jobs)") {
			t.Fatal(body)
		}
		if !(*sent)[0].All {
			t.Fatalf("scope sent: %+v", (*sent)[0])
		}
	}
}

func TestSandboxRunsUnsetToken(t *testing.T) {
	r, sent, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice}, true)
	t.Setenv("SBX_RUNS_VIEW_TOKEN", "")
	if code, _ := runsGet(r, "/runs"); code != http.StatusServiceUnavailable || len(*sent) != 0 {
		t.Fatalf("%d", code)
	}
}

func runsQuery(r *gin.Engine, query string) (int, string) {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/runs?"+query, nil))
	return w.Code, w.Body.String()
}

func runsEmails(t *testing.T) *int {
	t.Helper()
	n, old := 0, sbxRunsEmailsFn
	sbxRunsEmailsFn = func(context.Context) (map[string]string, error) {
		n++
		return map[string]string{runsAHex: "alice@x.io", runsBHex: "bob@x.io"}, nil
	}
	t.Cleanup(func() { sbxRunsEmailsFn = old })
	return &n
}

func TestSandboxRunsFiltersPassOnAndNoEmailsForAPerson(t *testing.T) {
	r, sent, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice, Role: "user"}, true)
	read := runsEmails(t)
	code, body := runsQuery(r, "sort=cost&order=asc&type=gpu&state=failed&site=nus&started_by=job&q=bob&all=true&names=x&viewer_sub=other")
	if code != 200 || !strings.Contains(body, `"total":3`) || strings.Contains(body, "bob@x.io") {
		t.Fatalf("%d %s", code, body)
	}
	got := (*sent)[0]
	if got.All || got.ViewerSub != runsAlice || got.Sort != "cost" || got.Order != "asc" || got.Type != "gpu" ||
		got.State != "failed" || got.Site != "nus" || got.StartedBy != "job" || got.Q != "bob" || got.Names != nil {
		t.Fatalf("sent %+v", got)
	}
	if code, _ := runsQuery(r, "sort=who"); code != http.StatusBadRequest {
		t.Fatalf("a person may not sort by person: %d", code)
	}
	if *read != 0 || len(*sent) != 1 {
		t.Fatalf("emails read %d, broker calls %d", *read, len(*sent))
	}
}

func TestSandboxRunsAdminSearchSendsEmails(t *testing.T) {
	r, sent, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice, Role: "admin", Admin: true}, true)
	read := runsEmails(t)
	for _, q := range []string{"", "sort=cost"} {
		runsQuery(r, q)
	}
	if *read != 0 {
		t.Fatal("emails read without a search or sort by person")
	}
	runsQuery(r, "q=bob")
	runsQuery(r, "sort=who")
	for _, s := range (*sent)[2:] {
		if s.Names[runsBHex] != "bob@x.io" || len(s.Evaluation) != 1 || s.Evaluation[0] != "sbx_a" {
			t.Fatalf("sent %+v", s)
		}
	}
}

func TestSandboxRunsBadParams(t *testing.T) {
	r, sent, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice, Admin: true}, true)
	for _, q := range []string{"sort=id%3BDROP", "order=up", "type=x", "state=x", "started_by=x",
		"q=" + strings.Repeat("a", 201), "site=" + strings.Repeat("a", 201)} {
		if code, _ := runsQuery(r, q); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", q, code)
		}
	}
	if len(*sent) != 0 {
		t.Fatal("broker called with a bad param")
	}
}

func TestSandboxRunsBrokerRefusalIsTheCallersError(t *testing.T) {
	r, _, _ := runsSetup(t, sbxRosterCaller{Sub: runsAlice}, true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) }))
	defer srv.Close()
	t.Setenv("SBX_BROKER_URL", srv.URL)
	if code, body := runsQuery(r, "cursor=zz"); code != http.StatusBadRequest {
		t.Fatalf("%d %s", code, body)
	}
}
