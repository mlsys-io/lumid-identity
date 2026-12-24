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
			_, _ = w.Write([]byte(`{"windows":{"all":{"total":{"runs":2},"by_person":[{"key":"` + runsBHex +
				`","runs":1},{"key":"acct_lumid_jobs","runs":1}]}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"next":"n1","runs":[
			{"id":"sbx_a","owner_sub":"` + runsAHex + `","account_id":"acct_lumid_sessions","started_by":"app_session",
			 "envd_access_token":"SECRET-VALUE","metadata":{"k":"SECRET-VALUE"}},
			{"id":"sbx_b","owner_sub":"` + runsBHex + `","account_id":"acct_` + runsBHex + `","started_by":"lumid"},
			{"id":"sbx_job","account_id":"acct_lumid_jobs","started_by":"job","job":"nightly"}]}`))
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
			!strings.Contains(body, "acct_lumid_jobs") || strings.Contains(body, "SECRET-VALUE") {
			t.Fatalf("%s: %d %s", role, code, body)
		}
		_, body = runsGet(r, "/stats")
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
