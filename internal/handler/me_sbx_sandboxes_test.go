package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

var sbxMeUser = sbxRosterCaller{Sub: "u-7", Email: "u@x.io", Verified: true}

func sbxMeSetup(t *testing.T, who sbxRosterCaller, authed bool, h http.HandlerFunc) (*gin.Engine, *int32) {
	t.Helper()
	r, hits := rosterSetup(t, who, authed, h)
	r.POST("/api/v1/me/sbx/sandboxes", MeSbxSandboxCreate)
	r.GET("/api/v1/me/sbx/sandboxes", MeSbxSandboxList)
	r.DELETE("/api/v1/me/sbx/sandboxes/:id", MeSbxSandboxKill)
	r.GET("/api/v1/me/sbx/hardware", MeSbxHardware)
	return r, hits
}

func sbxMeDo(r *gin.Engine, method, path, body, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func mcpOK(w http.ResponseWriter, structured string) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"x"}],"structuredContent":` + structured + `}}`))
}

func mcpToolErr(w http.ResponseWriter, text string) {
	b, _ := json.Marshal(text)
	w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":` + string(b) + `}]}}`))
}

func TestSbxMeCreatePassesGPUAndHeaders(t *testing.T) {
	var hdr http.Header
	var path string
	var rpc struct {
		Method string `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, req *http.Request) {
		hdr, path = req.Header.Clone(), req.URL.Path
		json.NewDecoder(req.Body).Decode(&rpc)
		mcpOK(w, `{"id":"abc","state":"running","ssh":{"command":"ssh x@y"}}`)
	})
	w := sbxMeDo(r, "POST", "/api/v1/me/sbx/sandboxes",
		`{"gpu":{"count":1,"product":"GB10"},"timeout":600,"metadata":{"name":"mine"},"idempotency_key":"k-1"}`, "Bearer caller-token")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ssh":{"command":"ssh x@y"}`) {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
	if path != "/mcp" || rpc.Method != "tools/call" || rpc.Params.Name != "sandbox_create" {
		t.Errorf("path %q rpc %+v", path, rpc)
	}
	a := rpc.Params.Arguments
	gpu, _ := a["gpu"].(map[string]any)
	if gpu["product"] != "GB10" || a["timeout_s"] != float64(600) || a["idempotency_key"] != "k-1" || a["timeout"] != nil {
		t.Errorf("arguments %v", a)
	}
	if hdr.Get("X-Bridge-Secret") != rosterTestSecret || hdr.Get("X-Lumid-Sub") != "u-7" ||
		hdr.Get("X-Lumid-Email") != "u@x.io" || hdr.Get("X-Lumid-Email-Verified") != "true" {
		t.Errorf("bridge headers wrong")
	}
	if hdr.Get("Authorization") != "" {
		t.Errorf("Authorization forwarded")
	}
}

func TestSbxMeBrokerErrorMapping(t *testing.T) {
	cases := []struct {
		text   string
		status int
		code   string
	}{
		{"insufficient_funds: add credit", 402, "insufficient_funds"},
		{"not_allowlisted: not allowed here", 403, "not_allowlisted"},
		{"live_sandbox_cap: too many", 429, "live_sandbox_cap"},
		{"no_capacity: nothing free", 503, "no_capacity"},
		{"bad_arguments: nope", 400, "bad_arguments"},
		{"no such GPU product", 400, "refused"},
	}
	for _, tc := range cases {
		r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, _ *http.Request) { mcpToolErr(w, tc.text) })
		w := sbxMeDo(r, "POST", "/api/v1/me/sbx/sandboxes", `{}`, "")
		var b map[string]any
		json.Unmarshal(w.Body.Bytes(), &b)
		if w.Code != tc.status || b["code"] != tc.code || b["detail"] == "" {
			t.Errorf("%q -> %d %s", tc.text, w.Code, w.Body.String())
		}
	}
}

func TestSbxMeBrokerHTTPErrors(t *testing.T) {
	r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(429)
		w.Write([]byte(`{"code":"rate_limited","detail":"slow down","status":429}`))
	})
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes", "", ""); w.Code != 429 || !strings.Contains(w.Body.String(), "rate_limited") {
		t.Errorf("429 -> %d %s", w.Code, w.Body.String())
	}
	for _, code := range []int{401, 403} { // our bridge problem, not the user's
		r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes", "", ""); w.Code != 502 {
			t.Errorf("broker %d -> %d", code, w.Code)
		}
	}
	r, _ = sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	if w := sbxMeDo(r, "DELETE", "/api/v1/me/sbx/sandboxes/abc", "", ""); w.Code != 500 {
		t.Errorf("broker 500 -> %d", w.Code)
	}
	r, _ = sbxMeSetup(t, sbxMeUser, true, func(http.ResponseWriter, *http.Request) {})
	t.Setenv("SBX_BROKER_URL", "http://127.0.0.1:1")
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes", "", ""); w.Code != 502 || strings.Contains(w.Body.String(), rosterTestSecret) {
		t.Errorf("down -> %d %s", w.Code, w.Body.String())
	}
}

func TestSbxMeListStripsTokensAndPassesQuery(t *testing.T) {
	var args map[string]any
	r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, req *http.Request) {
		var rpc struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		json.NewDecoder(req.Body).Decode(&rpc)
		args = rpc.Params.Arguments
		if rpc.Params.Name != "sandbox_list" {
			t.Errorf("tool %s", rpc.Params.Name)
		}
		mcpOK(w, `{"sandboxes":[{"id":"a","envd_access_token":"SECRET-TOK"}],"next_cursor":""}`)
	})
	w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes?state=all&limit=5", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "SECRET-TOK") || !strings.Contains(w.Body.String(), `"id":"a"`) {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
	if args["state"] != "all" || args["limit"] != float64(5) {
		t.Errorf("args %v", args)
	}
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes?limit=999", "", ""); w.Code != 400 {
		t.Errorf("limit 999 -> %d", w.Code)
	}
}

func TestSbxMeKill(t *testing.T) {
	var args map[string]any
	r, hits := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, req *http.Request) {
		var rpc struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		json.NewDecoder(req.Body).Decode(&rpc)
		args = rpc.Params.Arguments
		mcpOK(w, `{"id":"sbx_1-x","state":"killed"}`)
	})
	if w := sbxMeDo(r, "DELETE", "/api/v1/me/sbx/sandboxes/sbx_1", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "killed") {
		t.Fatalf("code %d %s", w.Code, w.Body.String())
	}
	if args["sandbox_id"] != "sbx_1" {
		t.Errorf("args %v", args)
	}
	before := *hits
	for _, bad := range []string{"a.b", "a%20b", strings.Repeat("a", 65)} {
		if w := sbxMeDo(r, "DELETE", "/api/v1/me/sbx/sandboxes/"+bad, "", ""); w.Code != 400 {
			t.Errorf("id %q -> %d", bad, w.Code)
		}
	}
	if *hits != before {
		t.Errorf("broker called for a bad id")
	}
}

func TestSbxMeUnauthenticatedAndNoSecret(t *testing.T) {
	r, hits := sbxMeSetup(t, sbxRosterCaller{}, false, func(http.ResponseWriter, *http.Request) {})
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/sandboxes", "", ""); w.Code != 401 {
		t.Errorf("unauth -> %d", w.Code)
	}
	if *hits != 0 {
		t.Errorf("broker called unauthenticated")
	}
	r2, _ := sbxMeSetup(t, sbxMeUser, true, func(http.ResponseWriter, *http.Request) {})
	t.Setenv("SBX_LUMID_BRIDGE_SECRET", "")
	for _, m := range []string{"GET", "POST"} {
		if w := sbxMeDo(r2, m, "/api/v1/me/sbx/sandboxes", "{}", ""); w.Code != 503 {
			t.Errorf("%s no secret -> %d", m, w.Code)
		}
	}
}

func TestSbxMeHardwareAndChoicePassThrough(t *testing.T) {
	var got []string
	var args map[string]any
	r, _ := sbxMeSetup(t, sbxMeUser, true, func(w http.ResponseWriter, req *http.Request) {
		var rpc struct {
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		json.NewDecoder(req.Body).Decode(&rpc)
		got, args = append(got, rpc.Params.Name), rpc.Params.Arguments
		if rpc.Params.Name == "sandbox_hardware" {
			mcpOK(w, `{"servers":[{"server":"s0","site":"nus","gpu_model":"H200 NVL","gpus_free_whole":2}]}`)
			return
		}
		mcpOK(w, `{"id":"abc","server":"s0"}`)
	})
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/hardware", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"server":"s0"`) {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
	w := sbxMeDo(r, "POST", "/api/v1/me/sbx/sandboxes",
		`{"site":"nus","server":"s0","cpu_model":"AMD EPYC 9755","gpu":{"count":2,"model":"H200 NVL"}}`, "")
	gpu, _ := args["gpu"].(map[string]any)
	if w.Code != 200 || args["site"] != "nus" || args["server"] != "s0" || args["cpu_model"] != "AMD EPYC 9755" ||
		gpu["count"] != float64(2) || gpu["model"] != "H200 NVL" {
		t.Errorf("code %d arguments %v", w.Code, args)
	}
	if strings.Join(got, ",") != "sandbox_hardware,sandbox_create" {
		t.Errorf("tools %v", got)
	}

	r, _ = sbxMeSetup(t, sbxMeUser, false, func(http.ResponseWriter, *http.Request) { t.Error("the broker was asked") })
	if w := sbxMeDo(r, "GET", "/api/v1/me/sbx/hardware", "", ""); w.Code != 401 {
		t.Errorf("signed out: %d", w.Code)
	}
}
