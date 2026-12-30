package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
)

const rosterTestSecret = "roster-test-secret"

func rosterSetup(t *testing.T, who sbxRosterCaller, authed bool, h http.HandlerFunc) (*gin.Engine, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SBX_BROKER_URL", srv.URL)
	t.Setenv("SBX_LUMID_BRIDGE_SECRET", rosterTestSecret)
	old := sbxRosterCallerFn
	sbxRosterCallerFn = func(*gin.Context) (sbxRosterCaller, bool) { return who, authed }
	sbxRosterCache.Lock()
	sbxRosterCache.m = map[string]sbxRosterEntry{}
	sbxRosterCache.Unlock()
	t.Cleanup(func() { sbxRosterCallerFn = old })
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/fleet/sbx-roster", MeFleetSbxRoster)
	return r, &hits
}

func rosterGet(r *gin.Engine, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/api/v1/me/fleet/sbx-roster", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

var rosterAdmin = sbxRosterCaller{Sub: "u-1", Email: "a@x.io", Role: "admin", Verified: true, Admin: true}

func TestSbxRosterAdminPassesThroughWithBridgeHeaders(t *testing.T) {
	const payload = `{"v":1,"nodes":[],"sites":[]}`
	var got http.Header
	var path string
	r, _ := rosterSetup(t, rosterAdmin, true, func(w http.ResponseWriter, req *http.Request) {
		got, path = req.Header.Clone(), req.URL.Path
		w.Write([]byte(payload))
	})
	w := rosterGet(r, "Bearer caller-token")
	if w.Code != 200 || w.Body.String() != payload {
		t.Fatalf("code %d body %q", w.Code, w.Body.String())
	}
	if path != "/api/sbx/roster" {
		t.Errorf("path %q", path)
	}
	if got.Get("X-Bridge-Secret") != rosterTestSecret || got.Get("X-Lumid-Sub") != "u-1" ||
		got.Get("X-Lumid-Email") != "a@x.io" || got.Get("X-Lumid-Email-Verified") != "true" ||
		got.Get("X-Lumid-Role") != "admin" {
		t.Errorf("bridge headers wrong: %v", got)
	}
	if got.Get("Authorization") != "" {
		t.Errorf("Authorization forwarded")
	}
}

func TestSbxRosterNonAdmin403(t *testing.T) {
	r, hits := rosterSetup(t, sbxRosterCaller{Sub: "u-2", Email: "b@x.io"}, true, func(http.ResponseWriter, *http.Request) {})
	if w := rosterGet(r, ""); w.Code != 403 {
		t.Fatalf("code %d", w.Code)
	}
	if *hits != 0 {
		t.Errorf("broker called for a non-admin")
	}
}

func TestSbxRosterUnauthenticated401(t *testing.T) {
	r, _ := rosterSetup(t, sbxRosterCaller{}, false, func(http.ResponseWriter, *http.Request) {})
	if w := rosterGet(r, ""); w.Code != 401 {
		t.Fatalf("code %d", w.Code)
	}
}

func TestSbxRosterBrokerDown502(t *testing.T) {
	r, _ := rosterSetup(t, rosterAdmin, true, func(http.ResponseWriter, *http.Request) {})
	t.Setenv("SBX_BROKER_URL", "http://127.0.0.1:1")
	w := rosterGet(r, "")
	if w.Code != 502 || strings.Contains(w.Body.String(), rosterTestSecret) {
		t.Fatalf("code %d body %q", w.Code, w.Body.String())
	}
}

func TestSbxRosterBrokerErrorStatus502(t *testing.T) {
	for _, code := range []int{401, 403, 500} {
		r, _ := rosterSetup(t, rosterAdmin, true, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		if w := rosterGet(r, ""); w.Code != 502 {
			t.Errorf("broker %d -> %d", code, w.Code)
		}
	}
}

func TestSbxRosterNoSecret503AndCache(t *testing.T) {
	r, hits := rosterSetup(t, rosterAdmin, true, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"v":1}`)) })
	rosterGet(r, "")
	rosterGet(r, "")
	if *hits != 1 {
		t.Errorf("broker hit %d times, want 1 (30 s cache)", *hits)
	}
	t.Setenv("SBX_LUMID_BRIDGE_SECRET", "")
	r2, _ := rosterSetup(t, rosterAdmin, true, func(http.ResponseWriter, *http.Request) {})
	t.Setenv("SBX_LUMID_BRIDGE_SECRET", "")
	if w := rosterGet(r2, ""); w.Code != 503 {
		t.Errorf("no secret -> %d", w.Code)
	}
}
