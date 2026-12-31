package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestWritesFromOurPages(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := func(kv ...string) map[string]string {
		m := map[string]string{"Cookie": "lm_session=x"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		name, method string
		head         map[string]string
		want         int
	}{
		{"our page", "POST", h("Origin", "https://lum.id"), 200},
		{"xp.io", "DELETE", h("Origin", "https://xp.io"), 200},
		{"the page's own address", "POST", h("Origin", "https://nightly.lum.id"), 200},
		{"a command-line tool", "POST", h(), 200},
		{"another website reads", "GET", h("Origin", "https://evil.example"), 200},
		{"its own token", "POST", h("Origin", "https://evil.example", "Authorization", "Bearer lm_pat_x"), 200},
		{"another website", "POST", h("Origin", "https://evil.example"), 403},
		{"another website deletes", "DELETE", h("Origin", "https://evil.example"), 403},
		{"without a login", "POST", map[string]string{"Origin": "https://evil.example"}, 403},
		{"somebody's sandbox", "POST", h("Origin", "https://31501.sbx.lum.id"), 403},
		{"a name that starts like ours", "POST", h("Origin", "https://lum.id.evil.example"), 403},
		{"a sandboxed frame", "POST", h("Origin", "null"), 403},
		{"not a bearer token", "POST", h("Origin", "https://evil.example", "Authorization", "Basic eA=="), 403},
		{"no Origin, but the browser says cross-site", "POST", h("Sec-Fetch-Site", "cross-site"), 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			ran := false
			r.Handle(tc.method, "/x", WritesFromOurPages(), func(c *gin.Context) { ran = true; c.Status(200) })
			req := httptest.NewRequest(tc.method, "https://nightly.lum.id/x", nil)
			for k, v := range tc.head {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.want || ran != (tc.want == 200) {
				t.Fatalf("status %d, handler ran %v; want %d", w.Code, ran, tc.want)
			}
		})
	}
}

func TestWritesFromOurPagesOff(t *testing.T) {
	t.Setenv("IDENTITY_ORIGIN_CHECK", "off")
	r := gin.New()
	r.POST("/x", WritesFromOurPages(), func(c *gin.Context) { c.Status(200) })
	req := httptest.NewRequest(http.MethodPost, "https://lum.id/x", nil)
	req.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	if r.ServeHTTP(w, req); w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
}

// Every write under /api/v1 goes through the check, whatever its own login rule.
func TestEveryAPIWriteRefusesAnotherWebsite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	Register(r)
	n := 0
	for _, rt := range r.Routes() {
		if len(rt.Path) < 8 || rt.Path[:8] != "/api/v1/" || rt.Method == "GET" || rt.Method == "HEAD" || rt.Method == "OPTIONS" {
			continue
		}
		req := httptest.NewRequest(rt.Method, rt.Path, nil)
		req.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if n++; w.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", rt.Method, rt.Path, w.Code)
		}
	}
	if n < 100 {
		t.Fatalf("only %d writes checked", n)
	}
	t.Logf("%d writes checked", n)
}
