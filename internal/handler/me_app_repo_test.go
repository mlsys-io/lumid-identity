package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func fakeRepoXpcloud(t *testing.T) *[]string {
	t.Helper()
	var mu sync.Mutex
	seen := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "/nope"):
			w.WriteHeader(404)
		case strings.Contains(r.URL.Path, "/tree/"):
			_, _ = w.Write([]byte(`{"entries":[{"name":"workflows","type":"tree"}]}`))
		case strings.HasSuffix(r.URL.Path, "/commits"):
			_, _ = w.Write([]byte(`{"commits":[{"sha":"a1","author":"Ann","email":"ann@real.example","subject":"s"}]}`))
		default:
			_, _ = w.Write([]byte(`{"sha":"a1","email":"ann@real.example","patch":"+x","files":[{"path":"f","status":"M"}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("XPCLOUD_URL", srv.URL)
	old := appRepoSource
	appRepoSource = func(u, app string) (string, string, bool) {
		if app == "ghost" {
			return "", "", false
		}
		return "own1/" + app, "tok", true
	}
	t.Cleanup(func() { appRepoSource = old })
	return &seen
}

func TestAppRepoViewsProxyAsTheUserAndDropEmails(t *testing.T) {
	seen := fakeRepoXpcloud(t)
	code, body, _ := appRepoGet("u", "demo", "tree", "", url.Values{"ref": {"main"}, "path": {"/workflows/"}})
	if code != 200 || body["entries"] == nil {
		t.Fatalf("tree: %d %v", code, body)
	}
	code, body, _ = appRepoGet("u", "demo", "commits", "", url.Values{"limit": {"500"}, "path": {"workflows"}})
	if code != 200 || strings.Contains(toJSON(body), "email") {
		t.Fatalf("commits must not carry e-mail: %d %v", code, body)
	}
	code, body, _ = appRepoGet("u", "demo", "commit", "a1b2c3d", url.Values{})
	if code != 200 || strings.Contains(toJSON(body), "email") || body["patch"] != "+x" {
		t.Fatalf("commit: %d %v", code, body)
	}
	joined := strings.Join(*seen, " ")
	for _, want := range []string{"/api/v1/repos/own1/demo/tree/main/workflows", "limit=30", "path=workflows", "patch=1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
}

func TestAppRepoRefusesBadInputBeforeAskingXpcloud(t *testing.T) {
	seen := fakeRepoXpcloud(t)
	for name, c := range map[string]struct {
		kind, sha string
		q         url.Values
	}{
		"dotdot path": {"tree", "", url.Values{"path": {"a/../b"}}},
		"dash ref":    {"tree", "", url.Values{"ref": {"--output=x"}}},
		"bad sha":     {"commit", "zz", url.Values{}},
		"dotdot ref":  {"commits", "", url.Values{"ref": {"a..b"}}},
	} {
		if code, _, _ := appRepoGet("u", "demo", c.kind, c.sha, c.q); code != 400 {
			t.Errorf("%s: got %d", name, code)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("bad input reached xpcloud: %v", *seen)
	}
}

func TestAppRepoMissingAppAndRepo(t *testing.T) {
	fakeRepoXpcloud(t)
	if code, _, _ := appRepoGet("u", "ghost", "tree", "", url.Values{}); code != 404 {
		t.Fatalf("unknown app: %d", code)
	}
	if code, _, _ := appRepoGet("u", "demo", "tree", "", url.Values{"path": {"nope"}}); code != 404 {
		t.Fatalf("missing path: %d", code)
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
