package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// xpcloud answers 404 to anonymous reads of a private repo. The head poll, the
// head baseline and published_tag must read it as the owner.
func TestPrivateRepoRefsReadAsOwner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owner-jwt" {
			http.Error(w, `{"detail":"repo not found"}`, 404)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/repos/o1/app/branches":
			w.Write([]byte(`{"branches":[{"name":"main","sha":"abc1234","is_default":true}]}`))
		case r.URL.Path == "/api/v1/repos/o1/app/tags":
			w.Write([]byte(`{"tags":["v0.1.0","v0.2.0"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("XPCLOUD_URL", srv.URL)
	old := xpcloudOwnerBearer
	xpcloudOwnerBearer = func(sub string) (string, error) {
		if sub != "o1" {
			t.Errorf("bearer minted for %q, want the repo owner o1", sub)
		}
		return "owner-jwt", nil
	}
	defer func() { xpcloudOwnerBearer = old }()

	if b := xpcloudBranches("o1", "app"); len(b) != 0 {
		t.Fatalf("anonymous read of a private repo must stay empty, got %v", b)
	}
	b := xpcloudBranchesOwned("o1", "app")
	if len(b) != 1 || b[0].SHA != "abc1234" || !b[0].IsDefault {
		t.Fatalf("owned branches: %+v", b)
	}
	if got := latestPublishedTag((liveRefSource{}).Tags("o1/app")); got != "v0.2.0" {
		t.Fatalf("published tag of a private repo: %q", got)
	}
}
