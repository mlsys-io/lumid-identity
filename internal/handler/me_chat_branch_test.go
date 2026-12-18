package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeleteChatBranchCallsXpcloudAsOwner(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	t.Setenv("XPCLOUD_URL", srv.URL)
	old := xpcloudOwnerBearer
	xpcloudOwnerBearer = func(string) (string, error) { return "tok", nil }
	defer func() { xpcloudOwnerBearer = old }()

	deleteChatBranchOnXpcloud("owner-sub", "demo", "cc/0123abcd")
	if gotMethod != "DELETE" || gotAuth != "Bearer tok" ||
		gotPath != "/api/v1/repos/owner-sub/demo/branches/cc%2F0123abcd" {
		t.Fatalf("got %s %s auth=%q", gotMethod, gotPath, gotAuth)
	}
}

func TestDeleteChatBranchSurvivesAMissingBranch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer srv.Close()
	t.Setenv("XPCLOUD_URL", srv.URL)
	old := xpcloudOwnerBearer
	xpcloudOwnerBearer = func(string) (string, error) { return "tok", nil }
	defer func() { xpcloudOwnerBearer = old }()
	deleteChatBranchOnXpcloud("o", "n", "cc/x") // must not panic or log an error for a 404
}
