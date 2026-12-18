package handler

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeXpcloud serves a branch list and records DELETEs.
func fakeXpcloud(t *testing.T, branches string, listStatus int) (deleted *[]string) {
	t.Helper()
	var mu sync.Mutex
	got := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" {
			w.WriteHeader(listStatus)
			_, _ = w.Write([]byte(branches))
			return
		}
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		w.WriteHeader(200)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("XPCLOUD_URL", srv.URL)
	old := xpcloudOwnerBearer
	xpcloudOwnerBearer = func(string) (string, error) { return "tok", nil }
	t.Cleanup(func() { xpcloudOwnerBearer = old })
	return &got
}

func TestChatBranchRemovedWhenNothingIsAheadOfMain(t *testing.T) {
	d := fakeXpcloud(t, `{"branches":[{"name":"main","ahead":0},{"name":"cc/chat-1","ahead":0}]}`, 200)
	deleteChatBranchOnXpcloud("o", "demo", "cc/chat-1")
	if len(*d) != 1 || (*d)[0] != "DELETE /api/v1/repos/o/demo/branches/cc%2Fchat-1" {
		t.Fatalf("got %v", *d)
	}
}

func TestChatBranchWithUnmergedCommitsIsKept(t *testing.T) {
	d := fakeXpcloud(t, `{"branches":[{"name":"main","ahead":0},{"name":"cc/chat-1","ahead":3}]}`, 200)
	deleteChatBranchOnXpcloud("o", "demo", "cc/chat-1")
	if len(*d) != 0 {
		t.Fatalf("an unmerged branch was deleted: %v", *d)
	}
}

func TestChatBranchAbsentOrListFailingDeletesNothing(t *testing.T) {
	d := fakeXpcloud(t, `{"branches":[{"name":"main","ahead":0}]}`, 200)
	deleteChatBranchOnXpcloud("o", "demo", "cc/chat-1")
	d2 := fakeXpcloud(t, `oops`, 502)
	deleteChatBranchOnXpcloud("o", "demo", "cc/chat-1")
	if len(*d) != 0 || len(*d2) != 0 {
		t.Fatalf("deleted without evidence: %v %v", *d, *d2)
	}
}

func TestCleanupChatBranchGating(t *testing.T) {
	var calls []string
	oldD, oldR := chatBranchDeleter, chatBranchRepoOf
	chatBranchDeleter = func(o, n, b string) { calls = append(calls, o+"/"+n+" "+b) }
	defer func() { chatBranchDeleter, chatBranchRepoOf = oldD, oldR }()

	chatBranchRepoOf = func(u, a string) (string, string) { return u, a }
	cleanupChatBranch("u1", "", "chat-1") // a general chat: no app, nothing to do
	if len(calls) != 0 {
		t.Fatalf("no-app chat reached the deleter: %v", calls)
	}
	cleanupChatBranch("u1", "demo", "chat-1")
	if len(calls) != 1 || calls[0] != "u1/demo cc/chat-1" {
		t.Fatalf("own repo: %v", calls)
	}
	chatBranchRepoOf = func(u, a string) (string, string) { return "", "" } // not the caller's repo
	cleanupChatBranch("u1", "demo", "chat-2")
	if len(calls) != 1 {
		t.Fatalf("non-owner reached the deleter: %v", calls)
	}
	chatBranchDeleter = func(o, n, b string) { panic("boom") }
	chatBranchRepoOf = func(u, a string) (string, string) { return u, a }
	cleanupChatBranch("u1", "demo", "chat-3") // a panic must not escape
}
