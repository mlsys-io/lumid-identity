package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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
		entry := r.Method + " " + r.URL.EscapedPath()
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			entry += " " + string(b)
		}
		mu.Lock()
		got = append(got, entry)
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

func TestChatBranchWithUnmergedCommitsIsArchivedNotDeleted(t *testing.T) {
	d := fakeXpcloud(t, `{"branches":[{"name":"main","ahead":0},{"name":"cc/chat-1","ahead":3}]}`, 200)
	deleteChatBranchOnXpcloud("o", "demo", "cc/chat-1")
	if len(*d) != 1 || (*d)[0] != `POST /api/v1/repos/o/demo/archive-branch {"branch":"cc/chat-1"}` {
		t.Fatalf("unmerged work must go through archive-branch, got %v", *d)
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

func TestMissingRepoIsReportedSoTheCallerCanLookItUp(t *testing.T) {
	fakeXpcloud(t, `{}`, 404)
	if deleteChatBranchOnXpcloud("o", "nope", "cc/chat-1") {
		t.Fatal("a 404 for the repo must report false")
	}
}

func TestCleanupChatBranchGating(t *testing.T) {
	var calls []string
	oldD, oldR := chatBranchDeleter, chatBranchRepoOf
	defer func() { chatBranchDeleter, chatBranchRepoOf = oldD, oldR }()
	repoExists := true
	chatBranchDeleter = func(o, n, b string) bool { calls = append(calls, o+"/"+n+" "+b); return repoExists }
	lookups := 0
	chatBranchRepoOf = func(u, a string) (string, string) { lookups++; return u, "other-name" }

	cleanupChatBranch("u1", "", "chat-1") // a general chat: no app, nothing to do
	if len(calls) != 0 {
		t.Fatalf("no-app chat reached the deleter: %v", calls)
	}
	cleanupChatBranch("u1", "demo", "chat-1") // own repo named like the app: one call, no lookup
	if len(calls) != 1 || calls[0] != "u1/demo cc/chat-1" || lookups != 0 {
		t.Fatalf("fast path: %v lookups=%d", calls, lookups)
	}
	calls, repoExists = nil, false // not there: fall back to the lookup and try its answer
	cleanupChatBranch("u1", "demo", "chat-2")
	if len(calls) != 2 || calls[1] != "u1/other-name cc/chat-2" || lookups != 1 {
		t.Fatalf("fallback: %v lookups=%d", calls, lookups)
	}
	calls = nil
	chatBranchRepoOf = func(u, a string) (string, string) { return "", "" } // someone else's repo
	cleanupChatBranch("u1", "demo", "chat-3")
	if len(calls) != 1 {
		t.Fatalf("non-owner reached a second delete: %v", calls)
	}
	chatBranchDeleter = func(o, n, b string) bool { panic("boom") }
	cleanupChatBranch("u1", "demo", "chat-4") // a panic must not escape
}

func TestChatBranchCleanupRunsAgainLater(t *testing.T) {
	var mu sync.Mutex
	n := 0
	done := make(chan struct{})
	oldD, oldA := chatBranchDeleter, chatBranchRetryAfter
	defer func() { chatBranchDeleter, chatBranchRetryAfter = oldD, oldA }()
	chatBranchRetryAfter = 10 * time.Millisecond
	chatBranchDeleter = func(o, nm, b string) bool {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n == 2 {
			close(done)
		}
		return true
	}
	scheduleChatBranchCleanup("u1", "demo", "chat-9")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("no second pass")
	}
}

func TestSweepArchivesOnlyStaleBranchesOfIdleChats(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	recent := now.Add(-3 * 24 * time.Hour).Format(time.RFC3339)
	list := `{"branches":[` +
		`{"name":"main","ahead":0,"last_commit":{"date":"` + old + `"}},` +
		`{"name":"cc/chat-aaaaaaaaaaaaaaaa","ahead":2,"last_commit":{"date":"` + old + `"}},` + // stale, work: archive
		`{"name":"cc/chat-bbbbbbbbbbbbbbbb","ahead":0,"last_commit":{"date":"` + old + `"}},` + // stale, empty: delete
		`{"name":"cc/chat-cccccccccccccccc","ahead":1,"last_commit":{"date":"` + recent + `"}},` + // recent commit: keep
		`{"name":"cc/chat-dddddddddddddddd","ahead":1,"last_commit":{"date":"` + old + `"}},` + // chat still in use: keep
		`{"name":"feature/x","ahead":4,"last_commit":{"date":"` + old + `"}}]}` // not a chat branch: never touched
	d := fakeXpcloud(t, list, 200)
	oldP, oldT := chatBranchPairs, chatTouchedAt
	defer func() { chatBranchPairs, chatTouchedAt = oldP, oldT }()
	chatBranchPairs = func() []chatAppPair { return []chatAppPair{{"o", "demo"}} }
	chatTouchedAt = func(u, thread string) (time.Time, bool) {
		if thread == "chat-dddddddddddddddd" {
			return now.Add(-time.Hour), true
		}
		return time.Time{}, false
	}
	if n := sweepChatBranches(now); n != 2 {
		t.Fatalf("removed %d, want 2; calls %v", n, *d)
	}
	want := []string{
		`POST /api/v1/repos/o/demo/archive-branch {"branch":"cc/chat-aaaaaaaaaaaaaaaa"}`,
		`DELETE /api/v1/repos/o/demo/branches/cc%2Fchat-bbbbbbbbbbbbbbbb`,
	}
	if len(*d) != 2 || (*d)[0] != want[0] || (*d)[1] != want[1] {
		t.Fatalf("got %v", *d)
	}
}
