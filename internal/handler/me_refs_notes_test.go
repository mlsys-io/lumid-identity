package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	notesSID  = "3f0c8a52-7c1e-4a8e-9a51-0d6f3a1b2c3d"
	notesSID2 = "aaaaaaaa-7c1e-4a8e-9a51-0d6f3a1b2c3d"
	notesSHA  = "0123456789abcdef0123456789abcdef01234567"
)

func notesFile(sessions string) string {
	return "---\nexperiment: fix-mcp\nworkflow: mcp\nclaude_sessions:" + sessions + `
repos:
  - {remote: https://github.com/a/b, branch: fix/x, head: ` + notesSHA + `, prs: [265], preview_url: null}
updated_at: 2026-12-29T10:00:00Z
---
## Goal
Fix it.
---
not: header
`
}

const notesTwoSessions = `
  - {id: ` + notesSID + `, machine: devbox, project_dir: /proj/x y, last_used: 2026-12-29T10:00:00Z}
  - {id: ` + notesSID2 + `, machine: laptop, project_dir: /home/a, last_used: 2026-12-28T10:00:00Z}`

func TestParseNotesHeader(t *testing.T) {
	want := experimentNotes{notesSID, "devbox", "/proj/x y"}
	one := func(id, machine, dir string) string {
		return notesFile("\n  - {id: " + id + ", machine: " + machine + ", project_dir: " + dir + "}")
	}
	good := map[string]struct {
		in   string
		want experimentNotes
	}{
		"newest first":       {notesFile(notesTwoSessions), want},
		"windows newlines":   {strings.ReplaceAll(notesFile(notesTwoSessions), "\n", "\r\n"), want},
		"byte order mark":    {"\ufeff" + notesFile(notesTwoSessions), want},
		"no sessions yet":    {notesFile(" []"), experimentNotes{}},
		"header only":        {"---\nexperiment: fix-mcp\n---", experimentNotes{}},
		"windows folder":     {one(notesSID, "pc", `'C:\work'`), experimentNotes{notesSID, "pc", `C:\work`}},
		"unknown extra keys": {"---\nexperiment: fix-mcp\nnew_key: {a: 1}\n---\n", experimentNotes{}},
	}
	for name, c := range good {
		if got, err := parseNotesHeader(c.in, "fix-mcp"); err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	bad := map[string]string{
		"empty":                "",
		"no header":            "## Goal\n",
		"never closed":         "---\nexperiment: fix-mcp\n",
		"not yaml":             "---\n\t: [}\n---\n",
		"yaml of another kind": "---\n- a\n- b\n---\n",
		"sessions not a list":  notesFile(" nope"),
		"another experiment":   strings.Replace(notesFile(notesTwoSessions), "fix-mcp", "other", 1),
		"no experiment":        "---\nworkflow: mcp\n---\n",
		"id is a command":      one("'$(rm -rf ~)'", "m", "/a"),
		"id not a uuid":        one("abc", "m", "/a"),
		"relative folder":      one(notesSID, "m", "a/b"),
		"no folder":            one(notesSID, "m", "''"),
		"newline in folder":    one(notesSID, "m", `"/a\nrm -rf /"`),
		"escape in machine":    one(notesSID, `"m\e[31m"`, "/a"),
		"alias bomb": "---\nexperiment: fix-mcp\na: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n" +
			"c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\n" +
			"claude_sessions: [*e,*e,*e,*e,*e,*e,*e,*e,*e]\n---\n",
	}
	for name, in := range bad {
		if got, err := parseNotesHeader(in, "fix-mcp"); err == nil || got != (experimentNotes{}) {
			t.Errorf("%s accepted: %+v", name, got)
		}
	}
}

func FuzzParseNotesHeader(f *testing.F) {
	f.Add(notesFile(notesTwoSessions))
	f.Add("---\nexperiment: fix-mcp\n---")
	f.Fuzz(func(t *testing.T, in string) {
		if n, err := parseNotesHeader(in, "fix-mcp"); err == nil && n.SessionID != "" &&
			(!claudeSessionIDOK(n.SessionID) || !absPathOK(n.ProjectDir)) {
			t.Fatalf("unsafe values from %q: %+v", in, n)
		}
	})
}

type notesRefs struct {
	fakeRefs
	n     experimentNotes
	found bool
	asked *int
}

func (f notesRefs) ExperimentNotes(slug, exp string) (experimentNotes, bool) {
	*f.asked++
	return f.n, f.found && slug == "u1/demo" && exp == "e1"
}

func resolveJSON(t *testing.T, src refSource, user, ref string) string {
	t.Helper()
	p, err := parseRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	r, err := resolveRefWith(src, user, p)
	if err != nil {
		return err.Error()
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// The exact answers of refs/resolve before working notes existed. They must stay
// byte for byte the same for every app and ref that has no notes.
var refAnswersWithoutNotes = []struct{ user, ref, want string }{
	{"u1", "app:demo", `{"ref":"app:demo","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"branch","value":"main"},"path":"","studio_url":"https://lum.id/studio/apps/demo","session_id":null,"head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"u1", "workflow:demo/screen", `{"ref":"workflow:demo/screen","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"branch","value":"main"},"path":"workflows/screen.yaml","studio_url":"https://lum.id/studio/apps/demo/w/screen","session_id":null,"head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"u1", "experiment:demo/e1", `{"ref":"experiment:demo/e1","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"branch","value":"main"},"path":"experiments/e1.yaml","studio_url":"https://lum.id/studio/library/experiments?app=demo\u0026id=e1","session_id":null,"head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"u1", "experiment:demo/e1#v2", `{"ref":"experiment:demo/e1#v2","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"sha","value":"b2"},"path":"experiments/e1.yaml","studio_url":"https://lum.id/studio/library/experiments?app=demo\u0026id=e1","session_id":null,"head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"u1", "run:demo/screen@latest", `{"ref":"run:demo/screen@latest","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"sha","value":"a1"},"path":"workflows/screen.yaml","studio_url":"https://lum.id/studio/apps/demo/w/screen/r/20261212T160841Z","session_id":null,"head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"u1", "chat:t1", `{"ref":"chat:t1","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"branch","value":"cc/t1"},"path":"","studio_url":"https://lum.id/studio/apps/demo","session_id":"sess-1","head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"me", "experiment:demo/e1", `{"ref":"experiment:demo/e1","app":"demo","owner":"h-u1","is_owner":false,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"sha","value":"v1.2.0"},"path":"experiments/e1.yaml","studio_url":"https://lum.id/studio/library/experiments?app=demo\u0026id=e1","session_id":null,"head_sha":"","published_version":"1.2.0","published_tag":"v1.2.0"}`},
	{"me", "chat:t1", `not found`},
	{"u1", "experiment:ghost/e1", `no repo`},
}

func TestResolveAnswersUnchangedWithoutNotes(t *testing.T) {
	f := fakeRefs{ownerSub: "u1", tags: []string{"v1.2.0"}, runSha: "a1", verSha: "b2", chatApp: "demo"}
	asked := 0
	for _, c := range refAnswersWithoutNotes {
		if got := resolveJSON(t, f, c.user, c.ref); got != c.want {
			t.Errorf("%s as %s:\n got %s\nwant %s", c.ref, c.user, got, c.want)
		}
		if got := resolveJSON(t, notesRefs{f, experimentNotes{}, false, &asked}, c.user, c.ref); got != c.want {
			t.Errorf("no notes: %s as %s:\n got %s\nwant %s", c.ref, c.user, got, c.want)
		}
	}
	if asked != 1 {
		t.Errorf("notes looked up %d times; only the owner's plain experiment ref should", asked)
	}
}

func TestResolveExperimentWithNotes(t *testing.T) {
	asked := 0
	src := notesRefs{fakeRefs{ownerSub: "u1", tags: []string{"v1.2.0"}, runSha: "a1", verSha: "b2", chatApp: "demo"},
		experimentNotes{notesSID, "devbox", "/proj/x"}, true, &asked}
	want := `{"ref":"experiment:demo/e1","app":"demo","owner":"h-u1","is_owner":true,"clone_url":"https://xp.io/u1/demo.git","checkout":{"kind":"branch","value":"cc/e1"},"path":"notes/e1.md","studio_url":"https://lum.id/studio/library/experiments?app=demo\u0026id=e1","session_id":"` + notesSID + `","head_sha":"headsha","published_version":"1.2.0","published_tag":"v1.2.0","machine":"devbox","project_dir":"/proj/x"}`
	if got := resolveJSON(t, src, "u1", "experiment:demo/e1"); got != want {
		t.Errorf("owner:\n got %s\nwant %s", got, want)
	}
	// Everyone and everything else: exactly as without notes.
	for _, c := range refAnswersWithoutNotes {
		if c.user == "u1" && c.ref == "experiment:demo/e1" {
			continue
		}
		if got := resolveJSON(t, src, c.user, c.ref); got != c.want {
			t.Errorf("%s as %s:\n got %s\nwant %s", c.ref, c.user, got, c.want)
		}
	}
	// Notes without a session yet: the branch and file, and no session.
	src.n = experimentNotes{}
	got := resolveJSON(t, src, "u1", "experiment:demo/e1")
	if !strings.Contains(got, `"value":"cc/e1"`) || !strings.Contains(got, `"session_id":null`) || strings.Contains(got, "machine") {
		t.Errorf("no session: %s", got)
	}
}

func TestLiveExperimentNotes(t *testing.T) {
	var refCode, blobCode int
	var refBody, blobBody string
	var delay time.Duration
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok-u1" {
			t.Errorf("not read as the owner")
		}
		switch r.URL.Path {
		case "/api/v1/repos/u1/demo/resolve_ref":
			if got := r.URL.Query().Get("spec"); got != "refs/heads/cc/fix-mcp" {
				t.Errorf("spec %q", got)
			}
			w.WriteHeader(refCode)
			_, _ = w.Write([]byte(refBody))
		case "/api/v1/repos/u1/demo/blob/" + notesSHA + "/notes/fix-mcp.md":
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(blobCode)
			_, _ = w.Write([]byte(blobBody))
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	t.Setenv("XPCLOUD_URL", srv.URL)
	oldBearer, oldWait := xpcloudOwnerBearer, notesReadTimeout
	xpcloudOwnerBearer = func(sub string) (string, error) { return "tok-" + sub, nil }
	notesReadTimeout = 400 * time.Millisecond
	t.Cleanup(func() { xpcloudOwnerBearer, notesReadTimeout = oldBearer, oldWait })

	blob := func(content string) string {
		b, _ := json.Marshal(map[string]string{"path": "p", "ref": "r", "content": content})
		return string(b)
	}
	okRef := `{"ref":"x","sha":"` + notesSHA + `","kind":"branch"}`
	file := notesFile(notesTwoSessions)
	pad := func(n int) string { return file + strings.Repeat("\"", n-len(file)) } // each quote doubles on the wire
	for _, c := range []struct {
		name     string
		refCode  int
		refBody  string
		blobCode int
		blobBody string
		delay    time.Duration
		found    bool
		calls    int32
	}{
		{"found", 200, okRef, 200, blob(file), 0, true, 2},
		{"exactly 64 KB", 200, okRef, 200, blob(pad(notesMaxBytes)), 0, true, 2},
		{"one byte over", 200, okRef, 200, blob(pad(notesMaxBytes + 1)), 0, false, 2},
		{"far over", 200, okRef, 200, blob(pad(4 << 20)), 0, false, 2},
		{"no branch", 404, `{"detail":"unparseable version spec"}`, 200, blob(file), 0, false, 1},
		{"sha missing", 200, `{"ref":"main","sha":"","kind":"fallback"}`, 200, blob(file), 0, false, 1},
		{"sha is a path", 200, `{"sha":"../../x"}`, 200, blob(file), 0, false, 1},
		{"no file", 200, okRef, 404, `{"detail":"blob not found"}`, 0, false, 2},
		{"xpcloud broken", 200, okRef, 500, `oops`, 0, false, 2},
		{"not JSON", 200, okRef, 200, `<html>`, 0, false, 2},
		{"bad header", 200, okRef, 200, blob("---\n[\n---\n"), 0, false, 2},
		{"too slow", 200, okRef, 200, blob(file), 3 * time.Second, false, 2},
	} {
		refCode, refBody, blobCode, blobBody, delay = c.refCode, c.refBody, c.blobCode, c.blobBody, c.delay
		calls.Store(0)
		start := time.Now()
		n, found := liveRefSource{}.ExperimentNotes("u1/demo", "fix-mcp")
		if found != c.found || (found && n != experimentNotes{notesSID, "devbox", "/proj/x y"}) || calls.Load() != c.calls {
			t.Errorf("%s: %+v %v after %d calls", c.name, n, found, calls.Load())
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %v", c.name, d)
		}
	}
}
