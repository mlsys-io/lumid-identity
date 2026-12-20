package handler

import (
	"errors"
	"strings"
	"testing"

	"lumid_identity/models"
)

type fakeRefs struct {
	ownerSub string
	tags     []string
	runSha   string
	verSha   string
	chatApp  string
	// notInstalled: the caller has nothing under the app's name (Installed answers false).
	notInstalled bool
}

func (f fakeRefs) Installed(u, app string) bool { return !f.notInstalled }

func (f fakeRefs) Repo(u, app string) (string, string, string, bool) {
	if app == "ghost" {
		return "", "", "", false
	}
	return f.ownerSub + "/" + app, f.ownerSub, "h-" + f.ownerSub, true
}
func (f fakeRefs) Tags(string) []string { return f.tags }
func (f fakeRefs) Head(string) string   { return "headsha" }
func (f fakeRefs) RunGit(u, a, w, ts string) (string, string, bool) {
	if ts == "latest" {
		return f.runSha, "20261212T160841Z", true
	}
	return f.runSha, ts, ts == "20261212T160841Z"
}
func (f fakeRefs) VersionRunSha(string, string, string) string { return f.verSha }
func (f fakeRefs) Chat(u, id string) (string, string, bool) {
	if id == "nochat" {
		return "", "", false
	}
	return f.chatApp, "sess-1", true
}

func resolve(t *testing.T, f fakeRefs, user, ref string) *resolvedRef {
	t.Helper()
	p, err := parseRef(ref)
	if err != nil {
		t.Fatalf("parse %q: %v", ref, err)
	}
	r, err := resolveRefWith(f, user, p)
	if err != nil {
		return nil
	}
	return r
}

func TestParseRefForms(t *testing.T) {
	cases := map[string]string{
		"demo":                                   "app:demo",
		"app:demo":                               "app:demo",
		"demo:screen":                            "workflow:demo/screen",
		"demo/screen":                            "workflow:demo/screen",
		"workflow:demo/screen":                   "workflow:demo/screen",
		"scheduled:demo:screen:20261212T160841Z": "run:demo/screen@20261212T160841Z",
		"run:demo/screen@latest":                 "run:demo/screen@latest",
		"study:demo/exp1":                        "experiment:demo/exp1",
		"experiment:demo/exp1#v2":                "experiment:demo/exp1#v2",
		"chat:abc_1":                             "chat:abc_1",
	}
	for in, want := range cases {
		p, err := parseRef(in)
		if err != nil || p.canonical() != want {
			t.Errorf("%q -> %q,%v want %q", in, p.canonical(), err, want)
		}
	}
	for _, bad := range []string{"", "run:demo/screen@yesterday", "Bad Slug", "chat:a b", "experiment:demo/x#"} {
		if _, err := parseRef(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestResolveOwner(t *testing.T) {
	f := fakeRefs{ownerSub: "u1", runSha: "a1", verSha: "b2", chatApp: "demo"}
	r := resolve(t, f, "u1", "workflow:demo/screen")
	if r == nil || !r.IsOwner || r.Checkout != (refCheckout{"branch", "main"}) || r.Path != "workflows/screen.yaml" ||
		r.CloneURL != "https://xp.io/u1/demo.git" {
		t.Fatalf("workflow = %+v", r)
	}
	r = resolve(t, f, "u1", "run:demo/screen@20261212T160841Z")
	if r.Checkout != (refCheckout{"sha", "a1"}) || r.StudioURL != "https://lum.id/studio/apps/demo/w/screen/r/20261212T160841Z" {
		t.Fatalf("run = %+v", r)
	}
	if r = resolve(t, f, "u1", "run:demo/screen@20200101T000000Z"); r != nil {
		t.Fatal("unknown run resolved")
	}
	r = resolve(t, f, "u1", "experiment:demo/e#v2")
	if r.Checkout.Value != "b2" || r.Path != "experiments/e.yaml" {
		t.Fatalf("version = %+v", r)
	}
	f.verSha = ""
	if r = resolve(t, f, "u1", "experiment:demo/e#v2"); r.Checkout != (refCheckout{"branch", "main"}) {
		t.Fatalf("never-ran version = %+v", r)
	}
	r = resolve(t, f, "u1", "chat:t1")
	if r.Checkout != (refCheckout{"branch", "cc/t1"}) || r.SessionID == nil || *r.SessionID != "sess-1" {
		t.Fatalf("chat = %+v", r)
	}
	if resolve(t, f, "u1", "app:ghost") != nil || resolve(t, f, "u1", "chat:nochat") != nil {
		t.Fatal("missing app/chat resolved")
	}
}

func TestResolveNonOwnerSeesPublishedOnly(t *testing.T) {
	f := fakeRefs{ownerSub: "other", tags: []string{"v1.2.0", "v1.10.0", "v1.9.9", "junk"}, runSha: "a1", chatApp: "demo"}
	r := resolve(t, f, "me", "workflow:demo/screen")
	if r.IsOwner || r.Checkout != (refCheckout{"sha", "v1.10.0"}) {
		t.Fatalf("non-owner workflow = %+v", r)
	}
	r = resolve(t, f, "me", "run:demo/screen@20261212T160841Z")
	if r.Checkout.Value != "v1.10.0" {
		t.Fatalf("non-owner run leaked a private sha: %+v", r)
	}
	if resolve(t, f, "me", "chat:t1") != nil {
		t.Fatal("non-owner resolved a chat branch")
	}
	f.tags = nil
	if resolve(t, f, "me", "app:demo") != nil {
		t.Fatal("unpublished app visible to non-owner")
	}
}

func TestResolveReportsHeadAndPublishedVersion(t *testing.T) {
	f := fakeRefs{ownerSub: "u1", tags: []string{"v0.9.0", "v1.2.0"}}
	r := resolve(t, f, "u1", "app:demo")
	if r.HeadSha != "headsha" || r.PublishedVersion != "1.2.0" || r.PublishedTag != "v1.2.0" {
		t.Fatalf("owner = %+v", r)
	}
	f.tags = nil
	if r = resolve(t, f, "u1", "app:demo"); r.PublishedVersion != "" || r.HeadSha != "headsha" {
		t.Fatalf("unpublished owner = %+v", r)
	}
	f = fakeRefs{ownerSub: "other", tags: []string{"v1.0.0"}}
	if r = resolve(t, f, "me", "app:demo"); r.HeadSha != "" || r.PublishedVersion != "1.0.0" {
		t.Fatalf("non-owner must not see head: %+v", r)
	}
}

func TestResolveAppWithoutRepoIsDistinct(t *testing.T) {
	p, err := parseRef("experiment:ghost/home_any_two")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRefWith(fakeRefs{ownerSub: "me"}, "me", p); !errors.Is(err, errRefNoRepo) {
		t.Fatalf("an app with no xp.io repo = %v, want errRefNoRepo", err)
	}
	// Nothing installed under the name: say so, not "it only exists in Studio" (12-20: a published app
	// the person had not installed yet was described as unpublished).
	if _, err := resolveRefWith(fakeRefs{ownerSub: "me", notInstalled: true}, "me", p); !errors.Is(err, errRefNotInstalled) {
		t.Fatalf("an app the caller has not installed = %v, want errRefNotInstalled", err)
	} else {
		var ni refNotInstalledError
		if !errors.As(err, &ni) || ni.app != "ghost" {
			t.Fatalf("the error must carry the app name: %#v", err)
		}
	}
	// A run that doesn't exist in a real repo stays a plain not-found.
	p, _ = parseRef("run:demo/screen@20260101T000000Z")
	if _, err := resolveRefWith(fakeRefs{ownerSub: "me", runSha: "a1"}, "me", p); !errors.Is(err, errRefNotFound) {
		t.Fatalf("missing run = %v, want errRefNotFound", err)
	}
}

// The 2026-12-20 bug: a tester's leftover same-named fork (v0.2.18) won over the
// publisher's repo they had since installed (v0.2.24), and is_owner said true.
func TestRefRepoCandidatesInstalledWins(t *testing.T) {
	const me, pub = "39fd", "4886"
	up := func() string { return pub + "/onboarding" }
	cases := []struct {
		name      string
		from      string
		installed bool
		want      string
	}{
		{"installed from the publisher: only the publisher's repo", pub + "/onboarding", true, pub + "/onboarding"},
		{"fork install: own repo, then upstream", me + "/onboarding", true, me + "/onboarding," + pub + "/onboarding"},
		{"made in own tree: own repo, then upstream", "", true, me + "/onboarding," + pub + "/onboarding"},
		{"nothing installed: own repo, then upstream", "", false, me + "/onboarding," + pub + "/onboarding"},
		{"uninstalled publisher copy: own repo first", pub + "/onboarding", false, me + "/onboarding," + pub + "/onboarding"},
	}
	for _, c := range cases {
		got := strings.Join(refRepoCandidates(me, "onboarding", c.from, c.installed, up), ",")
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// An upstream equal to the own repo is not tried twice.
	if got := refRepoCandidates(me, "x", "", false, func() string { return me + "/x" }); len(got) != 1 {
		t.Errorf("own repo listed twice: %v", got)
	}
}

func TestInstalledOriginFromIntents(t *testing.T) {
	row := func(action, status, payload string) models.MeAppIntent {
		return models.MeAppIntent{Action: action, Status: status, Payload: payload}
	}
	pubInstall := row("install", "done", `{"slug":"4886/onboarding"}`)
	forkInstall := row("install", "done", `{"slug":"39fd/onboarding","as":"onboarding"}`)
	cases := []struct {
		name      string
		rows      []models.MeAppIntent // newest first
		wantFrom  string
		wantInstd bool
	}{
		{"none", nil, "", false},
		{"publisher install after an old fork install", []models.MeAppIntent{pubInstall, row("uninstall", "done", `{"app":"onboarding"}`), forkInstall}, "4886/onboarding", true},
		{"fork install", []models.MeAppIntent{forkInstall}, "39fd/onboarding", true},
		{"uninstalled", []models.MeAppIntent{row("uninstall", "done", `{"app":"onboarding"}`), pubInstall}, "", false},
		{"uninstall pending", []models.MeAppIntent{row("uninstall", "pending", `{"app":"onboarding"}`), pubInstall}, "", false},
		{"failed uninstall falls through", []models.MeAppIntent{row("uninstall", "failed", `{"app":"onboarding"}`), pubInstall}, "4886/onboarding", true},
		{"pending install is not an install", []models.MeAppIntent{row("install", "pending", `{"slug":"4886/onboarding"}`), forkInstall}, "39fd/onboarding", true},
		{"new_app after an install: own tree", []models.MeAppIntent{row("new_app", "done", `{"app":"onboarding"}`), pubInstall}, "", true},
		{"other apps ignored", []models.MeAppIntent{row("install", "done", `{"slug":"4886/other"}`)}, "", false},
		{"installed under another name", []models.MeAppIntent{row("install", "done", `{"slug":"4886/onboarding","as":"onb"}`)}, "", false},
	}
	for _, c := range cases {
		from, inst := installedOriginFromIntents(c.rows, "onboarding")
		if from != c.wantFrom || inst != c.wantInstd {
			t.Errorf("%s: got (%q,%v), want (%q,%v)", c.name, from, inst, c.wantFrom, c.wantInstd)
		}
	}
}

type renamedRefs struct{ fakeRefs }

func (renamedRefs) Repo(u, app string) (string, string, string, bool) {
	return "4886/onboarding", "4886", "pub", true
}

// An install made under another name clones its source repo, and is_owner follows the
// resolved repo's owner, not the name.
func TestResolveCloneURLUsesResolvedRepo(t *testing.T) {
	p, _ := parseRef("app:onb")
	got, err := resolveRefWith(renamedRefs{fakeRefs{tags: []string{"v0.2.24"}}}, "39fd", p)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got.IsOwner {
		t.Errorf("is_owner true for the publisher's repo")
	}
	if got.CloneURL != "https://xp.io/4886/onboarding.git" {
		t.Errorf("clone_url %s", got.CloneURL)
	}
}

func TestNotInstalledWords(t *testing.T) {
	pub := notInstalledWords("onboarding", true)
	if !strings.Contains(pub, "onboarding is published") || !strings.Contains(pub, "install") ||
		strings.Contains(pub, "only exists in Studio") || strings.Contains(pub, "Publish it") {
		t.Fatalf("published words = %q", pub)
	}
	none := notInstalledWords("onbaording", false)
	if !strings.Contains(none, "no app called onbaording") || strings.Contains(none, "published") {
		t.Fatalf("unknown-app words = %q", none)
	}
}
