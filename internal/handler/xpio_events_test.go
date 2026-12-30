package handler

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

type fakeXpio struct {
	seen       map[string]bool
	heads      []xpioEvent
	installers []installer
	queued     []syncTarget
	pub        map[string][]xpioBusMsg
	forgot     int
	headErr    error
}

func newFakeXpio(in ...installer) *fakeXpio {
	return &fakeXpio{seen: map[string]bool{}, installers: in, pub: map[string][]xpioBusMsg{}}
}
func (f *fakeXpio) FirstSeen(ev xpioEvent) (bool, error) {
	if f.seen[ev.EventID] {
		return false, nil
	}
	f.seen[ev.EventID] = true
	return true, nil
}
func (f *fakeXpio) Forget(ev xpioEvent) { delete(f.seen, ev.EventID); f.forgot++ }
func (f *fakeXpio) StoreHead(ev xpioEvent) error {
	f.heads = append(f.heads, ev)
	return f.headErr
}
func (f *fakeXpio) Installers(xpioEvent) ([]installer, error) { return f.installers, nil }
func (f *fakeXpio) QueueSync(t syncTarget, ev xpioEvent) (string, error) {
	f.queued = append(f.queued, t)
	return "i", nil
}
func (f *fakeXpio) Publish(ch string, m xpioBusMsg) error {
	f.pub[ch] = append(f.pub[ch], m)
	return nil
}

func ev(ref string, pub bool, tag string) xpioEvent {
	e := xpioEvent{Repo: "own/app", OwnerSub: "own", App: "app", Ref: ref, NewSha: "abcdef1234567", Published: pub,
		Client: "git", At: "2026-12-17T10:00:00Z", EventID: "e1"}
	if tag != "" {
		e.Tag = &tag
	}
	return e
}

func TestPlanSyncOwnerFollowsMainOthersTags(t *testing.T) {
	ins := []installer{{"own", "app"}, {"u2", "app2"}}
	got := planSync(ev("refs/heads/main", false, ""), ins)
	if len(got) != 1 || got[0] != (syncTarget{"own", "app", "main"}) {
		t.Fatalf("main push = %+v", got)
	}
	got = planSync(ev("refs/tags/v1.2.3", true, "v1.2.3"), ins)
	if len(got) != 1 || got[0] != (syncTarget{"u2", "app2", "v1.2.3"}) {
		t.Fatalf("tag push = %+v", got)
	}
	if got = planSync(ev("refs/heads/cc/topic", false, ""), ins); len(got) != 0 {
		t.Fatalf("draft branch synced: %+v", got)
	}
	if got = planSync(ev("refs/tags/v9", false, "v9"), ins); len(got) != 0 {
		t.Fatalf("unpublished tag synced: %+v", got)
	}
	del := ev("refs/heads/main", false, "")
	del.NewSha = zeroSha
	if got = planSync(del, ins); len(got) != 0 {
		t.Fatalf("deletion synced: %+v", got)
	}
}

func TestProcessEventDedupesStoresQueuesPublishes(t *testing.T) {
	f := newFakeXpio(installer{"own", "app"}, installer{"u2", "app"})
	dup, q, err := processXpioEvent(f, ev("refs/heads/main", false, ""))
	if err != nil || dup || q != 1 || len(f.heads) != 1 {
		t.Fatalf("first = dup=%v q=%d err=%v heads=%d", dup, q, err, len(f.heads))
	}
	if m := f.pub["xpio:events:own"]; len(m) != 1 || m[0].Sync != "pending" || m[0].Sha != "abcdef1234567" {
		t.Fatalf("owner channel = %+v", f.pub)
	}
	if m := f.pub["xpio:events:u2"]; len(m) != 1 || m[0].Sync != "synced" {
		t.Fatalf("installer channel = %+v", f.pub)
	}
	dup, q, _ = processXpioEvent(f, ev("refs/heads/main", false, ""))
	if !dup || q != 0 || len(f.heads) != 1 || len(f.queued) != 1 || len(f.pub["xpio:events:own"]) != 1 {
		t.Fatalf("redelivery was not a no-op: dup=%v q=%d", dup, q)
	}
}

func TestProcessEventFailureAllowsRetry(t *testing.T) {
	f := newFakeXpio()
	f.headErr = errTest
	if _, _, err := processXpioEvent(f, ev("refs/heads/main", false, "")); err == nil || f.forgot != 1 {
		t.Fatalf("err=%v forgot=%d", err, f.forgot)
	}
	f.headErr = nil
	if dup, _, err := processXpioEvent(f, ev("refs/heads/main", false, "")); dup || err != nil {
		t.Fatalf("retry dup=%v err=%v", dup, err)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTest = testErr("boom")

func TestEventValidation(t *testing.T) {
	good := ev("refs/heads/main", false, "")
	if good.validate() != nil {
		t.Fatal("good event rejected")
	}
	for name, mut := range map[string]func(*xpioEvent){
		"no id":   func(e *xpioEvent) { e.EventID = "" },
		"bad ref": func(e *xpioEvent) { e.Ref = "main" },
		"bad sha": func(e *xpioEvent) { e.NewSha = "xyz" },
		"bad app": func(e *xpioEvent) { e.App = "../x" },
	} {
		e := good
		mut(&e)
		if e.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestInstallersFromIntents(t *testing.T) {
	e := ev("refs/heads/main", false, "")
	mk := func(action, user, payload string) models.MeAppIntent {
		return models.MeAppIntent{Action: action, UserSub: user, Payload: payload, Status: "done"}
	}
	rows := []models.MeAppIntent{ // newest first
		mk("uninstall", "u3", `{"app":"app"}`),
		mk("install", "u3", `{"slug":"own/app"}`),
		mk("install", "u2", `{"slug":"own/app","as":"mine"}`),
		mk("install", "u4", `{"slug":"someone-else/app"}`),
		mk("new_app", "own", `{"as":"app"}`),
	}
	got := installersFromIntents(e, rows)
	want := map[string]string{"u2": "mine", "own": "app"}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, in := range got {
		if want[in.UserSub] != in.AsName {
			t.Errorf("unexpected installer %+v", in)
		}
	}
}

// A person who forked the app they installed (the fork now installed under the same name) is no longer
// an installer of the publisher's repo: they must not be sent its tags (12-20: the sync failed on a
// tag the fork does not have). A second install of the publisher's app under another name still is.
func TestAForkInstalledUnderTheNameShadowsTheOlderInstall(t *testing.T) {
	e := ev("refs/tags/v1.2.0", true, "v1.2.0")
	mk := func(action, user, payload string) models.MeAppIntent {
		return models.MeAppIntent{Action: action, UserSub: user, Payload: payload, Status: "done"}
	}
	rows := []models.MeAppIntent{ // newest first
		mk("install", "u5", `{"slug":"u5/app","as":"app","fork_of":"own/app"}`),
		mk("install", "u5", `{"slug":"own/app","as":"other"}`),
		mk("install", "u5", `{"slug":"own/app"}`),
		mk("install", "u6", `{"slug":"own/app"}`),
	}
	got := installersFromIntents(e, rows)
	names := map[string]bool{}
	for _, in := range got {
		names[in.UserSub+"/"+in.AsName] = true
	}
	if len(got) != 2 || !names["u5/other"] || !names["u6/app"] || names["u5/app"] {
		t.Fatalf("installers = %+v", got)
	}
}

func TestAppGitFrameSyncStates(t *testing.T) {
	m := ev("refs/heads/main", false, "").bus("pending")
	frame := func(status string) map[string]any {
		var out map[string]any
		json.Unmarshal(appGitFrame("own", m, func(_, _ string) string { return status }), &out)
		return out["app_git"].(map[string]any)
	}
	for status, want := range map[string]string{"pending": "pending", "claimed": "pending", "done": "synced", "failed": "conflict", "": "pending"} {
		if got := frame(status)["sync"]; got != want {
			t.Errorf("%q -> %v want %s", status, got, want)
		}
	}
	var out map[string]any
	json.Unmarshal(appGitFrame("own", m, func(_, _ string) string { return "" }), &out)
	if out["type"] != "app_git" || out["app_git"].(map[string]any)["app"] != "app" {
		t.Fatalf("frame = %v", out)
	}
}

type fakePoll struct {
	heads map[string]string
	br    []xpcloudBranch
}

func (f *fakePoll) Apps(string) []string                    { return []string{"app"} }
func (f *fakePoll) Branches(string, string) []xpcloudBranch { return f.br }
func (f *fakePoll) GetHead(repo, ref string) (string, bool) { s, ok := f.heads[repo+ref]; return s, ok }
func (f *fakePoll) SetHead(e xpioEvent) error               { f.heads[e.Repo+e.Ref] = e.NewSha; return nil }

func TestHeadPollBaselineThenChange(t *testing.T) {
	f := &fakePoll{heads: map[string]string{}, br: []xpcloudBranch{{Name: "main", SHA: "aaaaaaa", IsDefault: true}, {Name: "dev", SHA: "bbbbbbb"}}}
	if got := pollHeadsOnce(f, "own", time.Now()); len(got) != 0 {
		t.Fatalf("baseline emitted %+v", got)
	}
	if got := pollHeadsOnce(f, "own", time.Now()); len(got) != 0 {
		t.Fatalf("unchanged emitted %+v", got)
	}
	f.br[0].SHA = "ccccccc"
	got := pollHeadsOnce(f, "own", time.Now())
	if len(got) != 1 || got[0].NewSha != "ccccccc" || got[0].OldSha != "aaaaaaa" || got[0].Ref != "refs/heads/main" {
		t.Fatalf("change = %+v", got)
	}
	if got[0].validate() != nil {
		t.Fatalf("synthesized event invalid: %v", got[0].validate())
	}
}

func TestSubscribeAppGitThroughRedis(t *testing.T) {
	mr := withMiniRedis(t)
	_ = mr
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := subscribeAppGit(ctx, "own")
	time.Sleep(100 * time.Millisecond) // let SUBSCRIBE land
	f := newFakeXpio()
	_ = f
	if err := (liveXpioDeps{}).Publish(xpioChannel("own"), ev("refs/heads/main", false, "").bus("synced")); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-ch:
		if m.App != "app" || m.Sha != "abcdef1234567" || m.OwnerSub != "own" {
			t.Fatalf("msg = %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no message from redis")
	}
	_ = common.Redis
}
