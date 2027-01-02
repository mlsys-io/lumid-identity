package handler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lumid_identity/models"
)

func TestValidGitRef(t *testing.T) {
	for _, ok := range []string{"main", "cc/topic", "v1.2.3", "a1b2c3d4e5f6", "feature/x-y_z.1"} {
		if !validGitRef(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "-rf", "a..b", "x/", "x.lock", "a b", "a;b", "/abs"} {
		if validGitRef(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRunBodyCarriesVersionGitRefDryRun(t *testing.T) {
	var b meLoopRunBody
	if err := json.Unmarshal([]byte(`{"version":"v2","git_ref":"cc/x","dry_run":true,"args":{"a":1}}`), &b); err != nil {
		t.Fatal(err)
	}
	if b.Version != "v2" || b.GitRef != "cc/x" || !b.DryRun || b.Args["a"] == nil {
		t.Fatalf("%+v", b)
	}
}

func TestPATIntrospectAudIsEcosystem(t *testing.T) {
	a := patIntrospectAud()
	if len(a) != 1 || a[0] != "lumid-ecosystem" {
		t.Fatalf("aud = %v", a)
	}
	b, _ := json.Marshal(IntrospectResponse{Active: true, TokenType: "pat", Aud: a})
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["aud"] == nil {
		t.Fatalf("aud missing from %s", b)
	}
}

func TestTokenListAndMintCarrySourceAndExpiry(t *testing.T) {
	b, _ := json.Marshal(patListItem{ID: "i", Source: "claude_code", ExpiresAt: 1790000000})
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["source"] != "claude_code" || m["expires_at"] != float64(1790000000) {
		t.Fatalf("list item = %s", b)
	}
	b, _ = json.Marshal(patMintResp{Source: "claude_code"})
	json.Unmarshal(b, &m)
	if m["source"] != "claude_code" {
		t.Fatalf("mint resp = %s", b)
	}
}

func TestAppGitHeadPick(t *testing.T) {
	now := time.Now()
	rows := []models.XpioAppHead{
		{Repo: "o/a", Ref: "refs/heads/main", App: "a", HeadSha: "m1", Client: "rest", PushedAt: now},
		{Repo: "o/a", Ref: "refs/tags/v1.0.0", App: "a", HeadSha: "t1", Tag: "v1.0.0", PushedAt: now.Add(-time.Hour)},
		{Repo: "o/a", Ref: "refs/tags/v1.1.0", App: "a", HeadSha: "t2", Tag: "v1.1.0", PushedAt: now},
	}
	h := pickHead(rows, true)
	if h == nil || h.HeadSha != "m1" {
		t.Fatalf("owner head = %+v", h)
	}
	ag := headAppGit(*h, true, "synced")
	if ag.Sha != "m1" || ag.Published || ag.Sync != "synced" || ag.Client != "rest" || ag.Tag != nil {
		t.Fatalf("owner ag = %+v", ag)
	}
	h = pickHead(rows, false)
	if h == nil || h.HeadSha != "t2" {
		t.Fatalf("non-owner head = %+v", h)
	}
	if ag = headAppGit(*h, false, "pending"); !ag.Published || ag.Tag == nil || *ag.Tag != "v1.1.0" {
		t.Fatalf("non-owner ag = %+v", ag)
	}
	if pickHead(rows[:1], false) != nil || pickHead(nil, true) != nil {
		t.Fatal("expected no head")
	}
}

func TestFilterRunsByGitRefAndRowExposesGitRef(t *testing.T) {
	rows := []RunRow{
		{RunID: "a", Git: map[string]any{"ref": "cc/x", "sha": "1"}},
		{RunID: "b", Git: map[string]any{"ref": "main"}},
		{RunID: "c"},
	}
	if got := filterRunsByGitRef(rows, "cc/x"); len(got) != 1 || got[0].RunID != "a" {
		t.Fatalf("got %+v", got)
	}
	if len(filterRunsByGitRef(rows, "")) != 3 {
		t.Fatal("empty filter must keep all")
	}
	b, _ := json.Marshal(rows[0])
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["git"].(map[string]any)["ref"] != "cc/x" {
		t.Fatalf("row json = %s", b)
	}
}

func TestTailRows(t *testing.T) {
	rows := make([]map[string]any, 10)
	for i := range rows {
		rows[i] = map[string]any{"i": i}
	}
	if got := tailRows(rows, 3); len(got) != 3 || got[0]["i"] != 7 {
		t.Fatalf("got %v", got)
	}
	if got := tailRows(rows, 0); len(got) != 10 {
		t.Fatalf("default tail dropped rows: %d", len(got))
	}
	if got := tailRows(rows, 9999); len(got) != 10 {
		t.Fatal("cap broke small input")
	}
}

func TestRunLogsRowsFromCycleDir(t *testing.T) {
	app := t.TempDir()
	dir := filepath.Join(app, "data", "cycles", "screen", "20261212T160841Z")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var lines string
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(map[string]any{"event": "llm", "ts": "2026-12-12T16:08:4" + string(rune('0'+i)) + "Z", "n": i})
		lines += string(b) + "\n"
	}
	os.WriteFile(filepath.Join(dir, ".llm_conversation.jsonl"), []byte(lines), 0o644)
	rows := cycleConversation(app, "screen", "20261212T160841Z")
	if len(rows) != 5 {
		t.Fatalf("rows = %d", len(rows))
	}
	if got := tailRows(rows, 2); len(got) != 2 || got[1]["n"] != float64(4) {
		t.Fatalf("tail = %v", got)
	}
}

func TestCommitIdentityOnEditIntents(t *testing.T) {
	for _, a := range []string{"patch_experiment", "patch_loop", "app_file_write", "sync_install", "remove_loop", "experiment_control"} {
		if !commitsAsUser[a] || !actionsNeedingBearer[a] {
			t.Errorf("%s: commitsAsUser=%v needsBearer=%v", a, commitsAsUser[a], actionsNeedingBearer[a])
		}
	}
	uname := "yao"
	p := map[string]any{}
	setCommitIdentity(p, models.User{Email: "y@x.io", Name: "Yao L", Username: &uname})
	if p["user_name"] != "yao" || p["user_email"] != "y@x.io" {
		t.Fatalf("%v", p)
	}
	p = map[string]any{"user_name": "keep"}
	setCommitIdentity(p, models.User{Email: "bob@x.io"})
	if p["user_name"] != "keep" || p["user_email"] != "bob@x.io" {
		t.Fatalf("%v", p)
	}
	if n, _ := commitAuthor(models.User{Email: "bob@x.io"}); n != "bob" {
		t.Fatalf("fallback name = %q", n)
	}
	if n, _ := commitAuthor(models.User{Email: "bob@x.io", Name: "Bob B"}); n != "Bob B" {
		t.Fatalf("display name = %q", n)
	}
}

func TestSyncInstallPayloadTagForNonOwners(t *testing.T) {
	e := ev("refs/tags/v1.2.3", true, "v1.2.3")
	p := syncInstallPayload(syncTarget{"u2", "app", "v1.2.3"}, e)
	if p["tag"] != "v1.2.3" || p["follow"] != "v1.2.3" || p["event_id"] != "e1" {
		t.Fatalf("%v", p)
	}
	p = syncInstallPayload(syncTarget{"own", "app", "main"}, ev("refs/heads/main", false, ""))
	if _, has := p["tag"]; has || p["follow"] != "main" {
		t.Fatalf("owner payload = %v", p)
	}
}

func TestFilterRunsByApp(t *testing.T) {
	rows := []RunRow{{RunID: "a", App: "x"}, {RunID: "b", App: "y"}, {RunID: "c"}}
	if got := filterRunsByApp(rows, "x"); len(got) != 1 || got[0].RunID != "a" {
		t.Fatalf("app x: %+v", got)
	}
	if got := filterRunsByApp(rows, "none"); len(got) != 0 {
		t.Fatalf("an unknown app must give no rows: %+v", got)
	}
	if len(filterRunsByApp(rows, "")) != 3 {
		t.Fatal("no filter must keep every row")
	}
}
