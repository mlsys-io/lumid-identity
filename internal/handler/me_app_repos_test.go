package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"lumid_identity/internal/common"
)

const reposBody = `{"as_of":"2026-12-20T10:00:00Z","repos":{"lumid-broker":{"head":"` + "0123456789abcdef0123456789abcdef01234567" + `","checks":"passing",` +
	`"prs":[{"number":5,"title":"Fix it","state":"OPEN","checks":"failing","url":"https://github.com/o/r/pull/5","branch":"fix/it"}],` +
	`"last_release":{"tag":"v1.2.3","at":"2026-12-19T10:00:00Z"},"unreleased":2,"live":"v1.2.3","health":{"state":"failing","failing":["sandbox"]}}}}`

func TestAppReposPutAndGet(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := termRouter()
	a, b := termUser(t, db), termUser(t, db)
	pat, web, other := termPAT(t, a, "mcp"), browserTok(t, db, a, webSessionClientID), termPAT(t, b, "mcp")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mine := subscribeMeStream(ctx, a)
	time.Sleep(100 * time.Millisecond)

	if got := termCall(r, web, "GET", "/apps/demo/repos", ""); got.code != 200 || got.raw != `{"as_of":null,"repos":{}}` {
		t.Fatalf("nothing stored: %d %s", got.code, got.raw)
	}
	if got := termCall(r, pat, "PUT", "/apps/demo/repos", reposBody); got.code != 200 || got.raw != `{"ok":true}` {
		t.Fatalf("put: %d %s", got.code, got.raw)
	}
	f := wantFrame(t, mine, map[string]any{"type": "repos", "app": "demo", "as_of": "2026-12-20T10:00:00Z"})
	if len(f) != 3 {
		t.Errorf("the frame carries more than the news: %v", f)
	}
	want := strings.Replace(reposBody, `"OPEN"`, `"open"`, 1)
	for name, tok := range map[string]string{"browser": web, "PAT": pat} {
		if got := termCall(r, tok, "GET", "/apps/demo/repos", ""); got.raw != want {
			t.Errorf("%s reads %s", name, got.raw)
		}
	}
	// A repeat and an older report are accepted, change nothing and send no frame.
	termCall(r, pat, "PUT", "/apps/demo/repos", reposBody)
	if got := termCall(r, pat, "PUT", "/apps/demo/repos", `{"as_of":"2026-12-20T09:00:00Z","repos":{}}`); got.code != 200 {
		t.Errorf("older: %d", got.code)
	}
	noFrame(t, mine)
	if got := termCall(r, web, "GET", "/apps/demo/repos", ""); got.raw != want {
		t.Errorf("an older report won: %s", got.raw)
	}
	if got := termCall(r, other, "GET", "/apps/demo/repos", ""); got.raw != `{"as_of":null,"repos":{}}` {
		t.Errorf("another user reads %s", got.raw)
	}
	if ttl := common.Redis.PTTL(ctx, reposKey(a, "demo")).Val(); ttl < workTTL-time.Hour || ttl > workTTL {
		t.Errorf("kept for %v", ttl)
	}

	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"not JSON":               {"/apps/demo/repos", "x", 400},
		"bad as_of":              {"/apps/demo/repos", `{"as_of":"yesterday"}`, 400},
		"too big":                {"/apps/demo/repos", `{"x":"` + strings.Repeat("a", reposBytesMax) + `"}`, 413},
		"not their app":          {"/apps/ghost/repos", reposBody, 404},
		"not an app name":        {"/apps/No.Such/repos", reposBody, 404},
		"bigger once escaped":    {"/apps/demo/repos", escapedRepos(), 413},
		"no repositories at all": {"/apps/demo2/repos", `{}`, 200},
	} {
		if got := termCall(r, pat, "PUT", c.path, c.body); got.code != c.want {
			t.Errorf("%s: %d %s", name, got.code, got.raw)
		}
	}
}

// escapedRepos fits the limit as sent and not as stored: JSON writes "<" as six characters.
func escapedRepos() string {
	prs := strings.TrimSuffix(strings.Repeat(`{"number":1,"title":"`+strings.Repeat("<", 200)+`"},`, 20), ",")
	var repos []string
	for i := 0; i < 20; i++ {
		repos = append(repos, fmt.Sprintf(`"r%d":{"prs":[%s]}`, i, prs))
	}
	return `{"repos":{` + strings.Join(repos, ",") + `}}`
}

func TestReposClean(t *testing.T) {
	now := time.Now()
	var prs []string
	for i := 1; i <= 25; i++ {
		prs = append(prs, fmt.Sprintf(`{"number":%d,"state":"open"}`, i))
	}
	var r repoReport
	body := `{"as_of":"` + now.Add(48*time.Hour).Format(time.RFC3339) + `","repos":{
		"../x":{}, "a..b":{}, ".git":{}, "a b":{}, "many":{"prs":[` + strings.Join(prs, ",") + `]}, "empty":null,
		"bad":{"head":"abc","checks":"great","live":"v1\u202e\n","unreleased":-1,"last_release":{"tag":"","at":"x"},
			"prs":[{"number":0},{"number":1,"state":"merged"},{"number":2,"state":"closed"},
				{"number":3,"title":"a\u0000b` + strings.Repeat("c", 300) + `","state":"??","checks":"??","url":"javascript:alert(1)","branch":"x\n"}],
			"health":{"state":"??","failing":["1","2","3","4","5","6","7","8","9","10","11",""]}}}}`
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	if at, err := r.clean(now); err != nil || !at.Equal(now) {
		t.Errorf("a clock that is ahead: %v %v", at, err)
	}
	if len(r.Repos) != 3 || len(r.Repos["many"].PRs) != workMaxPRs {
		t.Errorf("kept %d repos, %d PRs", len(r.Repos), len(r.Repos["many"].PRs))
	}
	bad := r.Repos["bad"]
	if bad.Head != "" || bad.Checks != "none" || bad.Live != "v1" || bad.Unreleased != nil || bad.LastRelease != nil ||
		bad.Health.State != "unknown" || len(bad.Health.Failing) != reposMaxFailed || len(bad.PRs) != 1 {
		t.Errorf("bad: %+v", bad)
	}
	if p := bad.PRs[0]; p.Number != 3 || !strings.HasPrefix(p.Title, "abc") || len([]rune(p.Title)) != 200 || p.State != "" ||
		p.Checks != "none" || p.URL != "" || p.Branch != "x" {
		t.Errorf("PR: %+v", p)
	}
	if js, _ := json.Marshal(r.Repos["empty"]); string(js) != `{"head":"","checks":"none","prs":[],"last_release":null,"unreleased":null,"live":"","health":{"state":"unknown","failing":[]}}` {
		t.Errorf("empty: %s", js)
	}
	many := repoReport{Repos: map[string]repoStatus{}}
	for i := 0; i < reposMax+5; i++ {
		many.Repos[fmt.Sprintf("r%02d", i)] = repoStatus{}
	}
	_, _ = many.clean(now)
	if _, last := many.Repos["r59"]; len(many.Repos) != reposMax || !last {
		t.Errorf("%d repos kept", len(many.Repos))
	}
}

// Repository names as GitHub has them: any case, dots; the same name in another case is one.
func TestRepoIDs(t *testing.T) {
	long := strings.Repeat("a", 63)
	got := keepRepoIDs([]string{"LumidOS", "LQT", "lumid.plugins", "lqt", "lumid_x-1", "a..b", ".hidden", "-x", "a/b", "", long, long + "a", "x\n"}, 60)
	if want := "LumidOS LQT lumid.plugins lumid_x-1 " + long; strings.Join(got, " ") != want {
		t.Errorf("kept %v", got)
	}
	r := repoReport{Repos: map[string]repoStatus{"LumidOS": {}, "LQT": {Live: "first"}, "lqt": {}, "lumid.plugins": {}}}
	_, _ = r.clean(time.Now())
	if js, _ := json.Marshal(r.Repos); len(r.Repos) != 3 || r.Repos["LQT"].Live != "first" || !strings.Contains(string(js), `"lumid.plugins"`) {
		t.Errorf("report: %s", js)
	}
}

// `repos` of a session: kept by a heartbeat and returned by /work.
func TestWorkRepos(t *testing.T) {
	w := workStatus{Repos: []string{"LumidOS", "Bad Name", "lumidos", "lumid.plugins"}}
	for i := 0; i < 20; i++ {
		w.Repos = append(w.Repos, fmt.Sprintf("r%d", i))
	}
	_, _ = w.clean(time.Now())
	if len(w.Repos) != workMaxRepos || w.Repos[0] != "LumidOS" || w.Repos[1] != "lumid.plugins" {
		t.Errorf("repos: %v", w.Repos)
	}
	if v := workViews(map[string]workStatus{"e1": w}, nil)["e1"]; len(v.Repos) != workMaxRepos {
		t.Errorf("view: %+v", v)
	}
}
