package handler

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// A run of the person's app may read what is open, and nothing else there.
func TestRunReadsWhatIsOpen(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := termRouter()
	registerCloudSessionRoutes(r.Group("/api/v1"))
	a, b := termUser(t, db), termUser(t, db)
	run := func(sub, app string) (string, *models.RunCredential) {
		t.Helper()
		row := models.RunCredential{ID: uuid.NewString(), TokenHash: hashRunCredential(uuid.NewString()), UserID: sub, App: app,
			ExpiresAt: time.Now().Add(time.Hour)}
		if err := db.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Delete(&row) })
		tok, _, _, err := common.IssueBridgeJWTWithClaims(sub, "e", "user", runBearerAudience, nil, time.Minute, runBearerClaims(&row))
		if err != nil {
			t.Fatal(err)
		}
		return tok, &row
	}
	tok, row := run(a, "demo")
	pat := termPAT(t, a, "mcp")
	mine, other := uuid.NewString(), uuid.NewString()
	termCall(r, pat, "POST", "/terminals/heartbeat", beat(mine, `,"ref":"experiment:demo/e1","work":{"prs":[]}`))
	termCall(r, pat, "POST", "/terminals/heartbeat", beat(other, `,"ref":"experiment:private/plan"`))
	if got := termCall(r, pat, "POST", "/cloud-sessions", `{"sandbox_id":"abcdefgh12","claude_session_id":"`+notesSID+
		`","ref":"experiment:private/plan","name":"secret name","machine":"my-laptop"}`); got.code != 201 {
		t.Fatalf("cloud: %d %s", got.code, got.raw)
	}

	if got := termCall(r, tok, "GET", "/apps/demo/work", ""); got.code != 200 || !strings.Contains(got.raw, `"e1"`) {
		t.Errorf("work: %d %s", got.code, got.raw)
	}
	terms := termCall(r, tok, "GET", "/terminals", "")
	if list, _ := terms.m["terminals"].([]any); terms.code != 200 || len(list) != 2 || strings.Count(terms.raw, notesSID) != 2 ||
		!strings.Contains(terms.raw, `"experiment:demo/e1"`) {
		t.Errorf("terminals: %d %s", terms.code, terms.raw)
	}
	cloud := termCall(r, tok, "GET", "/cloud-sessions", "")
	if cloud.code != 200 || !strings.Contains(cloud.raw, notesSID) {
		t.Errorf("cloud: %d %s", cloud.code, cloud.raw)
	}
	for _, hidden := range []string{"private", "secret name", "my-laptop", "abcdefgh12", `"project_dir":"/p"`, `"machine":"m"`} {
		if strings.Contains(terms.raw+cloud.raw, hidden) {
			t.Errorf("a run reads %q", hidden)
		}
	}
	if got := termCall(r, pat, "GET", "/terminals", ""); !strings.Contains(got.raw, `"project_dir":"/p"`) {
		t.Errorf("the person's own token lost the folder: %s", got.raw)
	}

	// Another person's run sees only that person's.
	theirs, _ := run(b, "demo")
	if got := termCall(r, theirs, "GET", "/terminals", ""); got.raw != `{"terminals":[]}` {
		t.Errorf("B: %s", got.raw)
	}
	if got := termCall(r, theirs, "GET", "/cloud-sessions", ""); got.raw != `{"session":null,"sessions":[]}` {
		t.Errorf("B cloud: %s", got.raw)
	}

	id := uuid.NewString()
	refused := [][3]string{
		{"GET", "/apps/other/work", ""},
		{"GET", "/apps/demo/repos", ""},
		{"PUT", "/apps/demo/repos", `{"repos":{}}`},
		{"POST", "/terminals/heartbeat", beat(id, "")},
		{"POST", "/terminals/" + mine + "/open", `{"ref":"app:demo"}`},
		{"POST", "/terminals/" + mine + "/requests/" + id, `{"status":"done"}`},
		{"DELETE", "/terminals/" + mine, ""},
		{"POST", "/cloud-sessions", `{}`},
		{"POST", "/cloud-sessions/" + id + "/state", `{"state":"idle"}`},
		{"DELETE", "/cloud-sessions/" + id, ""},
	}
	for _, q := range refused {
		if got := termCall(r, tok, q[0], q[1], q[2]); got.code != 403 {
			t.Errorf("%s %s: %d %s", q[0], q[1], got.code, got.raw)
		}
	}

	// Only a run that is still going on, with the claims of its own record.
	claim := func(rc common.RunClaims) string {
		t.Helper()
		bad, _, _, err := common.IssueBridgeJWTWithClaims(a, "e", "user", runBearerAudience, nil, time.Minute, rc)
		if err != nil {
			t.Fatal(err)
		}
		return bad
	}
	_, rowB := run(b, "demo")
	_, old := run(a, "demo")
	db.Model(old).Update("expires_at", time.Now().Add(-time.Minute))
	for name, bad := range map[string]string{
		"no record":               claim(common.RunClaims{App: "demo", RunID: uuid.NewString()}),
		"another app":             claim(common.RunClaims{App: "other", RunID: row.ID}),
		"another person's record": claim(common.RunClaims{App: "demo", RunID: rowB.ID}),
		"no app":                  claim(common.RunClaims{RunID: row.ID}),
		"expired":                 claim(runBearerClaims(old)),
	} {
		if got := termCall(r, bad, "GET", "/terminals", ""); got.code != 403 {
			t.Errorf("%s: %d", name, got.code)
		}
	}
	db.Model(row).Update("revoked_at", time.Now())
	if got := termCall(r, tok, "GET", "/terminals", ""); got.code != 403 {
		t.Errorf("a finished run: %d", got.code)
	}
}

func TestExperimentControlTakesSleep(t *testing.T) {
	db := termDB(t)
	r := termRouter()
	r.POST("/api/v1/me/apps/:app/experiments/:id/control", MeAppExperimentControl)
	sub := termUser(t, db)
	t.Cleanup(func() { db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{}) })
	tok := termPAT(t, sub, "mcp")
	if got := termCall(r, tok, "POST", "/apps/demo/experiments/e1/control", `{"op":"nap"}`); got.code != 400 {
		t.Errorf("nap: %d", got.code)
	}
	if got := termCall(r, tok, "POST", "/apps/demo/experiments/e1/control", `{"op":"sleep"}`); got.code != 202 {
		t.Fatalf("sleep: %d %s", got.code, got.raw)
	}
	var row models.MeAppIntent
	if err := db.Where("user_sub = ?", sub).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Action != "experiment_control" || !strings.Contains(row.Payload, `"op":"sleep"`) || !strings.Contains(row.Payload, `"user_email"`) ||
		row.Bearer == "" || strings.Contains(row.Payload, row.Bearer) {
		t.Errorf("queued %s %s, bearer set: %v", row.Action, row.Payload, row.Bearer != "")
	}
}
