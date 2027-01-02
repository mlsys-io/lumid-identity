package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func TestRunResultOf(t *testing.T) {
	for name, c := range map[string]struct{ metrics, want string }{
		"an area check": {`{"checks":24,"failing":3,"skipped":1,"fail_x":1,"result_summary":"3 of 24 checks fail: a"}`,
			`{"failing":3,"checks":24,"skipped":1,"summary":"3 of 24 checks fail: a"}`},
		"nothing wrong is still a result":  {`{"checks":24,"failing":0}`, `{"failing":0,"checks":24}`},
		"only a sentence":                  {`{"open":2,"result_summary":"2 open"}`, `{"summary":"2 open"}`},
		"none of them":                     {`{"score":1}`, `null`},
		"only a cost":                      {`{"cost_usd":0.0125}`, `{"cost_usd":0.0125}`},
		"it cost nothing":                  {`{"failing":1,"cost_usd":0}`, `{"failing":1,"cost_usd":0}`},
		"not a cost":                       {`{"cost_usd":-1,"command_engine":{"cost_usd":2}}`, `null`},
		"deeper ones are not the run's":    {`{"command_engine":{"metrics":{"failing":3}}}`, `null`},
		"not numbers":                      {`{"failing":"3","checks":[1],"skipped":-1,"result_summary":{"a":1}}`, `null`},
		"control characters do not get on": {`{"result_summary":"a\u0000\u202eb"}`, `{"summary":"ab"}`},
	} {
		var m map[string]any
		if err := json.Unmarshal([]byte(c.metrics), &m); err != nil {
			t.Fatal(name, err)
		}
		if got, _ := json.Marshal(runResultOf(m)); string(got) != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if r := runResultOf(map[string]any{"result_summary": strings.Repeat("x", 900)}); len([]rune(r.Summary)) != 300 {
		t.Errorf("summary is %d long", len(r.Summary))
	}
}

// A workflow row carries what its NEWEST run found, and nothing when that run said nothing.
func TestWorkflowRowsCarryLastResult(t *testing.T) {
	setupSpecOverlayDB(t)
	t.Setenv("LUMID_OPERATOR_HOME", t.TempDir())
	if err := common.DB.AutoMigrate(&models.MeAppRun{}); err != nil {
		t.Fatal(err)
	}
	clean := func() { common.DB.Where("user_sub = ?", qrSub).Delete(&models.MeAppRun{}) }
	clean()
	t.Cleanup(clean)
	at := time.Now().Add(-time.Hour).Unix()
	for _, r := range []models.MeAppRun{
		{Loop: "analyze", RunTs: at, Metrics: `{"failing":9}`},
		{Loop: "analyze", RunTs: at + 60, Ok: true, Metrics: `{"failing":3,"checks":24,"skipped":0,"result_summary":"3 of 24 checks fail"}`},
		{Loop: "harvest_outbox", RunTs: at, Metrics: `{"failing":9}`},
		{Loop: "harvest_outbox", RunTs: at + 60, Ok: true, Metrics: `{}`},
	} {
		r.UserSub, r.App = qrSub, "quant-research"
		if err := common.DB.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	seedEcho(t, qrInstalledSpec, time.Now())
	got := map[string]string{}
	for _, r := range scheduledWorkflows(qrSub) {
		if r.App == "quant-research" {
			js, _ := json.Marshal(r.LastResult)
			got[r.Name] = string(js)
		}
	}
	if got["analyze"] != `{"failing":3,"checks":24,"skipped":0,"summary":"3 of 24 checks fail"}` || got["harvest_outbox"] != "null" {
		t.Errorf("last results: %v", got)
	}
}
