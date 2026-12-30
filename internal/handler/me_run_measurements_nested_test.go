package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// A grader that measures with another service (grade_tweets asks the backtest)
// files that request under "cmd:<its own key>". The run's measurements list it
// too, after the grader, marked with the grader that asked (via).
func TestRunMeasurementsListNestedServiceCalls(t *testing.T) {
	_, pat, otherPAT := fleetTestSetup(t)
	sub, other := subOf(t, pat), subOf(t, otherPAT)
	n := time.Now().UnixNano()
	run := fmt.Sprintf("scheduled:onboarding:tweet_signal:20261220T%06dZ", n%1000000)
	grader, backtest, deeper, stranger := fmt.Sprintf("kg%d", n), fmt.Sprintf("kb%d", n), fmt.Sprintf("kd%d", n), fmt.Sprintf("ks%d", n)
	llmCall := fmt.Sprintf("kl%d", n)
	results := []models.MeasureResult{
		{Key: grader, Instrument: "onboarding.grade_tweets", Version: "v1", ShareScope: "tenant:" + sub, Status: "succeeded"},
		{Key: backtest, Instrument: "quant-research.backtest", Version: "v2", ShareScope: "tenant:" + sub, Status: "succeeded"},
		{Key: deeper, Instrument: "lqt.replay", Version: "v3", ShareScope: "tenant:" + sub, Status: "succeeded"},
		{Key: stranger, Instrument: "quant-research.backtest", Version: "v2", ShareScope: "tenant:" + other, Status: "succeeded"},
		{Key: llmCall, Instrument: llmInstrument, Version: "m@v1", ShareScope: "tenant:" + sub, Status: "succeeded"},
	}
	reqs := []models.MeasureRequest{
		{UserSub: sub, Key: grader, App: "onboarding", Workflow: "tweet_signal", RunID: run, Outcome: "fresh"},
		{UserSub: sub, Key: backtest, RunID: appCommandRunPrefix + grader, Outcome: "fresh"},
		{UserSub: sub, Key: deeper, RunID: appCommandRunPrefix + backtest, Outcome: "fresh"},
		// Someone else's request under the same parent never shows.
		{UserSub: other, Key: stranger, RunID: appCommandRunPrefix + grader, Outcome: "fresh"},
		// The grader's own model call is its cost, not a service it used: not listed.
		{UserSub: sub, Key: llmCall, RunID: appCommandRunPrefix + grader, Outcome: "fresh"},
	}
	for i := range results {
		results[i].ClaimedAt = time.Now()
		if err := common.DB.Create(&results[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i := range reqs {
		if err := common.DB.Create(&reqs[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		common.DB.Where("mkey IN ?", []string{grader, backtest, deeper, stranger, llmCall}).Delete(&models.MeasureRequest{})
		common.DB.Where("mkey IN ?", []string{grader, backtest, deeper, stranger, llmCall}).Delete(&models.MeasureResult{})
	})

	code, data, msg := cmdCall(t, "GET", "/api/v1/me/runs/measurements?run_id="+run, "", pat)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, msg)
	}
	items, _ := data["items"].([]any)
	var got []string
	for _, it := range items {
		m, _ := it.(map[string]any)
		got = append(got, fmt.Sprintf("%v<%v", m["instrument"], m["via"]))
	}
	want := []string{"onboarding.grade_tweets<<nil>", "quant-research.backtest<onboarding.grade_tweets", "lqt.replay<quant-research.backtest"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("items = %v, want %v", got, want)
	}
}
