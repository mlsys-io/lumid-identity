package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type tNode struct{ typ, name, phase, result string }

func argoRunJSON(created, phase, shutdown string, nodes ...tNode) string {
	ns := map[string]any{}
	for i, n := range nodes {
		tpl := strings.TrimSuffix(n.name, "(0)")
		ns[fmt.Sprint(i)] = map[string]any{"type": n.typ, "displayName": n.name, "templateName": tpl, "phase": n.phase,
			"startedAt": created, "outputs": map[string]any{"parameters": []any{map[string]any{"name": "result", "value": n.result}}}}
	}
	b, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"creationTimestamp": created},
		"spec":     map[string]any{"shutdown": shutdown},
		"status":   map[string]any{"phase": phase, "nodes": ns}})
	return string(b)
}

func oneDelivery(t *testing.T, runs ...string) workDelivery {
	t.Helper()
	got, err := readDeliveries([]byte(`{"items":[` + strings.Join(runs, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := got["o/r#7"]
	if !ok {
		t.Fatalf("no delivery for the pull request: %+v", got)
	}
	return d
}

func stepsOf(d workDelivery) string {
	out := []string{}
	for _, s := range d.Steps {
		out = append(out, s.Name+"="+s.State)
	}
	return strings.Join(out, " ")
}

const t1, t2 = "2026-12-30T10:00:00Z", "2026-12-30T11:00:00Z"

var validated = tNode{"Retry", "validate", "Succeeded", "O/r#7 at 1f06899130bc, gate click, lane tag, open"}

func TestReadDeliveries(t *testing.T) {
	trial := "REPORT-ONLY, would build"
	atGate := oneDelivery(t, argoRunJSON(t1, "Running", "", validated,
		tNode{"Retry", "checks", "Succeeded", "passed"}, tNode{"Pod", "checks(0)", "Failed", "no: an earlier try"},
		tNode{"Retry", "image", "Succeeded", trial}, tNode{"Retry", "preview", "Succeeded", trial}, tNode{"Suspend", "gate", "Running", ""}))
	if atGate.State != "waiting" || !atGate.Trial || atGate.Commit != "1f06899130bc" || atGate.Detail != "" ||
		stepsOf(atGate) != "checks=done image=done preview=done gate=waiting merge=pending release=pending canary=pending verify=pending" {
		t.Fatalf("at the gate: %+v", atGate)
	}
	failed := oneDelivery(t, argoRunJSON(t1, "Failed", "", validated, tNode{"Retry", "checks", "Failed", "no: Build & test failed\u202e"},
		tNode{"Skipped", "preview", "Omitted", ""}))
	if failed.State != "failed" || failed.Detail != "Build & test failed" || !failed.Trial || !strings.HasPrefix(stepsOf(failed), "checks=failed image=pending preview=skipped") {
		t.Fatalf("failed: %+v", failed)
	}
	live := tNode{"Retry", "validate", "Succeeded", "o/r#7 at 1f06899130bc, gate click, lane tag, mode live"}
	if d := oneDelivery(t, argoRunJSON(t1, "Running", "", live)); d.Trial || d.State != "running" {
		t.Fatalf("a live run: %+v", d)
	}
	stopped := oneDelivery(t, argoRunJSON(t1, "Failed", "Stop", validated, tNode{"Suspend", "gate", "Failed", ""}))
	if stopped.State != "stopped" || !strings.Contains(stepsOf(stopped), "gate=skipped") {
		t.Fatalf("a person stopped it: %+v", stopped)
	}
	// Whatever order the cluster lists them in, the newest run of a pull request counts.
	old, fresh := argoRunJSON(t1, "Failed", "", validated), argoRunJSON(t2, "Succeeded", "", validated)
	for _, runs := range [][]string{{old, fresh}, {fresh, old}} {
		if d := oneDelivery(t, runs...); d.State != "done" || d.AsOf != t2 {
			t.Fatalf("newest: %+v", d)
		}
	}
	// Until validate has spoken, or when it says something else, there is no pull request to show it on.
	got, err := readDeliveries([]byte(`{"items":[` + argoRunJSON(t1, "Running", "", tNode{"Retry", "validate", "Running", ""}) + `,{}]}`))
	if err != nil || len(got) != 0 {
		t.Fatalf("unnamed run: %+v %v", got, err)
	}
}

func TestDeliveryCache(t *testing.T) {
	var c deliveryCache
	calls, broken := 0, false
	fetch := func() ([]byte, error) {
		calls++
		if broken {
			return nil, errors.New("down")
		}
		return []byte(`{"items":[` + argoRunJSON(t1, "Succeeded", "", validated) + `]}`), nil
	}
	now := time.Now()
	c.get(now, fetch)
	if got := c.get(now.Add(5*time.Second), fetch); len(got) != 1 || calls != 1 {
		t.Fatalf("a fresh read is kept: %d runs, %d calls", len(got), calls)
	}
	broken = true
	if got := c.get(now.Add(time.Minute), fetch); len(got) != 1 || calls != 2 {
		t.Fatalf("a short outage shows the last read: %d runs, %d calls", len(got), calls)
	}
	if got := c.get(now.Add(3*time.Minute), fetch); got != nil {
		t.Fatalf("an old read is not shown: %+v", got)
	}
}

func TestWorkViews(t *testing.T) {
	var w workStatus
	// A heartbeat that brings a delivery of its own.
	if err := json.Unmarshal([]byte(`{"prs":[{"repo":"O/R","number":7,"state":"open","checks":"none","url":"","delivery":{"state":"done"}},{"repo":"o/r","number":8}]}`), &w); err != nil {
		t.Fatal(err)
	}
	work := map[string]workStatus{"e": w}
	if b, _ := json.Marshal(workViews(work, nil)); strings.Contains(string(b), "delivery") {
		t.Fatalf("a delivery came from the heartbeat: %s", b)
	}
	v := workViews(work, map[string]workDelivery{"o/r#7": {State: "running"}})["e"]
	if v.PRs[0].Delivery == nil || v.PRs[0].Delivery.State != "running" || v.PRs[1].Delivery != nil {
		t.Fatalf("on its own pull request only: %+v", v.PRs)
	}
}
