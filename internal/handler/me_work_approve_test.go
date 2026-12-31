package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"lumid_identity/models"
)

const (
	apprSHA = "1f06899130bc0000000000000000000000000000"
	apprRun = "deliver-lumid-identity-7-1f06899130bc"
)

// waitingRun is a real run at its gate; change alters it.
func waitingRun(change func(run, gate map[string]any)) string {
	node := func(typ, name, phase, result string) map[string]any {
		return map[string]any{"type": typ, "displayName": name, "templateName": name, "phase": phase,
			"outputs": map[string]any{"parameters": []any{map[string]any{"name": "result", "value": result}}}}
	}
	gate := node("Suspend", "gate", "Running", "")
	run := map[string]any{
		"metadata": map[string]any{"name": apprRun, "resourceVersion": "42", "creationTimestamp": t1},
		"spec":     map[string]any{"arguments": map[string]any{"parameters": []any{map[string]any{"name": "app", "value": "lumid-identity"}, map[string]any{"name": "sha", "value": apprSHA}}}},
		"status": map[string]any{"phase": "Running", "nodes": map[string]any{
			"v": node("Retry", "validate", "Succeeded", "O/r#7 at 1f06899130bc, gate click, lane tag, mode live"),
			"c": node("Retry", "checks", "Succeeded", "passed"), "a/b~c": gate}}}
	if change != nil {
		change(run, gate)
	}
	b, _ := json.Marshal(run)
	return string(b)
}

func nodesOf(run map[string]any) map[string]any {
	return run["status"].(map[string]any)["nodes"].(map[string]any)
}

func TestApprovalPatch(t *testing.T) {
	now := time.Date(2027, 1, 1, 8, 0, 0, 0, time.FixedZone("x", 8*3600))
	ops, err := approvalPatch([]byte(waitingRun(nil)), "1f06899130bc", "me", now)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(ops)
	want := `[{"op":"test","path":"/metadata/resourceVersion","value":"42"},` +
		`{"op":"test","path":"/status/nodes/a~1b~0c/phase","value":"Running"},` +
		`{"op":"replace","path":"/status/nodes/a~1b~0c/outputs/parameters","value":[{"name":"approved_sha","value":"` + apprSHA + `","valueFrom":{"supplied":{}}},{"name":"approved_by","value":"me","valueFrom":{"supplied":{}}}]},` +
		`{"op":"replace","path":"/status/nodes/a~1b~0c/phase","value":"Succeeded"},` +
		`{"op":"add","path":"/status/nodes/a~1b~0c/finishedAt","value":"2027-01-01T00:00:00Z"}]`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}

	for name, c := range map[string]struct {
		commit string
		change func(run, gate map[string]any)
		want   error
	}{
		"another commit":  {"aaaaaaaaaaaa", nil, errMoved},
		"already opened":  {"1f06899130bc", func(_, g map[string]any) { g["phase"] = "Succeeded" }, errNotWaiting},
		"stopped":         {"1f06899130bc", func(r, _ map[string]any) { r["spec"].(map[string]any)["shutdown"] = "Stop" }, errNotWaiting},
		"finished":        {"1f06899130bc", func(r, _ map[string]any) { r["status"].(map[string]any)["phase"] = "Failed" }, errNotWaiting},
		"no checks":       {"1f06899130bc", func(r, _ map[string]any) { delete(nodesOf(r), "c") }, errNotWaiting},
		"checks failed":   {"1f06899130bc", func(r, _ map[string]any) { nodesOf(r)["c"].(map[string]any)["phase"] = "Failed" }, errNotWaiting},
		"no version":      {"1f06899130bc", func(r, _ map[string]any) { delete(r["metadata"].(map[string]any), "resourceVersion") }, errNotWaiting},
		"argument is odd": {"1f06899130bc", func(r, _ map[string]any) { r["spec"] = map[string]any{} }, errMoved},
		"a trial": {"1f06899130bc", func(r, _ map[string]any) {
			nodesOf(r)["v"].(map[string]any)["outputs"] = map[string]any{"parameters": []any{map[string]any{"name": "result", "value": validated.result}}}
		}, errNotWaiting},
	} {
		if _, err := approvalPatch([]byte(waitingRun(c.change)), c.commit, "me", now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := approvalPatch([]byte("<html>"), "1f06899130bc", "me", now); err == nil {
		t.Error("not JSON was accepted")
	}
}

func TestDeliveryCarriesItsRun(t *testing.T) {
	got, err := readDeliveries([]byte(`{"items":[` + waitingRun(nil) + `]}`))
	if err != nil || got["o/r#7"].Run != apprRun || got["o/r#7"].Trial || got["o/r#7"].State != "waiting" {
		t.Fatalf("%+v %v", got, err)
	}
}

// Who may approve, and what the cluster's answers become.
func TestDeliveryApproveRoute(t *testing.T) {
	db := termDB(t)
	if err := db.AutoMigrate(&models.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	termRedis(t)
	r := termRouter()
	admin, user := termUser(t, db), termUser(t, db)
	if err := db.Exec("UPDATE users SET role = 'admin' WHERE id = ?", admin).Error; err != nil {
		t.Fatal(err)
	}
	var sent []string
	run, readCode, patchCode, patchBody := waitingRun(nil), 200, 200, "{}"
	var clusterErr error
	old := deliveryCluster
	t.Cleanup(func() { deliveryCluster = old })
	deliveryCluster = func(_ context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
		sent = append(sent, method+" "+strings.TrimPrefix(path, deliveryPath)+" "+contentType)
		if method == http.MethodGet {
			return readCode, []byte(run), clusterErr
		}
		return patchCode, []byte(patchBody), nil
	}
	const good = `{"commit":"1f06899130bc"}`
	post := func(tok, name, body string) termResp {
		sent = nil
		return termCall(r, tok, http.MethodPost, "/deliveries/"+name+"/approve", body)
	}
	web := browserTok(t, db, admin, webSessionClientID)

	for name, c := range map[string]struct {
		tok, run, body string
		code           int
	}{
		"nobody":                 {"", apprRun, good, 401},
		"an admin's token":       {termPAT(t, admin, "*"), apprRun, good, 403},
		"an admin's OAuth token": {browserTok(t, db, admin, "other"), apprRun, good, 403},
		"no login row":           {browserTok(t, db, admin, ""), apprRun, good, 403},
		"not an admin":           {browserTok(t, db, user, webSessionClientID), apprRun, good, 403},
		"no commit":              {web, apprRun, `{}`, 400},
		"a short commit":         {web, apprRun, `{"commit":"1f0689"}`, 400},
		"another object":         {web, "argo-workflows", good, 404},
	} {
		if got := post(c.tok, c.run, c.body); got.code != c.code || len(sent) != 0 {
			t.Errorf("%s: %d %s, asked the cluster %v", name, got.code, got.raw, sent)
		}
	}

	if got := post(web, apprRun, good); got.code != 200 || strings.Join(sent, "|") != "GET /"+apprRun+" |PATCH /"+apprRun+" application/json-patch+json" {
		t.Fatalf("approve: %d %s %v", got.code, got.raw, sent)
	}
	var n int64
	db.Raw("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND event = 'delivery:approve'", admin).Scan(&n)
	if n != 1 {
		t.Errorf("%d audit rows", n)
	}
	if got := post(web, apprRun, `{"commit":"aaaaaaaaaaaa"}`); got.code != 409 || len(sent) != 1 {
		t.Errorf("another commit: %d %v", got.code, sent)
	}
	for _, c := range []struct {
		read, patch int
		body        string
		err         error
		want        int
	}{
		{404, 200, "", nil, 404}, {403, 200, "", nil, 503}, {200, 200, "", errors.New("down"), 503},
		{200, 409, "", nil, 409}, {200, 422, "the server rejected our request", nil, 409},
		{200, 422, "ValidatingAdmissionPolicy 'argo-workflows-approve' denied request", nil, 502}, {200, 403, "", nil, 502},
	} {
		readCode, patchCode, patchBody, clusterErr = c.read, c.patch, c.body, c.err
		if got := post(web, apprRun, good); got.code != c.want {
			t.Errorf("cluster %d/%d %v: %d %s, want %d", c.read, c.patch, c.err, got.code, got.raw, c.want)
		}
	}
}
