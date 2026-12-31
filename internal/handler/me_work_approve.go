package handler

// POST /me/deliveries/:run/approve — an admin lets a waiting delivery go to
// production (CLAUDE-CODE.md section 12.3).
//
// The run waits at its `gate` step until that step is given the approved commit
// and who approved it. This route is the only way to do so. It accepts a signed-in
// browser and never a token, so a Claude session cannot approve its own release;
// and only the commit the person saw, so a run cannot be swapped under the click.
// The pipeline checks the commit and its checks once more before it merges.
//
// The pod's account may patch these runs, and the cluster itself refuses any change
// of it but this one (deploy_infra k8s-lift/argo-workflows/admission.yaml).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var (
	deliveryRunRe    = regexp.MustCompile(`^deliver-[a-z][a-z0-9-]{0,40}-[1-9][0-9]{0,8}-[0-9a-f]{12}$`)
	deliveryCommitRe = regexp.MustCompile(`^[0-9a-f]{12}$`)
	deliveryFullRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)

	errNotWaiting = errors.New("it is not waiting for an approval")
	errMoved      = errors.New("it is for another commit than the one you saw")
)

const deliveryPath = "/apis/argoproj.io/v1alpha1/namespaces/argo-workflows/workflows"

// deliveryCluster is a var so tests can stand in.
var deliveryCluster = clusterCall

// clusterCall asks the cluster as the pod's own account.
func clusterCall(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return 0, nil, errors.New("not in a cluster")
	}
	client, err := clusterHTTP()
	if err != nil {
		return 0, nil, err
	}
	tok, err := os.ReadFile(saDir + "/token") // read each time: the cluster replaces it
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+host+":"+port+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, deliveryMaxBytes))
	return resp.StatusCode, out, err
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// approvalPatch is the change that opens the gate of this run, or why it may not
// be opened. commit is the first 12 characters of the commit the person saw.
func approvalPatch(body []byte, commit, by string, now time.Time) ([]patchOp, error) {
	var run argoRun
	var r struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Spec struct {
			Arguments struct {
				Parameters []struct{ Name, Value string } `json:"parameters"`
			} `json:"arguments"`
		} `json:"spec"`
	}
	if err := errors.Join(json.Unmarshal(body, &run), json.Unmarshal(body, &r)); err != nil {
		return nil, err
	}
	_, d, ok := readDelivery(run)
	if !ok || d.Trial || d.State != "waiting" || run.Spec.Shutdown != "" || r.Metadata.ResourceVersion == "" {
		return nil, errNotWaiting
	}
	for _, s := range d.Steps {
		if s.Name == "checks" && s.State != "done" {
			return nil, errNotWaiting
		}
	}
	sha := ""
	for _, p := range r.Spec.Arguments.Parameters {
		if p.Name == "sha" {
			sha = p.Value
		}
	}
	if !deliveryFullRe.MatchString(sha) || !strings.HasPrefix(sha, commit) || d.Commit != commit {
		return nil, errMoved
	}
	gate := ""
	for id, n := range run.Status.Nodes {
		if n.Template == "gate" && n.Type == "Suspend" && n.Phase == "Running" {
			if gate != "" {
				return nil, errNotWaiting
			}
			gate = id
		}
	}
	if gate == "" {
		return nil, errNotWaiting
	}
	// The names the template asks for, each with the `supplied: {}` Argo keeps beside it.
	param := func(name, value string) map[string]any {
		return map[string]any{"name": name, "value": value, "valueFrom": map[string]any{"supplied": map[string]any{}}}
	}
	at := "/status/nodes/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(gate)
	return []patchOp{
		{"test", "/metadata/resourceVersion", r.Metadata.ResourceVersion}, // nothing moved since it was read
		{"test", at + "/phase", "Running"},
		{"replace", at + "/outputs/parameters", []any{param("approved_sha", sha), param("approved_by", by)}},
		{"replace", at + "/phase", "Succeeded"},
		{"add", at + "/finishedAt", now.UTC().Format(time.RFC3339)},
	}, nil
}

// MeDeliveryApprove — POST /me/deliveries/:run/approve {"commit": "<12 characters>"}
func MeDeliveryApprove(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersBrowserOnly)
	if !allowed {
		return
	}
	if !userIsAdmin(sub) {
		fail(c, http.StatusForbidden, 1403, "only an admin may release to production")
		return
	}
	run := c.Param("run")
	var in struct {
		Commit string `json:"commit"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<10)
	if c.ShouldBindJSON(&in) != nil || !deliveryCommitRe.MatchString(in.Commit) {
		fail(c, http.StatusBadRequest, 1400, "say which commit you approve")
		return
	}
	if !deliveryRunRe.MatchString(run) {
		fail(c, http.StatusNotFound, 1404, "no such delivery")
		return
	}
	// Not the request's context: a closed tab must not leave it unknown whether the release started.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 8*time.Second)
	defer cancel()
	code, body, err := deliveryCluster(ctx, http.MethodGet, deliveryPath+"/"+run, "", nil)
	if err == nil && code == http.StatusNotFound {
		fail(c, http.StatusNotFound, 1404, "this delivery is gone; reload the page")
		return
	}
	if err != nil || code != http.StatusOK {
		log.Printf("[delivery] approve %s: read: %d %v", run, code, err)
		fail(c, http.StatusServiceUnavailable, 1503, "could not read the delivery right now; nothing was released")
		return
	}
	ops, err := approvalPatch(body, in.Commit, sub, time.Now())
	if err != nil {
		fail(c, http.StatusConflict, 1409, "nothing was released: "+approvalWords(err)+"; reload the page")
		return
	}
	patch, _ := json.Marshal(ops)
	code, body, err = deliveryCluster(ctx, http.MethodPatch, deliveryPath+"/"+run, "application/json-patch+json", patch)
	switch {
	case err != nil:
		// It may have arrived: say so instead of guessing.
		log.Printf("[delivery] approve %s by %s: %v", run, sub, err)
		fail(c, http.StatusBadGateway, 1502, "the cluster did not answer; reload the page to see whether the release started")
		return
	case code == http.StatusConflict || (code == http.StatusUnprocessableEntity && !bytes.Contains(body, []byte("ValidatingAdmissionPolicy"))):
		fail(c, http.StatusConflict, 1409, "the delivery changed at the same moment; nothing was released, try again")
		return
	case code != http.StatusOK:
		log.Printf("[delivery] approve %s by %s: the cluster answered %d", run, sub, code)
		fail(c, http.StatusBadGateway, 1502, fmt.Sprintf("the cluster refused it (%d); nothing was released", code))
		return
	}
	writeAudit(c, sub, sub, "delivery:approve", "run="+run+" commit="+in.Commit)
	deliveries.forget()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func approvalWords(err error) string {
	if errors.Is(err, errNotWaiting) || errors.Is(err, errMoved) {
		return err.Error()
	}
	return "the delivery could not be read"
}

// forget makes the next read ask the cluster again.
func (c *deliveryCache) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.triedAt = time.Time{}
}
