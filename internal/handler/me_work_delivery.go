package handler

// Delivery progress in GET /me/apps/:app/work (CLAUDE-CODE.md section 12.3).
//
// Lumid's own repositories have a delivery pipeline: one Argo Workflows run per
// pull request commit (deploy_infra k8s-lift/argo-workflows). Argo holds the live
// state of every step, so it is read from there; nothing is pushed or stored.
//
// Admins only: the pull request numbers in a work report are the caller's own
// words, and some of these repositories are private.
//
// The pod's own account may only get and list these runs. Without that right, or
// outside the cluster, there is no delivery to show, and /work answers as before.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type deliveryStep struct {
	Name  string `json:"name"`
	State string `json:"state"` // pending running waiting done skipped failed
}

type workDelivery struct {
	State  string         `json:"state"` // running waiting done failed stopped
	Trial  bool           `json:"trial"` // it only says what it would do; nothing is shipped
	Commit string         `json:"commit"`
	Detail string         `json:"detail"` // why it failed
	Steps  []deliveryStep `json:"steps"`
	AsOf   string         `json:"as_of"`
}

// workPRView is a reported pull request with what we know about its delivery. A
// type of its own, so that a heartbeat cannot bring a delivery along.
type workPRView struct {
	workPR
	Delivery *workDelivery `json:"delivery,omitempty"`
}

type workView struct {
	PRs        []workPRView `json:"prs"`
	PreviewURL *string      `json:"preview_url"`
	AsOf       string       `json:"as_of"`
}

func workViews(work map[string]workStatus, runs map[string]workDelivery) map[string]workView {
	out := make(map[string]workView, len(work))
	for id, w := range work {
		v := workView{PRs: make([]workPRView, 0, len(w.PRs)), PreviewURL: w.PreviewURL, AsOf: w.AsOf}
		for _, p := range w.PRs {
			pv := workPRView{workPR: p}
			if d, ok := runs[deliveryKey(p.Repo, p.Number)]; ok {
				pv.Delivery = &d
			}
			v.PRs = append(v.PRs, pv)
		}
		out[id] = v
	}
	return out
}

func hasWorkPR(work map[string]workStatus) bool {
	for _, w := range work {
		if len(w.PRs) > 0 {
			return true
		}
	}
	return false
}

func deliveryKey(repo string, pr int) string { return strings.ToLower(repo) + "#" + strconv.Itoa(pr) }

// ── reading a run ────────────────────────────────────────────────────────────

// The pipeline's steps, in order (workflowtemplate.yaml).
var deliverySteps = []string{"checks", "image", "preview", "gate", "merge", "release", "canary", "verify"}

// How the `validate` step names its pull request (deliver.py).
var deliveryPRRe = regexp.MustCompile(`^([\w.-]+/[\w.-]+)#(\d{1,9}) at ([0-9a-f]{12})\b`)

type argoNode struct {
	Type        string `json:"type"`
	DisplayName string `json:"displayName"`
	Template    string `json:"templateName"`
	Phase       string `json:"phase"`
	StartedAt   string `json:"startedAt"`
	FinishedAt  string `json:"finishedAt"`
	Outputs     struct {
		Parameters []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"parameters"`
	} `json:"outputs"`
}

func (n argoNode) result() string {
	for _, p := range n.Outputs.Parameters {
		if p.Name == "result" {
			return p.Value
		}
	}
	return ""
}

type argoRun struct {
	Metadata struct {
		CreatedAt string `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Shutdown string `json:"shutdown"`
	} `json:"spec"`
	Status struct {
		Phase string              `json:"phase"`
		Nodes map[string]argoNode `json:"nodes"`
	} `json:"status"`
}

func stepState(n argoNode) string {
	switch n.Phase {
	case "Succeeded":
		return "done"
	case "Skipped", "Omitted":
		return "skipped"
	case "Failed", "Error":
		return "failed"
	case "Running":
		if n.Type == "Suspend" {
			return "waiting"
		}
	}
	return "running"
}

// readDelivery gives the pull request a run is for and where it stands. ok=false until
// its first step has said which pull request that is.
func readDelivery(r argoRun) (key string, d workDelivery, ok bool) {
	byStep := map[string]argoNode{}
	latest := r.Metadata.CreatedAt
	for _, n := range r.Status.Nodes {
		for _, t := range []string{n.StartedAt, n.FinishedAt} {
			if t > latest { // all are RFC 3339 in UTC, so text order is time order
				latest = t
			}
		}
		// A retried step is a node named after the step, with its tries below as "checks(0)".
		if n.DisplayName == n.Template {
			byStep[n.Template] = n
		}
	}
	m := deliveryPRRe.FindStringSubmatch(byStep["validate"].result())
	if m == nil {
		return "", d, false
	}
	pr, _ := strconv.Atoi(m[2])
	d.Commit = m[3]
	// The pipeline has only a trial mode today. A live run will have to say that it is one.
	d.Trial = !strings.Contains(byStep["validate"].result(), ", mode live")
	d.AsOf = latest
	switch r.Status.Phase {
	case "Succeeded":
		d.State = "done"
	case "Failed", "Error":
		d.State = "failed"
		if r.Spec.Shutdown != "" { // a person ended it
			d.State = "stopped"
		}
	default:
		d.State = "running"
	}
	busy := false
	for _, name := range deliverySteps {
		st := "pending"
		if n, seen := byStep[name]; seen {
			st = stepState(n)
			if st == "failed" && d.State == "stopped" {
				st = "skipped"
			}
			if st == "failed" && d.Detail == "" {
				d.Detail = cleanLabel(strings.TrimPrefix(n.result(), "no: "), 200)
			}
		}
		busy = busy || st == "running"
		if st == "waiting" && d.State == "running" {
			d.State = "waiting"
		}
		d.Steps = append(d.Steps, deliveryStep{Name: name, State: st})
	}
	if d.State == "waiting" && busy {
		d.State = "running"
	}
	return deliveryKey(m[1], pr), d, true
}

// readDeliveries keeps the newest run of each pull request.
func readDeliveries(body []byte) (map[string]workDelivery, error) {
	var list struct {
		Items []argoRun `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	out, made := map[string]workDelivery{}, map[string]string{}
	for _, r := range list.Items {
		if key, d, ok := readDelivery(r); ok && r.Metadata.CreatedAt >= made[key] {
			out[key], made[key] = d, r.Metadata.CreatedAt
		}
	}
	return out, nil
}

// ── asking the cluster ───────────────────────────────────────────────────────

const (
	deliveryFresh    = 15 * time.Second
	deliveryStaleMax = 2 * time.Minute // shown while the cluster does not answer
	deliveryWait     = 3 * time.Second
	deliveryMaxBytes = 32 << 20
	saDir            = "/var/run/secrets/kubernetes.io/serviceaccount"
)

type deliveryCache struct {
	mu      sync.Mutex
	runs    map[string]workDelivery
	readAt  time.Time // of runs
	triedAt time.Time
	lastErr string
}

// get answers from the last read when it is fresh. One caller asks; others wait for it.
func (c *deliveryCache) get(now time.Time, fetch func() ([]byte, error)) map[string]workDelivery {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.triedAt) >= deliveryFresh {
		c.triedAt = now
		body, err := fetch()
		var runs map[string]workDelivery
		if err == nil {
			runs, err = readDeliveries(body)
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			c.runs, c.readAt = runs, now
		}
		if msg != c.lastErr { // once per change, not on every read
			log.Printf("[delivery] reading runs: %q", msg)
			c.lastErr = msg
		}
	}
	if now.Sub(c.readAt) > deliveryStaleMax {
		return nil
	}
	return c.runs
}

var deliveries deliveryCache

// deliveryRuns is a var so tests can stand in.
var deliveryRuns = func() map[string]workDelivery { return deliveries.get(time.Now(), fetchDeliveryRuns) }

var clusterHTTP = sync.OnceValues(func() (*http.Client, error) {
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, IdleConnTimeout: time.Minute}}, nil
})

func fetchDeliveryRuns() ([]byte, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("not in a cluster")
	}
	client, err := clusterHTTP()
	if err != nil {
		return nil, err
	}
	tok, err := os.ReadFile(saDir + "/token") // read each time: the cluster replaces it
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), deliveryWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+host+":"+port+"/apis/argoproj.io/v1alpha1/namespaces/argo-workflows/workflows?limit=500", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the cluster answered %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, deliveryMaxBytes))
}
