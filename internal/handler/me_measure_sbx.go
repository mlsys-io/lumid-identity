package handler

// mlsys-simulator `evaluate` on the runmesh sandbox service (2026-12-19).
//
// The central measure service used to run every simulator job as a one-stage
// FlowMesh python workflow on a site's CPU workers. A job is a ~1 s pure
// function of its payload, so the workers' queueing and the per-job image
// start dominated. It now runs in a runmesh sandbox of the baked `mlsys-sim`
// template (the pinned tool source plus its two dependencies; no install, no
// upload): create, write the payload, `mlab-job evaluate < payload`, kill.
//
// Nothing changes for callers: same instrument, same key (the simulator image
// digest is still the version), same result value, same cache. The FlowMesh
// path stays as the fallback: any infrastructure failure (the sandbox service
// is down, a create is refused, the output is not the job's JSON) resubmits
// the same workflow to the fleet, so a sandbox problem never fails a
// measurement that the old path could run. MEASURE_BACKEND=fleet switches the
// sandbox path off; MEASURE_SBX_PERCENT canaries it by key hash.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	msbxExecutor      = "sbx"
	msbxCreateTries   = 3
	msbxVCPU          = 2.0 // the template's size (c2m2); what CPUS meters
	msbxMaxOutput     = 16 << 20
	msbxRunTimeout    = 4 * time.Minute // one attempt, create to kill
	msbxStale         = msbxRunTimeout*2 + time.Minute
	msbxDefaultAPI    = "https://api.sbx.runmesh.ai"
	msbxDefaultTpl    = "mlsys-sim"
	msbxDefaultTag    = "v0.1.4" // the tool tag the template was built from
	msbxPayloadPath   = "/home/user/payload.json"
	msbxConnectHeader = 5
)

func msbxKey() string { return strings.TrimSpace(os.Getenv("MEASURE_SBX_KEY")) }
func msbxAPI() string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("MEASURE_SBX_API")), "/"); v != "" {
		return v
	}
	return msbxDefaultAPI
}
func msbxTemplate() string {
	if v := strings.TrimSpace(os.Getenv("MEASURE_SBX_TEMPLATE")); v != "" {
		return v
	}
	return msbxDefaultTpl
}
func msbxTag() string {
	if v := strings.TrimSpace(os.Getenv("MEASURE_SBX_TAG")); v != "" {
		return v
	}
	return msbxDefaultTag
}

// msbxEligible: whether this measurement runs in a sandbox. Only `evaluate` of
// the tool tag the template was built from (another tag has other source);
// MEASURE_BACKEND=fleet or no key = never; MEASURE_SBX_PERCENT (default 100)
// picks a stable share of keys.
func msbxEligible(row *models.MeasureResult, plan measurePlan) bool {
	if msbxKey() == "" || strings.EqualFold(os.Getenv("MEASURE_BACKEND"), "fleet") {
		return false
	}
	// The tool tag comes from the row's version (the image digest), not plan.label: the service line
	// rebuilds a queued row's plan without a label (service_line.go serviceAdmit), and every managed
	// measurement is admitted that way.
	if row.Instrument != "mlsys-simulator" || msbxTagOf(row.Version) != msbxTag() {
		return false
	}
	if job, _ := plan.material["job"].(string); job != "evaluate" {
		return false
	}
	pct := 100
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MEASURE_SBX_PERCENT"))); err == nil {
		pct = v
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(row.Key))
	return int(h.Sum32()%100) < pct
}

// msbxTagOf: the accepted tool tag whose image digest is `version` ("sha256:...").
func msbxTagOf(version string) string {
	if version == "" {
		return ""
	}
	for ref, tag := range mlsysImages() {
		if strings.HasSuffix(ref, version) {
			return tag
		}
	}
	return ""
}

// msbxSubmit marks the row running on the sandbox executor and runs it in the
// background; the row settles itself. A fleet fallback re-points the row at
// the fleet job, after which it is read like any fleet row.
func msbxSubmit(row *models.MeasureResult, plan measurePlan, sub, app string) error {
	payload, err := canonicalJSON(plan.material["payload"])
	if err != nil {
		return err
	}
	ref := "msbx:" + msbxTemplate()
	row.Status, row.Executor, row.ExecutorRef = "running", msbxExecutor, ref
	if err := common.DB.Model(row).Updates(map[string]any{"status": "running", "executor": msbxExecutor,
		"executor_ref": ref, "executor_sub": sub}).Error; err != nil {
		return err
	}
	key := row.Key
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), msbxRunTimeout*time.Duration(msbxCreateTries)+time.Minute)
		defer cancel()
		out, wall, runErr := msbxRun(ctx, payload)
		var value map[string]any
		if runErr == nil {
			dec := json.NewDecoder(strings.NewReader(out))
			dec.UseNumber()
			if e := dec.Decode(&value); e != nil || value["schema"] == nil {
				runErr = fmt.Errorf("the job printed no result object")
			}
		}
		var cur models.MeasureResult
		if common.DB.First(&cur, "mkey = ?", key).Error != nil || cur.Status != "running" || cur.Executor != msbxExecutor {
			return // cancelled or settled by someone else meanwhile
		}
		if runErr != nil {
			log.Printf("[measure-sbx] %s: %v; falling back to the fleet", key[:12], runErr)
			if e := measureSubmitFleet(ctx, &cur, plan, sub, app); e != nil {
				measureSettle(&cur, "failed", "", "the sandbox run failed ("+fleetClip(runErr.Error(), 200)+
					") and so did the fleet: "+fleetClip(e.Error(), 300))
			}
			return
		}
		res, _ := canonicalJSON(map[string]any{"value": value, "values": map[string]any{}, "metrics": nil})
		cpu := wall * msbxVCPU
		cur.CPUS, cur.Metered = &cpu, "measured"
		common.DB.Model(&cur).Updates(map[string]any{"cpu_s": cpu, "metered": "measured"})
		measureSettle(&cur, "succeeded", res, "")
	}()
	return nil
}

// msbxAdvance: a running sandbox row whose goroutine died with its replica.
func msbxAdvance(row *models.MeasureResult) {
	if (row.Status == "queued" || row.Status == "running") && time.Since(measureStartedAt(row)) > msbxStale {
		measureSettle(row, "failed", "", "the sandbox run did not finish (the service restarted); asking again retries it")
	}
}

var msbxHTTP = &http.Client{Timeout: msbxRunTimeout}

type msbxBox struct {
	ID, EnvdURL, Token string
}

func msbxCall(ctx context.Context, method, u string, body io.Reader, hdr map[string]string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := msbxHTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, msbxMaxOutput))
	return raw, resp.StatusCode, err
}

func msbxCreate(ctx context.Context) (msbxBox, error) {
	body, _ := json.Marshal(map[string]any{"template": msbxTemplate(), "timeout_s": int(msbxRunTimeout.Seconds()),
		"metadata": map[string]string{"app": "mlsys-measure"}})
	var last error
	for i := 0; i < msbxCreateTries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return msbxBox{}, ctx.Err()
			case <-time.After(time.Duration(i) * 2 * time.Second):
			}
		}
		raw, code, err := msbxCall(ctx, http.MethodPost, msbxAPI()+"/api/v1/sandboxes", bytes.NewReader(body),
			map[string]string{"X-API-Key": msbxKey(), "Content-Type": "application/json"})
		if err != nil {
			last = err
			continue
		}
		if code == http.StatusCreated || code == http.StatusOK {
			var r struct {
				ID      string `json:"id"`
				EnvdURL string `json:"envd_url"`
				Token   string `json:"envd_access_token"`
			}
			if json.Unmarshal(raw, &r) != nil || r.ID == "" || r.EnvdURL == "" {
				return msbxBox{}, errors.New("sandbox create returned no usable sandbox")
			}
			return msbxBox{ID: r.ID, EnvdURL: strings.TrimRight(r.EnvdURL, "/"), Token: r.Token}, nil
		}
		last = fmt.Errorf("sandbox create: HTTP %d", code)
		if code < 500 && code != http.StatusTooManyRequests {
			break // a refusal (scope, template, budget) will not change by asking again
		}
	}
	return msbxBox{}, last
}

// msbxKill reads its config now and kills in the background: nothing waits for it.
func msbxKill(box msbxBox) {
	api, key := msbxAPI(), msbxKey()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, _ = msbxCall(ctx, http.MethodDelete, api+"/api/v1/sandboxes/"+url.PathEscape(box.ID), nil,
			map[string]string{"X-API-Key": key})
	}()
}

// msbxRun runs one `mlab-job evaluate` and returns its stdout and the wall
// seconds the sandbox was held. The sandbox is always killed.
func msbxRun(ctx context.Context, payload string) (string, float64, error) {
	t0 := time.Now()
	box, err := msbxCreate(ctx)
	if err != nil {
		return "", 0, err
	}
	// The kill takes ~1 s and nothing depends on it: settle the result first. The sandbox's own
	// timeout (msbxRunTimeout) reaps it if this process dies before the call lands.
	defer msbxKill(box)
	put := map[string]string{"X-Access-Token": box.Token, "Content-Type": "application/octet-stream"}
	if _, code, err := msbxCall(ctx, http.MethodPost, box.EnvdURL+"/files?username=user&path="+url.QueryEscape(msbxPayloadPath),
		strings.NewReader(payload), put); err != nil || code/100 != 2 {
		return "", 0, fmt.Errorf("writing the payload: %v (HTTP %d)", err, code)
	}
	start, _ := json.Marshal(map[string]any{"process": map[string]any{
		"cmd": "/bin/bash", "args": []string{"-c", "mlab-job evaluate < " + msbxPayloadPath}}})
	frame := make([]byte, msbxConnectHeader, msbxConnectHeader+len(start))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(start)))
	raw, code, err := msbxCall(ctx, http.MethodPost, box.EnvdURL+"/process.Process/Start", bytes.NewReader(append(frame, start...)),
		map[string]string{"X-Access-Token": box.Token, "Content-Type": "application/connect+json",
			"Connect-Protocol-Version": "1", "Authorization": "Basic dXNlcjo="})
	if err != nil || code != http.StatusOK {
		return "", 0, fmt.Errorf("starting the job: %v (HTTP %d)", err, code)
	}
	stdout, stderr, exit, err := msbxFrames(raw)
	if err != nil {
		return "", 0, err
	}
	if exit != "exit status 0" {
		return "", 0, fmt.Errorf("the job exited %q: %s", exit, fleetClip(stderr, 300))
	}
	return stdout, time.Since(t0).Seconds(), nil
}

// msbxFrames decodes envd's Connect stream (5-byte envelopes of JSON events).
func msbxFrames(raw []byte) (stdout, stderr, exit string, err error) {
	var so, se bytes.Buffer
	ended := false
	for len(raw) >= msbxConnectHeader {
		n := int(binary.BigEndian.Uint32(raw[1 : 1+4]))
		if n < 0 || msbxConnectHeader+n > len(raw) {
			return "", "", "", errors.New("a truncated process stream")
		}
		flags, msg := raw[0], raw[msbxConnectHeader:msbxConnectHeader+n]
		raw = raw[msbxConnectHeader+n:]
		if flags&2 != 0 { // end-of-stream: {} or {"error":{...}}
			var tail struct {
				Error *struct{ Code, Message string } `json:"error"`
			}
			if json.Unmarshal(msg, &tail) == nil && tail.Error != nil {
				return "", "", "", fmt.Errorf("process stream error: %s %s", tail.Error.Code, tail.Error.Message)
			}
			continue
		}
		var ev struct {
			Event struct {
				Data *struct{ Stdout, Stderr string } `json:"data"`
				End  *struct{ Status string }         `json:"end"`
			} `json:"event"`
		}
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		if d := ev.Event.Data; d != nil {
			if b, e := base64.StdEncoding.DecodeString(d.Stdout); e == nil {
				so.Write(b)
			}
			if b, e := base64.StdEncoding.DecodeString(d.Stderr); e == nil {
				se.Write(b)
			}
		}
		if e := ev.Event.End; e != nil {
			exit, ended = e.Status, true
		}
	}
	if !ended {
		return "", "", "", errors.New("the process stream ended without an exit")
	}
	return so.String(), se.String(), exit, nil
}
