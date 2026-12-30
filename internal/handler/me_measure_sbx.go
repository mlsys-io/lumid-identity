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
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	msbxExecutor    = "sbx"
	msbxCreateTries = sbxCreateTries
	msbxVCPU        = 2.0 // the template's size (c2m2); what CPUS meters
	msbxMaxOutput   = 16 << 20
	msbxRunTimeout  = 4 * time.Minute // one attempt, create to kill
	msbxStale       = msbxRunTimeout*2 + time.Minute
	msbxDefaultAPI  = "https://api.sbx.runmesh.ai"
	msbxDefaultTpl  = "mlsys-sim"
	msbxDefaultTag  = "v0.1.4" // the tool tag the template was built from
	msbxPayloadPath = "/home/user/payload.json"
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

// msbxSbx: the mlsys-simulator's own account on the runmesh sandbox service
// (MEASURE_SBX_KEY / MEASURE_SBX_API), read now. The client is sbx_client.go's,
// shared with sandbox sessions and the other measure executors.
func msbxSbx() sbxAccount { return sbxAccount{API: msbxAPI(), Key: msbxKey(), Timeout: msbxRunTimeout} }

func msbxCreate(ctx context.Context) (sbxBox, error) {
	return msbxSbx().create(ctx, msbxTemplate(), int(msbxRunTimeout.Seconds()), map[string]string{"app": "mlsys-measure"})
}

// msbxKill reads its config now and kills in the background: nothing waits for it.
func msbxKill(box sbxBox) { msbxSbx().kill(box) }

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
	acct := msbxSbx()
	if err := acct.writeFile(ctx, box, msbxPayloadPath, []byte(payload)); err != nil {
		return "", 0, fmt.Errorf("writing the payload: %v", err)
	}
	raw, err := acct.start(ctx, box, "mlab-job evaluate < "+msbxPayloadPath, nil, "")
	if err != nil {
		return "", 0, fmt.Errorf("starting the job: %v", err)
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

// msbxFrames decodes envd's Connect stream (sbx_client.go sbxFrames).
func msbxFrames(raw []byte) (stdout, stderr, exit string, err error) { return sbxFrames(raw) }
