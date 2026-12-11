package handler

// A lum.id/data hub's job binding, carried through the Fleet API.
//
// A hub job that reads data sends its runtime a `lumid_job` binding: the
// runtime reads that job's data through the hub, scoped to it, instead of with
// its own server-wide token. A runtime trusts the binding only on a credential
// with the `lumid-job:bind` scope.
//
// When the hub sends a job here (POST /me/fleet/jobs, so a GPU job waits in
// the Fleet line), it passes the same object as `lumid_binding`. lum.id takes
// it only from a hub, i.e. with the bridge secret on the call:
//   - a scope on the caller's own token would not do, because an OAuth client
//     can ask for any scope at /oauth/authorize;
//   - only a hub holds the bridge secret, and it already uses it to mint the
//     owner token it calls with.
//
// Then the upstream submit (now, or when the job's turn comes in the line) goes
// with a 15-minute credential for the owner that carries the runtime's submit
// scopes plus `lumid-job:bind`, as the hub's own direct submit does, and the
// binding goes in the body as `lumid_job`.

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

const (
	fleetJobBindScope   = "lumid-job:bind"
	fleetMaxBindingSize = 64 << 10
)

// fleetLumilakeBindScopes: Lumilake runs the job on FlowMesh as the submitter,
// forwarding this credential, so it carries FlowMesh's scopes too (the same
// set as the hub's owner_scopes("lumilake")).
var fleetLumilakeBindScopes = append([]string{
	"lumilake:jobs:write", "lumilake:jobs:read", "lumilake:jobs:cancel",
}, fleetFlowMeshScopes...)

// fleetHubCaller: the call carries this lum.id's bridge secret.
func fleetHubCaller(c *gin.Context) bool {
	want := os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET")
	got := c.GetHeader("X-Bridge-Secret")
	return want != "" && got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// fleetBindingFromHub checks b.LumidBinding and normalizes it (absent or null →
// nil). A refusal is (words, http status).
func fleetBindingFromHub(c *gin.Context, b *fleetRunBody) (string, int) {
	raw := bytes.TrimSpace(b.LumidBinding)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		b.LumidBinding = nil
		return "", 0
	}
	if !fleetHubCaller(c) {
		return "lumid_binding is accepted only from a lum.id/data hub", http.StatusForbidden
	}
	if b.DryRun {
		return "lumid_binding is not taken on a dry run", http.StatusBadRequest
	}
	if len(raw) > fleetMaxBindingSize {
		return "lumid_binding is over 64 KiB", http.StatusBadRequest
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return "lumid_binding must be an object", http.StatusBadRequest
	}
	if id, _ := obj["job_id"].(string); id == "" || id != b.LumidJob {
		return "lumid_binding.job_id must equal lumid_job", http.StatusBadRequest
	}
	compact, _ := json.Marshal(obj)
	b.LumidBinding = compact
	return "", 0
}

// fleetSubmitBearer is the credential a submit goes upstream with: the
// caller's (fleetWriteBearer), or, for a hub-bound job, a short one carrying
// the bind scope.
func fleetSubmitBearer(sub, kind string, bound bool) (string, error) {
	if !bound {
		return fleetWriteBearer(sub, kind)
	}
	audience, scopes := "flowmesh", fleetFlowMeshScopes
	if kind == fleetKindLL {
		audience, scopes = "lumilake", fleetLumilakeBindScopes
	}
	scopes = append(append([]string{}, scopes...), fleetJobBindScope)
	email, role := userEmailRole(sub)
	tok, _, _, err := common.IssueBridgeJWT(sub, email, role, audience, scopes, 15*time.Minute)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errFleetCredential, err)
	}
	return tok, nil
}
