package handler

// App configuration editor — read and write an installed app's xpcloud.yaml.
//
//   GET /me/apps/:app/config  — return the raw xpcloud.yaml text
//   PUT /me/apps/:app/config  — validate (YAML parse check) + write atomically
//
// Same security model as the surface editor: resolveAppDir (tenant-first,
// operator-shared fallback), size cap (512 KB), no path traversal.
// The PUT validates that the submitted text is parseable YAML before writing
// so a syntax error never silently breaks the app's runtime manifest.
//
// Concurrency: writes are OPTIMISTICALLY LOCKED. GET returns a `sha` of the
// current bytes; PUT carries it back as `base_sha` and the server 409s when
// the file changed since that read — so a stale editor tab can no longer
// silently clobber edits made elsewhere (the Manage panel, another tab, an
// agent). base_sha is optional for back-compat: CLI/scripted writers that
// don't send it keep last-write-wins semantics.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

// fetchRepoSpecYAML reads the app's xpcloud.yaml from the caller's xp.io repo.
// Cross-node fallback: on UKS identity (service tier) can't see the scheduler's
// app PVC (compute tier, RWO), so the local file read 404s. identity CAN reach
// xpcloud, and the published bundle carries the same spec — so the Config/Manage
// surfaces (config_schema, loops, etc.) work without a shared filesystem.
// Best-effort; ("", false) on any miss. Owner is assumed to be the caller (the
// common case: a user manages their own installed app).
// fetchRepoBlob reads ONE file from the caller's xp.io repo. This is the
// cross-node escape hatch: identity runs on the service tier and does not mount
// the scheduler's xpio-state PVC, so a tenant app's files simply are not on its
// filesystem. The published bundle is the same content, reachable over HTTP.
//
// `paths` are tried in order and the first hit wins — the publisher stores the
// spec dot-prefixed (`.xpcloud.yaml`) while the working tree uses the bare name,
// so both spellings have to be probed.
func fetchRepoBlob(userID, app string, paths ...string) ([]byte, bool) {
	// Validate FIRST. The repo API is path-addressed, so a traversal here would
	// read another repo's blob — refuse rather than normalize. Screening before
	// minting the JWT also means a bad path costs no DB lookup and no request.
	safe := paths[:0:0]
	for _, p := range paths {
		if p == "" || strings.Contains(p, "..") || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00") {
			continue
		}
		safe = append(safe, p)
	}
	if len(safe) == 0 {
		return nil, false
	}
	bearer, err := xpcloudUserJWT(userID)
	if err != nil {
		return nil, false
	}
	// The repo belongs to whoever PUBLISHED the app, which is only the caller
	// when they authored it. Addressing repos/<caller>/<app> made every
	// cloud-installed app 404 for everyone but its author — surfaces blank,
	// spec missing, so no sidebar entry and no nav tabs. repoOwnerFor reads the
	// owner off the install record and falls back to the caller.
	owner, repo := repoSlugFor(userID, app)
	for _, p := range safe {
		url := xpcloudBaseURL() + "/api/v1/repos/" + owner + "/" + repo + "/blob/main/" + p
		code, resp, err := xpcloudJSON(http.MethodGet, url, bearer, nil)
		if err != nil || code >= 300 || resp == nil {
			continue
		}
		content, _ := resp["content"].(string)
		if content == "" {
			continue
		}
		if dec, derr := base64.StdEncoding.DecodeString(content); derr == nil && len(dec) > 0 {
			return dec, true
		}
		return []byte(content), true
	}
	return nil, false
}

func fetchRepoSpecYAML(userID, app string) ([]byte, bool) {
	return fetchRepoBlob(userID, app, ".xpcloud.yaml", "xpcloud.yaml")
}

func contentSHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// configMaxBytes caps a spec read or written here. It was 64 KB ("xpcloud.yaml
// is always small") until a real research app passed it (quant-research:
// 13 versions x 5 experiments, 2026-11-29). The scheduler's app_file_write
// and spec echo take the same 512 KB.
const configMaxBytes = 512 * 1024

// specTooBig is the error a reader gets for a spec over the cap. Never
// truncate: a cut that lands on a line boundary still parses, and the editor
// would save the cut copy back, deleting the end of the spec.
func specTooBig(n int) string {
	return fmt.Sprintf("this app's spec is %d KB, over the %d KB the editor handles", (n+1023)/1024, configMaxBytes/1024)
}

// specForEditor is the one rule for handing a spec to an editor: whole, or
// not at all (with the reason). Both the GET and the chat's app_config_get use it.
func specForEditor(b []byte) ([]byte, string) {
	if len(b) > configMaxBytes {
		return nil, specTooBig(len(b))
	}
	return b, ""
}

// readAppSpecBytes returns the app's spec as the caller should SEE it:
//
//  1. an applied app_file_write of .xpcloud.yaml (queued through the scheduler,
//     see me_app_file_intent.go) — without it the editor would reload the
//     published spec and show the user their save had vanished;
//  2. the spec in appDir (tenant tree, operator-shared, or materialised bundle);
//  3. the installed spec the scheduler echoed (me_app_specs) — what a
//     materialised appDir would have overlaid, for callers that pass none;
//  4. the caller's xp.io repo (cross-node fallback, see fetchRepoSpecYAML).
//
// nil when none has it.
func readAppSpecBytes(userID, app, appDir string) []byte {
	if b, deleted, found := appFileOverlay(userID, app, appFileSpecRel); found && !deleted && len(b) > 0 {
		return b
	}
	var b []byte
	if appDir != "" {
		if yamlPath, _ := ResolveSpecPath(appDir); yamlPath != "" {
			b, _ = os.ReadFile(yamlPath)
		}
	}
	if len(b) == 0 {
		if st := storedAppSpec(userID, app); st != nil {
			b = []byte(st.SpecYAML)
		}
	}
	if len(b) == 0 {
		if fetched, ok := fetchRepoSpecYAML(userID, app); ok {
			b = fetched
		}
	}
	return b
}

// MeAppConfig — GET /me/apps/:app/config
func MeAppConfig(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	b := readAppSpecBytes(userID, app, resolveAppDir(userID, app))
	if len(b) == 0 {
		fail(c, http.StatusNotFound, 1404, "xpcloud.yaml not found")
		return
	}
	b, tooBig := specForEditor(b)
	if tooBig != "" {
		fail(c, http.StatusRequestEntityTooLarge, 1413, tooBig)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"app":   app,
			"yaml":  string(b),
			"bytes": len(b),
			"sha":   contentSHA(b),
		},
	})
}

// MeUpdateAppConfig — PUT /me/apps/:app/config
func MeUpdateAppConfig(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}

	var body struct {
		YAML    string `json:"yaml" binding:"required"`
		BaseSHA string `json:"base_sha"`
		// Definition files that land WITH the spec, all or nothing — a new
		// workflow and its DAG/notes/code (Studio's "Make a variant"). Paths:
		// workflows/<n>.yaml, notes/<n>.md, commands/<n>.py (admins only).
		Files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
			BaseSHA string `json:"base_sha"`
		} `json:"files"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid request body")
		return
	}
	if len(body.YAML) > configMaxBytes {
		fail(c, http.StatusRequestEntityTooLarge, 1413, specTooBig(len(body.YAML)))
		return
	}

	// Validate: must be parseable YAML before we touch the file.
	var check interface{}
	if err := yaml.Unmarshal([]byte(body.YAML), &check); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid YAML: "+err.Error())
		return
	}
	// A composite workflow (steps.workflows) must chain this app's own
	// workflows, without itself or a loop through other chains.
	if err := specV2ChainError(asMap(check)); err != nil {
		fail(c, http.StatusBadRequest, 1400, err.Error())
		return
	}

	// WRITE path: only the caller's own tenant install may be mutated — never
	// the operator-shared bundle (which the scheduler + every other tenant read).
	// On UKS that install is on the scheduler's disk, which identity does not
	// mount, so the save is queued for the scheduler; it checks base_sha against
	// the bytes it can actually see.
	for _, f := range body.Files {
		rel := normAppFileRel(f.Path)
		if rel != f.Path || !workflowDefFileRe.MatchString(rel) {
			fail(c, http.StatusBadRequest, 1400, "files: "+f.Path+" is not a workflow definition file")
			return
		}
		if appFileIsCode(rel) && !userIsAdmin(userID) {
			fail(c, http.StatusForbidden, 1403, errAppFileCode.Error())
			return
		}
		if len(f.Content) > appFileIntentMaxBytes {
			fail(c, http.StatusRequestEntityTooLarge, 1413, f.Path+" exceeds 256 KB")
			return
		}
	}
	if len(body.Files) > appFileBatchMax-1 {
		fail(c, http.StatusBadRequest, 1400, "too many files")
		return
	}

	appDir, direct, viaIntent, shared := ownerWriteTarget(userID, app)
	if viaIntent {
		if len(body.Files) == 0 {
			enqueueAppFileWrite(c, userID, app, appFileSpecRel, "write", body.YAML, body.BaseSHA)
			return
		}
		// Definition files first, spec last: the picker validates the whole
		// batch before writing any of it, so order is only for readability.
		var ops []map[string]any
		for _, f := range body.Files {
			ops = append(ops, writeOp(f.Path, f.Content, f.BaseSHA))
		}
		ops = append(ops, writeOp(appFileSpecRel, body.YAML, body.BaseSHA))
		id, err := queueAppFileBatch(userID, app, ops)
		if err != nil {
			appFileOpsStatus(c, err)
			return
		}
		respondQueued(c, id, gin.H{"app": app, "files": len(ops)})
		return
	}
	if !direct {
		if shared {
			fail(c, http.StatusForbidden, 1403, "this app is operator-shared (read-only) — install your own copy first")
			return
		}
		fail(c, http.StatusNotFound, 1404, "app not found")
		return
	}
	// Read against whichever file currently exists (dotfile or legacy) for
	// the optimistic-lock check; write the canonical dotfile.
	readPath, _ := ResolveSpecPath(appDir)
	yamlPath := SpecWritePath(appDir)

	// Optimistic lock: refuse a write based on a stale read. A 409 means
	// "someone else changed the config since you loaded it" — the client
	// reloads, reapplies, and retries.
	if body.BaseSHA != "" {
		if cur, err := os.ReadFile(readPath); err == nil && contentSHA(cur) != body.BaseSHA {
			fail(c, http.StatusConflict, 1409,
				"config changed since you loaded it — reload to pick up the other edit, then reapply yours")
			return
		}
	}

	// Definition files before the spec that names them (direct mode).
	for _, f := range body.Files {
		dst := filepath.Join(appDir, f.Path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			fail(c, http.StatusInternalServerError, 1500, "cannot write "+f.Path)
			return
		}
		if err := os.WriteFile(dst, []byte(f.Content), 0o644); err != nil {
			fail(c, http.StatusInternalServerError, 1500, "cannot write "+f.Path)
			return
		}
	}

	// Atomic write.
	tmp := yamlPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(body.YAML), 0644); err != nil {
		fail(c, http.StatusInternalServerError, 1500, "cannot write config")
		return
	}
	if err := os.Rename(tmp, yamlPath); err != nil {
		_ = os.Remove(tmp)
		fail(c, http.StatusInternalServerError, 1500, "cannot save config")
		return
	}
	// Don't orphan a pre-existing legacy file once the dotfile is the truth.
	if readPath != yamlPath {
		_ = os.Remove(readPath)
	}

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		// Echo the new sha so the editor can chain further saves without a reload.
		"data": gin.H{"ok": true, "bytes": len(body.YAML), "sha": contentSHA([]byte(body.YAML))},
	})
}

// workflowDefFileRe: the definition files PUT /config may carry with the spec.
// data/sets/<name>.(json|jsonl|csv): an app's own data file (Studio "Add data",
// 2026-11-30) — saved with the spec entry that points at it. Its own folder, so
// an upload can never overwrite a runtime file under data/.
// agents/<id>/…: an app's agent (spec `agents:`, Round 12) — its prompt, its cards and a version's own copies.
// Folder names are ids (no dots, so never ".."). Mirrors the LumidOS picker's rule.
var workflowDefFileRe = regexp.MustCompile(`^(workflows/[A-Za-z0-9._-]+\.ya?ml|notes/[A-Za-z0-9._-]+\.md|commands/[A-Za-z0-9_]+\.py|data/sets/[A-Za-z0-9._-]+\.(json|jsonl|csv)|` + agentFilePattern + `)$`)

// guideFileRe: an app's guide (`guide/<id>.yaml`, onboarding v0.2) — READ-ONLY
// here. Studio's guide rail and LumidOS guide_get read it through GET /files;
// PUT /config does not carry it (guides change through git, like code).
var guideFileRe = regexp.MustCompile(`^guide/[A-Za-z0-9._-]+\.ya?ml$`)

// appFileReadable: what GET /files may serve — every definition file PUT
// /config may write, plus the read-only guides.
func appFileReadable(rel string) bool {
	return workflowDefFileRe.MatchString(rel) || guideFileRe.MatchString(rel)
}

const agentFilePattern = `agents/[A-Za-z0-9_-]+/(prompt\.md|cards/[A-Za-z0-9._-]+\.md|versions/[A-Za-z0-9_-]+/(prompt\.md|cards/[A-Za-z0-9._-]+\.md))`

// MeAppFile — GET /me/apps/:app/files?path=<rel>
//
// Reads one workflow definition file (workflows/*.yaml, notes/*.md,
// commands/*.py) so Studio can show a workflow's steps and start a variant from
// them. Same sources, same order, as the spec: the caller's applied
// app_file_write overlay, then the install on disk, then the app's repo.
// readAppFileFor reads one bundle file the way the Files endpoint serves it:
// the caller's applied save (overlay), else the installed copy on disk, else the
// published repo. `deleted` reports a save that removed it. Shared with the
// checks that need a workflow's own file (proposal validation).
func readAppFileFor(userID, app, rel string) (b []byte, source string, deleted bool) {
	if ob, del, found := appFileOverlay(userID, app, rel); found {
		if del {
			return nil, "", true
		}
		return ob, "overlay", false
	}
	if dir := resolveAppDir(userID, app); dir != "" {
		if db, err := os.ReadFile(filepath.Join(dir, rel)); err == nil {
			return db, "disk", false
		}
	}
	if rb, ok := fetchRepoBlob(userID, app, rel); ok {
		return rb, "repo", false
	}
	return nil, "", false
}

func MeAppFile(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	rel := normAppFileRel(c.Query("path"))
	if !slugRe.MatchString(app) || rel != c.Query("path") || !appFileReadable(rel) {
		fail(c, http.StatusBadRequest, 1400, "path must be workflows/<n>.yaml, notes/<n>.md, commands/<n>.py or guide/<n>.yaml")
		return
	}
	b, source, deleted := readAppFileFor(userID, app, rel)
	if deleted {
		fail(c, http.StatusNotFound, 1404, "deleted")
		return
	}
	if b == nil {
		fail(c, http.StatusNotFound, 1404, "no such file")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "message": "ok", "data": gin.H{
		"path": rel, "content": string(b), "sha": contentSHA(b), "source": source,
		"editable": ownerCanEdit(userID, app),
	}})
}
