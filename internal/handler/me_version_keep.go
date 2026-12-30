package handler

// Keep a version (round 12): make what one version of an experiment changed
// the app's own — its workflow or measurement inputs, and an agent override
// into the agent itself (version + 1).
//
//	POST /api/v1/me/apps/:app/versions/keep          {experiment, version, base_sha}
//	POST /api/v1/me/apps/:app/agents/:agent/keep     the same, for one agent
//
// Both queue a `version_keep` intent {app, experiment, version, base_sha,
// agent?} for the home scheduler (LumidOS me_intent_picker
// _process_version_keep, which makes ONE text edit of the spec) and answer
// 202 {intent_id}. Keep writes the spec, so base_sha is REQUIRED: the sha256
// hex of the spec bytes the person loaded (contentSHA here, content_sha in
// LumidOS). A stale one comes back from the scheduler as a conflict.

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

var (
	keepIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	keepSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type versionKeepBody struct {
	Experiment string `json:"experiment"`
	Version    string `json:"version"`
	BaseSHA    string `json:"base_sha"`
}

// versionKeepPayload checks a keep request and returns its intent payload,
// or why it is refused, in words (pure).
func versionKeepPayload(app, agent string, b versionKeepBody) (map[string]any, string) {
	if !moduleAppRe.MatchString(app) {
		return nil, "invalid app"
	}
	if agent != "" && !keepIDRe.MatchString(agent) {
		return nil, "invalid agent"
	}
	exp, ver := strings.TrimSpace(b.Experiment), strings.TrimSpace(b.Version)
	if !keepIDRe.MatchString(exp) || !keepIDRe.MatchString(ver) {
		return nil, "Name the experiment and the version to keep (experiment and version)."
	}
	sha := strings.ToLower(strings.TrimSpace(b.BaseSHA))
	if sha == "" {
		return nil, "Keep changes the app's spec, so it needs base_sha: the spec's sha as you loaded it. " +
			"Reload the app and keep again."
	}
	if !keepSHARe.MatchString(sha) {
		return nil, "base_sha is the sha256 of the spec as you loaded it (64 hex characters)."
	}
	p := map[string]any{"app": app, "experiment": exp, "version": ver, "base_sha": sha}
	if agent != "" {
		p["agent"] = agent
	}
	return p, ""
}

func meVersionKeep(c *gin.Context, agent string) {
	userID, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var b versionKeepBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	payload, why := versionKeepPayload(c.Param("app"), agent, b)
	if why != "" {
		fail(c, http.StatusBadRequest, 1400, why)
		return
	}
	id := writeIntent(c, "version_keep", userID, payload)
	if id == "" {
		return // writeIntent wrote the error
	}
	c.JSON(http.StatusAccepted, gin.H{"ret_code": 0, "message": "intent queued",
		"data": gin.H{"intent_id": id, "status": "pending"}})
}

// MeVersionKeep — POST /api/v1/me/apps/:app/versions/keep.
func MeVersionKeep(c *gin.Context) { meVersionKeep(c, "") }

// MeAgentKeep — POST /api/v1/me/apps/:app/agents/:agent/keep.
func MeAgentKeep(c *gin.Context) {
	agent := c.Param("agent")
	if agent == "" {
		fail(c, http.StatusBadRequest, 1400, "invalid agent")
		return
	}
	meVersionKeep(c, agent)
}
