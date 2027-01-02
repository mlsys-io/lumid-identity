package handler

// Cloud sessions (docs/architecture/CLAUDE-CODE.md section 12.7): a Claude Code
// conversation that its owner moved into one of their sandboxes, to go on while
// their computer is off.
//
//	POST   /me/cloud-sessions            PAT with mcp            -> the session and its token, once
//	GET    /me/cloud-sessions            PAT with mcp, or browser
//	POST   /me/cloud-sessions/:id/state  the session's own token ONLY
//	DELETE /me/cloud-sessions/:id        PAT with mcp, or browser; the token stops working
//
// Identity never sees the conversation: the plugin moves it with the person's own
// token. What it adds is a token that is safe to put into a sandbox (it can use
// Claude and nothing else, and dies with the session), one place that says where
// the session is, and sleep: when nothing happens there any more it shortens that
// sandbox's timer (me_cloud_sleep.go), since the plugin cannot while its computer is off.
//
// One at a time for each person. Redis, one hash:
//
//	me:cloud:<sub>  {id, tok: token row id, rec: JSON, state, needs, seen,
//	                 quiet: ms since when it does nothing, ask: ms, no sleep is asked for before}
//
// It outlives the token by 30 days, as the paused sandbox does, so that a session
// nobody fetched can still be found. If Redis loses it, the token still ends by itself.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	cloudSessionLife   = 8 * time.Hour
	cloudSandboxKept   = 30 * 24 * time.Hour // the plugin's paused_retention_s
	cloudSessionKept   = cloudSessionLife + cloudSandboxKept
	cloudSessionSource = "cloud_session"
	cloudBeatSec       = 60
)

var (
	// The model routes only. Notes were saved before the conversation left, and
	// code travels with the plugin, so nothing in the sandbox needs git or the tools.
	cloudSessionScopes = []string{"claude:proxy"}
	cloudSandboxIDRe   = regexp.MustCompile(`^[a-z0-9]{8,64}$`)
	// ended: Claude stopped there (it finished, failed, or its time ran out).
	cloudStates = map[string]bool{"starting": true, "busy": true, "waiting": true, "idle": true, "ended": true}
)

func registerCloudSessionRoutes(v1 *gin.RouterGroup) {
	g := v1.Group("/me/cloud-sessions", meRateLimitWith("rl:me:", rateLimitN(), terminalRedisWait),
		func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	g.POST("", MeCloudSessionStart)
	g.GET("", MeCloudSessionGet)
	g.POST("/:id/state", MeCloudSessionState)
	g.DELETE("/:id", MeCloudSessionEnd)
}

type cloudSession struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Ref             string `json:"ref"`
	ClaudeSessionID string `json:"claude_session_id"`
	SandboxID       string `json:"sandbox_id"`
	Machine         string `json:"machine"` // where it came from
	StartedAt       string `json:"started_at"`
	EndsAt          string `json:"ends_at"`
	State           string `json:"state"`
	Needs           string `json:"needs"` // what it waits for, such as a tool's name
	LastSeen        string `json:"last_seen"`
	// The sandbox is kept for 30 days from when it fell asleep, so never less than this.
	KeptUntil string `json:"kept_until,omitempty"`
	Silent    bool   `json:"silent,omitempty"` // said to work, but not heard from
}

// ── store ────────────────────────────────────────────────────────────────────

func cloudKey(sub string) string { return "me:cloud:" + sub }

const cloudRead = `
local function read(k)
  local h = redis.call('HMGET', k, 'id', 'tok', 'rec', 'state', 'needs', 'seen')
  for i = 1, 6 do h[i] = h[i] or '' end
  return h
end
`

var (
	// KEYS hash | ARGV id rec state seen ttl
	cloudStartScript = redis.NewScript(cloudRead + `
if redis.call('EXISTS', KEYS[1]) == 1 then return read(KEYS[1]) end
redis.call('HSET', KEYS[1], 'id', ARGV[1], 'rec', ARGV[2], 'state', ARGV[3], 'seen', ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return {}`)
	cloudGetScript = redis.NewScript(cloudRead + `
if redis.call('EXISTS', KEYS[1]) == 0 then return {} end
return read(KEYS[1])`)
	// KEYS hash | ARGV id tok : false when it was ended in the meantime
	cloudTokenScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'id') ~= ARGV[1] then return {} end
redis.call('HSET', KEYS[1], 'tok', ARGV[2])
return {1}`)
	// KEYS hash | ARGV id tok state needs seen now quiet_ms retry_ms
	// -> the fields as they are now, whether they changed, and the claim to ask for sleep or ''
	//
	// Asleep stays until it works again: the sandbox goes on for a minute after it was asked.
	cloudStateScript = redis.NewScript(cloudRead + `
local old = redis.call('EXISTS', KEYS[1]) == 1 and read(KEYS[1]) or {'', ''}
if old[1] ~= ARGV[1] or old[2] ~= ARGV[2] then return {} end
redis.call('HSET', KEYS[1], 'seen', ARGV[5])
local works = ARGV[3] == 'busy' or ARGV[3] == 'starting'
local changed, claim = 0, ''
if works or old[4] ~= 'asleep' then
  if old[4] ~= ARGV[3] or old[5] ~= ARGV[4] then
    changed = 1
    redis.call('HSET', KEYS[1], 'state', ARGV[3], 'needs', ARGV[4])
  end
  if works or changed == 1 then redis.call('HDEL', KEYS[1], 'quiet', 'ask') end
  if not works then
    redis.call('HSETNX', KEYS[1], 'quiet', ARGV[6])
    local quiet = tonumber(redis.call('HGET', KEYS[1], 'quiet'))
    local ask = tonumber(redis.call('HGET', KEYS[1], 'ask') or '0')
    if ARGV[6] - quiet >= tonumber(ARGV[7]) and tonumber(ARGV[6]) >= ask then
      claim = string.format('%.0f', ARGV[6] + ARGV[8])
      redis.call('HSET', KEYS[1], 'ask', claim)
    end
  end
end
local now = read(KEYS[1])
now[7], now[8] = changed, claim
return now`)
	// KEYS hash | ARGV id
	cloudEndScript = redis.NewScript(cloudRead + `
if redis.call('HGET', KEYS[1], 'id') ~= ARGV[1] then return {} end
local old = read(KEYS[1])
redis.call('DEL', KEYS[1])
return old`)
)

// cloudFrom reads a script's answer; found is false for an empty one.
func cloudFrom(r []any) (s cloudSession, tokenID string, found bool) {
	if len(r) < 6 || json.Unmarshal([]byte(luaStr(r[2])), &s) != nil {
		return cloudSession{}, "", false
	}
	s.State, s.Needs, s.LastSeen = luaStr(r[3]), luaStr(r[4]), luaStr(r[5])
	return s, luaStr(r[1]), true
}

func publishCloudSession(sub string, s *cloudSession) {
	publishTerminalFrame(sub, gin.H{"type": "cloud_session", "session": s})
}

func failCloudStore(c *gin.Context) {
	c.Header("Retry-After", "20")
	fail(c, http.StatusServiceUnavailable, 1503, "cloud sessions are not available right now; try again shortly")
}

func failNoCloudSession(c *gin.Context) {
	fail(c, http.StatusNotFound, 1404, "no such cloud session: it may have ended")
}

// revokeCloudToken is by id AND source, so that no token of another kind can be hit by it.
func revokeCloudToken(ctx context.Context, sub, tokenID string) error {
	if tokenID == "" {
		return nil
	}
	return common.DB.WithContext(ctx).Model(&models.Token{}).
		Where("id = ? AND user_id = ? AND source IN ? AND revoked_at IS NULL", tokenID, sub, []string{cloudSessionSource, cloudSleepSource}).
		Update("revoked_at", gorm.Expr("NOW()")).Error
}

// ── handlers ─────────────────────────────────────────────────────────────────

// MeCloudSessionStart — POST /me/cloud-sessions {sandbox_id, claude_session_id, ref, name, machine}
//
// The sandbox exists already, so a session never points at nothing.
func MeCloudSessionStart(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOnly)
	if !allowed {
		return
	}
	var b struct {
		SandboxID       string `json:"sandbox_id"`
		ClaudeSessionID string `json:"claude_session_id"`
		Ref             string `json:"ref"`
		Name            string `json:"name"`
		Machine         string `json:"machine"`
	}
	if !bindTerminalBody(c, &b) {
		return
	}
	sid, valid := canonicalUUID(b.ClaudeSessionID)
	switch {
	case !cloudSandboxIDRe.MatchString(b.SandboxID):
		fail(c, http.StatusBadRequest, 1400, "sandbox_id is not a sandbox id")
		return
	case !valid:
		fail(c, http.StatusBadRequest, 1400, "claude_session_id must be a UUID")
		return
	}
	ref := ""
	if b.Ref != "" {
		p, err := parseRef(b.Ref)
		if err != nil {
			fail(c, http.StatusBadRequest, 1400, "ref is not a valid Lumid ref")
			return
		}
		usable, err := heartbeatRefOK(c.Request.Context(), sub, p)
		if err != nil {
			failCloudStore(c)
			return
		}
		if usable { // as for a terminal: one we cannot name is left out
			ref = p.canonical()
		}
	}
	if !checkPATMintRate(c.Request.Context(), sub) {
		fail(c, http.StatusTooManyRequests, 1429, "too many new tokens in the last hour; try again later")
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	ends := now.Add(cloudSessionLife)
	s := cloudSession{
		ID: uuid.NewString(), Name: cleanLabel(b.Name, 80), Ref: ref, ClaudeSessionID: sid, SandboxID: b.SandboxID,
		Machine: cleanLabel(b.Machine, 128), StartedAt: now.Format(time.RFC3339), EndsAt: ends.Format(time.RFC3339),
		State: "starting", LastSeen: now.Format(time.RFC3339), KeptUntil: now.Add(cloudSandboxKept).Format(time.RFC3339),
	}
	if s.Name == "" {
		s.Name = "session"
	}
	rec, _ := json.Marshal(s)
	// The place is taken before the token is made, so that two at once cannot both get one.
	r, err := termEval(c.Request.Context(), cloudStartScript, []string{cloudKey(sub)},
		s.ID, rec, s.State, s.LastSeen, cloudSessionKept.Milliseconds())
	if err != nil {
		failCloudStore(c)
		return
	}
	if old, _, found := cloudFrom(r); found {
		c.JSON(http.StatusConflict, gin.H{"ret_code": 1409, "message": "you already have a session in the cloud: bring it back or end it first", "session": old})
		return
	}
	giveUp := func() { // not the request's context: it may be what ended
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = termEval(ctx, cloudEndScript, []string{cloudKey(sub)}, s.ID)
	}
	tok, row, err := mintPATForUser(sub, "Cloud session: "+s.Name, cloudSessionScopes, &ends, cloudSessionSource)
	if err != nil {
		log.Printf("[cloud-session] mint: %v", err)
		giveUp()
		fail(c, http.StatusInternalServerError, 1500, "could not make the session's token; nothing was started")
		return
	}
	r, err = termEval(c.Request.Context(), cloudTokenScript, []string{cloudKey(sub)}, s.ID, row.ID)
	if err != nil || len(r) == 0 {
		giveUp()
		if rerr := revokeCloudToken(context.Background(), sub, row.ID); rerr != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", row.ID, rerr)
		}
		failCloudStore(c)
		return
	}
	publishCloudSession(sub, &s)
	c.JSON(http.StatusCreated, gin.H{"session": s, "token": tok, "next_state_sec": cloudBeatSec})
}

// MeCloudSessionGet — GET /me/cloud-sessions -> {session: null | {...}}
//
// A session that stopped reporting cannot start its own sleep, so this does.
func MeCloudSessionGet(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersOrRun)
	if !allowed {
		return
	}
	r, err := termEval(c.Request.Context(), cloudGetScript, []string{cloudKey(sub)})
	if err != nil {
		failCloudStore(c)
		return
	}
	if s, _, found := cloudFrom(r); found {
		now := time.Now()
		s.Silent = (s.State == "busy" || s.State == "starting") && cloudUnheard(s, now) > cloudSilentAfter
		sleepIfUnheard(c.Request.Context(), sub, s, now)
		if app := c.GetString(ctxReadingRunApp); app != "" { // as for terminals
			s = cloudSession{ID: s.ID, ClaudeSessionID: s.ClaudeSessionID, Ref: refForRun(s.Ref, app), State: s.State,
				StartedAt: s.StartedAt, EndsAt: s.EndsAt, LastSeen: s.LastSeen, Silent: s.Silent}
		}
		c.JSON(http.StatusOK, gin.H{"session": s})
		return
	}
	c.JSON(http.StatusOK, gin.H{"session": nil})
}

// cloudSessionCaller accepts the one token that was made for a cloud session.
func cloudSessionCaller(c *gin.Context) (*models.Token, bool) {
	tok := bearerToken(c)
	if !strings.HasPrefix(tok, patCleartextPrefix) {
		fail(c, http.StatusForbidden, 1403, "only the cloud session itself may do this")
		return nil, false
	}
	row, valid := lookupPAT(tok)
	if !valid {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return nil, false
	}
	if row.Source != cloudSessionSource {
		fail(c, http.StatusForbidden, 1403, "only the cloud session itself may do this")
		return nil, false
	}
	return row, true
}

// MeCloudSessionState — POST /me/cloud-sessions/:id/state {state, needs}
//
// The sandbox runs whatever Claude runs there, so this is untrusted: it can change
// two words of its own session and nothing else. 401 or 404 tells it to stop.
func MeCloudSessionState(c *gin.Context) {
	row, allowed := cloudSessionCaller(c)
	if !allowed {
		return
	}
	var b struct {
		State string `json:"state"`
		Needs string `json:"needs"`
	}
	if !bindTerminalBody(c, &b) {
		return
	}
	if !cloudStates[b.State] {
		fail(c, http.StatusBadRequest, 1400, `state must be "starting", "busy", "waiting", "idle" or "ended"`)
		return
	}
	if b.Needs = cleanLabel(b.Needs, 80); b.State != "waiting" {
		b.Needs = ""
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoCloudSession(c)
		return
	}
	now := time.Now()
	r, err := termEval(c.Request.Context(), cloudStateScript, []string{cloudKey(row.UserID)}, id, row.ID, b.State, b.Needs,
		now.UTC().Format(time.RFC3339), now.UnixMilli(), cloudQuietFor.Milliseconds(), cloudSleepRetry.Milliseconds())
	if err != nil {
		failCloudStore(c)
		return
	}
	s, _, found := cloudFrom(r)
	if !found {
		failNoCloudSession(c)
		return
	}
	if luaInt(r[6]) == 1 {
		publishCloudSession(row.UserID, &s)
	}
	if claim := luaStr(r[7]); claim != "" {
		go sleepCloudSession(row.UserID, s, claim)
	}
	c.JSON(http.StatusOK, gin.H{"next_state_sec": cloudBeatSec})
}

// MeCloudSessionEnd — DELETE /me/cloud-sessions/:id
//
// The token goes first: if that fails the session is still listed, and the person
// can try again. The sandbox is the plugin's to delete.
func MeCloudSessionEnd(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoCloudSession(c)
		return
	}
	ctx := c.Request.Context()
	r, err := termEval(ctx, cloudGetScript, []string{cloudKey(sub)})
	if err != nil {
		failCloudStore(c)
		return
	}
	s, tokenID, found := cloudFrom(r)
	if !found || s.ID != id {
		failNoCloudSession(c)
		return
	}
	if err := revokeCloudToken(ctx, sub, tokenID); err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[cloud-session] token %s not revoked: %v", tokenID, err)
		}
		fail(c, http.StatusInternalServerError, 1500, "could not stop the session's token; try again")
		return
	}
	if r, err = termEval(ctx, cloudEndScript, []string{cloudKey(sub)}, id); err != nil {
		failCloudStore(c)
		return
	}
	if _, late, _ := cloudFrom(r); late != tokenID { // its token was made between the two reads
		if err := revokeCloudToken(ctx, sub, late); err != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", late, err)
		}
	}
	publishCloudSession(sub, nil)
	c.JSON(http.StatusOK, gin.H{"ok": true, "sandbox_id": s.SandboxID})
}
