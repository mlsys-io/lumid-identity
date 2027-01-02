package handler

// Standbys (docs/architecture/CLAUDE-CODE.md section 12.7): a paused copy of a
// conversation in the person's own sandbox, in which Claude goes on by itself when
// their computer is gone. Only after the person said yes to it for that
// conversation; the record is that yes, and deleting it is the end of it.
//
//	PUT    /me/cloud-standby/:conversation       PAT with mcp            -> the standby, and its code when that is new
//	GET    /me/cloud-standby                     PAT with mcp, or browser
//	POST   /me/cloud-standby/:conversation/seen  PAT with mcp, or browser
//	DELETE /me/cloud-standby/:conversation       PAT with mcp, or browser
//	POST   /me/cloud-standby/exchange            the code ONLY           -> the session and its token, once
//
// Identity only wakes the sandbox. It never writes a file or runs a command there:
// a small runner in the copy trades a one-time code for the session's token. That
// code opens nothing else, and nothing at all before identity decided to start. Its
// hash is all that is kept here.
//
// Redis, a hash for each of five places, kept as long as the sandbox:
//
//	me:standby:<sub>:1 to :5
//	  id, rec: JSON, state, code: sha256
//	  said: ms of the last PUT    missed: looks in a row without a terminal that holds it
//	  armed: 1 = it may start; a terminal or a PUT sets it, a start and a person's end take it away
//	  starts, next: ms, no start before    session: the one it started    problem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"

	"lumid_identity/models"
)

const (
	standbyLooks      = 5 // in a row, a minute apart, without a terminal
	standbyStarts     = 3 // without the person having looked
	standbyWaitMin    = 30 * time.Second
	standbyWaitMax    = 10 * time.Minute // and the step between tries
	standbyPollSec    = 5
	standbyPauseWait  = 5 * time.Minute   // after 8 hours, until the sandbox paused by its own timer
	standbyResumeWait = 100 * time.Second // lum.id/mcp itself gives up after 2 min
	standbyCodePrefix = "lc1"
)

var (
	standbyStates = map[string]bool{"working": true, "waiting": true, "idle": true}
	// lc1.<sub>.<standby id>.<secret>
	standbyCodeRe = regexp.MustCompile(`^lc1\.([A-Za-z0-9_-]{1,64})\.([0-9a-f-]{36})\.[0-9a-f]{64}$`)
)

type cloudStandby struct {
	ID              string `json:"id"`
	ClaudeSessionID string `json:"claude_session_id"`
	SandboxID       string `json:"sandbox_id"`
	Name            string `json:"name"`
	Ref             string `json:"ref"`
	Machine         string `json:"machine"`
	State           string `json:"state"` // what Claude was doing at home
	AgreedAt        string `json:"agreed_at"`
	LastSync        string `json:"last_sync"`
	KeptUntil       string `json:"kept_until"`
	Starts          int64  `json:"starts"`
	SessionID       string `json:"session_id"`
	Problem         string `json:"problem"`
}

func registerCloudStandbyRoutes(v1 *gin.RouterGroup) {
	g := v1.Group("/me/cloud-standby", meRateLimitWith("rl:me:", rateLimitN(), terminalRedisWait),
		func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	g.GET("", MeCloudStandbyList)
	g.POST("/exchange", CloudStandbyExchange)
	g.PUT("/:conversation", MeCloudStandbyPut)
	g.POST("/:conversation/seen", MeCloudStandbySeen)
	g.DELETE("/:conversation", MeCloudStandbyEnd)
}

// ── store ────────────────────────────────────────────────────────────────────

const standbyLua = cloudRead + `
local function sread(k)
  local h = redis.call('HMGET', k, 'id', 'rec', 'state', 'starts', 'session', 'problem')
  for i = 1, 6 do h[i] = h[i] or '' end
  return h
end
local function splace(id)
  for i = 7, 11 do if redis.call('HGET', KEYS[i], 'id') == id then return KEYS[i] end end
end
-- Does an open terminal hold the conversation?
local function held(conversation, now, prefix)
  for _, id in ipairs(redis.call('ZRANGEBYSCORE', KEYS[12], '(' .. now, '+inf')) do
    local rec = redis.call('GET', prefix .. id)
    if rec and cjson.decode(rec).claude_session_id == conversation then return true end
  end
  return false
end
`

var (
	standbyListScript = redis.NewScript(standbyLua + `
local out = {}
for i = 7, 11 do if redis.call('EXISTS', KEYS[i]) == 1 then out[#out + 1] = sread(KEYS[i]) end end
return out`)

	// ARGV sub conversation rec state now ttl code is_agreed is_new_code is_synced
	// -> {'ok', standby, is_new, is_new_code} or {'active', session} or {'none'} or {'full'}
	standbyPutScript = redis.NewScript(standbyLua + `
local session = talk(1, ARGV[2])
if session then return {'active', read(session)} end
local k = talk(7, ARGV[2])
local rec = cjson.decode(ARGV[3])
local is_new, is_code, is_synced = 0, ARGV[9] == '1', ARGV[10] == '1'
if k then
  local old = cjson.decode(redis.call('HGET', k, 'rec'))
  if old.sandbox_id ~= rec.sandbox_id then
    is_code, is_synced = true, true
    redis.call('HDEL', k, 'problem')
  end
  rec.id, rec.agreed_at = old.id, old.agreed_at
  if not is_synced then rec.last_sync, rec.kept_until = old.last_sync, old.kept_until end
else
  if ARGV[8] ~= '1' then return {'none'} end
  for i = 11, 7, -1 do if redis.call('EXISTS', KEYS[i]) == 0 then k = KEYS[i] end end
  if not k then return {'full'} end
  is_new, is_code, is_synced = 1, true, true
end
redis.call('HSET', k, 'id', rec.id, 'rec', cjson.encode(rec), 'state', ARGV[4], 'said', ARGV[5],
  'missed', '0', 'armed', '1', 'starts', '0', 'next', '0', 'session', '')
if redis.call('HGET', k, 'problem') ~= 'gone' then redis.call('HDEL', k, 'problem') end
if is_code then redis.call('HSET', k, 'code', ARGV[7]) end
if is_synced then redis.call('PEXPIRE', k, ARGV[6]) end
redis.call('SADD', KEYS[6], ARGV[1])
return {'ok', sread(k), is_new, is_code and 1 or 0}`)

	// ARGV conversation
	standbySeenScript = redis.NewScript(standbyLua + `
local k = talk(7, ARGV[1])
if not k then return {} end
redis.call('HSET', k, 'starts', '0', 'next', '0')
return {sread(k)}`)

	// ARGV conversation : {standby, the session it started or {}}, both gone now
	standbyEndScript = redis.NewScript(standbyLua + `
local k = talk(7, ARGV[1])
if not k then return {} end
local old = sread(k)
local s = old[5] ~= '' and place(old[5])
local session = s and read(s) or {}
if s then redis.call('DEL', s) end
redis.call('DEL', k)
return {old, session}`)

	// One look. ARGV id is_held state its_last_seen is_back : the standby when its state changed
	standbyLookScript = redis.NewScript(standbyLua + `
local k = splace(ARGV[1])
if not k then return {} end
if ARGV[2] == '1' then
  redis.call('HSET', k, 'missed', '0', 'armed', '1', 'starts', '0', 'next', '0')
  if ARGV[3] ~= '' and tonumber(ARGV[4]) > tonumber(redis.call('HGET', k, 'said')) and redis.call('HGET', k, 'state') ~= ARGV[3] then
    redis.call('HSET', k, 'state', ARGV[3])
    return {sread(k)}
  end
elseif ARGV[5] == '1' then redis.call('HSET', k, 'missed', '0')
else redis.call('HINCRBY', k, 'missed', 1) end
return {}`)

	// The decision. ARGV id now session_id started_at ends_at session_kept_until session_ttl
	//   standby_ttl terminal_prefix max_starts looks over
	// over is a session of this standby whose 8 hours ended while it worked, or ''.
	// -> {'go', session, standby} or {'full', standby} or {}
	standbyStartScript = redis.NewScript(standbyLua + `
local k = splace(ARGV[1])
if not k then return {} end
local h = redis.call('HMGET', k, 'state', 'missed', 'armed', 'starts', 'next', 'problem')
if h[1] ~= 'working' or tonumber(h[2]) < tonumber(ARGV[11]) or tonumber(h[4]) >= tonumber(ARGV[10])
  or tonumber(ARGV[2]) < tonumber(h[5]) or h[6] == 'gone' then return {} end
local rec = cjson.decode(redis.call('HGET', k, 'rec'))
local free = talk(1, rec.claude_session_id)
if free then
  if ARGV[12] == '' or redis.call('HGET', free, 'id') ~= ARGV[12] then return {} end
elseif h[3] ~= '1' then return {} end
if held(rec.claude_session_id, ARGV[2], ARGV[9]) then return {} end
if not free then
  for i = 5, 1, -1 do if redis.call('EXISTS', KEYS[i]) == 0 then free = KEYS[i] end end
end
if not free then
  if h[6] == 'full' then return {} end
  redis.call('HSET', k, 'problem', 'full')
  return {'full', sread(k)}
end
local session = {id = ARGV[3], name = rec.name, ref = rec.ref, claude_session_id = rec.claude_session_id,
  sandbox_id = rec.sandbox_id, machine = rec.machine, started_at = ARGV[4], ends_at = ARGV[5],
  kept_until = ARGV[6], by_itself = true}
redis.call('DEL', free)
redis.call('HSET', free, 'id', ARGV[3], 'rec', cjson.encode(session), 'state', 'starting', 'seen', ARGV[4], 'opened', ARGV[2])
redis.call('PEXPIRE', free, ARGV[7])
rec.kept_until = ARGV[6]
redis.call('HSET', k, 'rec', cjson.encode(rec), 'armed', '0', 'session', ARGV[3], 'problem', '')
redis.call('HINCRBY', k, 'starts', 1)
redis.call('PEXPIRE', k, ARGV[8])
return {'go', read(free), sread(k)}`)

	// A start that did not become a session. ARGV session_id now step_ms problem
	// ('' = a terminal is there again) : {standby or {}} when it was undone
	standbyUndoScript = redis.NewScript(standbyLua + `
local s = place(ARGV[1])
if not s or (redis.call('HGET', s, 'tok') or '') ~= '' then return {} end
redis.call('DEL', s)
for i = 7, 11 do
  local k = KEYS[i]
  if redis.call('HGET', k, 'session') == ARGV[1] then
    redis.call('HSET', k, 'session', '', 'armed', '1', 'problem', ARGV[4],
      'next', string.format('%.0f', ARGV[2] + ARGV[3] * redis.call('HGET', k, 'starts')))
    if ARGV[4] == '' then redis.call('HSET', k, 'starts', '0', 'next', '0', 'missed', '0') end
    return {sread(k)}
  end
end
return {{}}`)

	// ARGV id code new_code now min_ms max_ms terminal_prefix
	// -> {'no'} or {'wait'} or {'back', session_id} or {'go', session}
	//
	// The code is spent here, before the token is made, so that two at once cannot both get one.
	standbyExchangeScript = redis.NewScript(standbyLua + `
local k = splace(ARGV[1])
if not k or redis.call('HGET', k, 'code') ~= ARGV[2] then return {'no'} end
local sid = redis.call('HGET', k, 'session') or ''
local s = sid ~= '' and place(sid)
if not s or (redis.call('HGET', s, 'tok') or '') ~= '' then return {'wait'} end
if held(cjson.decode(redis.call('HGET', k, 'rec')).claude_session_id, ARGV[4], ARGV[7]) then return {'back', sid} end
local waited = ARGV[4] - redis.call('HGET', s, 'opened')
if waited < tonumber(ARGV[5]) or waited > tonumber(ARGV[6]) then return {'wait'} end
redis.call('HSET', s, 'tok', 'making')
redis.call('HSET', k, 'code', ARGV[3])
return {'go', read(s)}`)
	// The token could not be made: the old code is good again. ARGV id code new_code session_id
	standbyUnspendScript = redis.NewScript(standbyLua + `
local k, s = splace(ARGV[1]), place(ARGV[4])
if k and redis.call('HGET', k, 'code') == ARGV[3] then redis.call('HSET', k, 'code', ARGV[2]) end
if s and redis.call('HGET', s, 'tok') == 'making' then redis.call('HDEL', s, 'tok') end
return {}`)
)

func standbyFrom(v any) (s cloudStandby, found bool) {
	r, _ := v.([]any)
	if len(r) != 6 || json.Unmarshal([]byte(luaStr(r[1])), &s) != nil {
		return cloudStandby{}, false
	}
	s.State, s.SessionID, s.Problem = luaStr(r[2]), luaStr(r[4]), luaStr(r[5])
	_, _ = fmt.Sscan(luaStr(r[3]), &s.Starts)
	return s, true
}

func listStandbys(ctx context.Context, sub string) ([]cloudStandby, error) {
	r, err := termEval(ctx, standbyListScript, cloudKeys(sub))
	out := make([]cloudStandby, 0, len(r))
	for _, v := range r {
		if s, found := standbyFrom(v); found {
			out = append(out, s)
		}
	}
	return out, err
}

func publishStandby(sub, id string, s *cloudStandby) {
	publishTerminalFrame(sub, gin.H{"type": "cloud_standby", "standby": s, "id": id})
}

func newStandbyCode(sub, id string) (code string, err error) {
	secret, err := randHex(32)
	return strings.Join([]string{standbyCodePrefix, sub, id, secret}, "."), err
}

func standbyHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// ── handlers ─────────────────────────────────────────────────────────────────

func failNoStandby(c *gin.Context) {
	fail(c, http.StatusNotFound, 1404, "this conversation does not go on by itself: the person has not said yes to it, or ended it")
}

// standbyCaller is who asks, and the conversation in the path.
func standbyCaller(c *gin.Context, allow terminalCallers) (sub, conversation string, allowed bool) {
	if sub, allowed = terminalCaller(c, allow); !allowed {
		return "", "", false
	}
	if conversation, allowed = canonicalUUID(c.Param("conversation")); !allowed {
		failNoStandby(c)
	}
	return sub, conversation, allowed
}

// MeCloudStandbyPut — PUT /me/cloud-standby/:conversation
//
// {agreed, sandbox_id, name, ref, machine, state, synced, new_code}. Only agreed makes
// a new one, so a late sync cannot bring back what the person ended.
func MeCloudStandbyPut(c *gin.Context) {
	sub, conversation, allowed := standbyCaller(c, callersPATOnly)
	if !allowed {
		return
	}
	var b struct {
		Agreed    bool   `json:"agreed"`
		SandboxID string `json:"sandbox_id"`
		Name      string `json:"name"`
		Ref       string `json:"ref"`
		Machine   string `json:"machine"`
		State     string `json:"state"`
		Synced    bool   `json:"synced"`
		NewCode   bool   `json:"new_code"`
	}
	if !bindTerminalBody(c, &b) {
		return
	}
	switch {
	case !cloudSandboxIDRe.MatchString(b.SandboxID):
		fail(c, http.StatusBadRequest, 1400, "sandbox_id is not a sandbox id")
		return
	case !standbyStates[b.State]:
		fail(c, http.StatusBadRequest, 1400, `state must be "working", "waiting" or "idle"`)
		return
	}
	ref, answered := cloudRef(c, sub, b.Ref)
	if answered {
		return
	}
	now := time.Now().UTC()
	s := cloudStandby{
		ID: uuid.NewString(), ClaudeSessionID: conversation, SandboxID: b.SandboxID, Name: cleanLabel(b.Name, 80), Ref: ref,
		Machine: cleanLabel(b.Machine, 128), AgreedAt: now.Format(time.RFC3339), LastSync: now.Format(time.RFC3339),
		KeptUntil: now.Add(cloudSandboxKept).Format(time.RFC3339),
	}
	if s.Name == "" {
		s.Name = "session"
	}
	// The code names the record, whose id is known only when there is none yet.
	ctx := c.Request.Context()
	list, err := listStandbys(ctx, sub)
	if err != nil {
		failCloudStore(c)
		return
	}
	if i := slices.IndexFunc(list, func(o cloudStandby) bool { return o.ClaudeSessionID == conversation }); i >= 0 {
		s.ID = list[i].ID
	}
	code, err := newStandbyCode(sub, s.ID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not make a code; try again")
		return
	}
	rec, _ := json.Marshal(s)
	r, err := termEval(ctx, standbyPutScript, cloudKeys(sub), sub, conversation, rec, b.State, now.UnixMilli(),
		cloudSandboxKept.Milliseconds(), standbyHash(code), flag(b.Agreed), flag(b.NewCode), flag(b.Synced))
	if err != nil || len(r) == 0 {
		failCloudStore(c)
		return
	}
	switch luaStr(r[0]) {
	case "active":
		f, _ := r[1].([]any)
		session, _, _ := cloudFrom(f)
		c.JSON(http.StatusConflict, gin.H{"ret_code": 1409, "message": "this conversation goes on in the cloud right now", "session": session})
		return
	case "full":
		fail(c, http.StatusConflict, 1409, "five conversations go on by themselves already: end one first")
		return
	case "none":
		failNoStandby(c)
		return
	}
	s, found := standbyFrom(r[1])
	if !found || !strings.Contains(code, "."+s.ID+".") { // ended and made again between the two reads
		failCloudStore(c)
		return
	}
	publishStandby(sub, s.ID, &s)
	status, out := http.StatusOK, gin.H{"standby": s}
	if luaInt(r[2]) == 1 {
		status = http.StatusCreated
	}
	if luaInt(r[3]) == 1 {
		out["code"] = code
	}
	c.JSON(status, out)
}

// MeCloudStandbyList — GET /me/cloud-standby -> {standbys: [...]}
func MeCloudStandbyList(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	list, err := listStandbys(c.Request.Context(), sub)
	if err != nil {
		failCloudStore(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"standbys": list})
}

// MeCloudStandbySeen — POST /me/cloud-standby/:conversation/seen: the person looked,
// so it may start by itself three times again.
func MeCloudStandbySeen(c *gin.Context) {
	sub, conversation, allowed := standbyCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	r, err := termEval(c.Request.Context(), standbySeenScript, cloudKeys(sub), conversation)
	if err != nil {
		failCloudStore(c)
		return
	}
	if len(r) == 0 {
		failNoStandby(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// MeCloudStandbyEnd — DELETE /me/cloud-standby/:conversation
//
// With it go its code, and the session it started with its token. As in
// MeCloudSessionEnd the token goes first.
func MeCloudStandbyEnd(c *gin.Context) {
	sub, conversation, allowed := standbyCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	ctx := c.Request.Context()
	sessions, err := listCloudSessions(ctx, sub)
	standbys, err2 := listStandbys(ctx, sub)
	if err != nil || err2 != nil {
		failCloudStore(c)
		return
	}
	tokenID := ""
	for _, b := range standbys {
		for _, s := range sessions {
			if b.ClaudeSessionID == conversation && s.ID == b.SessionID {
				tokenID = s.tokenID
			}
		}
	}
	if err := revokeCloudToken(ctx, sub, tokenID); err != nil {
		log.Printf("[cloud-session] token %s not revoked: %v", tokenID, err)
		fail(c, http.StatusInternalServerError, 1500, "could not stop the session's token; try again")
		return
	}
	r, err := termEval(ctx, standbyEndScript, cloudKeys(sub), conversation)
	if err != nil {
		failCloudStore(c)
		return
	}
	if len(r) != 2 {
		failNoStandby(c)
		return
	}
	b, _ := standbyFrom(r[0])
	f, _ := r[1].([]any)
	if s, late, found := cloudFrom(f); found {
		if late != tokenID { // its token was made between the two reads
			if err := revokeCloudToken(ctx, sub, late); err != nil {
				log.Printf("[cloud-session] token %s not revoked: %v", late, err)
			}
		}
		publishCloudSession(sub, s.ID, nil)
		if s.State != "asleep" {
			inCloudWork(func() { sleepEndedSandbox(sub, s.SandboxID) })
		}
	}
	publishStandby(sub, b.ID, nil)
	c.JSON(http.StatusOK, gin.H{"ok": true, "sandbox_id": b.SandboxID})
}

// CloudStandbyExchange — POST /me/cloud-standby/exchange, with the code as bearer
//
// 200 once, after identity decided to start; 202 whenever it did not, and the code
// stays good; 404 for a code that is spent, replaced or ended.
func CloudStandbyExchange(c *gin.Context) {
	code := bearerToken(c)
	m := standbyCodeRe.FindStringSubmatch(code)
	if m == nil {
		fail(c, http.StatusNotFound, 1404, "this code is not good any more")
		return
	}
	sub, id := m[1], m[2]
	next, err := newStandbyCode(sub, id)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not make a code; try again")
		return
	}
	ctx := c.Request.Context()
	r, err := termEval(ctx, standbyExchangeScript, cloudKeys(sub), id, standbyHash(code), standbyHash(next), time.Now().UnixMilli(),
		standbyWaitMin.Milliseconds(), standbyWaitMax.Milliseconds(), termRecKey(sub, ""))
	if err != nil || len(r) == 0 {
		failCloudStore(c)
		return
	}
	switch luaStr(r[0]) {
	case "no":
		fail(c, http.StatusNotFound, 1404, "this code is not good any more")
		return
	case "back":
		undoStart(ctx, sub, luaStr(r[1]), "", true)
		fallthrough
	case "wait":
		c.JSON(http.StatusAccepted, gin.H{"wait_sec": standbyPollSec})
		return
	}
	f, _ := r[1].([]any)
	s, _, _ := cloudFrom(f)
	ends, err := time.Parse(time.RFC3339, s.EndsAt)
	tok, row, merr := "", (*models.Token)(nil), err
	if err == nil {
		tok, row, merr = mintPATForUser(sub, "Cloud session: "+s.Name, cloudSessionScopes, &ends, cloudSessionSource)
	}
	if merr != nil {
		log.Printf("[cloud-session] mint: %v", merr)
		if _, err := termEval(context.Background(), standbyUnspendScript, cloudKeys(sub), id, standbyHash(code), standbyHash(next), s.ID); err != nil {
			log.Printf("[cloud-session] code of %s not given back: %v", id, err)
		}
		fail(c, http.StatusInternalServerError, 1500, "could not make the session's token; try again")
		return
	}
	// Not the request's context: a token that was made must end up in the record or be revoked.
	if r, err = termEval(context.Background(), cloudTokenScript, cloudKeys(sub), s.ID, row.ID); err != nil || len(r) == 0 {
		if rerr := revokeCloudToken(context.Background(), sub, row.ID); rerr != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", row.ID, rerr)
		}
		if err != nil {
			failCloudStore(c)
			return
		}
		fail(c, http.StatusNotFound, 1404, "this code is not good any more") // ended meanwhile
		return
	}
	c.JSON(http.StatusOK, gin.H{"session": s, "token": tok, "code": next, "next_state_sec": cloudBeatSec})
}

// ── the job's part ───────────────────────────────────────────────────────────

// standbyState is what a terminal's heartbeat says about the work.
var standbyState = map[string]string{"busy": "working", "waiting": "waiting", "idle": "idle"}

func lookAtStandbys(ctx context.Context, sub string, sessions []heldSession, now time.Time, isBack bool) error {
	standbys, err := listStandbys(ctx, sub)
	if err != nil || len(standbys) == 0 {
		return err
	}
	terminals, err := listTerminals(ctx, sub, now)
	if err != nil { // not heard is not the same as not asked
		return err
	}
	for _, b := range standbys {
		var holder terminalRec // the one that spoke last, when two hold it
		for _, t := range terminals {
			if t.ClaudeSessionID == b.ClaudeSessionID && t.LastSeen >= holder.LastSeen {
				holder = t
			}
		}
		isHeld := holder.TerminalID != ""
		heard, _ := time.Parse(time.RFC3339, holder.LastSeen)
		r, err := termEval(ctx, standbyLookScript, cloudKeys(sub), b.ID, flag(isHeld), standbyState[holder.State], heard.UnixMilli(), flag(isBack))
		if err != nil {
			return err
		}
		if len(r) == 1 {
			if changed, found := standbyFrom(r[0]); found {
				publishStandby(sub, b.ID, &changed)
			}
		}
		over := ""
		for _, s := range sessions {
			if s.ID != b.SessionID {
				continue
			}
			ends, _ := time.Parse(time.RFC3339, s.EndsAt)
			if s.isTimeUp && now.After(ends.Add(standbyPauseWait)) { // its sandbox paused meanwhile
				over = s.ID
			}
			if s.tokenID == "" && isHeld {
				undoStart(ctx, sub, s.ID, "", true)
			} else if s.tokenID == "" && cloudUnheard(s.cloudSession, now) > standbyWaitMax {
				undoStart(ctx, sub, s.ID, "did_not_start", true)
			}
		}
		if !isHeld {
			if err := startIfGone(ctx, sub, b, over, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// startIfGone asks the script, which decides everything from what is there now.
func startIfGone(ctx context.Context, sub string, b cloudStandby, over string, now time.Time) error {
	at := now.UTC().Truncate(time.Second)
	r, err := termEval(ctx, standbyStartScript, cloudKeys(sub), b.ID, now.UnixMilli(), uuid.NewString(), at.Format(time.RFC3339),
		at.Add(cloudSessionLife).Format(time.RFC3339), at.Add(cloudSandboxKept).Format(time.RFC3339), cloudSessionKept.Milliseconds(),
		cloudSessionKept.Milliseconds(), termRecKey(sub, ""), standbyStarts, standbyLooks, over)
	if err != nil || len(r) < 2 {
		return err
	}
	if changed, found := standbyFrom(r[len(r)-1]); found {
		publishStandby(sub, b.ID, &changed)
	}
	if luaStr(r[0]) != "go" {
		return nil
	}
	if over != "" {
		publishCloudSession(sub, over, nil)
	}
	f, _ := r[1].([]any)
	s, _, _ := cloudFrom(f)
	publishCloudSession(sub, s.ID, &s)
	inCloudWork(func() { wakeStandby(sub, s) })
	return nil
}

// wakeStandby resumes the sandbox; the runner in it does the rest. When nobody can
// say whether it woke, the code may still be traded, and the job ends the wait.
func wakeStandby(sub string, s cloudSession) {
	ctx := context.Background()
	err := sandboxAsOwner(sub, "sandbox_resume", s.SandboxID, int(cloudSessionLife/time.Second), standbyResumeWait)
	if err != nil {
		log.Printf("[cloud-session] %s not started: %v", s.ID, err)
		var no sandboxRefusal
		if sandboxIsGone(err) {
			undoStart(ctx, sub, s.ID, "gone", false)
			return
		} else if errors.As(err, &no) {
			undoStart(ctx, sub, s.ID, no.code, false)
			return
		}
	}
	// Undone or ended while it woke: nobody else puts it to sleep.
	if list, err := listCloudSessions(ctx, sub); err == nil && !slices.ContainsFunc(list, func(h heldSession) bool { return h.ID == s.ID }) {
		sleepEndedSandbox(sub, s.SandboxID)
	}
}

// undoStart takes back a start whose code was not traded.
func undoStart(ctx context.Context, sub, sessionID, problem string, isAwake bool) {
	r, err := termEval(ctx, standbyUndoScript, cloudKeys(sub), sessionID, time.Now().UnixMilli(), standbyWaitMax.Milliseconds(), problem)
	if err != nil {
		log.Printf("[cloud-session] start of %s not undone: %v", sessionID, err)
	}
	if len(r) != 1 {
		return
	}
	publishCloudSession(sub, sessionID, nil)
	if b, found := standbyFrom(r[0]); found {
		publishStandby(sub, b.ID, &b)
		if isAwake {
			inCloudWork(func() { sleepEndedSandbox(sub, b.SandboxID) })
		}
	}
}
