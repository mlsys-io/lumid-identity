package handler

// Redis side of me_terminals.go. Two replicas serve the same terminals, so every
// change is one Lua script: check and write cannot be split by the other replica.
//
//	me:term:idx:<sub>              zset  terminal id → expiry (ms)
//	me:term:everybody              zset  "<sub>:<terminal id>" → expiry (ms), for cutOff
//	me:term:rec:<sub>:<id>         JSON terminalRec, 150 s
//	me:term:req:<sub>:<id>         hash {id, ref}: the one waiting request, 10 min
//	me:term:end:<sub>:<id>:<rid>   how a request ended, 10 min (makes repeats safe)
//	me:term:ref:<sub>:<ref>        1 | 0 | ? : may this user name this ref
//	me:stream:open:<sub>           present while a /me/runs/stream is open anywhere
//	me:work:<sub>:<app>            hash experiment → "<as_of ms>|<JSON workStatus>"
//	me:workat:<sub>:<app>          zset experiment → last report (ms)
//	me:repos:<sub>:<app>           "<as_of ms>|<JSON repoReport>", 30 days

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"

	"lumid_identity/internal/common"
)

const (
	terminalTTL        = 150 * time.Second
	terminalRequestTTL = 10 * time.Minute
	// The index outlives its terminals, so that a timed-out one is still noticed.
	terminalIndexTTL = time.Hour
	workTTL          = 30 * 24 * time.Hour
	workMaxPerApp    = 500

	refVerdictYes     = 10 * time.Minute
	refVerdictNo      = time.Minute
	refVerdictPending = 30 * time.Second
)

// Vars so tests can shorten them.
var (
	streamPresenceEvery = 20 * time.Second
	streamPresenceTTL   = 50 * time.Second // two missed refreshes
)

var errNoRedis = errors.New("redis not available")

func termIdxKey(sub string) string        { return "me:term:idx:" + sub }
func termRecKey(sub, id string) string    { return "me:term:rec:" + sub + ":" + id }
func termReqKey(sub, id string) string    { return "me:term:req:" + sub + ":" + id }
func termEndPrefix(sub, id string) string { return "me:term:end:" + sub + ":" + id + ":" }
func termRefKey(sub, ref string) string   { return "me:term:ref:" + sub + ":" + ref }
func streamOpenKey(sub string) string     { return "me:stream:open:" + sub }
func workKeys(sub, app string) []string {
	return []string{"me:work:" + sub + ":" + app, "me:workat:" + sub + ":" + app}
}

// termEval runs a script with the short wait these routes allow.
func termEval(ctx context.Context, s *redis.Script, keys []string, args ...any) ([]any, error) {
	if common.Redis == nil {
		return nil, errNoRedis
	}
	ctx, cancel := context.WithTimeout(ctx, terminalRedisWait)
	defer cancel()
	return s.Run(ctx, common.Redis, keys, args...).Slice()
}

func luaStr(v any) string { s, _ := v.(string); return s }
func luaInt(v any) int64  { n, _ := v.(int64); return n }
func luaStrs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, luaStr(x))
	}
	return out
}

// ── terminals ────────────────────────────────────────────────────────────────

const termEverybodyKey = "me:term:everybody"

// KEYS idx rec req stream everybody | ARGV now id json max ttl idxttl sub
var heartbeatScript = redis.NewScript(`
local gone = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if #gone > 0 then redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1]) end
local known = redis.call('ZSCORE', KEYS[1], ARGV[2])
if not known and redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[4]) then
  return {0, '', '', '', 0, gone}
end
-- One already reported gone is new again, even if its record has not expired yet.
local old = known and redis.call('GET', KEYS[2]) or ''
redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[5])
redis.call('ZADD', KEYS[1], tonumber(ARGV[1]) + tonumber(ARGV[5]), ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[6])
redis.call('ZADD', KEYS[5], tonumber(ARGV[1]) + tonumber(ARGV[5]), ARGV[7] .. ':' .. ARGV[2])
return {1, old, redis.call('HGET', KEYS[3], 'id') or '', redis.call('HGET', KEYS[3], 'ref') or '',
  redis.call('EXISTS', KEYS[4]), gone}`)

type heartbeatResult struct {
	Changed    bool // something other than last_seen differs from the stored record
	StreamOpen bool
	Request    *terminalRequest // the same one on every heartbeat until it is answered
	Gone       []string         // terminals found timed out; reported to one caller only
}

func storeHeartbeat(ctx context.Context, sub string, rec terminalRec, now time.Time) (heartbeatResult, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return heartbeatResult{}, err
	}
	id := rec.TerminalID
	r, err := termEval(ctx, heartbeatScript,
		[]string{termIdxKey(sub), termRecKey(sub, id), termReqKey(sub, id), streamOpenKey(sub), termEverybodyKey},
		now.UnixMilli(), id, b, terminalMaxPerUser, terminalTTL.Milliseconds(), terminalIndexTTL.Milliseconds(), sub)
	if err != nil {
		return heartbeatResult{}, err
	}
	if len(r) != 6 {
		return heartbeatResult{}, errors.New("unexpected script answer")
	}
	out := heartbeatResult{StreamOpen: luaInt(r[4]) == 1, Gone: luaStrs(r[5])}
	if luaInt(r[0]) == 0 {
		publishGone(sub, out.Gone, "") // the caller only sees the error
		return out, errTerminalsFull
	}
	var old terminalRec
	_ = json.Unmarshal([]byte(luaStr(r[1])), &old)
	old.LastSeen = rec.LastSeen
	out.Changed = old != rec
	if rid := luaStr(r[2]); rid != "" {
		out.Request = &terminalRequest{ID: rid, Ref: luaStr(r[3])}
	}
	return out, nil
}

func storedTerminalRef(ctx context.Context, sub, id string) (string, error) {
	if common.Redis == nil {
		return "", errNoRedis
	}
	ctx, cancel := context.WithTimeout(ctx, terminalRedisWait)
	defer cancel()
	raw, err := common.Redis.Get(ctx, termRecKey(sub, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var rec terminalRec
	_ = json.Unmarshal(raw, &rec)
	return rec.Ref, nil
}

func terminalAlive(ctx context.Context, sub, id string, now time.Time) (bool, error) {
	list, err := listTerminals(ctx, sub, now)
	for _, t := range list {
		if t.TerminalID == id {
			return true, err
		}
	}
	return false, err
}

// KEYS idx | ARGV now recprefix
var listScript = redis.NewScript(`
local out = {}
for _, id in ipairs(redis.call('ZRANGEBYSCORE', KEYS[1], '(' .. ARGV[1], '+inf')) do
  local rec = redis.call('GET', ARGV[2] .. id)
  if rec then out[#out + 1] = rec end
end
return out`)

func listTerminals(ctx context.Context, sub string, now time.Time) ([]terminalRec, error) {
	r, err := termEval(ctx, listScript, []string{termIdxKey(sub)}, now.UnixMilli(), termRecKey(sub, ""))
	if err != nil {
		return nil, err
	}
	out := make([]terminalRec, 0, len(r))
	for _, v := range r {
		var rec terminalRec
		if json.Unmarshal([]byte(luaStr(v)), &rec) == nil {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].TerminalID < out[j].TerminalID
	})
	return out, nil
}

// KEYS idx rec req everybody | ARGV now id endprefix endttl sub
var deleteScript = redis.NewScript(`
redis.call('ZREM', KEYS[4], ARGV[5] .. ':' .. ARGV[2])
local exp = redis.call('ZSCORE', KEYS[1], ARGV[2])
local rec = redis.call('GET', KEYS[2])
if not exp or tonumber(exp) <= tonumber(ARGV[1]) or not rec then return {0, '', ''} end
local rid = redis.call('HGET', KEYS[3], 'id') or ''
if rid ~= '' then redis.call('SET', ARGV[3] .. rid, 'cancelled', 'PX', ARGV[4]) end
redis.call('ZREM', KEYS[1], ARGV[2])
redis.call('DEL', KEYS[2], KEYS[3])
return {1, rec, rid}`)

func deleteTerminal(ctx context.Context, sub, id string, now time.Time) (rec terminalRec, pending string, found bool, err error) {
	r, err := termEval(ctx, deleteScript, []string{termIdxKey(sub), termRecKey(sub, id), termReqKey(sub, id), termEverybodyKey},
		now.UnixMilli(), id, termEndPrefix(sub, id), terminalRequestTTL.Milliseconds(), sub)
	if err != nil || len(r) != 3 || luaInt(r[0]) == 0 {
		return rec, "", false, err
	}
	_ = json.Unmarshal([]byte(luaStr(r[1])), &rec)
	return rec, luaStr(r[2]), true, nil
}

// ── requests ─────────────────────────────────────────────────────────────────

// KEYS idx rec req | ARGV now id rid ref ttl endprefix
var openScript = redis.NewScript(`
local exp = redis.call('ZSCORE', KEYS[1], ARGV[2])
if not exp or tonumber(exp) <= tonumber(ARGV[1]) or redis.call('EXISTS', KEYS[2]) == 0 then return {0, ''} end
local old = redis.call('HGET', KEYS[3], 'id') or ''
if old ~= '' then redis.call('SET', ARGV[6] .. old, 'cancelled', 'PX', ARGV[5]) end
redis.call('HSET', KEYS[3], 'id', ARGV[3], 'ref', ARGV[4])
redis.call('PEXPIRE', KEYS[3], ARGV[5])
return {1, old}`)

// storeRequest makes req the terminal's one waiting request; replaced is the id of
// the one it pushed out, if any.
func storeRequest(ctx context.Context, sub, id string, req terminalRequest, now time.Time) (replaced string, found bool, err error) {
	r, err := termEval(ctx, openScript, []string{termIdxKey(sub), termRecKey(sub, id), termReqKey(sub, id)},
		now.UnixMilli(), id, req.ID, req.Ref, terminalRequestTTL.Milliseconds(), termEndPrefix(sub, id))
	if err != nil || len(r) != 2 {
		return "", false, err
	}
	return luaStr(r[1]), luaInt(r[0]) == 1, nil
}

// KEYS req end | ARGV rid status ttl
var finishScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'id') == ARGV[1] then
  redis.call('DEL', KEYS[1])
  redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
  return {1, ARGV[2]}
end
return {0, redis.call('GET', KEYS[2]) or ''}`)

// finishRequest records how a request ended. final is the status that counts ("" =
// no such request); first is true for the one call that settled it.
func finishRequest(ctx context.Context, sub, id, rid, status string) (final string, first bool, err error) {
	r, err := termEval(ctx, finishScript, []string{termReqKey(sub, id), termEndPrefix(sub, id) + rid},
		rid, status, terminalRequestTTL.Milliseconds())
	if err != nil || len(r) != 2 {
		return "", false, err
	}
	return luaStr(r[1]), luaInt(r[0]) == 1, nil
}

// ── ref verdicts ─────────────────────────────────────────────────────────────

// refVerdict reads the remembered answer. mine=true means there is none and the
// caller has just claimed the check; everyone else meanwhile sees false.
func refVerdict(ctx context.Context, sub, ref string) (verdict, mine bool, err error) {
	if common.Redis == nil {
		return false, false, errNoRedis
	}
	ctx, cancel := context.WithTimeout(ctx, terminalRedisWait)
	defer cancel()
	key := termRefKey(sub, ref)
	v, err := common.Redis.Get(ctx, key).Result()
	if err == nil {
		return v == "1", false, nil
	}
	if !errors.Is(err, redis.Nil) {
		return false, false, err
	}
	mine, err = common.Redis.SetNX(ctx, key, "?", refVerdictPending).Result()
	return false, mine, err
}

func saveRefVerdict(sub, ref string, allowed bool) {
	if common.Redis == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), terminalRedisWait)
	defer cancel()
	v, ttl := "0", refVerdictNo
	if allowed {
		v, ttl = "1", refVerdictYes
	}
	_ = common.Redis.Set(ctx, termRefKey(sub, ref), v, ttl).Err()
}

// ── open streams ─────────────────────────────────────────────────────────────

// KEYS marker idx | ARGV now markerttl
var presenceScript = redis.NewScript(`
redis.call('SET', KEYS[1], '1', 'PX', ARGV[2])
local gone = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
if #gone > 0 then redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1]) end
return gone`)

// keepStreamPresence runs beside one open /me/runs/stream until ctx ends. It keeps
// the marker both replicas read for next_poll_sec, and tells the page about
// terminals that stopped without saying so. Best effort: a Redis fault is ignored
// and never reaches the stream. The marker is left to expire, because the user may
// have another stream open.
func keepStreamPresence(ctx context.Context, sub string) {
	t := time.NewTicker(streamPresenceEvery)
	defer t.Stop()
	for {
		if gone, err := termEval(ctx, presenceScript, []string{streamOpenKey(sub), termIdxKey(sub)},
			time.Now().UnixMilli(), streamPresenceTTL.Milliseconds()); err == nil {
			publishGone(sub, luaStrs(gone), "")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ── work status ──────────────────────────────────────────────────────────────

// Drops reports older than 30 days, then keeps the newest max.
const workPruneLua = `
local function drop(ids)
  for _, e in ipairs(ids) do
    redis.call('HDEL', KEYS[1], e)
    redis.call('ZREM', KEYS[2], e)
  end
end
drop(redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', ARGV[1]))
`

// KEYS work workat | ARGV cutoff now experiment asof json max ttl
var workStoreScript = redis.NewScript(workPruneLua + `
local val = ARGV[4] .. '|' .. ARGV[5]
local old = redis.call('HGET', KEYS[1], ARGV[3])
if old and tonumber(string.match(old, '^(%d+)|')) > tonumber(ARGV[4]) then return {0} end
redis.call('HSET', KEYS[1], ARGV[3], val)
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])
local over = redis.call('ZCARD', KEYS[2]) - tonumber(ARGV[6])
if over > 0 then drop(redis.call('ZRANGE', KEYS[2], 0, over - 1)) end
redis.call('PEXPIRE', KEYS[1], ARGV[7])
redis.call('PEXPIRE', KEYS[2], ARGV[7])
if old == val then return {0} end
return {1}`)

// storeWork keeps the report with the newest as_of, so a late heartbeat from one
// terminal cannot undo what another has since reported.
func storeWork(ctx context.Context, sub, app, experiment string, w workStatus, asOf, now time.Time) (changed bool, err error) {
	b, err := json.Marshal(w)
	if err != nil {
		return false, err
	}
	r, err := termEval(ctx, workStoreScript, workKeys(sub, app), now.Add(-workTTL).UnixMilli(), now.UnixMilli(),
		experiment, strconv.FormatInt(max(asOf.UnixMilli(), 0), 10), b, workMaxPerApp, workTTL.Milliseconds())
	return err == nil && len(r) == 1 && luaInt(r[0]) == 1, err
}

// KEYS work workat | ARGV cutoff
var workListScript = redis.NewScript(workPruneLua + `return redis.call('HGETALL', KEYS[1])`)

func listWork(ctx context.Context, sub, app string, now time.Time) (map[string]workStatus, error) {
	r, err := termEval(ctx, workListScript, workKeys(sub, app), now.Add(-workTTL).UnixMilli())
	if err != nil {
		return nil, err
	}
	out := map[string]workStatus{}
	for i := 0; i+1 < len(r); i += 2 {
		_, js, _ := strings.Cut(luaStr(r[i+1]), "|")
		var w workStatus
		if json.Unmarshal([]byte(js), &w) == nil {
			out[luaStr(r[i])] = w
		}
	}
	return out, nil
}
