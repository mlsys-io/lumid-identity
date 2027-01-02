package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"

	"lumid_identity/internal/common"
)

// Once a minute one identity looks at every cloud session, and at every standby
// (me_cloud_standby.go).
//
// One where nothing happens goes to sleep: identity sets its sandbox's timer to a
// minute, and the sandbox, made with auto_pause, pauses and keeps everything. The
// plugin does the same, but cannot while its computer is off.
//
// Identity acts as the owner through the same door as the plugin, lum.id/mcp, with a
// token made for the one call: scope mcp (the least that door takes), two minutes of
// life, revoked afterwards, never given to the sandbox. The sandbox id comes from a
// record only, and the sandbox service refuses one of somebody else.
const (
	cloudSleepSource  = "cloud_sleep"
	cloudQuietFor     = 5 * time.Minute  // idle, waiting or ended for so long
	cloudSilentAfter  = 5 * time.Minute  // a working session not heard from for so long is called silent
	cloudUnheardSleep = 10 * time.Minute // not heard from for so long: asleep too
	cloudSleepRetry   = 5 * time.Minute
	cloudSleepWait    = 15 * time.Second
	cloudSleepTimer   = 60 // seconds the sandbox still gets
	cloudJobEvery     = time.Minute
	cloudJobKey       = "me:cloud:job" // when it last looked, ms
	cloudCutKey       = "me:cloud:cut" // there while lum.id seems cut off: how many terminals there were
	cloudCutMost      = 30 * time.Minute
)

var (
	// KEYS job | ARGV now at_least_ms : {1, when the look before this was} for the one that may
	cloudJobScript = redis.NewScript(`
local last = tonumber(redis.call('GET', KEYS[1]) or '0')
if ARGV[1] - last < tonumber(ARGV[2]) then return {0, 0} end
redis.call('SET', KEYS[1], ARGV[1])
return {1, last}`)
	// KEYS everybody cut | ARGV now since most_ms : 1 when terminals are not heard because
	// lum.id cannot be reached
	//
	// More than half of them, at least 3 and of at least two people, fell silent at
	// once. One person's are often on one computer, which may really be gone. It lasts
	// until half of them are there again, or most_ms.
	cloudCutScript = redis.NewScript(`
local here = redis.call('ZCOUNT', KEYS[1], '(' .. ARGV[1], '+inf')
local gone = redis.call('ZRANGEBYSCORE', KEYS[1], '(' .. ARGV[2], ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[2])
local before = tonumber(redis.call('GET', KEYS[2]) or '0')
if before > 0 then
  if here * 2 < before then return {1} end
  redis.call('DEL', KEYS[2])
  redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
  return {0}
end
if #gone < 3 or #gone <= here then return {0} end
local first, people = string.match(gone[1], '^[^:]+'), 1
for _, m in ipairs(gone) do if string.match(m, '^[^:]+') ~= first then people = 2 end end
if people < 2 then return {0} end
redis.call('SET', KEYS[2], here + #gone, 'PX', ARGV[3])
return {1}`)
	// ARGV id seen is_unheard now quiet_ms retry_ms : the claim, when it is time, nobody
	// has it, and nothing was heard since it was read
	cloudDueScript = redis.NewScript(cloudRead + `
local k = place(ARGV[1])
if not k then return {} end
local h = redis.call('HMGET', k, 'seen', 'state', 'ask', 'quiet')
if h[2] == 'asleep' or tonumber(ARGV[4]) < tonumber(h[3] or '0') then return {} end
local is_unheard = ARGV[3] == '1' and h[1] == ARGV[2]
if not is_unheard and not (h[4] and ARGV[4] - h[4] >= tonumber(ARGV[5])) then return {} end
local claim = string.format('%.0f', ARGV[4] + ARGV[6])
redis.call('HSET', k, 'ask', claim)
return {claim}`)
	// ARGV id claim state ask : nothing when it went on working in the meantime.
	// needs stays, so that one can still see what it waited for.
	cloudAskedScript = redis.NewScript(cloudRead + `
local k = place(ARGV[1])
if not k or redis.call('HGET', k, 'ask') ~= ARGV[2] then return {} end
if ARGV[3] ~= '' then redis.call('HSET', k, 'state', ARGV[3]) end
redis.call('HSET', k, 'ask', ARGV[4])
return read(k)`)
)

// cloudWork are the calls to sandboxes that go on beside the requests; tests wait for them.
var cloudWork sync.WaitGroup

func inCloudWork(f func()) {
	cloudWork.Add(1)
	go func() {
		defer cloudWork.Done()
		defer func() {
			if p := recover(); p != nil {
				log.Printf("[cloud-session] background work panicked: %v", p)
			}
		}()
		f()
	}()
}

func cloudUnheard(s cloudSession, now time.Time) time.Duration {
	seen, err := time.Parse(time.RFC3339, s.LastSeen)
	if err != nil {
		return 0
	}
	return now.Sub(seen)
}

func StartCloudJob() {
	go func() {
		for now := range time.NewTicker(cloudJobEvery).C {
			lookAtCloud(now)
		}
	}()
}

// lookAtCloud: the other identity finds the look taken. What it starts goes on in
// the background, and is claimed once more there.
func lookAtCloud(now time.Time) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[cloud-session] job panicked: %v", p)
		}
	}()
	ctx := context.Background()
	r, err := termEval(ctx, cloudJobScript, []string{cloudJobKey}, now.UnixMilli(), (cloudJobEvery * 5 / 6).Milliseconds())
	if err != nil || len(r) != 2 || luaInt(r[0]) != 1 {
		return
	}
	subs, err := common.Redis.SMembers(ctx, cloudWatchKey).Result()
	if err != nil {
		log.Printf("[cloud-session] job: %v", err)
		return
	}
	// After a pause of the job nobody was heard, and nobody was listened to either.
	isBack := now.UnixMilli()-luaInt(r[1]) > (cloudJobEvery * 5 / 2).Milliseconds()
	// Two looks, since those of one cut can end on both sides of a look.
	cut, err := termEval(ctx, cloudCutScript, []string{termEverybodyKey, cloudCutKey}, now.UnixMilli(),
		now.Add(-2*cloudJobEvery).UnixMilli(), cloudCutMost.Milliseconds())
	if err != nil {
		log.Printf("[cloud-session] job: %v", err)
		return
	}
	if luaInt(cut[0]) == 1 {
		log.Printf("[cloud-session] most terminals fell silent at once: lum.id may be cut off, nothing is started")
		isBack = true
	}
	for _, sub := range subs {
		if err := lookAtPerson(ctx, sub, now, isBack); err != nil {
			log.Printf("[cloud-session] job: %v", err)
		}
	}
}

func lookAtPerson(ctx context.Context, sub string, now time.Time, isBack bool) error {
	list, err := listCloudSessions(ctx, sub)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.ByItself && s.tokenID == "" { // started, and its code was not traded yet: lookAtStandbys
			continue
		}
		if err := sleepIfDue(ctx, sub, s.cloudSession, now); err != nil {
			return err
		}
	}
	return lookAtStandbys(ctx, sub, list, now, isBack)
}

// sleepIfDue: after the 8 hours the sandbox's own timer has run out already.
func sleepIfDue(ctx context.Context, sub string, s cloudSession, now time.Time) error {
	ends, err := time.Parse(time.RFC3339, s.EndsAt)
	if err != nil || now.After(ends) || s.State == "asleep" {
		return nil
	}
	r, err := termEval(ctx, cloudDueScript, cloudKeys(sub), s.ID, s.LastSeen, flag(cloudUnheard(s, now) > cloudUnheardSleep), now.UnixMilli(),
		cloudQuietFor.Milliseconds(), cloudSleepRetry.Milliseconds())
	if err == nil && len(r) == 1 {
		inCloudWork(func() { sleepCloudSession(sub, s, luaStr(r[0])) })
	}
	return err
}

// sleepCloudSession runs in the background, for the one caller that got the claim.
// A failure leaves the claim to run out, and a later look tries again.
func sleepCloudSession(sub string, s cloudSession, claim string) {
	err := sandboxSleep(sub, s.SandboxID)
	state, ask := "asleep", claim
	if err != nil {
		log.Printf("[cloud-session] %s not put to sleep: %v", s.ID, err)
		if !sandboxIsGone(err) {
			return
		}
		state, ask = "", "9000000000000000" // never again, unless it works again
	}
	r, err := termEval(context.Background(), cloudAskedScript, cloudKeys(sub), s.ID, claim, state, ask)
	if err != nil {
		log.Printf("[cloud-session] sleep of %s not noted: %v", s.ID, err)
		return
	}
	if now, _, found := cloudFrom(r); found && state != "" {
		publishCloudSession(sub, now.ID, &now)
	}
}

// sleepEndedSandbox is for one whose record is gone: nobody looks at it again, so
// it is tried a few times here. Its own timer is the last resort.
func sleepEndedSandbox(sub, sandboxID string) {
	for i := 1; ; i++ {
		err := sandboxSleep(sub, sandboxID)
		if err == nil || sandboxIsGone(err) {
			return
		}
		log.Printf("[cloud-session] ended sandbox not put to sleep: %v", err)
		if i == 3 {
			return
		}
		time.Sleep(time.Duration(i) * 10 * time.Second)
	}
}

func sandboxSleep(sub, sandboxID string) error {
	return sandboxAsOwner(sub, "sandbox_set_timeout", sandboxID, cloudSleepTimer, cloudSleepWait)
}

// sandboxRefusal is the sandbox service's own code for a no; every other error
// leaves open whether it was done.
type sandboxRefusal struct{ code, said string }

func (e sandboxRefusal) Error() string { return "refused: " + e.said }

var refusalCodeRe = regexp.MustCompile(`^[a-z_]{3,40}$`)

func sandboxIsGone(err error) bool {
	var no sandboxRefusal
	return errors.As(err, &no) && (no.code == "not_found" || no.code == "sandbox_not_live")
}

// sandboxAsOwner calls one tool on one sandbox with a token of its own.
func sandboxAsOwner(sub, tool, sandboxID string, timeoutS int, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	exp := time.Now().Add(2 * time.Minute)
	tok, row, err := mintPATForUser(sub, "For one cloud session call", []string{"mcp"}, &exp, cloudSleepSource)
	if err != nil {
		return fmt.Errorf("mint: %w", err)
	}
	defer func() { // not ctx: it may be what ended
		if err := revokeCloudToken(context.Background(), sub, row.ID); err != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", row.ID, err)
		}
	}()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
		"name": tool, "arguments": map[string]any{"sandbox_id": sandboxID, "timeout_s": timeoutS}}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, llmProxyURL()+"/mcp/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err // names the URL, never a header
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("lum.id/mcp answered %d", resp.StatusCode)
	}
	for _, line := range strings.Split(string(raw), "\n") { // an event stream: the last data line
		if data, is := strings.CutPrefix(line, "data:"); is {
			raw = []byte(data)
		}
	}
	var rpc struct {
		Result *struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &rpc) != nil || rpc.Result == nil {
		return errors.New("lum.id/mcp did not answer in the expected form")
	}
	if rpc.Result.IsError {
		said := ""
		if len(rpc.Result.Content) > 0 {
			said = rpc.Result.Content[0].Text
		}
		code, _, _ := strings.Cut(said, ":")
		if !refusalCodeRe.MatchString(code) {
			code = "refused"
		}
		return sandboxRefusal{code, cleanLabel(said, 200)}
	}
	return nil
}
