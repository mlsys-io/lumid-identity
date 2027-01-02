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
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
)

// A cloud session whose owner's computer is off goes to sleep by itself: identity
// sets its sandbox's timer to a minute, and the sandbox, made with auto_pause,
// pauses and keeps everything.
//
// It acts as the owner through the same door as the plugin, lum.id/mcp, with a token
// made for the one call: scope mcp (the least that door takes), two minutes of life,
// revoked afterwards, never given to the sandbox. The sandbox id comes from the
// session's record only, and the sandbox service refuses one of somebody else.
const (
	cloudSleepSource  = "cloud_sleep"
	cloudQuietFor     = 5 * time.Minute  // idle, waiting or ended for so long
	cloudSilentAfter  = 5 * time.Minute  // a working session not heard from for so long is called silent
	cloudUnheardSleep = 10 * time.Minute // not heard from for so long: asleep too
	cloudSleepRetry   = 5 * time.Minute
	cloudSleepWait    = 15 * time.Second
	cloudSleepTimer   = 60 // seconds the sandbox still gets
)

var (
	errSandboxGone = errors.New("the sandbox is gone")

	// KEYS hash | ARGV id seen now retry_ms : the claim, when nobody has it and nothing was heard since
	cloudUnheardScript = redis.NewScript(`
local h = redis.call('HMGET', KEYS[1], 'id', 'seen', 'state', 'ask')
if h[1] ~= ARGV[1] or h[2] ~= ARGV[2] or h[3] == 'asleep' or tonumber(ARGV[3]) < tonumber(h[4] or '0') then return {} end
local claim = string.format('%.0f', ARGV[3] + ARGV[4])
redis.call('HSET', KEYS[1], 'ask', claim)
return {claim}`)
	// KEYS hash | ARGV id claim state ask : nothing when it went on working in the meantime.
	// needs stays, so that one can still see what it waited for.
	cloudAskedScript = redis.NewScript(cloudRead + `
if redis.call('HGET', KEYS[1], 'id') ~= ARGV[1] or redis.call('HGET', KEYS[1], 'ask') ~= ARGV[2] then return {} end
if ARGV[3] ~= '' then redis.call('HSET', KEYS[1], 'state', ARGV[3]) end
redis.call('HSET', KEYS[1], 'ask', ARGV[4])
return read(KEYS[1])`)
)

func cloudUnheard(s cloudSession, now time.Time) time.Duration {
	seen, err := time.Parse(time.RFC3339, s.LastSeen)
	if err != nil {
		return 0
	}
	return now.Sub(seen)
}

// sleepIfUnheard: after the 8 hours the sandbox's own timer has run out already.
func sleepIfUnheard(ctx context.Context, sub string, s cloudSession, now time.Time) {
	ends, err := time.Parse(time.RFC3339, s.EndsAt)
	if err != nil || now.After(ends) || s.State == "asleep" || cloudUnheard(s, now) <= cloudUnheardSleep {
		return
	}
	r, err := termEval(ctx, cloudUnheardScript, []string{cloudKey(sub)}, s.ID, s.LastSeen, now.UnixMilli(), cloudSleepRetry.Milliseconds())
	if err == nil && len(r) == 1 {
		go sleepCloudSession(sub, s, luaStr(r[0]))
	}
}

// sleepCloudSession runs in the background, for the one caller that got the claim.
// A failure leaves the claim to run out, and a later report or read tries again.
func sleepCloudSession(sub string, s cloudSession, claim string) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[cloud-session] sleep of %s panicked: %v", s.ID, p)
		}
	}()
	err := askSandboxSleep(sub, s.SandboxID)
	state, ask := "asleep", claim
	if err != nil {
		log.Printf("[cloud-session] %s not put to sleep: %v", s.ID, err)
		if !errors.Is(err, errSandboxGone) {
			return
		}
		state, ask = "", "9000000000000000" // never again, unless it works again
	}
	r, err := termEval(context.Background(), cloudAskedScript, []string{cloudKey(sub)}, s.ID, claim, state, ask)
	if err != nil {
		log.Printf("[cloud-session] sleep of %s not noted: %v", s.ID, err)
		return
	}
	if now, _, found := cloudFrom(r); found && state != "" {
		publishCloudSession(sub, &now)
	}
}

// askSandboxSleep sets the timer of one sandbox as its owner.
func askSandboxSleep(sub, sandboxID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cloudSleepWait)
	defer cancel()
	exp := time.Now().Add(2 * time.Minute)
	tok, row, err := mintPATForUser(sub, "Put a cloud session to sleep", []string{"mcp"}, &exp, cloudSleepSource)
	if err != nil {
		return fmt.Errorf("mint: %w", err)
	}
	defer func() { // not ctx: it may be what ended
		if err := revokeCloudToken(context.Background(), sub, row.ID); err != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", row.ID, err)
		}
	}()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
		"name": "sandbox_set_timeout", "arguments": map[string]any{"sandbox_id": sandboxID, "timeout_s": cloudSleepTimer}}})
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
		if code, _, _ := strings.Cut(said, ":"); code == "not_found" || code == "sandbox_not_live" {
			return errSandboxGone
		}
		return fmt.Errorf("refused: %s", cleanLabel(said, 200))
	}
	return nil
}
