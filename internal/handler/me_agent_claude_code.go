package handler

// me_agent providers: claude-code-* (Claude Code via the in-cluster sandbox)
//
// Routes chat turns to the claude-sandbox service (deploy_infra
// k8s-lift/claude-sandbox), which spawns the real claude CLI:
//   claude -p --output-format stream-json --include-partial-messages ...
// and streams back NDJSON events. We parse those events and re-emit them
// as our SSE format so the frontend receives the same shape as any other
// provider.
//
// Model access rides the POOLED account proxy (lum.id/claude): the sandbox
// runs the CLI with ANTHROPIC_BASE_URL=claude-proxy and a per-user ephemeral
// PAT we mint here (claudeSandboxPAT). That means per-user 5h/7d pool quota,
// role→model tiers (user→sonnet, admin→+opus, super_admin→+fable), and
// /claude-sessions recording all apply automatically — attributed to the
// real end user, not a service account.
//
// The old host-side shim (claude-proxy.py on luyaomini5:9201) is dead —
// lost in the UKS migration. CLAUDE_SANDBOX_URL points at its in-cluster
// replacement; the legacy CLAUDE_PROXY_URL env is honored as a fallback.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// claudeSandboxURL returns the in-cluster claude-sandbox base URL.
func claudeSandboxURL() string {
	if u := os.Getenv("CLAUDE_SANDBOX_URL"); u != "" {
		return strings.TrimRight(u, "/")
	}
	if u := os.Getenv("CLAUDE_PROXY_URL"); u != "" { // legacy name
		return strings.TrimRight(u, "/")
	}
	return "http://claude-sandbox:9201"
}

// claudeCodeKeyFn satisfies llmProvider.keyFn. Real auth is the per-user
// ephemeral PAT minted by claudeSandboxPAT and passed in the request body.
func claudeCodeKeyFn() (string, error) { return "claude-code", nil }

// isClaudeCodeProvider reports whether a provider routes through the
// claude-sandbox runner (no HTTP endpoint) rather than an Anthropic-wire
// endpoint. Covers claude-code-{sonnet,opus,fable}.
func isClaudeCodeProvider(p llmProvider) bool {
	return strings.HasPrefix(p.id, "claude-code")
}

// ── ephemeral per-user sandbox PATs ─────────────────────────────────────────
//
// The sandbox subprocess authenticates to the pooled claude-proxy as the
// real end user so quota/tiering/recording attribute correctly. We mint a
// short-lived PAT (claude:proxy scope only — useless against any other
// endpoint) per user and cache it per pod; StartClaudeSandboxPATSweep
// clears expired rows.

const (
	claudeSandboxPATTTL   = 6 * time.Hour
	claudeSandboxPATFresh = 30 * time.Minute // re-mint when less than this remains
	claudeSandboxSource   = "claude_sandbox"
)

var (
	// sandboxPATMu guards the cache map and the per-user lock map only —
	// never the mint itself. argon2id (64 MiB, 4 threads) + the DB insert
	// run under the PER-USER lock, so concurrent turns from the same user
	// still mint once, but users never serialize behind each other's KDF.
	sandboxPATMu    sync.Mutex
	sandboxPATCache = map[string]struct {
		token string
		exp   time.Time
	}{}
	sandboxPATMintMu = map[string]*sync.Mutex{}
)

// claudeSandboxPAT returns a live claude:proxy-scoped PAT for the user,
// minting a fresh one when the cached token is near expiry. Deliberately
// bypasses canGrant + the mint rate limit: policy is "every user gets the
// sandbox", and these rows are hidden from the user's token list.
// claudeSandboxScopes: the model routes plus xp.io git (private clone/push of the
// user's app repos from the chatbox sandbox; CLAUDE-CODE.md section 9).
var claudeSandboxScopes = []string{"claude:proxy", "xp:git"}

func claudeSandboxPAT(userID string) (string, error) {
	return claudeSandboxPATFor(userID, claudeSandboxPATFresh)
}

// claudeSandboxPATFor: one that still lives for at least `left` (a turn that waits for the person is long).
func claudeSandboxPATFor(userID string, left time.Duration) (string, error) {
	sandboxPATMu.Lock()
	if e, ok := sandboxPATCache[userID]; ok && time.Until(e.exp) > claudeSandboxPATFresh {
		sandboxPATMu.Unlock()
		return e.token, nil
	}
	mu := sandboxPATMintMu[userID]
	if mu == nil {
		mu = &sync.Mutex{}
		sandboxPATMintMu[userID] = mu
	}
	sandboxPATMu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	// Re-check under the user lock — a concurrent turn may have minted
	// while we waited.
	sandboxPATMu.Lock()
	if e, ok := sandboxPATCache[userID]; ok && time.Until(e.exp) > claudeSandboxPATFresh {
		sandboxPATMu.Unlock()
		return e.token, nil
	}
	sandboxPATMu.Unlock()

	exp := time.Now().Add(claudeSandboxPATTTL)
	cleartext, _, err := mintPATForUser(userID, "claude sandbox (auto)",
		claudeSandboxScopes, &exp, claudeSandboxSource)
	if err != nil {
		return "", err
	}
	sandboxPATMu.Lock()
	sandboxPATCache[userID] = struct {
		token string
		exp   time.Time
	}{cleartext, exp}
	sandboxPATMu.Unlock()
	return cleartext, nil
}

// invalidateSandboxPATCache drops the cached sandbox PAT for a user, so a
// revoked token or a suspended account stops being handed to new turns
// immediately instead of riding the freshness window out. Per-pod best
// effort: other replicas keep their entry until the next re-mint (≤6h) —
// acceptable because the pooled proxy re-validates the PAT against the DB
// on every upstream call anyway.
func invalidateSandboxPATCache(userID string) {
	sandboxPATMu.Lock()
	delete(sandboxPATCache, userID)
	sandboxPATMu.Unlock()
}

// StartClaudeSandboxPATSweep deletes expired auto-minted sandbox PATs
// hourly (they are hidden from the token list, so nothing else cleans them).
func StartClaudeSandboxPATSweep() {
	go func() {
		for {
			time.Sleep(time.Hour)
			if common.DB == nil {
				continue
			}
			common.DB.Where("source = ? AND expires_at < ?",
				claudeSandboxSource, time.Now().Add(-24*time.Hour)).
				Delete(&models.Token{})
		}
	}()
}

// ── live turn registry (cooperative interrupt) ──────────────────────────────
//
// The sandbox returns an X-Turn-Id for each streaming run and accepts
// POST /claude/control to steer it. We keep a per-pod map of live turns so
// POST /me/agent/chat/interrupt (a SEPARATE request from the stream) can find
// the right run, and so the stream goroutine knows the stop was requested —
// otherwise a user-initiated stop surfaces as the CLI's
// `error_during_execution` and reads as an internal failure.

type claudeTurn struct {
	userID      string
	interrupted bool
}

var (
	claudeTurnsMu sync.Mutex
	claudeTurns   = map[string]*claudeTurn{}
)

func registerClaudeTurn(turnID, userID string) *claudeTurn {
	t := &claudeTurn{userID: userID}
	claudeTurnsMu.Lock()
	claudeTurns[turnID] = t
	claudeTurnsMu.Unlock()
	return t
}

func unregisterClaudeTurn(turnID string) {
	claudeTurnsMu.Lock()
	delete(claudeTurns, turnID)
	claudeTurnsMu.Unlock()
}

// claudeStoppedKey marks a turn as user-stopped ACROSS PODS.
//
// identity runs multiple replicas with no session affinity, so the interrupt
// request routinely lands on a different pod than the one holding the stream —
// measured 2 of 3 in a live test. An in-memory flag therefore cannot tell the
// streaming goroutine that the user pressed Stop, and the turn's terminal
// event would render as "stopped with an internal error". Redis is the shared
// signal; the local map stays as a same-pod fast path and as the fallback when
// Redis is unavailable.
func claudeStoppedKey(turnID string) string { return "claude:stopped:" + turnID }

// claudeTurnIDRe bounds the shape of a turn id (sandbox emits "t-<token>").
var claudeTurnIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)

const claudeStoppedTTL = 30 * time.Minute

// markLocalStop sets the same-pod flag, ownership-gated. Harmless: it only
// affects a turn THIS pod is streaming and only when the owner matches.
func markLocalStop(turnID, userID string) {
	claudeTurnsMu.Lock()
	if t := claudeTurns[turnID]; t != nil && t.userID == userID {
		t.interrupted = true
	}
	claudeTurnsMu.Unlock()
}

// recordCrossPodStop writes the cross-pod marker, storing the OWNER so the
// reader can verify it. Called only AFTER the sandbox has confirmed ownership
// (200) — never for a turn the caller doesn't own. Previously this was set
// unconditionally BEFORE the sandbox 403, and the reader checked existence
// only, so any user could spray guessable turn ids (base36 timestamps) and
// make a victim's turn render "stopped". Now: set-after-authz + value compare.
func recordCrossPodStop(turnID, userID string) {
	if common.Redis == nil || turnID == "" {
		return
	}
	// Bounded: a wedged Redis must not hang the interrupt request.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = common.Redis.Set(ctx, claudeStoppedKey(turnID), userID, claudeStoppedTTL).Err()
}

// claudeTurnInterrupted reports whether the OWNER asked to stop this turn. The
// cross-pod marker's stored value must equal the streaming turn's owner —
// existence alone is not enough (a spoofed marker carries a different sub).
func claudeTurnInterrupted(turnID string, t *claudeTurn) bool {
	if t != nil {
		claudeTurnsMu.Lock()
		local := t.interrupted
		claudeTurnsMu.Unlock()
		if local {
			return true
		}
	}
	if turnID == "" || common.Redis == nil {
		return false
	}
	// Bounded: this runs on the streaming hot path per terminal event — a
	// wedged Redis must not stall the turn.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	owner, err := common.Redis.Get(ctx, claudeStoppedKey(turnID)).Result()
	if err != nil {
		return false
	}
	// The streaming pod holds the turn locally, so compare to its true owner.
	// If we somehow lack the local turn, refuse rather than trust the marker.
	return t != nil && owner == t.userID
}

// InterruptClaudeTurn asks the sandbox to stop a live turn cooperatively.
func InterruptClaudeTurn(ctx context.Context, turnID, userID string) error {
	// Local flag first (ownership-gated, same-pod fast path). The CROSS-POD
	// Redis marker is deliberately NOT set here — only after the sandbox
	// confirms this caller owns the turn (200), so a spoof attempt that the
	// sandbox 403s leaves no marker behind.
	markLocalStop(turnID, userID)

	body, _ := json.Marshal(map[string]any{
		"turn_id": turnID, "action": "interrupt", "user_id": userID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		claudeSandboxURL()+"/claude/control", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("claude sandbox unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("that turn belongs to another user")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sandbox control returned HTTP %d", resp.StatusCode)
	}
	// Ownership confirmed by the sandbox — now it's safe to broadcast the stop
	// to the (possibly different) pod that's streaming this turn.
	recordCrossPodStop(turnID, userID)
	return nil
}

// ── transport ───────────────────────────────────────────────────────────────

// streamClaudeCodeViaProxy sends the conversation to the claude-sandbox
// runner, reads its streaming NDJSON, and re-emits as SSE events.
// planOnly collapses the caller's permission_mode to the one value we are
// willing to forward. Anything unrecognised becomes "" — today's behaviour —
// rather than being passed through for the sandbox to interpret.
//
// The sandbox allowlists it again. That is not redundancy for its own sake:
// this value selects a CLI argv flag, and the bridge secret is shared across
// identity pods, so neither side gets to assume the other checked.
//
// Fail toward the RESTRICTIVE-looking answer being explicit: a typo'd "Plan"
// silently runs an ordinary, fully-privileged turn, which is why the response
// header is read back below instead of trusting that this was honoured.
func chatToolProfile() string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("CHAT_TOOL_PROFILE"))); v {
	case "", "core":
		return "core"
	case "safe", "all":
		return v
	default: // "off" or anything unrecognised: let the sandbox pick its default
		return ""
	}
}

func planOnly(mode string) string {
	if mode == "plan" {
		return "plan"
	}
	return ""
}

func streamClaudeCodeViaProxy(
	ctx context.Context,
	_ *gin.Context,
	userID string,
	role string, // caller role — super_admin gets the shared workspaces root
	messages []chatMessage,
	systemPrompt string,
	model string, // claude CLI --model alias or full claude-* id
	sessionID string, // optional claude session to resume (must be owned by userID)
	scope struct{ XpioRepo, ClusterID, DataApp string }, // working-context selection
	permissionMode string, // "plan" for a read-only planning turn; "" for today's behaviour
	emit func(map[string]any) bool,
) error {
	if model == "" {
		model = "sonnet"
	}
	tm := chatTimerFrom(ctx) // nil off the stream path; methods are nil-safe
	// Session continuity: resume the prior claude CLI session when the
	// client passes one back. Only sessions THIS user was previously
	// issued (recorded by recordClaudeSession below) are honored —
	// anything else is silently ignored and starts fresh, so a caller
	// can't graft someone else's transcript into their context.
	if sessionID != "" && !userOwnsClaudeSession(userID, sessionID) {
		sessionID = ""
	}
	tm.mark("session_check")
	cc := codeChatFrom(ctx) // a turn that can ask (me_chat_code.go); nil = as always
	patLife := claudeSandboxPATFresh
	if cc != nil {
		patLife = codeChatLongest
	}
	pat, err := claudeSandboxPATFor(userID, patLife)
	if err != nil {
		tm.report("sandbox_pat_error")
		return fmt.Errorf("sandbox credential mint failed: %w", err)
	}
	tm.mark("sandbox_pat")
	// Pre-assign the session UUID on a fresh run so the id is known BEFORE the
	// stream starts, instead of being scraped out of system/init.
	newSessionID := ""
	if sessionID == "" {
		newSessionID = uuid.NewString()
		recordClaudeSession(userID, newSessionID)
	}
	tm.mark("session_record")
	reqBody := map[string]any{
		"messages":        proxyMessages(messages),
		"model":           model,
		"system":          systemPrompt,
		"role":            role,
		"user_id":         userID,
		"session_id":      sessionID,
		"new_session_id":  newSessionID,
		"anthropic_token": pat,
		"xpio_repo":       scope.XpioRepo,
		"cluster_id":      scope.ClusterID,
		"data_app":        scope.DataApp,
		"permission_mode": planOnly(permissionMode),
	}
	// repo_ref moves the sandbox's working copy to this thread's branch
	// (cc/<thread>); only set for an app the caller owns (chatRepoRef).
	if ref := repoRefFrom(ctx); ref != "" {
		reqBody["repo_ref"] = ref
	}
	// Default MCP tool set for a chat turn: a small core (~2.6k tokens instead
	// of ~11k) with lumid_more_tools to widen it. Older sandbox images ignore
	// the field (they run the full safe set), so rollout order does not matter.
	// CHAT_TOOL_PROFILE=safe|all overrides it; "off" omits the field entirely.
	if tp := chatToolProfile(); tp != "" {
		reqBody["tool_profile"] = tp
	}
	if cc != nil {
		cc.fill(reqBody, messages, sessionID+newSessionID) // one of the two is empty
	}
	body, _ := json.Marshal(reqBody)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		claudeSandboxURL()+"/claude/stream", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))

	// The 15s heartbeat below only starts once the sandbox's response
	// headers arrive — but a cold start (pod scale-up, checkpoint restore)
	// can hold headers past an intermediary's idle timeout, killing the
	// turn before its first byte. Ping while Do() waits; joined before the
	// main loop resumes so emits stay serialized either way.
	headersDone := make(chan struct{})
	pingerDone := make(chan struct{})
	go func() {
		defer close(pingerDone)
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-headersDone:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if !emit(map[string]any{"type": "ping"}) {
					return
				}
			}
		}
	}()

	// No client-level timeout — the stream runs until claude finishes
	// (the sandbox enforces its own per-session hard timeout).
	tm.mark("encode")
	resp, err := http.DefaultClient.Do(req)
	close(headersDone)
	<-pingerDone
	tm.mark("sandbox_hdr")
	if err != nil {
		tm.report("sandbox_unreachable")
		return fmt.Errorf("claude sandbox unreachable at %s: %w", claudeSandboxURL(), err)
	}
	tm.report(fmt.Sprintf("sandbox_%d", resp.StatusCode))
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		// Typed so the client can back off and auto-retry instead of
		// rendering a failure card.
		emit(map[string]any{
			"type": "error", "code": "busy", "retry_after_s": 15,
			"message": "Claude Code sandbox is at capacity — try again in a minute",
		})
		return nil
	}
	if cc != nil && resp.StatusCode == http.StatusConflict {
		emit(cc.busyFrame(resp.Body))
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("claude sandbox returned HTTP %d", resp.StatusCode)
	}

	// The sandbox names this run; POST /me/agent/chat/interrupt targets it.
	turnID := resp.Header.Get("X-Turn-Id")
	var turn *claudeTurn
	if turnID != "" {
		turn = registerClaudeTurn(turnID, userID)
		defer unregisterClaudeTurn(turnID)
		if !emit(map[string]any{"type": "turn_id", "turn_id": turnID}) {
			return nil
		}
	}

	// Read back the posture the turn ACTUALLY ran under, and say so even when
	// it matches. The sandbox decodes its request body without
	// DisallowUnknownFields, so an image that predates permission_mode accepts
	// the field, ignores it, and returns a perfectly healthy 200 — a turn
	// running fully privileged while the UI shows a plan badge. For a feature
	// whose entire value is "it cannot write", the absence of an error is not
	// evidence; the echo is. An empty header means exactly that older image.
	if cc != nil {
		defer cc.end(emit)
		if !cc.begin(turnID, resp.Header.Get("X-Permission-Mode"), emit) {
			return nil
		}
	} else if requested := planOnly(permissionMode); requested != "" || resp.Header.Get("X-Permission-Mode") == "plan" {
		if !emit(map[string]any{
			"type":      "permission_mode",
			"mode":      resp.Header.Get("X-Permission-Mode"),
			"requested": requested,
		}) {
			return nil
		}
	}

	tr := newClaudeTranslator(userID, emit)
	tr.stopped = func() bool { return claudeTurnInterrupted(turnID, turn) }
	tr.cc = cc
	if turnID != "" {
		tr.onRunaway = func(steps int) {
			log.Printf("claude turn %s user=%s: runaway brake after %d search calls", turnID, userID, steps)
			// Mark it ours first, so the terminal event reads "stopped", not an
			// internal error; then ask the sandbox to stop cooperatively.
			markLocalStop(turnID, userID)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := InterruptClaudeTurn(ctx, turnID, userID); err != nil {
					log.Printf("claude turn %s: runaway interrupt: %v", turnID, err)
				}
			}()
		}
	}

	// Read lines on a goroutine so the main loop can also fire heartbeats.
	// All emit() calls stay on THIS goroutine — the SSE writer is not
	// safe for concurrent use.
	//
	// bufio.Reader, not bufio.Scanner: Scanner has a hard per-line ceiling
	// (we used to set 2 MiB), and a single oversized event — one big Read
	// result, a base64 image in a tool_result — made Scan() fail, stopped
	// the drain, and killed the rest of the turn.
	type lineRead struct {
		line string
		err  error
	}
	lines := make(chan lineRead, 64)
	readerDone := make(chan struct{})
	defer close(readerDone)
	go func() {
		// bufio.Scanner with a FINITE 16 MiB per-line cap. The prior
		// bufio.Reader.ReadString had no ceiling, so one newline-less multi-GB
		// line from a buggy/compromised sandbox could OOM identity (the auth
		// authority) — memory scaled with the largest single event × concurrent
		// turns. 16 MiB is comfortably above a base64 image in a tool_result yet
		// bounded; an over-long line surfaces as ErrTooLong and ends the turn.
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			select {
			case lines <- lineRead{sc.Text(), nil}:
			case <-readerDone:
				return
			}
		}
		err := sc.Err()
		if err == nil {
			err = io.EOF
		}
		select {
		case lines <- lineRead{"", err}:
		case <-readerDone:
		}
	}()

	// Long tool calls emit nothing for minutes; without a periodic byte an
	// idle-timeout in any intermediary drops the stream.
	beat := time.NewTicker(15 * time.Second)
	defer beat.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-beat.C:
			if !emit(map[string]any{"type": "ping"}) {
				return nil // client gone
			}

		case lr := <-lines:
			if line := strings.TrimSpace(lr.line); line != "" {
				var event map[string]any
				if err := json.Unmarshal([]byte(line), &event); err == nil {
					if !tr.handle(event) {
						return nil // client gone
					}
				}
			}
			if lr.err != nil {
				if lr.err == io.EOF {
					return nil
				}
				return lr.err
			}
		}
	}
}

// ── NDJSON → SSE translation ────────────────────────────────────────────────
//
// The claude CLI emits far more than we used to forward. Everything below is
// present in a real 2.1.x stream and was previously dropped on the floor:
// thinking deltas, content-block boundaries, streaming tool arguments,
// sub-agent lifecycle + attribution, context compaction, and the whole
// result telemetry payload.
//
// Held as a struct (rather than inline in the read loop) so a recorded
// stream can be replayed through handle() in a test without a live CLI —
// see claude-sandbox BUILD.md.

type claudeTranslator struct {
	cc     *codeChat // a turn that can ask: sees every event first; nil = as always
	userID string
	emit   func(map[string]any) bool
	// stopped reports whether the user asked to stop this turn. An interrupted
	// run ends as `error_during_execution`, which must NOT be shown as an
	// internal failure when the user pressed Stop.
	stopped func() bool
	// A failed turn produces TWO terminal events (the CLI's
	// error_during_execution, then the sandbox's synthesized non-zero exit) —
	// whether it reads as "stopped" or as an error, only the first terminal
	// notice may reach the client.
	sentTerminal bool

	// The runaway brake (2026-12-03, "harden the chatbox as a control plane"):
	// consecutive shell / file-search calls since the last Studio or LumidOS
	// tool (or a workspace edit). A chat asked for something no tool did once
	// spent ~60 such calls grepping the sandbox — and other sessions'
	// transcripts — before dying. At runawayLimit the turn is told why and
	// interrupted. onRunaway is set by the streamer (it knows the turn id).
	searchRun int
	braked    bool
	onRunaway func(steps int)

	toolNameByID map[string]string // tool_use id → name, for the later tool_result
	// tool_use id → arguments. The tool_result message carries none, so without
	// this a resumed/reordered stream reaches the client with no command or
	// path and every renderer falls back to a bare label.
	toolArgsByID map[string]map[string]any
	blockKind    map[string]string // scoped block index → "text"|"thinking"|"tool_use"
	blockToolID  map[string]string // scoped block index → tool_use id
	// system/task_* covers BOTH sub-agents (task_type local_agent) AND
	// backgrounded Bash commands (local_bash) — and only task_started carries
	// task_type, so the agent ids have to be remembered. Without this a
	// backgrounded `sleep` renders as a sub-agent panel.
	agentTasks map[string]bool
	// Unknown event kinds already logged for this turn, so a chatty new type
	// costs one line and not one per event. See noteUnknown.
	unknownSeen map[string]bool
}

// noteUnknown records a stream event this translator does not understand.
//
// All three switches below are allowlists that fall through to `return true`,
// so anything the CLI adds is read off the wire and dropped with no log, no
// counter and no passthrough. BUILD.md commits the sandbox to a MONTHLY CLI
// bump and stream-json is not formally versioned, so the vocabulary is expected
// to move — and until now nothing could tell us that it had. A capability could
// disappear from the chatbox and the only symptom would be a feature quietly
// not working.
//
// This is deliberately a log and not an emit: an unknown event is not something
// the user can act on, and inventing a client-visible error for it would make
// every CLI bump look like an outage. The turn is unaffected.
func (t *claudeTranslator) noteUnknown(where, kind string) {
	if kind == "" {
		kind = "(empty)"
	}
	if t.unknownSeen[where+"/"+kind] {
		return
	}
	t.unknownSeen[where+"/"+kind] = true
	log.Printf("claude translator: unhandled %s event %q (user=%s) — CLI vocabulary moved; see BUILD.md event-shape contract", where, kind, t.userID)
}

// runawayLimit is how many shell / file-search calls in a row a Studio chat
// turn may make without one Studio or LumidOS tool. Measured on real turns: a
// productive one interleaves them within a handful of calls; the runaway on
// 2026-12-03 made ~60 in a row.
const runawayLimit = 25

// searchTools are Claude Code's built-ins that explore the sandbox. Edits
// (Edit/Write/MultiEdit/NotebookEdit) are progress, not search, and reset the run.
var searchTools = map[string]bool{"Bash": true, "Grep": true, "Glob": true, "Read": true, "LS": true}

// noteToolForBrake counts one tool call; it reports true when the turn has just
// been braked (the caller stops processing the event).
func (t *claudeTranslator) noteToolForBrake(name string) bool {
	if t.braked {
		return false
	}
	if !searchTools[name] {
		t.searchRun = 0
		return false
	}
	t.searchRun++
	if t.searchRun < runawayLimit || (t.cc != nil && t.searchRun < codeChatSearchLimit) {
		return false
	}
	t.braked = true
	t.emit(map[string]any{"type": "error", "message": runawayWords(t.searchRun)})
	if t.onRunaway != nil {
		t.onRunaway(t.searchRun)
	}
	return false
}

// runawayWords is what the person reads when the brake stops a turn.
func runawayWords(steps int) string {
	return fmt.Sprintf("Stopped: the agent searched the sandbox %d times in a row without using a Studio tool, so it had likely lost its way. Ask again more specifically — name the app and workflow — or start a new chat.", steps)
}

func newClaudeTranslator(userID string, emit func(map[string]any) bool) *claudeTranslator {
	return &claudeTranslator{
		userID:       userID,
		emit:         emit,
		toolNameByID: map[string]string{},
		toolArgsByID: map[string]map[string]any{},
		blockKind:    map[string]string{},
		blockToolID:  map[string]string{},
		agentTasks:   map[string]bool{},
		unknownSeen:  map[string]bool{},
	}
}

// send attaches sub-agent attribution before emitting. parent_id is the
// parent Task's tool_use id: present on every event a sub-agent produced,
// absent on the main agent's own events.
func (t *claudeTranslator) send(m map[string]any, parentID string) bool {
	if parentID != "" {
		m["parent_id"] = parentID
	}
	return t.emit(m)
}

// blockRef scopes a content-block index by its owner. Block indices restart
// per message and a sub-agent streams concurrently with its parent, so the
// index alone is ambiguous.
func blockRef(parentID string, idx int) string {
	return fmt.Sprintf("%s#%d", parentID, idx)
}

func intField(m map[string]any, k string) int {
	f, _ := m[k].(float64)
	return int(f)
}

func (t *claudeTranslator) handle(event map[string]any) bool {
	parentID, _ := event["parent_tool_use_id"].(string)
	if t.cc != nil {
		if done, ok := t.cc.handle(t, event); done || !ok {
			return ok
		}
	}

	switch event["type"] {

	case "system":
		return t.handleSystem(event)

	case "stream_event":
		return t.handleStreamEvent(event, parentID)

	case "assistant":
		// Complete assistant message. Text and thinking already streamed as
		// deltas via stream_event, so only tool_use blocks are new here —
		// and only here do we have the fully-parsed argument JSON.
		if isPartial, _ := event["is_partial"].(bool); isPartial {
			return true
		}
		msg, _ := event["message"].(map[string]any)
		content, _ := msg["content"].([]any)
		for _, raw := range content {
			b, _ := raw.(map[string]any)
			if b["type"] != "tool_use" {
				continue
			}
			id, _ := b["id"].(string)
			name, _ := b["name"].(string)
			input, _ := b["input"].(map[string]any)
			t.toolNameByID[id] = name
			if input != nil {
				t.toolArgsByID[id] = input
			}
			if t.noteToolForBrake(name) {
				return false
			}
			if !t.send(map[string]any{
				"type": "tool_start",
				"id":   id,
				"name": name,
				"args": input,
			}, parentID) {
				return false
			}
		}

	case "user":
		// Tool results handed back to the model.
		msg, _ := event["message"].(map[string]any)
		content, _ := msg["content"].([]any)
		for _, raw := range content {
			b, _ := raw.(map[string]any)
			if b["type"] != "tool_result" {
				continue
			}
			id, _ := b["tool_use_id"].(string)
			isError, _ := b["is_error"].(bool)
			name := t.toolNameByID[id]
			if name == "" {
				name = id
			}
			out := map[string]any{
				"type":   "tool_call",
				"id":     id,
				"name":   name,
				"result": b["content"],
				"ok":     !isError,
			}
			// Echo the arguments back. tool_result has none, and the client
			// needs them to label the completed call.
			if args, ok := t.toolArgsByID[id]; ok {
				out["args"] = args
				delete(t.toolArgsByID, id)
			}
			// The CLI also ships a TYPED result alongside the flattened
			// content — Bash splits stdout/stderr and flags `interrupted`,
			// Task reports token/tool counts. Far richer than the string.
			//
			// Only on the main agent's own results: the `user` messages the
			// CLI forwards on a SUB-AGENT's behalf omit tool_use_result, so
			// nested tool cards get the flattened string only.
			if typed, ok := event["tool_use_result"]; ok && typed != nil {
				out["result_typed"] = typed
			}
			if !t.send(out, parentID) {
				return false
			}
		}

	case "result":
		return t.handleResult(event)
	default:
		tt, _ := event["type"].(string)
		t.noteUnknown("top-level", tt)
	}

	return true
}

func (t *claudeTranslator) handleSystem(event map[string]any) bool {
	sub, _ := event["subtype"].(string)
	switch sub {

	case "init":
		// Carries this run's session_id (authorizes a future --resume) plus
		// the full capability surface of the session.
		sid, _ := event["session_id"].(string)
		if sid != "" {
			recordClaudeSession(t.userID, sid)
			if !t.emit(map[string]any{"type": "claude_session", "session_id": sid}) {
				return false
			}
		}
		return t.emit(map[string]any{
			"type":            "capabilities",
			"model":           event["model"],
			"cwd":             event["cwd"],
			"permission_mode": event["permissionMode"],
			"tools":           event["tools"],
			"agents":          event["agents"],
			"skills":          event["skills"],
			"slash_commands":  event["slash_commands"],
			"version":         event["claude_code_version"],
		})

	case "status":
		// Upstream request state ("requesting"), for a liveness indicator.
		return t.emit(map[string]any{"type": "status", "status": event["status"]})

	case "thinking_tokens":
		// The CLI's OWN running estimate of reasoning tokens. The client had
		// been inferring this from text length at ~4 chars/token.
		return t.emit(map[string]any{
			"type":   "thinking_tokens",
			"tokens": event["estimated_tokens"],
			"delta":  event["estimated_tokens_delta"],
		})

	case "compact_boundary":
		// The CLI compacted its context mid-session.
		return t.emit(map[string]any{
			"type":    "compaction",
			"trigger": event["trigger"],
			"pre":     event["pre_tokens"],
		})

	// ── sub-agent lifecycle (Task tool) ──────────────────────────────────
	// task_id keys these events; tool_use_id ties them to the parent Task
	// tool call. The consumer correlates on EITHER, because these arrive on
	// a different channel than the assistant/user messages and the two are
	// not ordered relative to each other.

	case "task_started":
		taskID, _ := event["task_id"].(string)
		if tt, _ := event["task_type"].(string); tt != "local_agent" {
			// A backgrounded shell command, not a sub-agent. Forwarded under its
			// own name so the client can surface it later without mistaking it
			// for agent activity.
			return t.emit(map[string]any{
				"type":        "background_task",
				"task_id":     taskID,
				"tool_use_id": event["tool_use_id"],
				"description": event["description"],
				"task_type":   event["task_type"],
			})
		}
		t.agentTasks[taskID] = true
		return t.emit(map[string]any{
			"type":          "subagent_start",
			"task_id":       event["task_id"],
			"tool_use_id":   event["tool_use_id"],
			"subagent_type": event["subagent_type"],
			"description":   event["description"],
			"prompt":        event["prompt"],
		})

	case "task_progress":
		if id, _ := event["task_id"].(string); !t.agentTasks[id] {
			return true // background shell task — see task_started
		}
		return t.emit(map[string]any{
			"type":           "subagent_progress",
			"task_id":        event["task_id"],
			"tool_use_id":    event["tool_use_id"],
			"description":    event["description"],
			"last_tool_name": event["last_tool_name"],
			"usage":          event["usage"],
		})

	case "task_updated":
		if id, _ := event["task_id"].(string); !t.agentTasks[id] {
			return true // background shell task — see task_started
		}
		patch, _ := event["patch"].(map[string]any)
		return t.emit(map[string]any{
			"type":     "subagent_progress",
			"task_id":  event["task_id"],
			"status":   patch["status"],
			"end_time": patch["end_time"],
		})

	case "task_notification":
		if id, _ := event["task_id"].(string); !t.agentTasks[id] {
			return true // background shell task — see task_started
		}
		return t.emit(map[string]any{
			"type":        "subagent_done",
			"task_id":     event["task_id"],
			"tool_use_id": event["tool_use_id"],
			"status":      event["status"],
			"summary":     event["summary"],
			"usage":       event["usage"],
		})
	default:
		t.noteUnknown("system", sub)
	}
	return true
}

func (t *claudeTranslator) handleStreamEvent(event map[string]any, parentID string) bool {
	inner, _ := event["event"].(map[string]any)

	switch inner["type"] {

	case "content_block_start":
		cb, _ := inner["content_block"].(map[string]any)
		kind, _ := cb["type"].(string)
		idx := intField(inner, "index")
		ref := blockRef(parentID, idx)
		t.blockKind[ref] = kind
		if id, _ := cb["id"].(string); id != "" {
			t.blockToolID[ref] = id
		}
		if !t.send(map[string]any{
			"type": "block_start", "index": idx, "kind": kind,
		}, parentID) {
			return false
		}
		// thinking_start / thinking_stop are the event names the existing
		// client already understands from the direct-Anthropic path, so
		// reasoning renders with no client change.
		if kind == "thinking" {
			return t.send(map[string]any{"type": "thinking_start"}, parentID)
		}

	case "content_block_delta":
		delta, _ := inner["delta"].(map[string]any)
		idx := intField(inner, "index")
		switch delta["type"] {

		case "text_delta":
			if text, _ := delta["text"].(string); text != "" {
				return t.send(map[string]any{"type": "text", "delta": text}, parentID)
			}

		case "thinking_delta":
			if think, _ := delta["thinking"].(string); think != "" {
				return t.send(map[string]any{"type": "thinking", "delta": think}, parentID)
			}

		case "input_json_delta":
			// Tool arguments as they are generated. The complete args still
			// arrive on the assistant message; this only lets the UI show
			// the command materializing instead of an empty pending chip.
			if pj, _ := delta["partial_json"].(string); pj != "" {
				return t.send(map[string]any{
					"type":         "tool_args_delta",
					"id":           t.blockToolID[blockRef(parentID, idx)],
					"partial_json": pj,
				}, parentID)
			}

			// signature_delta is the opaque thinking attestation — nothing
			// to render, and it must not be shown as reasoning text.
		}

	case "content_block_stop":
		idx := intField(inner, "index")
		ref := blockRef(parentID, idx)
		kind := t.blockKind[ref]
		if !t.send(map[string]any{"type": "block_stop", "index": idx, "kind": kind}, parentID) {
			return false
		}
		delete(t.blockKind, ref)
		delete(t.blockToolID, ref)
		if kind == "thinking" {
			return t.send(map[string]any{"type": "thinking_stop"}, parentID)
		}

		// message_start / message_delta / message_stop carry no per-block
		// content we don't already have from the blocks themselves.
	default:
		if it, _ := inner["type"].(string); it != "message_start" && it != "message_delta" && it != "message_stop" {
			t.noteUnknown("stream_event", it)
		}
	}

	return true
}

func (t *claudeTranslator) handleResult(event map[string]any) bool {
	subtype, _ := event["subtype"].(string)
	isErr, _ := event["is_error"].(bool)

	if subtype == "success" && !isErr {
		// Turn telemetry: cost, wall/API duration, time-to-first-token,
		// turn count, and cache hit/creation split. Named turn_stats rather
		// than usage so it can't be confused with the per-user budget
		// `usage` event the direct-Anthropic path emits.
		return t.emit(map[string]any{
			"type":              "turn_stats",
			"cost_usd":          event["total_cost_usd"],
			"duration_ms":       event["duration_ms"],
			"duration_api_ms":   event["duration_api_ms"],
			"ttft_ms":           event["ttft_ms"],
			"num_turns":         event["num_turns"],
			"usage":             event["usage"],
			"model_usage":       event["modelUsage"],
			"permission_denies": event["permission_denials"],
		})
	}

	// A user-requested stop also lands here (the CLI reports an interrupted
	// turn as error_during_execution, and the sandbox then synthesizes a
	// non-zero-exit result). Report it as what it was, not as a failure.
	if t.stopped != nil && t.stopped() {
		if t.sentTerminal {
			return true
		}
		t.sentTerminal = true
		return t.emit(map[string]any{"type": "stopped"})
	}
	// Same double-terminal shape on a real failure: the second event is the
	// sandbox restating the first, not new information.
	if t.sentTerminal {
		return true
	}
	t.sentTerminal = true

	// Every non-success terminal state. Previously only the literal
	// subtype "error" was handled — which the sandbox synthesizes on a
	// non-zero exit — so the CLI's OWN failure subtypes fell through and
	// the turn silently reported success.
	msg, _ := event["result"].(string)
	// Why a turn ended badly was never recorded: error_during_execution carries its reason in `errors` (and
	// `terminal_reason`), which the person-facing words below do not use, so "stopped after 50 steps" could not be
	// told apart from a context overflow, a timeout or an API failure (2026-12-17). Log it, truncated; not shown.
	log.Printf("claude turn ended: user=%s subtype=%s is_error=%v num_turns=%v tool_calls=%d terminal_reason=%v errors=%s result=%s",
		t.userID, subtype, isErr, event["num_turns"], len(t.toolNameByID), event["terminal_reason"], clipForLog(event["errors"], 300), clipForLog(msg, 200))
	switch subtype {
	case "error_max_turns":
		if msg == "" {
			msg = "The agent reached its step limit before finishing."
		}
	case "error_during_execution":
		if msg == "" {
			msg = stoppedMidTurnWords(len(t.toolNameByID))
		}
	}
	if msg == "" {
		msg = "The Claude Code session ended unexpectedly (" + subtype + ")."
	}
	// Pool quota exhaustion surfaces as an Anthropic rate_limit_error inside
	// the CLI's error text — rewrite it to something actionable.
	low := strings.ToLower(msg)
	if strings.Contains(low, "rate_limit") || strings.Contains(low, "quota") {
		msg = "Pooled Claude quota reached — usage windows and reset times are at lum.id/code. " + msg
	}
	return t.emit(map[string]any{"type": "error", "message": msg})
}

// stoppedMidTurnWords says what an error_during_execution with no text from
// the CLI means to the person. After a long run of steps it is almost always a
// turn that outgrew its room (2026-12-03: a variant request with no right tool
// searched the sandbox for ~60 steps and ended as "stopped with an internal
// error", which told the person nothing they could act on).
func stoppedMidTurnWords(steps int) string {
	if steps >= 20 {
		return fmt.Sprintf("The agent stopped after %d steps without finishing an answer. A long search can run it out of room — ask again more narrowly, or start a new chat.", steps)
	}
	return "The agent stopped with an internal error."
}

// proxyMessages converts chatMessage slice to plain {role, content} maps.
// The sandbox claude-CLI path only carries plain text, so attachments must be
// PROMOTED INTO the prompt here — otherwise uploaded PDFs/docs are silently
// dropped and the model answers "I don't see a file". Documents are run through
// the same extractDocumentText (pdftotext/pandoc/openpyxl) the direct-Anthropic
// non-Claude branch uses; text files are inlined as fenced blocks. Images can't
// travel as text on this path — we leave a breadcrumb telling the user to switch
// to a direct Claude model for vision (only the latest user turn carries
// attachments; history messages arrive attachment-free, so no re-extraction).
func proxyMessages(msgs []chatMessage) []map[string]any {
	out := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		content := m.Content
		for _, a := range m.Attachments {
			switch a.Kind {
			case "document":
				name := a.Name
				if name == "" {
					name = "document"
				}
				text, extractor, err := extractDocumentText(a.Mime, a.DataB64)
				if err != nil {
					content += "\n\n[Attached document `" + name + "` (" + a.Mime + ") — extraction failed: " + err.Error() + "]"
					continue
				}
				content += "\n\nAttached document `" + name + "` (extracted via " + extractor + "):\n```\n" + text + "\n```"
			case "text":
				name := a.Name
				if name == "" {
					name = "attachment"
				}
				content += "\n\nAttached file `" + name + "`:\n```\n" + a.Text + "\n```"
			case "image":
				name := a.Name
				if name == "" {
					name = "image"
				}
				content += "\n\n[Attached image `" + name + "` — image analysis isn't available on Claude Code models; switch to a direct Claude model (e.g. Sonnet) for vision.]"
			}
		}
		out = append(out, map[string]any{
			"role":    m.Role,
			"content": content,
		})
	}
	return out
}

// ── POST /me/agent/chat/interrupt ───────────────────────────────────────────

// MeAgentChatInterrupt stops a live Claude Code turn cooperatively.
//
// The Stop button used to only abort the browser's fetch, which cancelled the
// request context and SIGKILLed the CLI process group — tearing the stream and
// discarding whatever the turn had done so far. Going through the sandbox's
// control channel instead lets the CLI finish its current tool, flush a real
// `result`, and persist session state, so the turn stays resumable.
func MeAgentChatInterrupt(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok || userID == "" {
		c.JSON(401, gin.H{"code": 401, "message": "unauthorized"})
		return
	}
	var body struct {
		TurnID string `json:"turn_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.TurnID == "" {
		c.JSON(400, gin.H{"code": 400, "message": "turn_id required"})
		return
	}
	// Shape/length guard: turn ids are `t-<token>` from the sandbox. Bounding
	// this keeps a hostile client from using it as an arbitrarily long Redis
	// key (claude:stopped:<turn_id>).
	if len(body.TurnID) > 80 || !claudeTurnIDRe.MatchString(body.TurnID) {
		c.JSON(400, gin.H{"code": 400, "message": "invalid turn_id"})
		return
	}
	// Ownership is enforced by the sandbox (403 on mismatch) and by the
	// owner-compared cross-pod marker; an unknown/finished turn is a no-op so
	// the Stop button is never a dead end.
	if err := InterruptClaudeTurn(c.Request.Context(), body.TurnID, userID); err != nil {
		c.JSON(502, gin.H{"code": 502, "message": err.Error()})
		return
	}
	c.JSON(200, gin.H{"code": 0, "message": "ok", "data": gin.H{"ok": true}})
}

// MeAgentAdminTenant — GET /me/agent/admin/tenant?user_id=<u>&path=<p>
//
// super_admin-only, read-only inspection of another tenant's checkpointed
// Claude Code state (~/.claude + workspace), served by the sandbox gateway's
// /admin/tenant endpoint. This REPLACES the retired super_admin
// shared-workspaces-root affordance (which was itself the cross-tenant read
// hole per-tenant isolation closes): inspection now goes through an audited
// endpoint over the checkpoint store, never a live shared-root pod.
//
// No path → JSON file listing; ?path=<name> → that file's content (capped).
// Audited on both sides (identity logs the admin sub; the gateway logs the read).
func MeAgentAdminTenant(c *gin.Context) {
	adminID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "auth required")
		return
	}
	if currentUserRole(c) != "super_admin" {
		fail(c, http.StatusForbidden, 1005, "super_admin required")
		return
	}
	target := c.Query("user_id")
	if target == "" {
		fail(c, http.StatusBadRequest, 1400, "user_id required")
		return
	}
	path := c.Query("path")
	u := claudeSandboxURL() + "/admin/tenant?user_id=" + url.QueryEscape(target)
	if path != "" {
		u += "&path=" + url.QueryEscape(path)
	}
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, u, nil)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "request build failed")
		return
	}
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
	req.Header.Set("X-Admin-Inspect", adminID) // audit: who inspected
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fail(c, http.StatusBadGateway, 1502, "sandbox unreachable")
		return
	}
	defer resp.Body.Close()
	log.Printf("me_agent: super_admin %s inspected tenant %s path=%q", adminID, target, path)
	c.Header("Content-Type", resp.Header.Get("Content-Type"))
	c.Status(resp.StatusCode)
	io.Copy(c.Writer, resp.Body)
}

// clipForLog renders v for a log line on one line, at most n runes.
func clipForLog(v any, n int) string {
	var s string
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		s = x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return "?"
		}
		s = string(b)
	}
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	if s == "" {
		return "-"
	}
	return s
}
