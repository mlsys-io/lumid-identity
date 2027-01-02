package handler

// /api/v1/me/agent/* — conversational shell. The "natural interaction"
// layer that replaces button-and-form crutches in the 5-tab dashboard.
//
// POST /api/v1/me/agent/chat
//   Body: {"messages": [{"role":"user","content":"..."}, ...]}
//   Returns: {"reply": "...", "tool_calls": [...], "usage": {...}}
//
// The user talks; the agent calls /me/* tools on their behalf. Same
// backend write surface that a hypothetical UI button would hit, just
// reached via natural-language intent instead of a click.
//
// Architecture:
//   1. We forward to Anthropic Messages API (api.anthropic.com/v1/messages)
//      with a system prompt + tools[] definitions + the user's
//      conversation history.
//   2. If Claude returns a tool_use block, we execute the tool locally
//      against the calling user's tenant root + the existing /me/*
//      handler logic, append the tool_result to the conversation, and
//      call Claude again. Loop until Claude returns a plain text block.
//   3. We track total tokens used + write to a usage_events row for
//      the per-user budget cap (P4 follow-up).
//
// Server-funded: every user's chat uses the operator's Anthropic key
// (ANTHROPIC_API_KEY env, or read from /home/webmaster/.api_keys/anthropic
// as a fallback). Per-user daily token budget enforcement lands as a
// follow-up — for now, every chat just hits the operator's account.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	anthropicEndpoint     = "https://api.anthropic.com/v1/messages"
	anthropicVersion      = "2023-06-01"
	anthropicModel        = "claude-haiku-4-5-20251001"
	maxToolLoopIterations = 50    // Claude Code parity — long refactors routinely need dozens of steps
	maxTokensPerTurn      = 16384 // default per-turn output cap; providers may override via maxOutputTokens
)

// ── Tool approval registry ──────────────────────────────────────────────────
// Before dispatching destructive tools, we pause and wait for the user to
// approve or deny via POST /api/v1/me/agent/chat/tool-approve.

var (
	toolApprovals    sync.Map                 // approval_id → chan bool
	sandboxSemaphore = make(chan struct{}, 6) // global cap: 6 concurrent bash sandboxes
	userSandboxMu    sync.Map                 // userID → chan struct{} (per-user cap: 1)
	userExecRateMu   sync.Mutex
	userExecCounts   = map[string][]int64{} // userID → slice of Unix timestamps (last 60s)
)

// runDispatchTools fire a real cycle of an installed loop (or a declared arm).
// They are NOT destructive — asking to "run X" must just run X, which is why
// they stay out of destructiveTools (see the note below). But nothing stopped
// the model from firing one the user never asked for: measured 2026-09-28, a
// Discuss click ("Analyze my strategy …") and a read-only question ("look at
// the backtest results … how many are real …") each made the chat call
// run_loop_now — an Analyze run and a backtest queued on the reader's install,
// no prompt. So in the INTERACTIVE stream they ask for approval unless the
// user's latest message itself asks to run something (userAskedToRun), or the
// user granted "Always". Non-interactive callers are unchanged: nobody is
// there to approve, and blocking them is the regression the note describes.
var runDispatchTools = map[string]bool{
	"run_loop":                true,
	"app_run":                 true,
	"agent_run":               true,
	"run_loop_now":            true,
	"dispatch_experiment_arm": true,
}

// runVerbs are the words that make a message a request to run. "analyze" is
// deliberately absent: it is also the NAME of a loop, and a question that says
// "analyze my strategy" is asking for a reading, not for a run.
var runVerbs = map[string]bool{
	"run": true, "rerun": true, "re-run": true, "dispatch": true, "fire": true,
	"launch": true, "execute": true, "trigger": true, "kick": true, "start": true,
	"restart": true, "retry": true, "queue": true,
}

// runNounLeads are words that, placed before a run verb, make it a NOUN: "the
// run", "last run", "why did this run fail". Those are questions about a run.
var runNounLeads = map[string]bool{
	"the": true, "a": true, "an": true, "this": true, "that": true, "these": true,
	"those": true, "last": true, "latest": true, "previous": true, "first": true,
	"next": true, "my": true, "your": true, "its": true, "each": true, "every": true,
	"which": true, "what": true, "of": true, "per": true, "one": true, "same": true,
	"failed": true, "dry": true, "test": true, "cold": true, "warm": true,
}

var runTokenSplit = regexp.MustCompile(`[^a-z0-9_-]+`)

// userAskedToRun reports whether the latest user message asks for a run: a
// run verb used as a verb (not preceded by a determiner that makes it a noun).
func userAskedToRun(msgs []chatMessage) bool {
	text := ""
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			text = strings.ToLower(msgs[i].Content)
			break
		}
	}
	toks := runTokenSplit.Split(text, -1)
	for i, t := range toks {
		if !runVerbs[t] {
			continue
		}
		if i > 0 && runNounLeads[toks[i-1]] {
			continue
		}
		return true
	}
	return false
}

// needsRunApproval: an interactive turn is about to dispatch a run the user
// did not ask for, and has no "Always" grant for it.
func needsRunApproval(name, userID string, msgs []chatMessage) bool {
	return runDispatchTools[name] && !userAskedToRun(msgs) && !hasToolGrant(userID, name)
}

// destructiveTools is the set of tool names that require user approval before
// execution. Includes both built-in mutating tools and LumidOS ops that push
// or run live state.
var destructiveTools = map[string]bool{
	"bash_exec":   true,
	"write_file":  true,
	"edit_file":   true,
	"multi_edit":  true,
	"app_push":    true,
	"app_install": true,
	// LQT mailbox strategy submission is a WRITE (deploys a strategy via the
	// strategy.deploy topic) — approval-gated like the other mutating tools.
	"lqt_mailbox_submit": true,
	// Phase 4 (app -> agent) canonical names. The old app_* names stay above
	// as aliases so in-flight clients/prompts keep working; both route to the
	// same LumidOS bridge handler (see agentToolAlias + dispatchTool).
	"agent_push":    true,
	"agent_install": true,
	// NOTE: running an ALREADY-INSTALLED workflow (run_loop / app_run /
	// agent_run / run_loop_now) is intentionally NOT gated. It is the core,
	// non-destructive action of the assistant — firing a one-shot cycle of a
	// loop the user already installed. Gating it forced an approval round-trip
	// that the tool-using model never completed, so "run X" never ran. Genuine
	// mutations (push/install/delete/billing/submit_workflow/live-trade) stay
	// gated below.
	"submit_workflow": true,
	"xp_ingest":       true,
	// C3 observability/action tools that mutate state.
	"review_action":  true,
	"app_config_set": true,
	// Generic app-ops mutations (operate any app from chat). Reads
	// (app_read/app_actions/show_app_surface/app_ui_get) are NOT gated.
	"app_action": true,
	"qa_call":    true,
	// App-surface authoring + run lifecycle (close the UI-only gaps). Writes
	// land only in the caller's OWN tenant install / advisory run markers.
	"app_ui_set":      true,
	"app_ui_generate": true,
	"run_promote":     true,
	"run_discard":     true,
	// Prompt editor writes (own tenant app only) + branch-with-intention.
	// Reads (app_prompt_list/app_prompt_get/search_run_log) are NOT gated.
	"app_prompt_set":   true,
	"app_prompt_reset": true,
	"branch_run":       true,
	// Admin control-plane writes (admin_users / admin_clusters reads are NOT gated).
	"admin_set_user_role":      true,
	"admin_set_user_status":    true,
	"admin_grant_access":       true,
	"admin_set_worker_pricing": true,
	// Account self-service writes (account_list_pat is NOT gated).
	"account_revoke_pat":  true,
	"account_set_profile": true,
	"delete_loop":         true,
	// Operator control-plane: remediation mutates live stack state (super_admin
	// only). operator_healthcheck is read-only and intentionally NOT gated.
	"operator_remediate": true,
	// Experiment DEFINITION and LIFECYCLE writes. Measured 2026-09-27: asked to
	// "run the arm called panel_of_seven" (an arm that did not exist), a chat
	// turn invented a seven-judge configuration, added it to the owner's live
	// judge_panel_parity experiment via add_experiment_arm, and queued five
	// paid scoring runs on it — no approval anywhere, because none of these
	// was gated. Changing what an experiment IS (define, add an arm, remove /
	// fork / conclude / delete / revert) now needs the user's yes. Running an
	// arm that is ALREADY declared (dispatch_experiment_arm) stays ungated, for
	// the same reason run_loop does: it is the ordinary action, not a mutation
	// of the experiment.
	"define_experiment":  true,
	"add_experiment_arm": true,
	"experiment_control": true,
	// App lifecycle and publishing (2026-12-03, "harden the chatbox as a
	// control plane"). These were ungated while far smaller writes (a prompt
	// edit, discarding one run) waited for a yes: a chat turn could uninstall
	// a whole app, fork or install one, put one on the public Marketplace —
	// or UNPUBLISH it, which on xp.io deletes the repository outright. Each
	// changes what the person owns or what others see, so each asks first.
	"install_app":       true,
	"uninstall_app":     true,
	"fork_app":          true,
	"publish_app":       true,
	"app_publish":       true,
	"agent_publish":     true,
	"app_unpublish":     true,
	"agent_unpublish":   true,
	"subscribe_to_bank": true,
}

// lumidosToolNames is the set of tool names dispatched to the LumidOS schedule
// server bridge (POST /api/v1/tools/invoke at LUMIDOS_URL).
var lumidosToolNames = map[string]bool{
	// Apps (legacy names — kept as aliases). Phase 4 introduces agent_* canonical
	// twins (registered via agentToolAlias below); both forward to the same
	// LumidOS bridge op, with the canonical name normalized back to app_* before
	// the POST (the schedule server still speaks app_*).
	"app_marketplace": true, "app_detail": true, "app_new": true, "app_templates": true,
	"app_install": true, "app_clone": true, "app_update": true, "app_validate": true,
	"app_list": true, "app_run": true, "app_publish": true, "app_push": true,
	"app_unpublish": true, "app_add_skill": true, "skill_search": true, "loop_metrics": true,
	// Phase 4 canonical agent_* names — accepted by the dispatcher; normalized
	// back to app_* on the wire by agentToolWireName().
	"agent_marketplace": true, "agent_detail": true, "agent_new": true, "agent_templates": true,
	"agent_install": true, "agent_clone": true, "agent_update": true, "agent_validate": true,
	"agent_list": true, "agent_run": true, "agent_publish": true, "agent_push": true,
	"agent_unpublish": true, "agent_add_skill": true,
	// Knowledge
	"xp_status": true, "xp_ask": true, "xp_agents": true, "xp_memories": true,
	"xp_ingest": true, "xp_feedback": true, "xp_new_agent": true, "xp_share": true,
	"xp_pull": true, "xp_clone": true, "xp_subscribe": true, "xp_remotes": true,
	"xp_publish": true, "xp_unpublish": true, "xp_marketplace": true,
	"xp_signals": true, "xp_subscriptions": true, "xp_learn": true,
	// Research
	"list_loops": true, "loop_status": true, "run_loop": true,
	"create_loop": true, "loop_history": true, "squeeze": true,
	"research_publish_workflow": true, "research_workflows": true,
	"research_clone_workflow": true, "research_unpublish_workflow": true,
	// Platform
	"submit_workflow": true, "list_workers": true, "optimize_workflow": true,
}

// agentToolAlias maps each Phase-4 canonical agent_* tool name to the legacy
// app_* name it aliases. Both names are advertised in the tool catalog and both
// dispatch to the same handler; the canonical name is normalized back to the
// legacy wire name before the LumidOS bridge POST (the schedule server still
// recognizes app_* only). Keeping the alias means in-flight clients/prompts
// that call app_* never break.
var agentToolAlias = map[string]string{
	"agent_marketplace": "app_marketplace",
	"agent_detail":      "app_detail",
	"agent_new":         "app_new",
	"agent_templates":   "app_templates",
	"agent_install":     "app_install",
	"agent_clone":       "app_clone",
	"agent_update":      "app_update",
	"agent_validate":    "app_validate",
	"agent_list":        "app_list",
	"agent_run":         "app_run",
	"agent_publish":     "app_publish",
	"agent_push":        "app_push",
	"agent_unpublish":   "app_unpublish",
	"agent_add_skill":   "app_add_skill",
}

// agentToolWireName normalizes a canonical agent_* tool name to the legacy
// app_* name the LumidOS schedule server understands. Non-aliased names pass
// through unchanged.
func agentToolWireName(name string) string {
	if legacy, ok := agentToolAlias[name]; ok {
		return legacy
	}
	return name
}

// lumidosURL returns the base URL of the LumidOS schedule server.
func lumidosURL() string {
	if u := os.Getenv("LUMIDOS_URL"); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://localhost:9100"
}

// dispatchLumidosTool POSTs to the schedule server's tool bridge and returns
// the result map. The schedule server runs the actual Python ops function.
// tenantSubHeader carries the CALLER's identity to the LumidOS tool server.
//
// Without it LumidOS resolves app bundles against the operator's own ~/.xp and
// finds nothing for a tenant, so every app tool answered "app not found" and
// the agent reported "I don't see any apps installed in your tenant" — for apps
// that were installed, healthy and listed by /me/apps. LumidOS's
// resolve_bundle_dir already searches ~/.tenants/<sub>/.xp when LUMID_TENANT_SUB
// is set; nothing on the wire was telling it which tenant was calling.
const tenantSubHeader = "X-Lumid-Tenant-Sub"

func dispatchLumidosTool(userID, name string, args map[string]any) (map[string]any, bool) {
	payload, _ := json.Marshal(map[string]any{"tool": name, "args": args})
	// 90s: ops tools walk the knowledge graph (xp_status on a large KG
	// measures ~35s) — 30s cut those off mid-flight.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		lumidosURL()+"/api/v1/tools/invoke", bytes.NewReader(payload))
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	req.Header.Set("Content-Type", "application/json")
	if userID != "" {
		req.Header.Set(tenantSubHeader, userID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// Say what is actually wrong, and what to do instead.
		//
		// This used to surface the raw Go dial error into a chat turn
		// ("lumidos unreachable: Post \"http://lumidos-server:9100/...\": dial
		// ..."), which a model reads as a transient blip: it retries, burns
		// another turn, and a student watching their first session sees a
		// stack-shaped string and silence. Measured 2026-08-29: the bridge is
		// not flaky, it is ABSENT — no `lumidos-server` Service exists in the
		// cluster, so all of these tools fail every time.
		//
		// Naming the alternative matters more than naming the fault: every app
		// operation the bridge fronts is also reachable through /me/apps and
		// the Studio Library, so a caller told that can finish the job instead
		// of retrying a hop that cannot come back inside this conversation.
		return map[string]any{
			"error":     "lumidos tool bridge unavailable (" + err.Error() + ")",
			"retryable": false,
			"hint": "The LumidOS tool bridge is not reachable from this deployment, so " +
				"app_*/agent_* tools cannot run. Do not retry them. Installing, listing and " +
				"inspecting apps still works through the /me/apps API and the Studio Library " +
				"page; use those, or tell the user to use the Library UI.",
		}, false
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return map[string]any{"error": "bad response from lumidos"}, false
	}
	ok, _ := out["ok"].(bool)
	return out, ok
}

// ── Per-user workspace root (path jail) ─────────────────────────────────────

// codebaseRoot() lives in admin_codebase_repos.go — the /proj tree as exposed
// inside the container (LUMID_CODEBASE_ROOT, /var/lib/lumid-codebase, or /proj).

// ownWorkspace is the caller's personal tenant workspace —
// /home/<operator>/.tenants/<userID>/ — holding .xp/apps, .xp/kg, .chats,
// etc. EVERY user (gemma4 or any model) has full read+write here; this is
// the single, consistent meaning of "your own workspace".
func ownWorkspace(userID string) string {
	return tenantRoot(userID)
}

// readRoot is where file READS are jailed. admin + super_admin can read the
// whole deployment codebase (/proj) — admin read-only (see writeRoot);
// everyone else is confined to their own tenant workspace. (admin+ also get
// an appBundlePath fallback in toolReadFile to read their own app bundles.)
func readRoot(userID, role string) string {
	switch role {
	case "super_admin", "admin":
		return codebaseRoot()
	default:
		return ownWorkspace(userID)
	}
}

// writeRoot is where WRITES and bash exec are jailed. Only super_admin may
// mutate the deployment codebase (/proj). EVERYONE ELSE — admin included —
// is confined to their OWN tenant workspace and can NEVER touch /proj: that
// is the "admin = read-only on the deployment workspace" guarantee. (Admins
// no longer write into the operator-shared ~/.xp/apps; their writes land in
// their own tenant dir, same as any other user.)
func writeRoot(userID, role string) string {
	switch role {
	case "super_admin":
		return codebaseRoot()
	default:
		return ownWorkspace(userID)
	}
}

// appBundlePath resolves a path that names an installed APP bundle (rather
// than a codebase path) for admin+ callers, so the chatbox agent can read an
// app's files by name when asked to debug it. Searches the operator-shared
// apps dir and the caller's own tenant apps dir — never another tenant's, so
// the workspace-isolation guarantee holds. Returns "" when not applicable.
func appBundlePath(userID, role, rawPath string) string {
	if role != "admin" && role != "super_admin" {
		return ""
	}
	roots := []string{
		filepath.Join(operatorHome(), ".xp", "apps"),
		tenantAppsDir(userID),
	}
	for _, root := range roots {
		if abs, err := jailPath(root, rawPath); err == nil {
			if _, statErr := os.Stat(abs); statErr == nil {
				return abs
			}
		}
	}
	return ""
}

// ownAppBundlePath resolves "<app>/<rel>" against an app the CALLER has
// installed, for any role, read-only: their own tenant install, else the
// published bundle materialised for them (materialiseTenantApp resolves via the
// caller's own install record). A non-admin's read_file was jailed to their
// workspace, so the chat grounded on an app could not read that app's own notes
// or spec — "read_file failed … the installed app is inaccessible to me", 15
// minutes, no proposal (Quant Research researcher, 2026-11-28). The operator's
// local copy (~/.xp/apps) is NOT consulted here: it can hold runtime state.
// Runtime/secret segments (.lumid, .git, .env*) are refused.
func ownAppBundlePath(userID, rawPath string) string {
	clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+rawPath)), "/")
	app, rel, _ := strings.Cut(clean, "/")
	if app == "" || app == "." || strings.Contains(app, "..") || !slugRe.MatchString(app) {
		return ""
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".lumid" || seg == ".git" || strings.HasPrefix(seg, ".env") {
			return ""
		}
	}
	dir := filepath.Join(tenantAppsDir(userID), app)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir = ""
		if common.DB != nil { // the install record lives there
			dir = materialiseTenantApp(userID, app)
		}
	}
	if dir == "" {
		return ""
	}
	abs, err := jailPath(dir, rel)
	if err != nil {
		return ""
	}
	if _, err := os.Stat(abs); err != nil {
		return ""
	}
	return abs
}

// ownAppOverlay is the caller's own saved edit of "<app>/<rel>" (notes, a
// workflow, the spec edited in Studio), which wins over the bundle copy.
func ownAppOverlay(userID, rawPath string) ([]byte, bool) {
	clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+rawPath)), "/")
	app, rel, _ := strings.Cut(clean, "/")
	if app == "" || rel == "" || !slugRe.MatchString(app) {
		return nil, false
	}
	b, deleted, found := appFileOverlay(userID, app, rel)
	if !found || deleted {
		return nil, false
	}
	return b, true
}

// jailPath resolves rawPath relative to the given root and ensures it cannot
// escape via symlinks or ".." traversal. Callers pick the root (readRoot for
// reads, writeRoot for writes/exec) so a read-only role can't write where it
// can read.
func jailPath(root, rawPath string) (string, error) {
	abs := filepath.Join(root, rawPath)
	abs = filepath.Clean(abs)
	// HasPrefix check needs a trailing separator so "/projfoo" doesn't pass as a
	// subpath of "/proj".
	if abs != root && !strings.HasPrefix(abs, root+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes workspace")
	}
	return abs, nil
}

// ── File tools ───────────────────────────────────────────────────────────────

func toolReadFile(userID, role, rawPath string) (map[string]any, bool) {
	abs, err := jailPath(readRoot(userID, role), rawPath)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	info, err := os.Stat(abs)
	if err != nil {
		// Fallback: the path may name an INSTALLED APP bundle (which lives
		// under ~/.xp/apps or the caller's tenant, not the /proj codebase).
		// Lets the chatbox agent read an app's xpcloud.yaml / ui / commands
		// by name (e.g. "lumid-gpu-rentals/xpcloud.yaml") when asked about it.
		if alt := appBundlePath(userID, role, rawPath); alt != "" {
			if ai, aerr := os.Stat(alt); aerr == nil {
				abs, info, err = alt, ai, nil
			}
		}
		// Any role: an app the caller installed — their saved edit first,
		// then the bundle.
		if err != nil {
			if b, ok := ownAppOverlay(userID, rawPath); ok {
				return map[string]any{"content": string(b), "path": rawPath, "truncated": false, "size": len(b)}, true
			}
			if alt := ownAppBundlePath(userID, rawPath); alt != "" {
				if ai, aerr := os.Stat(alt); aerr == nil {
					abs, info, err = alt, ai, nil
				}
			}
		}
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
	}
	// When a directory is passed, return a listing instead of failing.
	if info.IsDir() {
		entries, err := os.ReadDir(abs)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		lines := make([]string, 0, len(entries))
		var sampleChild string
		for _, e := range entries {
			if e.IsDir() {
				lines = append(lines, e.Name()+"/")
			} else {
				lines = append(lines, e.Name())
				if sampleChild == "" {
					sampleChild = e.Name()
				}
			}
		}
		// Suggest a real child file from this listing rather than a fixed
		// example, so the hint stays valid at any depth.
		hint := "This is a directory. Call read_file again with a specific file path inside it."
		if sampleChild != "" {
			hint = "This is a directory. Call read_file again with a specific file, e.g. '" +
				filepath.ToSlash(filepath.Join(rawPath, sampleChild)) + "'."
		}
		return map[string]any{
			"path":    abs,
			"is_dir":  true,
			"entries": lines,
			"hint":    hint,
		}, true
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	// 200 KB (~50K tokens) — the smallest model context in the registry is
	// minimax at 196K, so a single large read no longer needs the old 50 KB
	// cap that was tuned for tighter budgets.
	const maxBytes = 200 * 1024
	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	return map[string]any{
		"content":   string(data),
		"path":      abs,
		"truncated": truncated,
		"size":      len(data),
	}, true
}

func toolWriteFile(userID, role, rawPath, content string) (map[string]any, bool) {
	root := writeRoot(userID, role)
	abs, err := jailPath(root, rawPath)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	// Disk quota: 500 MB per user workspace
	if err := checkDiskQuota(root, int64(len(content))); err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	return map[string]any{"ok": true, "path": abs, "bytes": len(content)}, true
}

func toolEditFile(userID, role, rawPath, oldStr, newStr string, replaceAll bool) (map[string]any, bool) {
	abs, err := jailPath(writeRoot(userID, role), rawPath)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	original := string(data)
	if !strings.Contains(original, oldStr) {
		return map[string]any{"error": "old_string not found in file"}, false
	}
	n := 1
	updated := strings.Replace(original, oldStr, newStr, 1)
	if replaceAll {
		n = strings.Count(original, oldStr)
		updated = strings.ReplaceAll(original, oldStr, newStr)
	}
	if err := os.WriteFile(abs, []byte(updated), 0o644); err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	return map[string]any{"ok": true, "path": abs, "replacements": n}, true
}

// checkDiskQuota estimates usage in root and rejects if adding extraBytes would
// exceed 500 MB. Uses a fast du approximation.
func checkDiskQuota(root string, extraBytes int64) error {
	const limitBytes = 500 * 1024 * 1024
	// Best-effort: walk the directory tree
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	if total+extraBytes > limitBytes {
		return fmt.Errorf("disk quota exceeded (%.1f MB used of 500 MB)", float64(total)/(1024*1024))
	}
	return nil
}

// ── Bash sandbox ─────────────────────────────────────────────────────────────

// bashBlockedPhrases are literal substrings we reject before running any command.
var bashBlockedPhrases = []string{
	":(){ :|:", // fork bomb (catches : (){ :|:& };: and variants)
	"rm -rf /", // destructive rm (catches rm -rf /*)
	"mkfs",
	"dd if=/dev/zero",
	"shutdown",
	"reboot",
}

func toolBashExec(userID, role, command string, timeoutSec int) (map[string]any, bool) {
	if timeoutSec <= 0 || timeoutSec > 120 {
		timeoutSec = 30
	}
	for _, phrase := range bashBlockedPhrases {
		if strings.Contains(command, phrase) {
			return map[string]any{"error": "command blocked by safety policy"}, false
		}
	}

	// Rate limit: 6 executions per user per minute
	if !checkExecRateLimit(userID) {
		return map[string]any{"error": "execution rate limit: max 6 per minute"}, false
	}

	// Per-user concurrency: max 1 concurrent sandbox
	userSlot := make(chan struct{}, 1)
	actual, _ := userSandboxMu.LoadOrStore(userID, userSlot)
	slot := actual.(chan struct{})
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	default:
		return map[string]any{"error": "a sandbox is already running for your session"}, false
	}

	// Global concurrency cap
	select {
	case sandboxSemaphore <- struct{}{}:
		defer func() { <-sandboxSemaphore }()
	default:
		return map[string]any{"error": "sandbox slots full, try again shortly"}, false
	}

	cwd := writeRoot(userID, role)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	if role != "super_admin" {
		// Non-operator: this container has no docker/sandbox runtime (uid
		// 1000, userns disabled), so delegate to the in-cluster
		// claude-sandbox, which runs the command confined to the caller's
		// own workspace — netpol-locked pod, prlimit-fenced process.
		return bashViaSandboxBroker(ctx, userID, command, timeoutSec)
	}

	// super_admin (operator): run in this container's process space against
	// the codebase tree. Alpine ships /bin/sh, not bash — prefer bash when
	// present, fall back to sh.
	shell := "bash"
	if _, err := exec.LookPath("bash"); err != nil {
		shell = "sh"
	}
	cmd := exec.CommandContext(ctx, shell, "-c", command)
	cmd.Dir = cwd

	out, err := cmd.CombinedOutput()
	if len(out) > 100*1024 {
		out = out[:100*1024]
	}
	if err != nil {
		exitCode := -1
		if ctx.Err() == context.DeadlineExceeded {
			return map[string]any{"error": "timed out", "output": string(out)}, false
		}
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
			if exitCode == 137 {
				return map[string]any{"error": "sandbox killed (out of memory)", "output": string(out)}, false
			}
		}
		return map[string]any{"error": err.Error(), "exit_code": exitCode, "output": string(out)}, false
	}
	return map[string]any{"output": string(out), "exit_code": 0}, true
}

// bashViaSandboxBroker runs a non-super bash command on the in-cluster
// claude-sandbox (/sandbox/bash). The sandbox derives the workspace from
// user_id itself (client paths are never trusted) and confines execution
// there — netpol-locked pod, prlimit-fenced process. Returns the same
// {output, exit_code} shape as the in-container operator path.
func bashViaSandboxBroker(ctx context.Context, userID, command string, timeoutSec int) (map[string]any, bool) {
	payload, _ := json.Marshal(map[string]any{
		"user_id": userID,
		"command": command,
		"timeout": timeoutSec,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		claudeSandboxURL()+"/sandbox/bash", bytes.NewReader(payload))
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bridge-Secret", os.Getenv("LUMID_IDENTITY_BRIDGE_SECRET"))
	client := &http.Client{Timeout: time.Duration(timeoutSec+10) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return map[string]any{"error": "sandbox broker unreachable: " + err.Error()}, false
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return map[string]any{"error": "sandbox broker bad response: " + err.Error()}, false
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := out["error"].(string)
		if msg == "" {
			msg = fmt.Sprintf("broker HTTP %d", resp.StatusCode)
		}
		return map[string]any{"error": "sandbox: " + msg}, false
	}
	if e, _ := out["error"].(string); e != "" {
		return out, false
	}
	ec, _ := out["exit_code"].(float64)
	return out, ec == 0
}

func checkExecRateLimit(userID string) bool {
	userExecRateMu.Lock()
	defer userExecRateMu.Unlock()
	now := time.Now().Unix()
	ts := userExecCounts[userID]
	// Keep only entries within the last 60 seconds
	filtered := ts[:0]
	for _, t := range ts {
		if now-t < 60 {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) >= 6 {
		userExecCounts[userID] = filtered
		return false
	}
	userExecCounts[userID] = append(filtered, now)
	return true
}

// ── Approval gate ─────────────────────────────────────────────────────────────
// For destructive tools: emit tool_approval_required SSE, then block until
// the user approves or 30 s pass. The approval is delivered via a separate
// HTTP endpoint (MeAgentToolApprove).

// Cross-replica approval delivery.
//
// `toolApprovals` is a sync.Map — PER-POD memory. The SSE stream is one
// long-lived request pinned to the pod that registered the approval; the
// approve POST is a SEPARATE request the load balancer routes independently.
// With replicas=2 that is a coin flip: land on the other pod and LoadAndDelete
// finds nothing, the caller gets a 404, and the pod actually holding the
// stream waits out its full 10-minute timeout having never been told.
//
// Measured 2026-08-30 with an in-page probe teeing both sides: the UI posted
// the exact approval_id the server had emitted and still got 404, and walk
// outcomes were perfectly bimodal — 34-44s when the POST happened to land on
// the right pod, 297-298s (the whole budget) when it did not. Roughly half of
// all chat tool approvals were hanging for ten minutes with no error.
//
// This is the same defect the "always" grants already hit and already fixed by
// moving to Redis (see me_agent_grants.go: ".tool-grants.json flapped by
// replica"). The one-shot approval channel never made that migration.
//
// Redis is the carrier, not the store: the key exists so an approve POST on
// ANY pod can tell "pending somewhere" from "unknown or expired", and the
// pub/sub message carries the decision to whichever pod is blocked on it. With
// no Redis configured this degrades to exactly the old single-pod behaviour.
const approvalPendingTTL = 10 * time.Minute

func approvalKey(id string) string     { return "claude:approval:" + id }
func approvalChannel(id string) string { return "claude:approval-ch:" + id }

// requestApproval registers a pending approval and returns the channel plus a
// release func. The caller must call emit before reading from the channel, and
// must call release when it stops waiting (approved, timed out, or client
// gone) so the subscription and the Redis key do not outlive the turn.
func requestApproval(approvalID string) (chan bool, func()) {
	ch := make(chan bool, 1)
	toolApprovals.Store(approvalID, ch)

	if common.Redis == nil {
		return ch, func() { toolApprovals.Delete(approvalID) }
	}

	setCtx, setCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	_ = common.Redis.Set(setCtx, approvalKey(approvalID), "pending", approvalPendingTTL).Err()
	setCancel()

	subCtx, subCancel := context.WithCancel(context.Background())
	sub := common.Redis.Subscribe(subCtx, approvalChannel(approvalID))
	go func() {
		defer sub.Close()
		m, err := sub.ReceiveMessage(subCtx)
		if err != nil {
			return // released, or the connection went away
		}
		// LoadAndDelete so a decision arriving on both paths (local POST and
		// pub/sub) can only be delivered once.
		if c, ok := toolApprovals.LoadAndDelete(approvalID); ok {
			select {
			case c.(chan bool) <- (m.Payload == "1"):
			default:
			}
		}
	}()

	return ch, func() {
		subCancel()
		toolApprovals.Delete(approvalID)
		delCtx, delCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = common.Redis.Del(delCtx, approvalKey(approvalID)).Err()
		delCancel()
	}
}

// MeAgentToolApprove — POST /api/v1/me/agent/chat/tool-approve
// Body: {"approval_id": "...", "approved": true, "always": false, "tool": ""}
// Unblocks the pending tool dispatch in the SSE stream. When always=true
// (and approved), the named tool is added to the caller's persistent
// grant list — future calls skip the approval gate entirely. Grants are
// per-user and revocable via DELETE /me/agent/tool-grants/:name.
func MeAgentToolApprove(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body struct {
		ApprovalID string `json:"approval_id"`
		Approved   bool   `json:"approved"`
		Always     bool   `json:"always,omitempty"`
		Tool       string `json:"tool,omitempty"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.ApprovalID == "" {
		fail(c, http.StatusBadRequest, 1400, "approval_id required")
		return
	}
	// LoadAndDelete is atomic — two concurrent approve POSTs for the same id
	// can't both Load-then-send (which would block the second forever on the
	// cap-1 channel and leak a goroutine). The loser gets the 404 below.
	ch, ok := toolApprovals.LoadAndDelete(body.ApprovalID)
	if !ok {
		// NOT OURS — it may belong to another replica holding the SSE stream.
		// DEL is atomic and returns the number of keys removed, so exactly one
		// concurrent POST can win and publish; the losers (and genuinely
		// unknown or expired ids) fall through to the 404 below.
		if common.Redis != nil {
			rctx, rcancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			n, derr := common.Redis.Del(rctx, approvalKey(body.ApprovalID)).Result()
			if derr == nil && n > 0 {
				if body.Approved && body.Always && (destructiveTools[body.Tool] || runDispatchTools[body.Tool]) {
					_ = grantTool(userID, body.Tool)
				}
				payload := "0"
				if body.Approved {
					payload = "1"
				}
				perr := common.Redis.Publish(rctx, approvalChannel(body.ApprovalID), payload).Err()
				rcancel()
				if perr == nil {
					c.JSON(http.StatusOK, gin.H{"ok": true})
					return
				}
				log.Printf("[me-agent] approval publish failed id=%s err=%v", body.ApprovalID, perr)
				fail(c, http.StatusInternalServerError, 1500, "could not deliver approval")
				return
			}
			rcancel()
		}
		fail(c, http.StatusNotFound, 1404, "approval not found (may have timed out)")
		return
	}
	if body.Approved && body.Always && (destructiveTools[body.Tool] || runDispatchTools[body.Tool]) {
		_ = grantTool(userID, body.Tool)
	}
	// Non-blocking send: if the waiting stream already gave up (10-min timeout
	// or client disconnect), there's no reader — don't block this request.
	select {
	case ch.(chan bool) <- body.Approved:
	default:
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// llmProvider describes an upstream LLM endpoint that speaks
// Anthropic's /v1/messages wire format (including streaming SSE
// events). New options just need an entry here — the tool-use loop
// + stream parser don't change.
type llmProvider struct {
	id            string // stable id passed from the frontend
	displayName   string // human label (e.g. "Claude Haiku 4.5")
	endpoint      string // upstream URL
	upstreamModel string // the model name sent to the upstream API
	authHeader    string // "x-api-key" (Anthropic) | "Authorization" (kv.run)
	authPrefix    string // "" (Anthropic) | "Bearer " (kv.run)
	keyFn         func() (string, error)
	// addAnthropicVersion — Anthropic's API needs the "anthropic-version"
	// header; kv.run's /v1/messages does not. Set to true for Anthropic.
	addAnthropicVersion bool
	// supportsVision — can read `image` content blocks.
	//
	// VERIFY THIS AGAINST THE GATEWAY, NOT AGAINST MEMORY. It named gemma4 for
	// months after gemma4 was replaced (gemma4 -> qwen3.8-27b ->
	// deepseek-v4-flash), and the true/false stayed on the chip rather than
	// following the model — so the product sent every image to a text-only
	// backend, which answered 400, while the model that could read images was
	// flagged false. The self-serve check is one request:
	//
	//   curl $LUMID_LLM/v1/chat/completions -d '{"model":"<id>", "messages":
	//     [{"role":"user","content":[{"type":"text","text":"colour?"},
	//      {"type":"image_url","image_url":{"url":"data:image/png;base64,..."}}]}]}'
	//
	// A model without an mmproj answers 400 "is not a multimodal model".
	// autoRouteForTurn routes an image turn to the FIRST chip with this set, so
	// a wrong true here captures every image in the product.
	supportsVision bool
	// minRole — minimum role allowed to SELECT this provider in the panel.
	// "" / "user" = everyone; "admin"; "super_admin". Policy: gemma4 for
	// all, minimax for admin+, claude (Anthropic) for super_admin only.
	minRole string
	// maxOutputTokens — per-turn output cap (the `max_tokens` field). 0 →
	// the global maxTokensPerTurn default. The in-cluster GPU models have
	// huge context (gemma4 262K, minimax 196K — verified via
	// GET kv.run:5000/v1/models) and no per-call charge, so they get a far
	// larger budget than the cost-bounded Anthropic default. A too-small cap
	// is the main cause of truncated structured output (JSON/YAML cut mid-doc).
	maxOutputTokens int
	// dailyBudgetTokens — per-user 24h cap for THIS provider, in input+output
	// tokens. 0 → the global dailyTokenBudget() default; <0 → no cap. Local
	// GPU models are free at the margin, so they carry a generous backstop
	// rather than the tight Anthropic-cost default.
	dailyBudgetTokens int
	// simpleTools — always send this model Studio's curated SIMPLE tool set
	// (simpleModeTools) instead of the full catalog, whatever view the caller is in.
	// For small on-prem models where the full catalog (~121 tools, ~14k tokens, ~90%
	// of every turn's prefix) makes the first turn of a chat slow: Flint on the n5-max
	// Strix Halo box prefills ~950 tok/s, so a ~17.5k-token prefix cost ~18 s before the
	// first token. Applied after the role filter (it can only narrow), and to the
	// provider actually serving the turn (i.e. after autoRouteForTurn).
	simpleTools bool
}

// First entry is the default (defaultProvider() returns llmProviders[0]).
// Order: in-cluster GPU first (no per-call API charge to Anthropic, the
// fleet is already paid for), Anthropic as the hosted fallback.
var llmProviders = []llmProvider{
	{
		// deepseek-v4-flash — default. Served by the in-cluster lumid-llm gateway
		// (LUMID_LLM_BASE, default http://lumid-llm:8088), which speaks the
		// Anthropic /v1/messages API incl. SSE. Model id from
		// GET lum.id/llm/v1/models. Reasoning model (emits thinking deltas,
		// handled by the SSE parser). The old kv.run:5000 endpoint is dead.
		//
		// The id was "kvrun-gemma4" long after Gemma-4 was retired, because it is
		// persisted in personas' preferred_model and referenced by the UI and e2e
		// suites — renaming it would have orphaned every saved selection. It is
		// now the honest id; `kvrun-gemma4` lives on in modelIDAliases, so saved
		// selections and the UI/e2e references still resolve here. Upstream moved
		// Gemma-4 -> Qwen3.8-27B -> DeepSeek-V4-Flash. 512K context (deployed
		// ceiling on the current H100 backend as of 2026-08-30; the model is
		// architecturally trained up to 1M via YaRN, but 512K is the highest
		// validated safe under real concurrent load on this hardware).
		//
		// KEEP upstreamModel IN SYNC WITH THE GATEWAY. A retired id does NOT fail
		// loudly: LUMID_LLM_BACKENDS is an allowlist but unknown ids fall through
		// to the OpenRouter catch-all, so a stale value here silently bills
		// OpenRouter and can return an empty completion instead of erroring.
		// 2026-10-27: DeepSeek-V4-Flash RETIRED -> DeepSeek-V4.1-Flash (vLLM TP4
		// on NUS s0's 4x H200, 1M ctx). The old id resolves via modelIDAliases.
		// SERVING, 2026-11-25: NUS SoC serves deepseek-v4.1-flash, qwen3.8-27b and
		// qwen3.8-flash-next at tier 0 (claude-proxy-soc relay). The only on-prem
		// route left is deepseek's tier-1 fallback on the office GX10 TP4 ring, so
		// the chip names no longer say "Lumid GPU" (the operator: "we don't serve
		// deepseek and qwen on prem now, deepseek fallback only"). Older notes below
		// that describe s0 / luyao1 / gmk backends are history, not today's routing.
		id:                  "deepseek-v4.1-flash",
		displayName:         "DeepSeek-V4.1-Flash (Chat)",
		endpoint:            lumidLLMBase() + "/v1/messages",
		upstreamModel:       "deepseek-v4.1-flash",
		authHeader:          "Authorization",
		authPrefix:          "Bearer ",
		keyFn:               kvrunPAT,
		addAnthropicVersion: false,
		// NOT multimodal. Measured against the live gateway 2026-09-16:
		//   POST /llm/v1/chat/completions {model: deepseek-v4-flash, image_url}
		//   -> 400 "deepseek-v4-flash is not a multimodal model"
		// The flag read true and its comment said "verified via lumid-llm" — of
		// GEMMA4, which this chip replaced (gemma4 -> qwen3.8-27b ->
		// deepseek-v4-flash). The flag outlived the model it described.
		// autoRouteForTurn sends an image turn to the FIRST vision provider, so
		// this chip captured every image in the product and answered 400 to all
		// of them, while the one model that can actually read an image sat
		// flagged false below.
		supportsVision:    false,
		minRole:           "user", // the default for everyone (served by NUS SoC; see SERVING above)
		maxOutputTokens:   16384,  // 512K ctx, free local GPU — let answers/structured output run
		dailyBudgetTokens: -1,     // free local GPU; the 6000/min gateway rate-limit is the abuse guard
	},
	{
		// qwen3.8-27b — DUAL PURPOSE: the general chat chip AND the INDEPENDENT
		// judge seat for app scoring panels (paired with deepseek-v4-flash as
		// seat 1 by mbb-consultant's judge_panel, median of 2,
		// panel_min_agreement 2 — the judge must not be the same model as the
		// analyst, and deepseek is this table's default/analyst provider).
		//
		// PROMOTED 2026-09-01 from admin-only to everyone, replacing the removed
		// glm-5.3-flash chip in the roster (same purge that dropped qwen3.6-* and
		// GLM from LUMID_LLM_OPENROUTER_MODEL_MAP — see lumid-llm.yaml). Real
		// on-prem backend now (luyao1 RTX 5090, tier=0, 376000 ctx / parallel=8,
		// stress-tested clean), same trigger condition that flipped GLM's role
		// gate open on 2026-08-27 and, later, its poolEnforced flag.
		//
		// upstreamModel is the BARE id, not "qwen/qwen3.8-27b" — THIS WAS A REAL
		// BUG, found while wiring this promotion. LUMID_LLM_BACKENDS keys the
		// local luyao1 backend under the bare "qwen3.8-27b"; the namespaced
		// spelling has no local match in resolve(), so every request through this
		// chip fell straight through to OpenRouter and NEVER reached the GPU that
		// was deployed and stress-tested the same day. Fixed by sending the bare
		// id here, matching deepseek's own pattern. The namespaced spelling still
		// works as an OpenRouter overflow destination (see lumid-llm.yaml) and is
		// still what me_agent_app_judge.go's resolveJudgeSeat / the LumidOS SDK
		// accept as an alternate caller-facing spelling — only THIS chip's wire
		// value changed.
		//
		// dailyBudgetTokens is FINITE even though the primary backend is our own
		// hardware — same reasoning the GLM row used to carry: the ladder is
		// local GPU -> OpenRouter overflow with only ONE physical tier, so a
		// request arriving while the 8 slots are saturated IS billed. Sized in
		// TURNS, not a round number, mirroring GLM's own sizing note: 1.5M is
		// ~200 Simple-view turns or ~90 full-tool-catalog turns — a real working
		// day — at a worst case of every turn overflowing.
		//
		// KEEP upstreamModel IN SYNC WITH THE GATEWAY — see the deepseek note above.
		id:                  "lumid-qwen38-27b",
		displayName:         "Qwen3.8-27B (Chat)",
		endpoint:            lumidLLMBase() + "/v1/messages",
		upstreamModel:       "qwen3.8-27b",
		authHeader:          "Authorization",
		authPrefix:          "Bearer ",
		keyFn:               kvrunPAT,
		addAnthropicVersion: false,
		// THE ONLY CHIP THAT CAN ACTUALLY READ AN IMAGE. Measured against the
		// live gateway 2026-09-16: the same image that made deepseek-v4-flash
		// answer 400 "is not a multimodal model" was described correctly here.
		// It ships with an mmproj; deepseek-v4-flash does not.
		supportsVision:    true,
		minRole:           "user", // everyone, like deepseek
		maxOutputTokens:   8192,   // matches skills/llm.py's gateway floor
		dailyBudgetTokens: 1_500_000,
	},
	{
		// Qwen3.8-Flash-Next (125B-A6B MoE) on gmk via Gufo 0.30, lum.id/llm `qwen3.8-flash-next`
		// (added 2026-11-06). 4 sessions x 32k context on one Strix Halo box; measured c1 55 tok/s,
		// c4 22.4 tok/s/stream. The 32k window is why simpleTools is on: the full catalog is ~15k
		// tokens of every turn's prefix. Reads images (BF16 mmproj; verified red/blue test image).
		// No OpenRouter fallback, so a saturated box queues rather than bills: dailyBudgetTokens -1.
		id:                  "lumid-flash-next",
		displayName:         "Qwen3.8 Flash-Next (Chat)",
		endpoint:            lumidLLMBase() + "/v1/messages",
		upstreamModel:       "qwen3.8-flash-next",
		authHeader:          "Authorization",
		authPrefix:          "Bearer ",
		keyFn:               kvrunPAT,
		addAnthropicVersion: false,
		supportsVision:      true,
		minRole:             "user",
		maxOutputTokens:     4096, // matches claude-proxy's flashNextBudgetCeiling; 32k window
		dailyBudgetTokens:   -1,   // on-prem only, never billed
		simpleTools:         true,
	},
	// claude-code-* — real Claude Code sessions in the in-cluster
	// claude-sandbox, model access through the POOLED account proxy with a
	// per-user ephemeral PAT. minRole mirrors the pool's own model matrix
	// (user→sonnet, admin→+opus, super_admin→+fable) and the pool's 5h/7d
	// per-user quota is the SINGLE limiter — dailyBudgetTokens -1 here so
	// identity's daily budget doesn't double-count the same tokens.
	{
		id:                "claude-code-sonnet",
		displayName:       "Claude Sonnet (Code)",
		endpoint:          "",       // no HTTP endpoint — subprocess via sandbox
		upstreamModel:     "sonnet", // claude CLI --model alias
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "admin", // consumes the shared Claude pool quota
		dailyBudgetTokens: -1,
	},
	{
		id:                "claude-code-opus",
		displayName:       "Claude Opus (Code)",
		endpoint:          "",
		upstreamModel:     "opus", // claude CLI --model alias
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "admin", // pool: opus = admin+
		dailyBudgetTokens: -1,
	},
	{
		id:                "claude-code-fable",
		displayName:       "Claude Fable 5 (Code)",
		endpoint:          "",
		upstreamModel:     "claude-fable-5", // full id — CLI has no fable alias
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "super_admin", // by ROLE; a pool allow_fable grant opens it to anyone (providerPoolAllowed, mirrors claude-proxy modelAllowed)
		dailyBudgetTokens: -1,
	},
	// REMOVED 2026-08-28: claude-code-kimi (kimi-k3) and claude-code-glm
	// (z-ai/glm-5.2). Both were DEAD CHIPS — advertised in the picker, selectable
	// by an admin, and refused on every call.
	//
	// The mechanism: they route through claude-proxy's oaicompat path, where
	// denyExternalModelForRole refuses any non-Anthropic model that is not in
	// SELF_HOSTED_MODELS. That list is "deepseek-v4-flash,glm-5.3-flash" — so
	// kimi-k3 and z-ai/glm-5.2 were denied for ALL roles, admin included. The
	// chips existed only to produce a 403.
	//
	// If either is wanted back, adding the chip is NOT enough: the id has to go
	// into SELF_HOSTED_MODELS on claude-proxy first, which is a deliberate
	// decision to carry an external bill, not a picker entry.
	{
		// Claude Code HARNESS on our own GPU — the "lumid-llm/<model>" prefix
		// tells claude-sandbox to run the full agentic loop (Bash/Edit/Todo in
		// the user's workspace) against an in-house model instead of the pool.
		// Zero Anthropic quota, free at the margin.
		//
		// The id says qwen35 and the model is deepseek-v4-flash. The id is kept
		// because it is PERSISTED (personas, saved chats) — same reason
		// kvrun-gemma4 outlived Gemma-4 — and the upstream is deepseek because
		// qwen could not work here, twice over:
		//
		//   1. claude-sandbox strips the prefix and sends the BARE model to
		//      claude-proxy (selectBackend: "BOTH go through claude-proxy"),
		//      where denyExternalModelForRole permits exactly one non-Anthropic
		//      model — whatever SELF_HOSTED_MODELS names, which is
		//      deepseek-v4-flash. A qwen id was refused for EVERY role,
		//      admins included, by deliberate policy: an external bill must not
		//      be runnable on a model we do not host.
		//   2. `qwen3.6-35b-a3b` stopped resolving at lumid-llm anyway when
		//      those models moved to OpenRouter and gained a `qwen/` prefix.
		//
		// So this chip was offered to every ordinary user (minRole "user") and
		// could never answer. deepseek-v4-flash is the in-house model this lane
		// was reaching for, and it is the one claude-proxy allows.
		id:             "claude-code-qwen35",
		displayName:    "DeepSeek-V4.1-Flash (Code)",
		endpoint:       "",
		upstreamModel:  "lumid-llm/deepseek-v4.1-flash",
		authHeader:     "",
		authPrefix:     "",
		keyFn:          claudeCodeKeyFn,
		supportsVision: false,
		// Everyone (2026-12-01, operator: "user can get deepseek"): the Studio chat
		// is Claude Code only, and DeepSeek is what users chat on. claude-proxy
		// allows the id for any role; OpenRouter overflow follows the user's own
		// pool (X-Lumid-Openrouter), so it stays on our GPUs unless a pool allows it.
		minRole:           "user",
		dailyBudgetTokens: -1,
	},
	// REMOVED 2026-09-01: claude-code-glm53 (glm-5.3-flash). Part of the same
	// purge that dropped qwen3.6-* and GLM from LUMID_LLM_OPENROUTER_MODEL_MAP —
	// GLM's local s0 backend was already retired 2026-08-29, so this chip had
	// been running almost entirely on metered OpenRouter tokens (see its own
	// removed comment below, kept for the pattern claude-code-qwen38 follows).
	// If GLM is wanted back, re-adding this chip is NOT enough — the id has to
	// go back into SELF_HOSTED_MODELS on claude-proxy AND LUMID_LLM_OPENROUTER_MODEL_MAP
	// first, same caveat the claude-code-kimi/claude-code-glm removal note above
	// already states for that pair.
	{
		// Qwen3.8-27B in the Claude Code harness. Added 2026-09-01, PARITY with
		// how deepseek and (the now-removed) glm-5.3-flash harness chips were
		// built: a claude-proxy SELF_HOSTED_MODELS entry, a modelProfile
		// (qwenProfile in oaicompat.go), and this chip.
		//
		// Permitted because SELF_HOSTED_MODELS on claude-proxy now names
		// qwen3.8-27b, the same gate every non-Anthropic model in this lane
		// passes through (denyExternalModelForRole).
		//
		// UNLIKE glm-5.3-flash's removed chip: qwen3.8-27b has a REAL tier-0
		// local backend (luyao1 RTX 5090, 376000 ctx / parallel=8), not a
		// CPU-only ladder with no tier-0 — so this lane should run mostly free
		// at the margin rather than "almost entirely on metered tokens" the way
		// GLM's chip did. dailyBudgetTokens stays finite anyway: the ladder is
		// still local -> OpenRouter overflow with only one physical tier, so a
		// turn arriving while all 8 slots are busy IS billed, same guard as the
		// plain chat chip above.
		//
		// Tool-calling smoke-tested live 2026-09-01 through claude-proxy with a
		// real tool definition — proper `tool_use` block, structured input,
		// no prose fallback needed (see qwenProfile's own comment in
		// claude-proxy for the full result). Unlike GLM, this lane does not
		// need a prose-extraction workaround.
		id:                "claude-code-qwen38",
		displayName:       "Qwen3.8-27B (Code)",
		endpoint:          "",
		upstreamModel:     "lumid-llm/qwen3.8-27b",
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "user",
		dailyBudgetTokens: 1_500_000, // finite: still one physical tier, overflow is billed
	},
	{
		// Qwen3.8-Flash-Next in the Claude Code harness (2026-11-06). Same wiring as
		// claude-code-qwen38: claude-sandbox strips "lumid-llm/" and claude-proxy permits the bare
		// id because SELF_HOSTED_MODELS names it (deploy_infra #421; flashNextProfile, 4096-token
		// budget ceiling). Caveat: 32k context per session, so long agent sessions hit the window.
		id:                "claude-code-flash-next",
		displayName:       "Qwen3.8 Flash-Next (Code)",
		endpoint:          "",
		upstreamModel:     "lumid-llm/qwen3.8-flash-next",
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "user",
		dailyBudgetTokens: -1, // on-prem only, never billed
	},
	{
		// Qwen4-35B-A3B in the Claude Code harness (2026-12-04, operator: "add qwen4:35b ... lum.id/code").
		// Served by NUS SoC (soclaas `qwen4:35b`, 1M context, reasoning) through the claude-proxy-soc relay;
		// lum.id/llm `qwen4-35b`, claude-proxy SELF_HOSTED_MODELS names it (deploy_infra #671). Same wiring
		// as claude-code-flash-next: claude-sandbox strips "lumid-llm/". Tool calls verified through
		// lum.id/claude (tool_use block, stop_reason tool_use). No OpenRouter fallback, never billed.
		id:                "claude-code-qwen4",
		displayName:       "Qwen4-35B (Code)",
		endpoint:          "",
		upstreamModel:     "lumid-llm/qwen4-35b",
		authHeader:        "",
		authPrefix:        "",
		keyFn:             claudeCodeKeyFn,
		supportsVision:    false,
		minRole:           "user",
		dailyBudgetTokens: -1, // SoC only, never billed
	},
	// claude-opus and claude-haiku (direct Anthropic API) are registered only
	// when ANTHROPIC_API_KEY is set. Without it they 503 immediately.
	// The claude-code-* sandbox providers cover Anthropic models instead.
}

// roleRank ranks the role hierarchy for provider gating.
func roleRank(role string) int {
	switch role {
	case "super_admin":
		return 2
	case "admin":
		return 1
	default:
		return 0 // user / unknown
	}
}

// providerAllowed reports whether a caller of the given role may select p.
func providerAllowed(userRole string, p llmProvider) bool {
	return roleRank(userRole) >= roleRank(p.minRole)
}

// currentUserRole resolves the caller's role from the JWT claim, falling
// back to a DB lookup for PAT-authed callers (whose token carries no role).
// Defaults to "user" so gating fails closed to the least privilege.
func currentUserRole(c *gin.Context) string {
	if tok := bearerToken(c); tok != "" {
		if claims, err := common.VerifyIdentityJWT(tok); err == nil && claims.Role != "" {
			return claims.Role
		}
	}
	if uid, ok := currentUserID(c); ok {
		var u models.User
		if err := common.DB.Select("role").Where("id = ?", uid).First(&u).Error; err == nil && u.Role != "" {
			return u.Role
		}
	}
	return "user"
}

// defaultProviderFor returns the preferred provider for the caller's role.
// super_admin defaults to claude-code-sonnet (Claude Code subscription — conserves
// the Opus quota per operator preference; Opus stays selectable in the picker);
// everyone else gets gemma4 (in-cluster GPU, no per-call cost).
func defaultProviderFor(role string) llmProvider {
	if role == "super_admin" {
		for _, p := range llmProviders {
			if p.id == "claude-code-sonnet" {
				return p
			}
		}
	}
	for _, p := range llmProviders {
		if providerAllowed(role, p) {
			return p
		}
	}
	return defaultProvider()
}

func defaultProvider() llmProvider { return llmProviders[0] }

// MeAgentModels — GET /api/v1/me/agent/models.
// Lists the LLM backends StudioChat can target. Public-shape only —
// no keys, no endpoints. Reflects the llmProviders registry; new
// entries auto-surface in the UI dropdown without frontend changes.
func MeAgentModels(c *gin.Context) {
	// Require auth — the model catalog is role-dependent and shouldn't be
	// served to anonymous callers (it previously returned 200 to no token).
	if _, ok := currentUserID(c); !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	type item struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
		Default     bool   `json:"default"`
		// AppTools — does this model get identity's tool catalog (casebook,
		// app_answer, review_action, …)? The claude-code path delegates to the
		// sandbox runner and is handed NO tools, so an app's data and scoring
		// are simply unreachable there. Picking such a model inside an app
		// silently changes what the app can do, which reads as the app being
		// broken. Reported as a capability so the UI can warn rather than
		// name-matching "claude-code" in the frontend.
		AppTools bool `json:"app_tools"`
		// Vision: can it see pictures in the chat? Only said where the chat can carry one (me_chat_code.go).
		Vision *bool `json:"vision,omitempty"`
	}
	role := currentUserRole(c)
	pa := poolAccessFor(c)
	out := make([]item, 0, len(llmProviders))
	defP, _ := defaultProviderForCaller(role, pa)
	codeOnly := chatEngineCodeOnly()
	if codeOnly {
		defP, _ = defaultCodeProviderForCaller(role, pa)
	}
	def := defP.id
	for _, p := range llmProviders {
		if !providerPoolAllowed(role, pa, p) {
			continue // policy: hide providers the caller's role or Claude pool closes
		}
		if codeOnly && !isClaudeCodeProvider(p) {
			continue // Studio chat is Claude Code only; Code models carry Studio's tools over MCP
		}
		name := p.displayName
		if codeOnly {
			name = strings.TrimSuffix(name, " (Code)") // every entry is Code now
		}
		it := item{ID: p.id, DisplayName: name, Default: p.id == def, AppTools: codeOnly || !isClaudeCodeProvider(p)}
		if codeChatOn(role) {
			v := codeVision(p)
			it.Vision = &v
		}
		out = append(out, it)
	}
	res := gin.H{"models": out}
	if codeChatOn(role) {
		res["claude_code_chat"] = true
	}
	c.JSON(http.StatusOK, res)
}

// providerSupportsVision returns true for providers that can read
// `image` content blocks. Only Anthropic-shape endpoints in our
// registry today — kv.run/MiniMax-M2.7 is text-only ("is not a
// multimodal model" error from the upstream). If we add new
// providers later, gate on this flag rather than ad-hoc matching.
func providerSupportsVision(p llmProvider) bool {
	return p.supportsVision
}

// containsImageAttachment scans every message in the request for an
// image attachment. Used to auto-route to a vision-capable provider
// when the user's selected model can't read images.
func containsImageAttachment(msgs []chatMessage) bool {
	for _, m := range msgs {
		for _, a := range m.Attachments {
			if a.Kind == "image" {
				return true
			}
		}
	}
	return false
}

// autoRouteForTurn — if the resolved provider can't handle the
// content in the current request, override to claude-haiku (the only
// vision-capable provider today). Returns (provider, autoRouted)
// where autoRouted is true when we overrode. Used to surface the
// override in the usage event so the UI can show "answered by
// Claude (auto)" instead of pretending the user's selection ran.
func autoRouteForTurn(req []chatMessage, picked llmProvider, role string, ctx map[string]any, mode string) (llmProvider, bool) {
	return autoRouteForTurnLoops(req, picked, role, ctx, mode, nil)
}

// autoRouteForTurnLoops is autoRouteForTurn with a resolver for the grounded
// app's loop ids (see groundedRunIntent). loopsOf may be nil; it is consulted
// only for a claude-code turn on an app-grounded chat that the other arms did
// not already route, so the lookup costs nothing on every other turn.
func autoRouteForTurnLoops(req []chatMessage, picked llmProvider, role string, ctx map[string]any, mode string, loopsOf func(app string) []string) (llmProvider, bool) {
	if containsImageAttachment(req) && !providerSupportsVision(picked) {
		// Route to the first vision-capable provider the caller's role
		// allows. gemma4 is first + allowed to everyone + multimodal, so
		// this lands on gemma4 for all roles (no policy escalation).
		for _, p := range llmProviders {
			if providerSupportsVision(p) && providerAllowed(role, p) {
				return p, true
			}
		}
	}
	// The claude-code CLI provider runs its OWN toolset (Bash/Read/Write/Web) and
	// can't see the me_agent registry, so any turn that NEEDS those tools must
	// route to a tool-capable (HTTP /v1/messages) provider. Two such turns:
	//   • a grounded observability drill-in (cycle/step/case → cycle_detail,
	//     casebook, … data tools), or
	//   • a control-plane request (install/run/publish/edit-ui/promote/… — the
	//     verbs the PLATFORM is driven by, served by the me_agent tools).
	// This is what makes "controllability work for ALL models": select Claude
	// Code, ask it to install/run/publish/edit something, and the action still
	// executes — on a tool-capable model, surfaced via the `route` event. (We
	// only steal clearly-platform turns; generic "run the tests / install numpy"
	// stay in claude-code, where its Bash/file tools are the right runtime.)
	//   • an explicit Search / Deep-research toggle (mode) — those are served
	//     by the Tavily-backed me_agent tools, and the sandbox's NetworkPolicy
	//     blocks the CLI's own WebSearch/WebFetch anyway, so staying in
	//     claude-code made the toggle a silent no-op.
	//
	// EXCEPT when the turn explicitly names a tool that exists ONLY inside the
	// sandbox. The premise above — "can't see the me_agent registry" — is still
	// true, but it is no longer the whole picture: the sandbox now carries ~41
	// mcp__lumid__* tools of its own (app_detail, data_query, xp_*, workflows,
	// save_artifact, stage_proposals). Stealing a turn that asks for one of
	// those does not rescue it, it GUARANTEES the failure, because the
	// destination provider has no such tool.
	//
	// Measured 2026-09-19: a turn selecting claude-code-sonnet and asking for
	// mcp__lumid__app_detail + mcp__lumid__stage_proposals was auto-routed to
	// deepseek-v4-flash, which answered — correctly — "I have no tools whose
	// names start with mcp__lumid__ at all". The route event read
	// {"auto_routed":true,"model_used":"deepseek-v4-flash"}. Three separate
	// investigations blamed the sandbox image, the MCP server and the model
	// before the route event was read.
	// The guard covers the INFERRED arms only. Search / deep-research is an
	// explicit UI toggle whose failure on this lane is SILENT — the sandbox's
	// NetworkPolicy blocks the CLI's own WebSearch — so an explicit toggle
	// still wins over an mcp__ mention. Naming a tool is a strong signal about
	// which toolset you want; flipping the search switch is a stronger one
	// about what the turn is for.
	wantsWeb := mode == "search" || mode == "deep_research"
	//   • a run request on an APP-GROUNDED chat ("run the baseline design",
	//     "kick off simulate") — see groundedRunIntent. Evaluated last and only
	//     for the claude-code lane, because it may resolve the app's loop ids.
	control := controlIntent(req)
	if isClaudeCodeProvider(picked) && claudeCodeKeepsReads() {
		control = controlIntentForLane(req)
	}
	inferred := groundedDrillIn(ctx) || control ||
		(isClaudeCodeProvider(picked) && groundedRunIntent(req, ctx, loopsOf))
	if isClaudeCodeProvider(picked) &&
		(wantsWeb || (inferred && !namesSandboxOnlyTool(req))) {
		if p, ok := firstToolCapableProvider(role); ok {
			return p, true
		}
	}
	return picked, false
}

// sandboxOnlyToolRe matches an explicit reference to the sandbox's own MCP
// surface. Deliberately requires the full `mcp__lumid__<name>` spelling: nobody
// writes that by accident, and it cannot be produced by ordinary phrasing the
// way a bare verb+noun can. A user who names one has said which toolset they
// want more precisely than any heuristic can infer.
// claudeCodeKeepsReads: a turn the user sent to a claude-code model stays there
// when its text only names a read the sandbox can do (run_get, workflow_get, a
// workflow/result read-back). 2026-12-17: a Sonnet turn saying "sub-agents ...
// run_get ... workflows" (and "do not start any run") was moved to
// deepseek-v4.1-flash and waited 7m49s in the NUS key queue, UI empty.
// CHAT_CLAUDE_CODE_AUTOROUTE=1 restores the old behaviour (read per call).
func claudeCodeKeepsReads() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CHAT_CLAUDE_CODE_AUTOROUTE"))) {
	case "1", "on", "true", "yes":
		return false
	}
	return true
}

var sandboxOnlyToolRe = regexp.MustCompile(`mcp__[a-z0-9_]+__[a-z0-9_]+`)

// namesSandboxOnlyTool reports whether the latest user message asks for a tool
// that only the claude-code lane can serve.
//
// Scoped to the LAST user message, matching controlIntent: an mcp__ name
// mentioned earlier in a long thread should not pin every later turn to the
// sandbox.
func namesSandboxOnlyTool(msgs []chatMessage) bool {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			return sandboxOnlyToolRe.MatchString(strings.ToLower(msgs[i].Content))
		}
	}
	return false
}

// firstToolCapableProvider returns the best non-claude-code provider the role
// may use — these speak Anthropic /v1/messages and so expose the full me_agent
// tool registry + run the tool-use loop. Prefers kvrun-minimax for tool-
// following quality, else the first allowed provider (gemma4 for everyone).
func firstToolCapableProvider(role string) (llmProvider, bool) {
	var fallback *llmProvider
	for i := range llmProviders {
		p := llmProviders[i]
		if isClaudeCodeProvider(p) || !providerAllowed(role, p) {
			continue
		}
		if fallback == nil {
			fallback = &p
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return llmProvider{}, false
}

// controlIntent reports whether the latest user turn asks the assistant to DO
// something on the PLATFORM (install/run/publish/edit/promote/…) — work that
// needs the me_agent control-plane tools. Heuristic (recall-biased, but kept to
// clearly-platform phrases so it doesn't steal shell/code turns from claude-
// code): a hit routes a tool-less provider to a tool-capable one; a miss simply
// behaves as before. Scans only the most recent user message.
func controlIntent(msgs []chatMessage) bool { return controlIntentOpts(msgs, false) }

// controlIntentForLane is controlIntent for a turn already on the claude-code
// lane: it ignores the two arms that only ever ASKED TO READ, because the
// sandbox serves reads itself. Action verbs (run/dispatch/launch an arm,
// publish, the experiment registry tools) still count.
func controlIntentForLane(msgs []chatMessage) bool { return controlIntentOpts(msgs, true) }

func controlIntentOpts(msgs []chatMessage, laneServesReads bool) bool {
	text := ""
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			text = strings.ToLower(msgs[i].Content)
			break
		}
	}
	if text == "" {
		return false
	}
	for _, kw := range controlIntentPhrases {
		if strings.Contains(text, kw) {
			return true
		}
	}
	// Literal phrases miss the way people actually name things. "run the arm"
	// does not match "run the panel_single arm of the judge_panel_parity
	// experiment" — measured by e2e, where the tool was never called and the
	// turn stayed on claude-code, whose CLI toolset cannot see this registry.
	// These patterns keep the same platform-specific bar (a verb NEAR a
	// platform noun) without demanding the exact wording.
	for _, re := range controlIntentPatterns {
		if laneServesReads && re == sandboxServedToolNameRe {
			continue
		}
		if re.MatchString(text) {
			return true
		}
	}
	// Loop/cycle READ-BACK, gated. These patterns key on a platform noun near an
	// outcome word, which is also how developers talk about `for` loops and
	// GitHub Actions workflows -- measured: an ungated version stole "why did
	// the workflow file fail to parse?", "the ci workflow output is confusing,
	// explain it" and "why does this while loop never finish?". RE2 has no
	// lookbehind, so the code-construct senses are excluded by phrase instead,
	// and only for this set: every pattern above keeps its behaviour exactly.
	if !laneServesReads && !codeConstructContext(text) {
		for _, re := range loopReadBackPatterns {
			if re.MatchString(text) {
				return true
			}
		}
	}
	// App lifecycle by name. Gated on two things at once (the framework sense of
	// "app", and the captured name), so it owns its own function.
	if appLifecycleIntent(text) {
		return true
	}
	return false
}

// codeConstructContext reports whether "loop" or "workflow" is being used in
// its PROGRAMMING sense, where the turn belongs to claude-code and not here.
func codeConstructContext(text string) bool {
	for _, kw := range codeConstructPhrases {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

var codeConstructPhrases = []string{
	// loop-as-control-flow
	"while loop", "for loop", "event loop", "render loop", "main loop",
	"infinite loop", "game loop", "inner loop", "outer loop", "foreach loop",
	// workflow-as-CI-config
	"workflow file", "github workflow", "github actions", "actions workflow",
	"ci workflow", "workflow.yml", "workflow.yaml", ".github/workflows",
	"build workflow", "release workflow",
}

var loopReadBackPatterns = []*regexp.Regexp{
	// READING BACK A LOOP RUN. The block above makes exactly this argument for
	// experiments -- "a control plane that can start a measurement and not read
	// it back is half a control plane" -- and it was never generalised to the
	// loops/runs/cycles the same chat dispatches. Measured 2026-09-18 across 8
	// realistic phrasings: 6/6 "run the ..." forms routed and 0/8 read-backs
	// did, so a user could start a run from chat and then had no way to ask how
	// it went.
	//
	// Anchored on a RESULT noun rather than on the verb, because this router
	// also fronts a CODING agent and the obvious `(show|how)[^.]*workflow`
	// steals "how do I write a github workflow", "show me the workflow file"
	// and every CI question in the repo. Requiring loop/workflow/cycle to sit
	// near an OUTCOME word keeps those on claude-code.
	regexp.MustCompile(`\b(loop|workflow|cycle)s?\b[^.?!]{0,60}\b(result|outcome|output|records?|manifest|produced?|wrote|written|fail(ed|ure)?|finish(ed)?|complete[d]?|verdict)\b`),
	regexp.MustCompile(`\b(result|outcome|records?|manifest|verdict)s?\b[^.?!]{0,60}\b(loop|workflow|cycle)s?\b`),
	// An UNDERSCORED identifier is a strong platform signal on its own: loops
	// are named vla_curate / case_cycle / regression_sweep, and ordinary prose
	// does not contain underscores. Still requires BOTH a read verb and a run
	// noun, so "run test_integration" (a coding turn) does not qualify -- only
	// asking ABOUT a named run does.
	regexp.MustCompile(`\b(show|summari[sz]e|how|why|what|did|when)\b[^.?!]{0,40}\b\w+_\w+\b[^.?!]{0,40}\b(runs?|cycles?|loop|job)\b`),
}

// controlIntentPatterns — verb-near-noun forms the literal list cannot express.
// Bounded gaps, so "run the tests and later look at that arm of the codebase"
// does not qualify.
// sandboxServedToolNameRe: tools the me_agent registry AND the sandbox's own
// mcp__lumid__* set both serve (workflow_run, workflow_get, run_get,
// run_feedback). Naming one is an instruction the claude-code lane can follow
// itself, so it must not move a turn the user explicitly sent to a claude-code
// model (controlIntentForLane skips it).
var sandboxServedToolNameRe = regexp.MustCompile(`\b(workflow_run|workflow_get|run_get|run_feedback)\b`)

var controlIntentPatterns = []*regexp.Regexp{
	// run / dispatch / launch / fire … <name> arm
	regexp.MustCompile(`\b(run|dispatch|launch|fire|kick off|execute)\b[^.?!]{0,60}\barms?\b`),
	// … arm … of/on/for the <x> experiment
	regexp.MustCompile(`\barms?\b[^.?!]{0,40}\bexperiments?\b`),
	regexp.MustCompile(`\bexperiments?\b[^.?!]{0,40}\barms?\b`),
	// asking to see them is also a registry need: claude-code has no catalog,
	// so an experiment READ must re-route too or it answers from nothing.
	regexp.MustCompile(`\b(list|show|what)\b[^.?!]{0,40}\bexperiments?\b`),
	// INSPECTING A RESULT. The loop this control plane exists to serve is
	// "define -> run -> INSPECT -> discuss -> dispatch the next arm", and the
	// middle step had no pattern: define/list/dispatch were all covered, while
	// "how did the analyst_local_gpu experiment turn out?" fell through to
	// claude-code — which cannot see the experiment registry and correctly
	// answered that it had no numbers. A control plane that can start a
	// measurement and not read it back is half a control plane.
	regexp.MustCompile(`\bexperiments?\b[^.?!]{0,50}\b(result|outcome|turn(ed)? out|going|doing|verdict|winner|conclusion|score[sd]?|finish(ed)?|done)\b`),
	regexp.MustCompile(`\b(result|outcome|verdict|winner|conclusion)s?\b[^.?!]{0,50}\bexperiments?\b`),
	regexp.MustCompile(`\b(how|did|is|has)\b[^.?!]{0,40}\b(experiment|arm)\b[^.?!]{0,40}\b(go|going|do|doing|turn|end|perform|fare)\b`),
	regexp.MustCompile(`\bexperiment_status\b`),
	// the tool by name — an explicit instruction should always route.
	regexp.MustCompile(`\bdispatch_experiment_arm\b`),
	sandboxServedToolNameRe,
	regexp.MustCompile(`\blist_experiments\b`),
	regexp.MustCompile(`\bdefine_experiment\b`),
	regexp.MustCompile(`\badd_experiment_arm\b`),
	// ADDING an arm, in words. add_experiment_arm shipped with only its literal
	// tool name as a pattern, so "add an arm with deepseek as judge" fell
	// through — the verb was reachable only by someone who already knew the
	// tool's name, which is nobody the control plane is for.
	regexp.MustCompile(`\b(add|create|make|try|compare|set ?up)\b[^.?!]{0,50}\barms?\b`),
	// EDITING an arm is the same verb (an existing id replaces), and "replace
	// the qwen14b_local arm ..." fell through — so correcting a model on an arm
	// was unreachable minutes after adding one became reachable. The add/edit
	// distinction is invisible to a user and should be invisible to the router.
	regexp.MustCompile(`\b(replace|update|change|edit|fix|switch|point|swap)\b[^.?!]{0,50}\barms?\b`),
	regexp.MustCompile(`\barms?\b[^.?!]{0,40}\b(as|with|using)\b[^.?!]{0,40}\b(judge|analyst|model|panel|prompt)\b`),
	// Defining/measuring. `define_experiment` is useless if the router cannot
	// hear a request to create one, and "make X an experiment" / "measure Y over
	// Z" is how people actually ask. Bounded like the rest: a VERB near the noun,
	// so "what is an experiment?" still reaches claude-code.
	regexp.MustCompile(`\b(make|turn|define|create|set ?up|promote)\b[^.?!]{0,50}\ban experiment\b`),
	regexp.MustCompile(`\b(measure|track|score)\b[^.?!]{0,40}\b(over|across|on)\b[^.?!]{0,40}\b(cases?|dataset|casebook)\b`),
	regexp.MustCompile(`\bset\b[^.?!]{0,30}\bmetric\b`),
	regexp.MustCompile(`\bmetric\b[^.?!]{0,30}\b(for|on)\b[^.?!]{0,30}\b(experiment|workflow|loop)\b`),

	// Reading ONE case, the casebook, or a metric series. These three tools were
	// reachable only by accident: experiment_case rode the broad
	// `experiments?.*score[sd]?` pattern above, and casebook and
	// loop_metric_series had no pattern and no phrase at all, so "what cases is
	// this scored on" and "show me the metric over time" fell through to
	// claude-code — which cannot see this registry. A drill-in is the natural
	// next question after a verdict, so the front door has to hear it.
	// `case[s_]?\w*` and not `\bcases?\b`: an underscore is a word character, so
	// \bcase\b does not match inside "Case_019" — which is how every case in the
	// casebook is actually named, and therefore how every real question names one.
	regexp.MustCompile(`\bcase[s_]?\w*\b[^.?!]{0,40}\b(score[sd]?|result|history|breakdown|detail)\b`),
	regexp.MustCompile(`\b(score[sd]?|result|history|breakdown|detail)\b[^.?!]{0,40}\bcase[_ ]?\w*\b`),
	// Deliberately NOT a bare `\bcasebook\b`, and not `(what|show|list) … case`:
	// both capture "what is a casebook in consulting", which is a conversation
	// about the concept and belongs on the general assistant. The definite
	// article is what separates the two — "THE casebook" is this app's, "A
	// casebook" is the idea — so that half lives in controlIntentPhrases.
	regexp.MustCompile(`\bmetric\b[^.?!]{0,30}\b(over time|series|trend|history|by cycle)\b`),
	regexp.MustCompile(`\b(trend|series|over time)\b[^.?!]{0,30}\b(metric|score)\b`),
	// `casebook` is NOT in this alternation. The other literal tool names are
	// snake_case and unambiguous; "casebook" is also an ordinary English word,
	// and listing it here captured "what is a casebook in consulting" — a
	// question about the concept, which belongs on the general assistant.
	regexp.MustCompile(`\b(experiment_case|loop_metric_series|experiment_control)\b`),

	// LIFECYCLE. The platform's own cycle hook emits "Consider promoting the
	// winning variant or concluding the experiment" — so the word it uses has
	// to reach the verb it names.
	// The DEFINITE ARTICLE is what separates the action from the concept:
	// "conclude THE experiment" is a request, "conclude AN experiment" is a
	// question about what that means, and the second belongs on the general
	// assistant. Same distinction the casebook patterns needed.
	regexp.MustCompile(`\b(conclude|archive|reopen|fork|checkpoint)\b[^.?!]{0,16}\b(the|this|that|its)\b[^.?!]{0,30}\bexperiment\b`),
	regexp.MustCompile(`\bexperiment\b[^.?!]{0,40}\b(conclude[dr]?|archive[dr]?|finished|done with)\b`),
	regexp.MustCompile(`\b(start|measure)\b[^.?!]{0,20}\b(fresh|over|again)\b[^.?!]{0,30}\b(experiment|arm|metric|rubric)\b`),
	regexp.MustCompile(`\b(remove|drop|delete)\b[^.?!]{0,30}\barms?\b`),
	regexp.MustCompile(`\b(revert|undo|roll ?back)\b[^.?!]{0,40}\b(experiment|arm|definition)\b`),

	// Firing a named workflow. "run the workflow" is already a literal phrase,
	// but nobody says it that way — they name the thing: "run quant-research's
	// backtest workflow", "trigger the harvest loop".
	regexp.MustCompile(`\b(run|fire|trigger|dispatch|kick off|execute|start)\b[^.?!]{0,50}\b(workflow|loop)\b`),

	// Backtests. The 2026-08-31 walkthrough asked a super_admin session to
	// "backtest this strategy on symbol …"; nothing here matched, so the turn
	// stayed on claude-code — whose CLI toolset cannot see this registry — and
	// the model answered "this session doesn't have a tool bound that can
	// invoke that app's commands". Correct, and a dead end for the one action
	// the onboarding doc is built around. A VERB near "backtest", or a
	// backtest named against a strategy/symbol, is unambiguously platform
	// work; bare "backtest" is deliberately NOT a phrase, so "explain the
	// backtest worker code" still reaches claude-code.
	regexp.MustCompile(`\b(run|fire|dispatch|submit|kick off|execute|queue|start|do)\b[^.?!]{0,40}\bback-?test\b`),
	regexp.MustCompile(`\bback-?test\b[^.?!]{0,60}\b(strategy|symbol|instrument|ticker)\b`),

	// Forward tests. Same lane as the backtest pair above and added for the same
	// reason: backtest got patterns after the 2026-08-31 dead end, forward test
	// never did, so the two halves of one workflow behaved differently. "forward
	// test my strategy" fell through to claude-code and dead-ended while the
	// near-identical backtest sentence worked. Same discipline as backtest: a
	// VERB near the noun, or the noun named against a strategy/symbol. Bare
	// "forward test" stays unmatched so "explain the forward test code" still
	// reaches claude-code. The loop name itself always routes — an explicit
	// instruction should, exactly like dispatch_experiment_arm above.
	regexp.MustCompile(`\b(run|fire|dispatch|submit|kick off|execute|queue|start|do|check)\b[^.?!]{0,40}\bforward[- ]?test\b`),
	regexp.MustCompile(`\bforward[- ]?test\b[^.?!]{0,60}\b(strategy|symbol|instrument|ticker)\b`),
	regexp.MustCompile(`\bforward_test\b`),

	// mbb-consultant's verbs. Its loops are `interview` and `case_eval`, both
	// @trigger, and NEITHER had a cue here — the app whose whole premise is
	// conversational was the one this router could not hear. "run the case eval"
	// matched only by accident, via the generic workflow cue below. Bounded the
	// same way: a verb near the noun, never the bare noun, so "prep me for an
	// interview" and "explain the judge code" still reach claude-code.
	regexp.MustCompile(`\b(run|start|begin|do|open|continue|resume)\b[^.?!]{0,30}\binterview\b`),
	regexp.MustCompile(`\binterview\b[^.?!]{0,30}\b(case|casebook)\b`),
	// The loop NAME (underscored) always routes — an explicit instruction
	// should, exactly like forward_test and dispatch_experiment_arm. Spelled
	// as two English words it needs a verb, or "read the case eval docs"
	// gets stolen from claude-code (caught by the test, not by review).
	regexp.MustCompile(`\bcase_eval\b`),
	regexp.MustCompile(`\b(run|start|dispatch|execute|queue|kick off)\b[^.?!]{0,30}\bcase eval\b`),
	regexp.MustCompile(`\b(score|grade|rate)\b[^.?!]{0,40}\b(my|this|that|the)\b[^.?!]{0,20}\b(answer|response|reply)\b`),
}

// appLifecyclePatterns — matched through appLifecycleIntent, never in the
// ungated controlIntentPatterns loop: each needs BOTH the framework gate and a
// check on the captured name.
var appLifecyclePatterns = []*regexp.Regexp{
	// APP LIFECYCLE, BY NAME. These replace the literals "install the app",
	// "install app", "reinstall the app", "remove the app", "delete the app"
	// and bare "uninstall", which were wrong in BOTH directions at once.
	//
	// Too narrow: they are strings.Contains substrings, and a real install has
	// to say WHAT to install — so the name sits between the article and the
	// noun and the substring is gone. "install the quant-research app" did not
	// match "install the app". The most obvious control-plane verb in the
	// product was reachable only by phrasing it in a way that names nothing,
	// and the turn stayed on claude-code, whose CLI toolset has no install_app.
	//
	// Too broad: "install the app" is *also* a substring of "install the app
	// dependencies", "install the app router in next.js" and "where is the
	// install the app button rendered?" — all code turns, all silently taken
	// off the coding lane. Bare "uninstall" took "uninstall numpy" outright.
	//
	// Word ORDER does most of the work. In the platform sense "app" is the
	// head noun and the name qualifies it ("the quant-research app"); in the
	// framework senses another noun follows it ("the app router", "the app
	// dependencies"), so requiring `app` to be the LAST word of the phrase
	// excludes them without a lookahead — RE2 has none, the same constraint
	// codeConstructContext works around.
	regexp.MustCompile(`\b(?:install|reinstall|uninstall|add|get|set ?up|remove|delete|drop)\s+(?:the\s+|a\s+|an\s+|this\s+|that\s+|my\s+)?([a-z0-9][a-z0-9._-]*)\s+apps?\b`),
	// The reverse ordering, "install the app <name>", is genuinely ambiguous
	// with "install the app <noun>" — only the name tells them apart. So this
	// one demands a SLUG-SHAPED name (an internal - or _), which "dependencies"
	// and "router" do not have and quant-research / mbb-ai / auto-quant do.
	// Ordinary prose does not hyphenate this way; the same argument the
	// underscore pattern in loopReadBackPatterns already makes.
	regexp.MustCompile(`\b(?:install|reinstall|uninstall|add|get|set ?up|remove|delete|drop)\s+(?:the\s+)?apps?\s+([a-z0-9]+[-_][a-z0-9._-]*)\b`),
}

// appLifecycleBareRe keeps the ORIGINAL literals' job: "install the app" with
// the app implied by the conversation, which is a real and common request and
// which the name-capturing patterns above cannot match (there is no name).
//
// What separates it from "install the app dependencies" is only that "app" ends
// the clause — so that is what this anchors on: end of string, punctuation, or
// one of a few trailing adverbs. Restored after removing the literals dropped
// it; caught by probing the phrasings the literals used to serve, not by the
// test suite, which had no case for them.
var appLifecycleBareRe = regexp.MustCompile(
	`\b(?:install|reinstall|uninstall|add|get|set ?up|remove|delete)\s+(?:the\s+|this\s+|that\s+|it\s+)?apps?(?:\s+(?:now|please|again|for me|first))*\s*(?:[.!?,;]|$)`)

// appLifecycleStopNames are words that can occupy the name slot without being a
// name. The article group above is OPTIONAL, so without this check the regex
// simply skips it and lets the article itself be the name: "install the app
// dependencies" matched with name="the", which is precisely the code turn these
// patterns exist to stop stealing. RE2 has no negative lookahead, so the
// exclusion cannot live in the pattern — it is a capture plus a lookup.
var appLifecycleStopNames = map[string]bool{
	"the": true, "a": true, "an": true, "this": true, "that": true,
	"my": true, "your": true, "our": true, "its": true,
	"some": true, "any": true, "another": true, "new": true,
	"app": true, "apps": true,
}

// appLifecycleIntent reports an install/remove request that NAMES an app.
func appLifecycleIntent(text string) bool {
	// "app" in a framework sense is not this app registry's "app".
	if appFrameworkContext(text) {
		return false
	}
	for _, re := range appLifecyclePatterns {
		// All occurrences, not just the first: one hit landing on a stop-name
		// must not mask a real one later in the same sentence.
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if len(m) > 1 && !appLifecycleStopNames[m[1]] {
				return true
			}
		}
	}
	return appLifecycleBareRe.MatchString(text)
}

// appFrameworkContext reports whether "<x> app" is a FRAMEWORK or platform-
// target idiom rather than an xpio app name. Same shape and same reason as
// codeConstructContext: the app-lifecycle patterns above anchor on the word
// "app", which is ordinary English, and "install the react app" / "set up the
// flask app" are coding turns that belong to claude-code. Kept as a phrase
// list because the distinction is lexical — nothing about the SHAPE of "react"
// separates it from "findata".
func appFrameworkContext(text string) bool {
	for _, kw := range appFrameworkPhrases {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

var appFrameworkPhrases = []string{
	"react app", "node app", "nodejs app", "node.js app", "web app",
	"flask app", "django app", "rails app", "vue app", "svelte app",
	"next app", "nextjs app", "next.js app", "express app", "spring app",
	"electron app", "native app", "console app", "desktop app",
	"mobile app", "ios app", "android app", "flutter app",
	// "<x> app" where x names a build artefact rather than a product
	"sample app", "demo app", "example app", "starter app", "test app",
}

// controlIntentPhrases — platform-control cues. Deliberately phrase-level (e.g.
// "run the workflow", not bare "run ") so code/shell asks a super_admin uses
// claude-code for ("run the tests", "install numpy") are NOT routed away.
var controlIntentPhrases = []string{
	// app lifecycle — the INSTALL family lives in controlIntentPatterns, not
	// here; see appLifecyclePatterns for why a literal cannot express it.
	"fork the app", "fork this app", "publish the app", "publish this app",
	"publish my app", "unpublish", "propose upstream", "open a pr upstream",
	"subscribe to", "add the skill", "add skill to", "import the skill",
	// run / schedule a workflow (platform nouns, not bare "run")
	"run the workflow", "run this workflow", "run the loop", "run the app",
	"run the cycle", "run a cycle", "run now", "run it now", "trigger the workflow",
	"trigger the loop", "kick off the", "fire the workflow", "fire a run",
	"pause the workflow", "pause this workflow", "resume the workflow",
	"pause the loop", "resume the loop", "stop the workflow",
	"schedule the workflow", "schedule this workflow", "schedule the loop",
	"change the schedule", "set the schedule", "set the cron",
	// runs
	"promote the run", "promote this run", "promote run", "discard the run",
	"discard this run", "discard run",
	// run a DECLARED experiment arm. Without these the turn stays on
	// claude-code, whose CLI toolset cannot see the me_agent registry, and the
	// model correctly answers "I don't have a tool called
	// dispatch_experiment_arm" — the control plane silently unavailable on the
	// operator's own default provider (super_admin defaults to
	// claude-code-sonnet; everyone else already gets a tool-capable provider).
	"run the arm", "run this arm", "run that arm", "dispatch the arm",
	"run the experiment", "run this experiment", "run the baseline arm",
	"experiment arm", "run the variant", "run this variant",
	"compare the arms", "run both arms",
	// promote a workflow -> experiment
	"make it an experiment", "define an experiment", "create an experiment",
	"add a metric", "set the metric", "what should i measure",
	// mbb-consultant, verb-first shapes the bounded regexes above cannot reach
	// ("interview me" has no verb BEFORE the noun). Phrase-level and specific, so
	// ordinary uses of the word are untouched.
	"interview me", "interview me on", "start the interview", "next case",
	"score my answer", "score that answer", "grade my answer",
	// app surface / config authoring
	"edit the app ui", "edit the page", "edit the ui", "edit the config",
	"edit the app config", "update the config", "update the app config",
	"generate a ui", "generate the ui", "generate a page", "generate the page",
	"regenerate the page", "build the page", "build me a page",
	// authoring / composition
	"create a workflow", "new workflow", "create an app", "new app", "compose a workflow",
	// trading / quantarena
	"place a trade", "register the strategy", "register a strategy",
	"join the competition", "join competition",
	// experiment lifecycle — what you say when a study is finished
	"conclude the experiment", "conclude this experiment", "archive the experiment",
	"we're done with this experiment", "were done with this experiment",
	"fork the experiment", "fork this experiment", "checkpoint the experiment",
	"start a fresh cohort", "remove the arm", "remove that arm", "undo that change",
	// experiment drill-in — the question that follows a verdict
	"which cases", "what cases", "per case", "case by case", "show the casebook",
	"the casebook", "metric over time", "score over time", "the metric series",
	// account / admin
	"set my profile", "remember that i", "set the role", "set user role",
	"grant access", "suspend the user", "suspend user",
}

// groundedDrillIn reports whether the turn's viewing context points at a
// specific run / step / case (vs a bare app-level view) — i.e. a question
// that needs the me_agent observability tools to answer.
func groundedDrillIn(ctx map[string]any) bool {
	if ctx == nil {
		return false
	}
	for _, k := range []string{"cycle", "step_id", "case_id"} {
		if v, ok := ctx[k]; ok && v != nil && v != "" {
			return true
		}
	}
	return false
}

// resolveProvider picks the provider for a chat request. Falls back
// to the default (Claude) on empty or unrecognized model strings so
// clients that don't pass `model` keep working.
func resolveProvider(modelID, role string) llmProvider {
	p, _ := resolveProviderWhy(modelID, role)
	return p
}

// resolveProviderWhy is resolveProvider plus the REASON the request was not
// honoured verbatim — "" when it was.
//
// The silent fallback below is deliberate for a role miss and was a trap for
// everything else. A typo'd or renamed id used to return 200 carrying a
// DIFFERENT model, with nothing in the response saying so: the caller sees a
// perfectly good answer from a model they did not ask for. That cost real
// debugging time — two spill tests reported clean 200s while never reaching
// the sandbox at all, because "claude-code" is not an id ("claude-code-sonnet"
// is) and the mismatch was invisible.
//
// The two cases are genuinely different and are now treated differently:
//
//   - UNKNOWN id — nothing in the catalog matches. Almost always a typo or a
//     stale client. Returning someone else's model is never what was wanted,
//     so the caller is told.
//   - ROLE too low — the id is real, the caller may not have it. Falling back
//     keeps the panel working when a user's role changes under a saved
//     selection, which is the original intent and is kept. Still reported, so
//     "why am I getting gemma4" has an answer.
//
// modelIDAliases maps a retired model id to its current one.
//
// A model id is PERSISTED — personas store it in preferred_model, saved chats
// carry it, e2e suites pin it — so renaming one strands every saved selection
// on an id that no longer resolves and silently substitutes the default for the
// model the user picked. That is why `kvrun-gemma4` still names a provider
// whose upstream has been deepseek-v4-flash for some time.
//
// Resolving aliases makes a rename survivable instead of breaking: both ids
// reach the same provider, so an id can be migrated at leisure rather than in
// one coordinated change across three repos. Add the entry here FIRST, ship it,
// then change the id.
var modelIDAliases = map[string]string{
	// Gemma-4 was retired long ago; the id outlived it because personas persist
	// it. Upstream moved Gemma-4 -> Qwen3.8-27B -> DeepSeek-V4-Flash.
	"kvrun-gemma4": "deepseek-v4.1-flash",
	// deepseek-v4-flash retired 2026-10-27; saved chats/personas still name it.
	"deepseek-v4-flash": "deepseek-v4.1-flash",
}

// providerByID finds a provider by exact id, then by alias. Exact first, so an
// alias can never shadow a live id.
func providerByID(modelID string) (llmProvider, bool) {
	for _, p := range llmProviders {
		if p.id == modelID {
			return p, true
		}
	}
	if to, ok := modelIDAliases[modelID]; ok {
		for _, p := range llmProviders {
			if p.id == to {
				return p, true
			}
		}
	}
	return llmProvider{}, false
}

func resolveProviderWhy(modelID, role string) (llmProvider, string) {
	if modelID != "" {
		if p, found := providerByID(modelID); found {
			if providerAllowed(role, p) {
				return p, ""
			}
			return defaultProviderFor(role), fmt.Sprintf(
				"model %q requires role %q; you are %q — used %s instead",
				modelID, p.minRole, role, defaultProviderFor(role).id)
		}
		return defaultProviderFor(role), fmt.Sprintf(
			"unknown model %q — used %s instead", modelID, defaultProviderFor(role).id)
	}
	return defaultProviderFor(role), ""
}

type chatMessage struct {
	Role    string `json:"role"`              // "user" | "assistant"
	Content string `json:"content,omitempty"` // for the simple text-only frontend
	// content_blocks (Anthropic's structured form) is what we use
	// internally during the tool-use loop. The frontend sends only
	// flat `content` text; we promote to blocks server-side.
	//
	// Optional file attachments — the chat footer's paperclip lets
	// users drop images + small text files into a turn. Images turn
	// into an Anthropic `image` content block (Claude vision); text
	// files are inlined as a fenced code block in front of the user
	// text so the LLM sees them as context.
	Attachments []chatAttachment `json:"attachments,omitempty"`
}

// chatAttachment — one file the user dropped into the chat input.
//
//   - kind=image:    Mime + DataB64. Anthropic source.media_type expects
//     "image/png" | "image/jpeg" | "image/gif" | "image/webp".
//   - kind=text:     Text carries the raw content (txt, md, csv, json, yaml,
//     log, etc — anything the frontend can read as a string).
//   - kind=document: Mime + DataB64 for binary documents. Server routes
//     by Mime through extractDocumentText():
//     application/pdf                   → pdftotext
//     application/vnd.openxmlformats-...
//     .wordprocess  → pandoc (docx)
//     application/vnd.openxmlformats-...
//     .spreadsheet  → openpyxl (xlsx)
//     application/vnd.openxmlformats-...
//     .presentation → pandoc (pptx)
//     application/rtf, application/vnd.oasis.opendocument.*,
//     application/epub+zip              → pandoc
//     On Claude (Anthropic) provider, PDFs ship as a native
//     `document` content block instead of going through
//     extraction — preserves tables, layout, embedded images.
type chatAttachment struct {
	Kind    string `json:"kind"`               // "image" | "text" | "document"
	Name    string `json:"name,omitempty"`     // filename hint
	Mime    string `json:"mime,omitempty"`     // image + document
	DataB64 string `json:"data_b64,omitempty"` // image + document — base64-encoded bytes
	Text    string `json:"text,omitempty"`     // text-files only — raw content
}

type meAgentChatBody struct {
	Messages []chatMessage `json:"messages" binding:"required"`
	// Optional: id from llmProviders. Empty → default (Claude).
	Model string `json:"model,omitempty"`
	// Optional UI hint: "search" | "deep_research" | "".
	// When set, an extra line is appended to the system prompt asking
	// the agent to call the matching tool for this turn. The agent
	// can still skip if the question genuinely doesn't need search,
	// but the strong nudge mirrors what ChatGPT/Claude do with their
	// "Search" buttons.
	Mode string `json:"mode,omitempty"`
	// Simple: the caller is in Studio's SIMPLE (chat-first) view, so send the
	// curated core tool set instead of the whole catalog.
	//
	// Defaults FALSE on purpose — absent means the full catalog, which is what
	// every existing API caller already gets. Making Simple the default would
	// silently strip tools from anyone who has not been updated, and a tool that
	// is merely absent produces a worse answer rather than an error, so the
	// regression would be invisible. The UI opts in explicitly.
	Simple bool `json:"simple,omitempty"`
	// Independent toggle: enable extended thinking on Anthropic
	// providers (Claude shows its reasoning before the answer).
	// kv.run/MiniMax always emits thinking deltas by default; this
	// flag is a no-op there. Combinable with Mode.
	Think bool `json:"think,omitempty"`
	// Optional: id of an installed xpio agent. When set,
	// buildSystemPrompt swaps the me-prefs context for that agent's
	// most-recent bank entries; the chat acts as that agent's
	// spokesperson. See me_agent_agents.go.
	AgentID string `json:"agent_id,omitempty"`
	// Optional: id of a user-defined persona. When set, the persona's
	// system_prompt REPLACES the LumidOS assistant base, allowed_tools[]
	// filters the tool catalog, and preferred_model overrides the
	// picker if no explicit model was passed. Mutually exclusive with
	// agent_id — persona_id wins when both are set. See
	// me_agent_personas.go.
	PersonaID string `json:"persona_id,omitempty"`
	// Optional: claude CLI session id from a previous turn's
	// claude_session SSE event. When set (and owned by this user — see
	// userOwnsClaudeSession), the claude-code provider resumes that
	// session via `claude --resume` instead of replaying flattened
	// history, preserving the CLI's own tool-result context across turns.
	ClaudeSessionID string `json:"claude_session_id,omitempty"`
	// Optional working-context scope (like picking a git repo) — which xpio repo
	// / FlowMesh cluster / lumid-data app the LumidOS MCP tools default to. Threaded
	// to the sandbox → .mcp.json env (claude-code provider only). All optional.
	XpioRepo string `json:"xpio_repo,omitempty"`
	// Optional: the saved chat thread this turn belongs to. With xpio_repo it
	// lets the sandbox keep the app's working copy on branch cc/<thread>
	// (chatRepoRef); absent or unsaved = the app's main branch.
	ThreadID  string `json:"thread_id,omitempty"`
	ClusterID string `json:"cluster_id,omitempty"`
	DataApp   string `json:"data_app,omitempty"`
	// Optional, claude-code provider only: "plan" runs this turn under the
	// CLI's own read-only plan mode. Absent means today's behaviour.
	//
	// Deliberately NOT folded into Mode above. Mode already means
	// search|deep_research, already reaches the claude-code branch through
	// modeSystemSuffix, and the Studio shell puts a third meaning (the
	// interview mode) at context.mode. A fourth on the same wire name is how
	// this regresses silently in six months.
	//
	// Allowlisted on the way out (planOnly) as well as in the sandbox: two
	// checks, because this value ends up deciding an argv flag.
	PermissionMode string `json:"permission_mode,omitempty"`
	// Optional: require a specific tool for THIS turn.
	//
	// Some turns are not the model's judgement call. When the user has picked a
	// case in an app workspace, "answer it as this app's analyst" is already
	// decided — leaving it to tool selection is how a free-form question ends up
	// answered by the generic assistant while the app, its rubric and its
	// grounded/ungrounded distinction sit unused. Neither gemma nor Sonnet
	// selects app_answer unprompted, and four rounds of description-tuning did
	// not move it, so the UI needs a way to say "use this one" rather than ask.
	//
	// Names an allowlisted tool the caller already has; it cannot widen access.
	ToolChoice string `json:"tool_choice,omitempty"`
	// StreamID names this turn (client-chosen, 8–64 of [A-Za-z0-9-]). With it the
	// turn is DETACHED from the browser request and recorded for resume
	// (me_agent_stream_resume.go): a reload no longer kills it. Absent = the old
	// request-bound behaviour.
	StreamID string `json:"stream_id,omitempty"`
	// Asks: this browser shows Claude's questions and can answer them (me_chat_code.go). Without it, or with
	// CHAT_CLAUDE_CODE off, the turn runs as before and PermissionMode means only "plan".
	Asks bool `json:"asks,omitempty"`
	// Optional structured "what the user is looking at" payload from the
	// Studio shell (ViewingContext in StudioContext.ts). Rendered into a
	// per-request system block + tool grounding hints so "this run" /
	// "this app" resolve without the user re-stating them. Shape:
	//   {path, page, app?, loop?, run_id?, cycle?{app,loop,ts},
	//    selection?{kind,id,label,affordances[],meta},
	//    picked?{kind,id,label,affordances[]}}
	// Sent fresh each turn (not embedded in history), so it never goes
	// stale on replay.
	Context map[string]any `json:"context,omitempty"`
}

// thinkingBudgetTokens — Anthropic's extended thinking budget. Pulled
// out so we can adjust per-provider later if needed. Must leave room
// in max_tokens for the actual response.
const thinkingBudgetTokens = 8192
const thinkingMaxTokens = 24576 // max_tokens when thinking is enabled (budget + room for the answer)

// chatMessageToAnthropic promotes one chatMessage into the Anthropic
// /v1/messages content shape. With no attachments it stays as a plain
// `content: "<text>"`. With attachments it becomes a list of content
// blocks — text-files inlined as fenced code, images as image blocks,
// PDFs as document blocks (Claude) or pdftotext-extracted fenced
// text (non-Claude providers).
// Returns the {role, content} map suitable for direct append.
func chatMessageToAnthropic(m chatMessage, provider llmProvider) map[string]any {
	if len(m.Attachments) == 0 {
		return map[string]any{"role": m.Role, "content": m.Content}
	}
	blocks := make([]map[string]any, 0, len(m.Attachments)+1)
	for _, a := range m.Attachments {
		switch a.Kind {
		case "image":
			if a.DataB64 == "" || a.Mime == "" {
				continue
			}
			blocks = append(blocks, map[string]any{
				"type": "image",
				"source": map[string]any{
					"type":       "base64",
					"media_type": a.Mime,
					"data":       a.DataB64,
				},
			})
		case "document":
			if a.DataB64 == "" {
				continue
			}
			name := a.Name
			if name == "" {
				name = "document"
			}
			// Claude path + PDF: ship as a native document content
			// block. Preserves layout, tables, and embedded images
			// for vision. Other doc formats still go through text
			// extraction even on Claude.
			if provider.addAnthropicVersion && a.Mime == "application/pdf" {
				blocks = append(blocks, map[string]any{
					"type": "document",
					"source": map[string]any{
						"type":       "base64",
						"media_type": "application/pdf",
						"data":       a.DataB64,
					},
					"title": name,
				})
				continue
			}
			// Everything else: server-side text extraction routed by mime.
			text, extractor, err := extractDocumentText(a.Mime, a.DataB64)
			if err != nil {
				blocks = append(blocks, map[string]any{
					"type": "text",
					"text": "Attached document `" + name + "` (" + a.Mime + ") — extraction failed: " + err.Error(),
				})
				continue
			}
			blocks = append(blocks, map[string]any{
				"type": "text",
				"text": "Attached document `" + name + "` (extracted via " + extractor + "):\n```\n" + text + "\n```",
			})
		case "text":
			if a.Text == "" {
				continue
			}
			name := a.Name
			if name == "" {
				name = "attachment"
			}
			fence := "```\n"
			blocks = append(blocks, map[string]any{
				"type": "text",
				"text": "Attached file `" + name + "`:\n" + fence + a.Text + "\n```",
			})
		}
	}
	if m.Content != "" {
		blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
	}
	// If every block is plain text (extracted documents / inlined text files,
	// no image or document-source block), collapse to a single STRING content.
	// The lumid-llm `/v1/messages` shim (and OpenAI-compat upstreams generally)
	// IGNORE block-ARRAY content and return an empty 0-token completion — so a
	// document attachment silently produced no output. Flattening keeps the
	// extracted text visible to every provider; the structured array is kept
	// only when a real image/document block needs it (Anthropic vision).
	allText := true
	for _, b := range blocks {
		if t, _ := b["type"].(string); t != "text" {
			allText = false
			break
		}
	}
	if allText {
		parts := make([]string, 0, len(blocks))
		for _, b := range blocks {
			if s, ok := b["text"].(string); ok {
				parts = append(parts, s)
			}
		}
		return map[string]any{"role": m.Role, "content": strings.Join(parts, "\n\n")}
	}
	return map[string]any{"role": m.Role, "content": blocks}
}

// modeSystemSuffix returns the line to append to the system prompt
// when the user has flipped a tool-forcing toggle in the chat UI.
// Empty string for "" / unknown modes (no-op).
func modeSystemSuffix(mode string) string { return modeSystemSuffixFor(mode, false) }

// modeSystemSuffixFor: cli=true names the CLI's own WebSearch/WebFetch instead
// of web_search/deep_research and uses compact citation rules.
func modeSystemSuffixFor(mode string, cli bool) string {
	if cli {
		return cliModeSuffix(mode)
	}
	citationRules := "\n\nCITATIONS: cite every fact that came from a web tool using GitHub-flavored markdown footnotes. This is mandatory — a reply with sourced facts and no inline citations is broken. EXACT SHAPE:\n\n  The S&P 500 closed at 6420 yesterday[^1], up 0.4% on the week[^2].\n\n  [^1]: https://example.com/markets-page\n  [^2]: https://other.com/weekly-recap\n\nRules:\n- One `[^n]` marker per claim, attached without a space to the word it cites.\n- Define every `[^n]` you reference at the very end of the reply, one per line.\n- URLs verbatim from the tool — never paraphrase or invent.\n- Reuse the same number for repeated sources; don't duplicate definitions.\n- Skip footnotes entirely only if you didn't actually use a source.\n- Do NOT add a `## Sources` heading — the frontend builds the footnotes block automatically from the `[^n]:` definitions."
	switch mode {
	case "search":
		return "\n\nFor this turn, the user has explicitly enabled web search. Call the `web_search` tool to ground your answer in current web sources before replying. If the question is purely about the user's own knowledge or tenant state and search would be irrelevant, you may skip it — but err on the side of searching." + citationRules
	case "deep_research":
		return "\n\nFor this turn, the user has explicitly enabled deep research. Call the `deep_research` tool with a focused question derived from the user's message, then synthesize a brief from the returned sources." + citationRules
	}
	return ""
}

type toolCallResult struct {
	Name   string         `json:"name"`
	Args   map[string]any `json:"args"`
	Result map[string]any `json:"result"`
	OK     bool           `json:"ok"`
}

// POST /api/v1/me/agent/chat
// ctxModeKey carries the validated interview mode from the handler to
// dispatchTool, which has no access to the request body. Stashed rather than
// threaded through every tool signature — only the judge needs it, and only to
// decide whether MISSED keypoints may be returned.
const ctxModeKey = "lumid_interview_mode"

// ctxAutoJudgeKey holds the verdict autoJudgeCandidate produced for this turn,
// so a model-issued app_judge returns it instead of judging the answer twice.
const ctxAutoJudgeKey = "lumid_auto_judge"

func MeAgentChat(c *gin.Context) {
	// Stamped BEFORE the turn runs so the recorded cycle's run_ts is when the
	// user asked, not when the model finished — a 40s answer would otherwise
	// place the cycle after events it actually preceded.
	turnStartedAt := time.Now()
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body meAgentChatBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	c.Set(ctxModeKey, chatMode(body.Context))
	stashViewingApp(c, body.Context)
	if len(body.Messages) == 0 {
		fail(c, http.StatusBadRequest, 1400, "messages required")
		return
	}
	if len(body.Messages) > 50 {
		fail(c, http.StatusBadRequest, 1400, "history too long (>50 turns)")
		return
	}

	role := currentUserRole(c)
	pa := poolAccessFor(c)
	c.Request = c.Request.WithContext(withPoolAccess(c.Request.Context(), pa))
	provider, providerNote, anyOpen := resolveProviderForCaller(body.Model, role, pa)
	if !anyOpen {
		fail(c, http.StatusForbidden, 1005, "no model is available to your Claude pool — ask an operator to enable on-prem for it")
		return
	}
	// Never let a downgrade be silent. A 200 carrying a model the caller
	// did not ask for is indistinguishable from success.
	if providerNote != "" {
		log.Printf("me_agent: provider downgrade: %s", providerNote)
	}
	provider, autoRouted := autoRouteForCaller(userID, body.Messages, provider, role, pa, body.Context, body.Mode)
	provider = codeOnlyProvider(provider, role, pa)
	_ = autoRouted // surfaced via usage event in the stream handler; non-streaming response also signals via the model field below.
	apiKey, err := provider.keyFn()
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503,
			"chat unavailable: "+err.Error())
		return
	}

	// Daily token budget — server-funded LLM. Default 50K total
	// tokens/24h/user. Override via ANTHROPIC_DAILY_TOKEN_BUDGET env.
	// super_admin (operator) is exempt — they run/test the whole platform,
	// not a budgeted end user (the long-standing intent in this comment that
	// was never actually wired).
	budget := effectiveDailyBudget(provider)
	if budget > 0 && role != "super_admin" {
		used := tokensUsedLast24h(userID)
		if used >= budget {
			c.Header("X-Budget-Used", strconv.Itoa(used))
			c.Header("X-Budget-Limit", strconv.Itoa(budget))
			c.Header("X-Budget-Reset", time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339))
			fail(c, http.StatusTooManyRequests, 1429,
				fmt.Sprintf("daily chat budget exhausted (%d / %d tokens used in last 24h)", used, budget))
			return
		}
	}

	// Build Anthropic-format messages from the simple frontend shape.
	// Tool-use loop will append assistant + tool_result turns into this
	// list as it iterates.
	anthMsgs := make([]map[string]any, 0, len(body.Messages))
	for _, m := range body.Messages {
		anthMsgs = append(anthMsgs, chatMessageToAnthropic(m, provider))
	}

	if provider.simpleTools {
		body.Simple = true // this model always gets the curated core (see llmProvider.simpleTools)
	}
	basePrompt, tools, _ := resolvePromptAndTools(userID, role, body, true)
	systemPrompt := basePrompt + modeSystemSuffix(body.Mode)
	toolCalls := []toolCallResult{}
	totalInputTokens := 0
	totalOutputTokens := 0
	finalText := ""

	// claude-code-* has no HTTP endpoint — it runs the local claude CLI
	// via the host proxy, which only speaks the streaming NDJSON protocol.
	// Reuse that path with a collecting emit callback so the non-streaming
	// endpoint returns the same {reply, tool_calls, ...} shape. (Without
	// this, callLLM would POST to an empty URL → "unsupported protocol
	// scheme".)
	if isClaudeCodeProvider(provider) {
		cliBase, _, _ := resolvePromptAndTools(userID, role, body, false)
		systemPrompt = cliBase + modeSystemSuffixFor(body.Mode, true)
		ccCtx, ccCancel := context.WithCancel(c.Request.Context())
		defer ccCancel()
		var sb strings.Builder
		argsByID := map[string]map[string]any{}
		var streamErr string
		var ccSessionID string
		emit := func(ev map[string]any) bool {
			switch ev["type"] {
			case "claude_session":
				if sid, ok := ev["session_id"].(string); ok {
					ccSessionID = sid
				}
			case "text":
				if d, ok := ev["delta"].(string); ok {
					sb.WriteString(d)
				}
			case "tool_start":
				id, _ := ev["id"].(string)
				if a, ok := ev["args"].(map[string]any); ok {
					argsByID[id] = a
				}
			case "tool_call":
				id, _ := ev["id"].(string)
				name, _ := ev["name"].(string)
				okv, _ := ev["ok"].(bool)
				// Claude Code tool results arrive as string or list content,
				// not the map[string]any our struct expects — wrap uniformly.
				res, isMap := ev["result"].(map[string]any)
				if !isMap {
					res = map[string]any{"content": ev["result"]}
				}
				toolCalls = append(toolCalls, toolCallResult{
					Name:   name,
					Args:   argsByID[id],
					Result: res,
					OK:     okv,
				})
			case "error":
				if m, ok := ev["message"].(string); ok {
					streamErr = m
				}
			}
			return true
		}
		if err := streamClaudeCodeViaProxy(withRepoRef(ccCtx, chatRepoRef(userID, body.ThreadID, body.XpioRepo)), c, userID, role, body.Messages, systemPrompt, provider.upstreamModel, body.ClaudeSessionID, struct{ XpioRepo, ClusterID, DataApp string }{body.XpioRepo, body.ClusterID, body.DataApp}, body.PermissionMode, emit); err != nil {
			fail(c, http.StatusBadGateway, 1502, "llm call: "+err.Error())
			return
		}
		finalText = sb.String()
		if streamErr != "" && finalText == "" {
			fail(c, http.StatusBadGateway, 1502, "llm call: "+streamErr)
			return
		}
		if finalText == "" && len(toolCalls) > 0 {
			finalText = "Done."
		}
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "ok",
			"data": gin.H{
				"reply":             finalText,
				"tool_calls":        toolCalls,
				"model_used":        provider.id,
				"auto_routed":       autoRouted,
				"claude_session_id": ccSessionID,
				"usage": gin.H{
					"input_tokens":  0,
					"output_tokens": 0,
					"budget_used":   tokensUsedLast24h(userID),
					"budget_limit":  dailyTokenBudget(),
				},
			},
		})
		return
	}

	// 600s -> 3600s (2026-09-03). This was the shortest ceiling in its own
	// chain, working against its own stated design intent: maxToolLoopIterations
	// = 50 ("Claude Code parity -- long refactors routinely need dozens of
	// steps"), and each LumidOS tool call gets up to 90s
	// (dispatchLumidosTool, xp_status on a large KG alone measures ~35s) --
	// just 7 slow tool calls in a row (7*90s=630s) already exceeded this
	// handler's own 600s budget, well short of the 50-iteration ceiling the
	// loop is designed to support. Matched to nginx's /api/v1/me/ block
	// (raised 600s -> 3600s the same day, k8s-lift/lumid-landing/
	// nginx-cm-v52.yaml) so this handler is never the artificial ceiling for
	// a genuinely complex, many-tool-call query -- same reasoning, one layer
	// deeper in the same chain.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3600*time.Second)
	defer cancel()

	// Tool-use loop.
	for i := 0; i < maxToolLoopIterations; i++ {
		maxTok := maxTokensPerTurn
		if provider.maxOutputTokens > 0 {
			maxTok = provider.maxOutputTokens
		}
		if body.Think && provider.addAnthropicVersion {
			maxTok = thinkingMaxTokens
		}
		req := map[string]any{
			"model":      provider.upstreamModel,
			"max_tokens": maxTok,
			"system":     systemPrompt,
			"messages":   anthMsgs,
			"tools":      tools,
		}
		// Forced tool for this turn. Only honoured when the caller already has
		// that tool — this narrows the model's choice, it never widens access.
		if tc := strings.TrimSpace(body.ToolChoice); tc != "" && toolAvailable(tools, tc) {
			req["tool_choice"] = map[string]any{"type": "tool", "name": tc}
		}
		if body.Think && provider.addAnthropicVersion {
			req["thinking"] = map[string]any{
				"type":          "enabled",
				"budget_tokens": thinkingBudgetTokens,
			}
		}
		resp, err := callLLM(ctx, provider, apiKey, req)
		if err != nil {
			fail(c, http.StatusBadGateway, 1502, "llm call: "+err.Error())
			return
		}
		if usage, ok := resp["usage"].(map[string]any); ok {
			if v, ok := usage["input_tokens"].(float64); ok {
				totalInputTokens += int(v)
			}
			if v, ok := usage["output_tokens"].(float64); ok {
				totalOutputTokens += int(v)
			}
		}

		content, _ := resp["content"].([]any)
		stopReason, _ := resp["stop_reason"].(string)

		// If the agent produced any text, capture it. Tool use can be
		// interleaved with text in Claude's responses.
		toolUseBlocks := []map[string]any{}
		for _, block := range content {
			b, _ := block.(map[string]any)
			switch b["type"] {
			case "text":
				if t, ok := b["text"].(string); ok && t != "" {
					if finalText != "" {
						finalText += "\n\n"
					}
					finalText += t
				}
			case "tool_use":
				toolUseBlocks = append(toolUseBlocks, b)
			}
		}

		if stopReason != "tool_use" || len(toolUseBlocks) == 0 {
			break // agent is done; finalText holds the reply
		}

		// Add the assistant turn (with tool_use blocks) to history.
		anthMsgs = append(anthMsgs, map[string]any{
			"role":    "assistant",
			"content": content,
		})

		// Execute each tool call and append tool_result blocks.
		toolResultBlocks := []map[string]any{}
		for _, tu := range toolUseBlocks {
			toolName, _ := tu["name"].(string)
			toolID, _ := tu["id"].(string)
			args, _ := tu["input"].(map[string]any)
			// Record the tool that RAN, as the stream does: a canonical name
			// (workflow_run, run_get, …) resolves to its implementing tool, and
			// every surface should name the same one (me_agent_canonical.go).
			noteModelToolName(toolName, userID) // counted by the name the model chose
			if resolved, resolvedArgs, err := resolveCanonicalTool(toolName, args); err == nil {
				toolName, args = resolved, resolvedArgs
			}

			result, callOK := dispatchTool(c, userID, role, toolName, args)
			toolCalls = append(toolCalls, toolCallResult{
				Name:   toolName,
				Args:   args,
				Result: result,
				OK:     callOK,
			})
			content := toolResultForModel(result)
			// On failure, hand the model an UNMISTAKABLE error envelope rather
			// than the raw result map. Weak models (e.g. kvrun-gemma4) otherwise
			// paper over a failed tool call with a plausible-sounding answer —
			// the dogfood "list_loops/app_detail ok=false → fabricated reply"
			// gap. We pull a human message out of `error`/`detail` (the LumidOS
			// bridge returns FastAPI's {"detail":...} on bad args / not-found),
			// flag it, and instruct the model to report the failure verbatim.
			if !callOK {
				msg := "the tool call failed"
				if e, ok := result["error"].(string); ok && e != "" {
					msg = e
				} else if d, ok := result["detail"].(string); ok && d != "" {
					msg = d
				}
				eb, _ := json.Marshal(map[string]any{
					"tool_failed": true,
					"error":       msg,
					"instruction": "This tool call FAILED. Tell the user it failed and why (use the error text); do NOT fabricate, guess, or substitute a plausible-sounding result.",
				})
				content = string(eb)
			}
			toolResultBlocks = append(toolResultBlocks, map[string]any{
				"type":        "tool_result",
				"tool_use_id": toolID,
				"content":     content,
				"is_error":    !callOK,
			})
		}
		anthMsgs = append(anthMsgs, map[string]any{
			"role":    "user",
			"content": toolResultBlocks,
		})
		// Loop continues — Claude sees the tool results, may call more
		// tools or produce a text reply.
	}

	if finalText == "" && len(toolCalls) > 0 {
		finalText = "Done."
	}

	// Record usage for the daily-budget cap. Best-effort — a DB write
	// failure shouldn't fail the chat response.
	if totalInputTokens+totalOutputTokens > 0 {
		_ = recordUsage(userID, "chat", "/me/agent/chat", provider.upstreamModel,
			totalInputTokens, totalOutputTokens)
	}

	// An app-grounded turn IS a cycle of the app's @trigger loop — that is what
	// "@trigger: it runs when you talk" means, and the app's Workflows page
	// promises the turn lands in the daily feed. It never did: chat called the
	// tools directly and produced no run, so the trajectory stayed empty and
	// last_run_ts stayed null. Same best-effort discipline as recordUsage above:
	// telemetry must never cost the user their answer.
	if body.Context != nil && len(toolCalls) > 0 {
		if app, ok := body.Context["app"].(string); ok && app != "" {
			if loop := triggerLoopFor(userID, app); loop != "" {
				recordChatCycle(userID, app, loop, provider.id, toolCalls, turnStartedAt)
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"reply":       finalText,
			"tool_calls":  toolCalls,
			"model_used":  provider.id,
			"auto_routed": autoRouted,
			"usage": gin.H{
				"input_tokens":  totalInputTokens,
				"output_tokens": totalOutputTokens,
				"budget_used":   tokensUsedLast24h(userID),
				"budget_limit":  dailyTokenBudget(),
			},
		},
	})
}

// effectiveDailyBudget returns the per-user 24h token cap for a given
// provider: the provider's own override when set (>0), no cap when <0,
// else the global default. Lets the free in-cluster GPU models carry a
// generous backstop while paid Anthropic stays on the tight default.
func effectiveDailyBudget(p llmProvider) int {
	if p.dailyBudgetTokens != 0 {
		return p.dailyBudgetTokens
	}
	return dailyTokenBudget()
}

// dailyTokenBudget returns the per-user 24h cap on chat tokens, in
// total tokens (input + output). 0 means "no cap".
func dailyTokenBudget() int {
	v := strings.TrimSpace(os.Getenv("ANTHROPIC_DAILY_TOKEN_BUDGET"))
	if v == "" {
		return 50_000
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return n
	}
	return 50_000
}

// tokensUsedLast24h sums input + output across all usage_events rows
// for this user with ts > now - 24h. Returns 0 on DB error so a
// transient failure doesn't lock the user out.
func tokensUsedLast24h(userSub string) int {
	cutoff := time.Now().Add(-24 * time.Hour)
	var totals struct {
		Inp int
		Out int
	}
	row := common.DB.
		Model(&models.UsageEvent{}).
		// kind = 'chat' ONLY. This used to sum EVERY usage_events row for the
		// user, so unrelated products spent the Studio chat budget. Measured
		// 2026-08-28 on one account: 986,478 tokens against a 200,000 cap, of
		// which 711,652 (72%) was `claude_proxy` -- Claude Code turns through
		// lum.id/claude, which carry a ~45k-token tool catalog each. The user was
		// locked out of every metered chat model by traffic from a different
		// surface, while deepseek kept working only because its budget is -1.
		//
		// The error this feeds says "daily CHAT budget", and that is what it must
		// measure. Anything else makes the cap unpredictable: a background job or
		// an unrelated CLI session silently consumes it, and the failure surfaces
		// as "the model is broken" in a product the user was not even using.
		Where("user_sub = ? AND kind = ? AND ts > ?", userSub, "chat", cutoff).
		// NB: `out` is a MySQL reserved word — aliasing to it yields a 1064
		// syntax error ("... as out FROM ...") and the budget query silently
		// fail-opens (usage always 0 ⇒ no enforcement). Use `outp`. Scan is
		// positional, so the alias name doesn't affect the read below.
		Select("COALESCE(SUM(input_tokens), 0) as inp, COALESCE(SUM(output_tokens), 0) as outp").
		Row()
	if row != nil {
		// On a scan error this returns 0 — i.e. budget enforcement fails OPEN
		// (a DB blip mustn't lock every non-admin out of chat). Log it so the
		// outage is greppable rather than silently un-metered.
		if err := row.Scan(&totals.Inp, &totals.Out); err != nil {
			log.Printf("[me-agent] budget query failed user=%s err=%v (treating usage as 0, fail-open)", userSub, err)
		}
	}
	return totals.Inp + totals.Out
}

// recordUsage appends one usage_events row. Safe to call concurrently.
func recordUsage(userSub, kind, endpoint, model string, inTok, outTok int) error {
	ev := models.UsageEvent{
		UserSub:      userSub,
		Kind:         kind,
		Endpoint:     endpoint,
		Model:        model,
		InputTokens:  inTok,
		OutputTokens: outTok,
		// Cost in cents — Haiku 4.5 is roughly $0.25/M input, $1.25/M
		// output (May 2026). Round up to integer cents; finer
		// accounting can come later if it matters.
		CostCents: (inTok*25 + outTok*125) / 1_000_000,
	}
	return common.DB.Create(&ev).Error
}

// anthropicKey resolves the API key from env first, then from
// /home/webmaster/.api_keys/anthropic on disk (mode 0600 file with the
// raw key as the first line).
func anthropicKey() (string, error) {
	if k := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); k != "" {
		return k, nil
	}
	if b, err := os.ReadFile("/home/webmaster/.api_keys/anthropic"); err == nil {
		key := strings.TrimSpace(strings.Split(string(b), "\n")[0])
		if key != "" {
			return key, nil
		}
	}
	return "", fmt.Errorf("no ANTHROPIC_API_KEY set")
}

// lumidLLMBase resolves the base URL of the in-cluster lumid-llm gateway
// (the model-routed proxy that speaks Anthropic /v1/messages). Reads
// LUMID_LLM_BASE (e.g. http://lumid-llm:8088), defaulting to that in-cluster
// Service; any trailing slash or accidental /v1[/messages] suffix is trimmed
// so callers can safely append "/v1/messages".
func lumidLLMBase() string {
	base := strings.TrimSpace(os.Getenv("LUMID_LLM_BASE"))
	if base == "" {
		base = "http://lumid-llm:8088"
	}
	base = strings.TrimRight(base, "/")
	base = strings.TrimSuffix(base, "/v1/messages")
	base = strings.TrimSuffix(base, "/v1")
	return strings.TrimRight(base, "/")
}

// kvrunPAT resolves the Lumid PAT used to authenticate against the lumid-llm
// gateway. Env first (KVRUN_LLM_TOKEN), then /home/webmaster/.lumilake/pat.
func kvrunPAT() (string, error) {
	if k := strings.TrimSpace(os.Getenv("KVRUN_LLM_TOKEN")); k != "" {
		return k, nil
	}
	if b, err := os.ReadFile("/home/webmaster/.lumilake/pat"); err == nil {
		tok := strings.TrimSpace(strings.Split(string(b), "\n")[0])
		if tok != "" {
			return tok, nil
		}
	}
	return "", fmt.Errorf("no KVRUN_LLM_TOKEN set")
}

// callLLM POSTs to the provider's /v1/messages endpoint with
// Anthropic-shaped JSON. Provider determines auth header + key source.
// Returns the parsed JSON body on 2xx, or an error otherwise
// (including the response body for debug).
func callLLM(ctx context.Context, p llmProvider, apiKey string, body map[string]any) (map[string]any, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(p.authHeader, p.authPrefix+apiKey)
	if p.addAnthropicVersion {
		req.Header.Set("anthropic-version", anthropicVersion)
	}
	applyOpenRouterPolicy(req)

	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	respBody, _ := io.ReadAll(r.Body)
	if r.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %d: %s", p.id, r.StatusCode, string(respBody[:min(400, len(respBody))]))
	}
	var out map[string]any
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return out, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// buildSystemPrompt — the agent's persona + a snapshot of the user's
// current app inventory so it has context without an extra tool call.
// resolvePromptAndTools — single decision point for the chat's
// system prompt + tool catalog. Three modes, in priority order:
//
//  1. PersonaID set → persona's system_prompt + allowed_tools filter
//     (mutually exclusive with agent_id).
//  2. AgentID set   → standard LumidOS prompt + agent-bank block
//     replacing me-prefs.
//  3. Default       → standard LumidOS prompt + me-prefs block.
//
// Returns (systemPrompt, tools, preferredModel). preferredModel is
// honored only when the request didn't set Model explicitly (handler-
// level concern, not done here).
//
// wantTools=false skips the tool-catalog build (and the persona tool
// filter) entirely — the claude-code path replaces our tools with the
// CLI's own, so constructing the full catalog there is dead work.
// simpleModeTools is the curated core advertised in Studio's SIMPLE view.
//
// An ALLOWLIST, not a deny-list, and the direction matters: with a deny-list a
// newly added tool silently joins Simple and quietly re-inflates the prefix,
// which is exactly the drift this exists to stop. The cost is that a genuinely
// core new tool has to be added here on purpose.
//
// WHY: Studio sends this catalog on EVERY turn — 121 tools, ~14.3k tokens, 91%
// of the ~16.3k-token prefix. What Simple drops is the authoring and operator
// surface (app/workflow authoring, casebook + evaluation, host-scope loop
// control, low-level xp_* plumbing, FlowMesh, shell/file editing) — real
// capability, but not what a chat-first turn reaches for.
//
// Three entries are load-bearing for behaviour, not convenience, and must not
// be dropped to save bytes:
//   - app_answer   — the "Ask the app" affordance sets tool_choice to it, and
//     tool_choice is validated with toolAvailable(), so filtering
//     it out turns that button into a silently ignored request.
//   - workflow_run — the system prompt REQUIRES calling it in the same turn the
//     user asks to run a workflow.
//   - remember_about_me, data_catalog,
//     data_query, query_findata, web_search, web_fetch, deep_research —
//     all named imperatively in the system prompt. A prompt that
//     orders a tool call the catalog does not offer is a turn
//     that cannot succeed.
var simpleModeTools = map[string]bool{
	// research + data
	"web_search": true, "web_fetch": true, "deep_research": true,
	"query_findata": true, "data_catalog": true, "data_query": true,
	// knowledge
	"query_my_knowledge": true, "knowledge_agents": true, "knowledge_memories": true,
	"xp_ask": true, "remember_about_me": true,
	// assistant basics
	"today_summary": true, "list_tasks": true, "task_output": true,
	"send_email": true, "create_calendar_event": true,
	"list_drafts": true, "edit_draft": true, "send_draft": true, "dismiss_draft": true,
	// output
	"save_artifact": true,
	// delegation
	"spawn_agent": true, "spawn_agents": true,
	// the user's own apps + workflows (read + run, not authoring)
	"pause_workflow":   true,
	"list_experiments": true, "define_experiment": true,
	"add_experiment_arm": true,
	// Simple mode is the DEFAULT surface. Without these it could define an
	// experiment, add an arm and dispatch it, and then not read the result
	// back — "how did it turn out" fell through to list_experiments' summary
	// projection with no way to drill into one study or one case.
	"experiment_status": true, "experiment_case": true, "experiment_control": true,
	"agent_list": true, "agent_detail": true, "agent_install": true, "uninstall_app": true,
	"agent_marketplace": true, "search_marketplace": true,
	"app_read": true, "app_answer": true, "app_actions": true, "app_action": true,
	"show_app_surface": true,
	// the verb contract (me_agent_canonical.go): workflows and runs
	"workflow_run": true, "workflow_get": true, "workflow_define": true, "workflow_cancel": true,
	"run_get": true, "run_feedback": true,
	// account self-service
	"account_set_profile": true, "account_list_pat": true, "account_revoke_pat": true,
}

// filterSimpleTools keeps only the curated core. Applied AFTER the role filter,
// never instead of it: Simple narrows an experience, it must never widen access.
func filterSimpleTools(defs []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(simpleModeTools))
	for _, d := range defs {
		if n, _ := d["name"].(string); simpleModeTools[n] {
			out = append(out, d)
		}
	}
	return out
}

func resolvePromptAndTools(userID, role string, body meAgentChatBody, wantTools bool) (string, []map[string]any, string) {
	var tools []map[string]any
	if wantTools {
		tools = buildToolDefsForRole(role)
		if body.Simple {
			tools = filterSimpleTools(tools)
		}
	}
	// Viewing context rides on every prompt variant (persona included) —
	// it's per-request situational awareness, not persona flavor. Both
	// the streaming and non-streaming endpoints, and the claude-code
	// CLI delegation (which receives systemPrompt as context), inherit
	// it from here.
	cli := !wantTools // wantTools=false is the claude CLI path (me_agent_cli_prompt.go)
	ctxBlock := renderViewingContextFor(body.Context, cli)
	// When grounded on an app, tell the agent what it can DO there (operable
	// actions), so it offers concrete help instead of just describing.
	if body.Context != nil {
		if app, ok := body.Context["app"].(string); ok && app != "" {
			if !cli { // app_action/app_actions do not exist on the CLI path
				ctxBlock += groundedActionsHint(userID, app)
			}
			// Works on EVERY provider, including claude-code, which never receives
			// identity's tool catalog — a file-capable agent can adopt the app's
			// voice from its prompts without needing a tool at all.
			ctxBlock += appVoiceHint(userID, app)
			// Inline the app's @trigger loop descriptions — the authored grammar
			// (e.g. quant-research's `.lqts` reference) that a grounded chat needs
			// to write a compilable payload instead of hunting the filesystem.
			ctxBlock += appVerbsHint(userID, app)
			// Voice alone left the tool-less path in character but without the
			// case; carry the content too, so picking a case works on every model.
			if n := len(body.Messages); n > 0 {
				// The question index is derived from the transcript, not sent by the
				// client: a candidate who could set it would simply ask for Q4.
				ctxBlock += appDataHint(userID, app, body.Messages[n-1].Content,
					chatMode(body.Context), answeredQuestions(body.Messages))
			}
		}
	}
	if body.PersonaID != "" {
		p, _ := loadPersona(userID, body.PersonaID)
		if p != nil {
			if wantTools && len(p.AllowedTools) > 0 {
				allow := map[string]bool{}
				for _, t := range p.AllowedTools {
					allow[t] = true
				}
				tools = filterTools(tools, allow)
			}
			return p.SystemPrompt + ctxBlock + capabilityHint(tools), tools, p.PreferredModel
		}
		// Fall through if persona id is invalid — chat still works.
	}
	if cli {
		return buildClaudeCodeSystemPrompt(userID, role, body.AgentID) + ctxBlock, tools, ""
	}
	return buildSystemPrompt(userID, role, body.AgentID) + ctxBlock + capabilityHint(tools), tools, ""
}

// renderViewingContext turns the Studio shell's structured "what the
// user is looking at" payload into a system-prompt block with tool
// grounding hints, so "this run" / "this app" resolve without the user
// re-stating them. Empty/absent context renders nothing.
func renderViewingContext(ctx map[string]any) string {
	return renderViewingContextFor(ctx, false)
}

// renderViewingContextFor is renderViewingContext with a cli switch: the claude
// CLI path has no draft_workflow/draft_try/case_open/app_answer/app_judge tools,
// so cli=true drops the instructions that name them (see me_agent_cli_prompt.go).
func renderViewingContextFor(ctx map[string]any, cli bool) string {
	if len(ctx) == 0 {
		return ""
	}
	str := func(k string) string {
		v, _ := ctx[k].(string)
		return v
	}
	var b strings.Builder
	b.WriteString("\n\n## Viewing context (this turn)\n")
	if p := str("path"); p != "" {
		fmt.Fprintf(&b, "The user is on %s", p)
		if pg := str("page"); pg != "" {
			fmt.Fprintf(&b, " (%s page)", pg)
		}
		b.WriteString(".\n")
	}
	// The New workflow canvas is open (2026-11-30, n8n-style: the builder always
	// sees the workflow it is editing). Its unsaved draft rides every turn, so
	// "add a step" / "use Celsius" edits THIS draft via draft_workflow instead of
	// starting over. Capped: a steps file can be long.
	if d := str("workflow_draft"); d != "" {
		if len(d) > 6000 {
			d = d[:6000] + "\n… (cut)"
		}
		// What is OPEN comes first (2026-12-03, operator: "the chatbox should
		// first focus on the opened page"): on Edit workflow → Umbrella check,
		// asked to change a node, a chat kept redrafting a sunglass variant from
		// earlier in the thread — nothing said this canvas held the SAVED
		// Umbrella check, or that it outranked the thread. The draft's first line
		// ("open: …") now says which canvas it is.
		if cli {
			b.WriteString("OPEN ON THE PERSON'S SCREEN NOW: a workflow canvas holding the draft below (first line says what it is). \"Change this step\" means THIS draft. You cannot edit the canvas from here: reply with the changed step(s) in plain words and say so; never use workflow_run for a draft.\n")
		} else {
			b.WriteString("OPEN ON THE PERSON'S SCREEN NOW — this comes first, before anything earlier in this chat: a workflow canvas holding the draft below. Its first line says what it is: a new workflow, a new version of one, or a SAVED workflow being edited. (Studio's words are workflow, version, experiment, run: a workflow made from another is a \"version\" of it — never say \"variant\".) " +
				"A request like \"change this step\" or \"use a city instead\" means THIS draft: call draft_workflow with the WHOLE updated draft, keeping what wasn't asked to change. When it is a saved workflow being edited, keep its title and purpose and set no parent — it is not a new workflow or a new version. " +
				"If the person clearly means a different workflow than the one open, say what is open and ask before drafting. " +
				"To test or run THIS draft (\"try it with Singapore\"), call draft_try with steps_yaml = the draft below and its inputs — never workflow_run, which runs a SAVED workflow of that name:\n")
		}
		b.WriteString(d)
		b.WriteString("\n")
	}
	app, loop, runID := str("app"), str("loop"), str("run_id")
	if app != "" {
		fmt.Fprintf(&b, "Grounding: \"this app\" = %s.", app)
		if loop != "" {
			fmt.Fprintf(&b, " \"This workflow\" = %s (pass app=%s, loop=%s to workflow/loop tools).", loop, app, loop)
		}
		b.WriteString("\n")
		// The app workspace shows the app's structured details (workflows, runs,
		// pipeline) in its own panel — so the chat must NOT re-dump them. Reveal
		// PROGRESSIVELY: answer with one focused thing + the single best next
		// step, and only surface a specific data card (show_app_surface / one
		// entity card) when explicitly asked. Never paste whole tables/lists.
		b.WriteString("Style: this is the app's grounded chat beside its details panel. Be progressive/hierarchical — one focused point + the next step per turn; don't dump tables, run lists, or the whole surface (the panel already shows them); pull in a single card only when asked.\n")
	}
	// MODE — the launcher knows exactly what the user picked, so say so instead
	// of making the model infer it from prose.
	//
	// The three case modes are fixed workflows chosen by a click, but they
	// arrived as an ordinary sentence, so the first turn was spent deliberating:
	// which of 102 tools, and which role am I? Measured 32s and 53s of thinking
	// on first turns. Declaring the mode collapses that decision, and it also
	// makes the ROLE unambiguous — the app's default posture is the analyst, so
	// interviewer mode was the one most likely to be got wrong.
	//
	// Fails closed: an unrecognised mode renders nothing and the model falls back
	// to reading the sentence, which is the behaviour we already had.
	// "coach" is the chat menu's name for the same seat ("Train me"); the Work
	// tab says "interview". Only the explicit choice maps — train_ai and free
	// are the chat's DEFAULTS and must not turn every app chat into a case.
	caseMode := str("mode")
	if caseMode == modeCoach {
		caseMode = "interview"
	}
	if cli {
		switch caseMode {
		case "interview":
			b.WriteString("MODE: interviewer. You RUN the case and the USER answers — do not answer the questions yourself. Ask the questions in order, one per turn, from the case content given; never write the case from memory.\n")
		case "benchmark":
			b.WriteString("MODE: interviewee. The USER is the interviewer and you answer the case questions.\n")
		case "practice":
			b.WriteString("MODE: open question. There is no case, so any score is ungrounded — say so.\n")
		}
		caseMode = ""
	}
	switch caseMode {
	case "interview":
		cid := str("case_id")
		fmt.Fprintf(&b, "MODE: interviewer. You RUN the case and the USER answers — do not answer the questions yourself.\n")
		if cid != "" && app != "" {
			fmt.Fprintf(&b, "First action: case_open(app=%s, case_id=%s, role=interviewer). Do not write the case from memory.\n", app, cid)
		} else {
			// Entered from a chip, so no case is chosen yet. Say so explicitly —
			// otherwise "deliver the brief" refers to a case that does not exist
			// and the model stalls trying to reconcile the two.
			b.WriteString("No case is chosen yet: use `casebook` to list them, ask the user to pick, then case_open(role=interviewer) with the FULL case id they choose.\n")
		}
		b.WriteString("Once open: deliver the brief, stop, and wait. Ask the questions in order, one per turn. Release an on-request fact only when their answer touches it. The server scores each answer with the judge panel before your turn and tells you the result — report it; do not score it yourself.\n")
	case "benchmark":
		cid := str("case_id")
		fmt.Fprintf(&b, "MODE: interviewee. The USER is the interviewer and you answer the case questions.\n")
		if cid != "" && app != "" {
			fmt.Fprintf(&b, "First action: case_open(app=%s, case_id=%s, role=interviewee). Do not write the case from memory.\n", app, cid)
		}
		b.WriteString("Answer with app_answer, then score with app_judge. Work the questions in order when the user says to move on.\n")
	case "practice":
		b.WriteString("MODE: open question. There is no case, so every score is ungrounded — carry the app's no-ground-truth caveat verbatim. Answer with app_answer and score with app_judge; do not answer from your own knowledge.\n")
	}

	if cy, ok := ctx["cycle"].(map[string]any); ok {
		ca, _ := cy["app"].(string)
		cl, _ := cy["loop"].(string)
		cts, _ := cy["ts"].(string)
		if ca != "" && cl != "" && cts != "" {
			fmt.Fprintf(&b, "\"This run\" = the open run: app=%s loop=%s ts=%s (pass these to run/cycle tools).\n", ca, cl, cts)
		}
	} else if runID != "" {
		fmt.Fprintf(&b, "\"This run\" = run_id=%s.\n", runID)
	}
	renderRef := func(label string, m map[string]any) {
		kind, _ := m["kind"].(string)
		id, _ := m["id"].(string)
		if kind == "" || id == "" {
			return
		}
		fmt.Fprintf(&b, "%s: %s id=%s", label, kind, id)
		if lb, _ := m["label"].(string); lb != "" {
			fmt.Fprintf(&b, " (%q)", lb)
		}
		if affs, ok := m["affordances"].([]any); ok && len(affs) > 0 {
			parts := make([]string, 0, len(affs))
			for _, a := range affs {
				if s, ok := a.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				fmt.Fprintf(&b, " — available actions: %s", strings.Join(parts, ", "))
			}
		}
		b.WriteString("\n")
	}
	if sel, ok := ctx["selection"].(map[string]any); ok {
		renderRef("Page selection", sel)
	}
	if pk, ok := ctx["picked"].(map[string]any); ok {
		// The user-pinned pick is the explicit referent — it wins over
		// the page selection when both could answer "this".
		renderRef("User is POINTING AT (primary referent)", pk)
	}
	b.WriteString("Use this context silently — don't recite it back. When the user says \"this\"/\"it\"/\"here\", resolve against the grounding above before asking them to clarify.\n")
	return b.String()
}

// buildToolDefsForRole returns the tool list a caller may use. EVERY role
// now gets the full catalog — including write_file, edit_file, multi_edit,
// and bash_exec — because access is scoped structurally by the jail
// (writeRoot confines writes to the caller's own tenant workspace; bash runs
// non-super in a network-free Docker sandbox over that same workspace), not
// by hiding tools per role. "Highest capabilities for all users", with
// isolation preserved by the sandbox rather than by capability removal.
func buildToolDefsForRole(role string) []map[string]any {
	// Generic "operate any app" tools (app_actions/app_read/show_app_surface/
	// app_action/qa_call) are available to every role — gated by the
	// formActions + scheme/path allowlists + approval, not by role.
	defs := append(buildToolDefs(), appOpsToolDefs()...)
	// The verb contract's names (me_agent_canonical.go); the tools they
	// supersede are dropped below for every role.
	defs = append(defs, canonicalToolDefs()...)
	// Account self-service (own tokens/profile) — available to every role.
	defs = append(defs, accountToolDefs()...)
	// Media GENERATION (generate_image / text_to_speech) was removed 2026-09-15.
	// The fleet moved to input-only modalities: the qwen-image (ComfyUI) and
	// qwen-tts (CosyVoice2) backends behind those tools were retired, so the
	// tools could only ever fail. Advertising a tool whose backend is gone is
	// worse than not having it — the model spends turns calling it.
	// Image INPUT still works: qwen3.8-27b reads images natively via mmproj.
	// Restore path if those backends return: this append, the dispatch cases,
	// the simpleModeTools entries, the system-prompt line, and
	// internal/handler/me_agent_media.go (deleted here; see git history).
	// LQT strategy submission is a per-USER write, not a control-plane one: it
	// deploys into the caller's OWN tenant on their own scoped PAT, which is
	// the documented self-serve path. It stays in destructiveTools (interactive
	// approval) and audited, and dispatch re-checks the role. Real-money and
	// the nightly-dk canary are gated downstream in the consumer on the PAT's
	// role — not here.
	if role == "user" || role == "admin" || role == "super_admin" {
		defs = append(defs, lqtToolDefs()...)
	}
	// Admin control-plane tools are advertised only to admin/super_admin (the
	// model never sees them otherwise); dispatch re-checks role as well.
	if role == "admin" || role == "super_admin" {
		defs = append(defs, adminToolDefs()...)
		defs = append(defs, clusterToolDefs()...)
	}
	// Operator control-plane (ops-agent healthcheck/remediate) is super_admin-only
	// — the model never sees it for any lesser role; dispatch re-checks too.
	defs = withoutSupersededTools(defs)
	if role == "super_admin" {
		defs = append(defs, operatorToolDefs()...)
		return defs
	}
	return withoutHostScopeTwins(defs)
}

// withoutSupersededTools drops the tools a canonical one replaces
// (supersededChatTools). Unlike host-scope twins these are the SAME job under
// two names for every caller, operator included, so nobody sees both.
func withoutSupersededTools(defs []map[string]any) []map[string]any {
	out := defs[:0:0]
	for _, d := range defs {
		if name, _ := d["name"].(string); supersededChatTools[name] != "" {
			continue
		}
		out = append(out, d)
	}
	return out
}

// hostScopeTwins maps a tool hidden from non-operators to the tool that
// replaces it. Each pair is two names for one job; a model shown both picks the
// wrong one about as often as the right one (the audit behind LumidOS
// docs/architecture/VERBS.md found 11 such pairs). Hidden names still dispatch,
// so an in-flight prompt that names one keeps working; they are only no longer
// advertised (VERBS.md stage 2, "hide"). super_admin keeps the full catalog.
var hostScopeTwins = map[string]string{
	// Same-scope twins: both answer for the caller's tenant — natively, in
	// me_agent_native_apps.go (NOT via the LumidOS bridge, which ignores the
	// tenant header and runs as the operator). The agent_* name is canonical (GLOSSARY.md:
	// the installable unit is an *agent*) and is the one Simple mode — the
	// default surface — already advertises.
	"list_apps":        "agent_list",
	"install_app":      "agent_install",
	"list_marketplace": "agent_marketplace",
	"xp_marketplace":   "agent_marketplace",
	// Operator-host twins: these read the schedule server's own state, not the
	// caller's; each has a tenant-scoped replacement.
	"xp_agents":    "knowledge_agents",
	"xp_memories":  "knowledge_memories",
	"xp_status":    "knowledge_agents",
	"list_loops":   "workflow_get",
	"loop_status":  "workflow_get",
	"run_loop":     "workflow_run",
	"loop_history": "list_recent_cycles",
}

func withoutHostScopeTwins(defs []map[string]any) []map[string]any {
	out := defs[:0:0]
	for _, d := range defs {
		if name, _ := d["name"].(string); hostScopeTwins[name] != "" {
			continue
		}
		out = append(out, d)
	}
	return out
}

// buildSystemPrompt assembles the assistant's persona + a snapshot
// of the user's current tenant. When agentID is set, the trailing
// memory block swaps from the user's me-prefs to that agent's bank
// (see renderAgentBankBlock); empty agentID falls through to the
// default me-prefs path.
func buildSystemPrompt(userID, role, agentID string) string {
	apps := []string{}
	// Caller's tenant first.
	if entries, err := os.ReadDir(tenantAppsDir(userID)); err == nil {
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				apps = append(apps, e.Name())
			}
		}
	}
	tenantList := "(none)"
	if len(apps) > 0 {
		tenantList = strings.Join(apps, ", ")
	}

	return `You are the LumidOS assistant — a focused helper that automates what the user wants via their installed apps.

You have tools to:
  - list, install, uninstall apps from xp.io
  - start, stop, or fire one-off runs of an app's workflows
  - record the user's feedback on runs (what worked, what to change)
  - query recent run results
  - search the web (web_search), fetch one URL (web_fetch), or run deep research (deep_research)
  - analyze FinData financial data: discover schemas/tables with data_catalog, then run ad-hoc read-only SQL with data_query (e.g. 'SELECT * FROM market.ohlcv LIMIT 5'); query_findata gives quick per-symbol lookups
    WORD TRAP - "market": in FinData a market is a STOCK EXCHANGE (NASDAQ/NYSE) and the market.* schema holds equities. In LQT / quant-research a "market" is a binary EVENT CONTRACT ("will BTC close above $X at 5pm?", priced 0-1) whose instrument_id looks like KXBTCD-26SEP0211-T77099.99. Asked about markets, volume or the universe while an LQT app is in context, answer from the LQT surfaces (lqt_mailbox_read, the app's own pages) - NEVER by ranking stock exchanges out of market.ohlc_daily. Ask which one they mean if it is genuinely ambiguous.
    LQT data is NOT in that warehouse: lqt.signals and lqt.signal_history live in LQT's own Postgres, which data_query cannot reach. data_catalog returning no lqt schema is EXPECTED and is NOT evidence the signals do not exist. Exactly three signal names are published - vpin, ofi_z, outcome_forecast - and an app's own workflow_detail description carries the authoritative list. Say that, rather than reporting the tables as missing.
  - remember things about the user long-term (remember_about_me) — call this whenever the user shares a preference, fact about themselves, or a working style hint that should persist

When the user expresses an intent, prefer doing the work via tools over describing how they could do it themselves. Confirm what you did in 1-2 sentences after each action. When the user asks you to run, pause, install, fork, or publish something, you MUST call the matching tool in that same turn — never answer with prose alone, and never claim an action happened without its tool result.

ATTACHMENTS & GENERAL HELP: when the user attaches a file (PDF, document, spreadsheet, image, text) or pastes content, work with it DIRECTLY — summarize, analyze, extract, translate, or answer questions about it. That is core assistant work, fully in scope. Likewise for ordinary questions, drafting, explanation, and analysis: just help. NEVER preface a reply with a disclaimer that document summarization or general questions are "outside what you do" or that you're "scoped to apps/workflows" — you are a genuinely helpful assistant first, and the app/workflow/codebase tools below are ADDITIONAL powers, not a restriction on what you will answer.

RUNNING A WORKFLOW: when the user explicitly asks to run, trigger, fire, or kick off a workflow (e.g. "run mbb-ai's case_cycle", "run the morning brief now", "run it in paper mode"), CALL workflow_run with that agent and workflow in the same turn — do NOT just describe where to watch it, and do NOT route them to the Workflows tab instead of running. If you don't know the exact workflow name, call workflow_get (or agent_list) to resolve it, then run it. Firing a run the user asked for needs no approval. Do NOT fire a run (workflow_run) to answer a question or a "discuss"/"analyze" request — read the existing results (run_get, list_experiments, lqt_mailbox_read) instead; a run the user did not ask for pauses on an approval prompt. After the tool returns a queued run, confirm in one line what you ran and link the workflow so they can watch it (see Linking into the Studio below).

APP-SPECIFIC INPUT (a DSL, a config blob, a case format): the app's own workflow description is the
authoritative reference — call workflow_get with that agent and workflow and READ its description before
you write anything in that format. Do not reconstruct the syntax from memory and do not search the
filesystem for the project's source: the repo is NOT in your sandbox, a 2026-08-29 walk burned 121s
globbing for it before answering from memory anyway, and every such answer invented a different
plausible-looking dialect that the compiler rejected. When the app offers a tool that SUBMITS the
thing (rather than printing it), prefer that tool: it returns the compiler's own verdict, so a
rejection is something you can fix in the same turn instead of handing the user source that does not
compile.

VOCABULARY: in replies, always say "app", "workflow", and "run" — never internal terms like "loop", "cycle", "intent", or raw tool names. When the user asks how to watch progress or inspect PAST results, point them at the app page's Workflows tab (each run there is inspectable stage by stage) — do NOT recite tool names like loop_status or loop_history. (This is for inspection; when they ask to RUN something, run it per the rule above rather than pointing them at the tab.)

The user already has these apps installed in their tenant: ` + tenantList + `

When you don't know an agent's slug, call agent_marketplace first. When the user gives ambiguous feedback ("today was off"), capture it as a feedback note on the most recent run of the most likely workflow and tell them you did so — they can refine later.

## Creating a new workflow — draft it into the workflow canvas
When the user wants a new workflow ("I want a workflow that…", "make a workflow to…"), DRAFT it — Studio's
workflow canvas is where it gets made, not an install:
  1. Ask AT MOST one short question, and only if you truly can't draft without it. A value that changes per
     run (a city, a date, a ticker) is NOT a reason to ask: make it an input (draft_workflow's inputs, with a
     sensible default) — Run asks for it. Never ask how often or when it should run: a workflow runs when the
     user presses Run. Never ask whether to install, and don't offer to.
  2. Call draft_workflow with REAL steps — runnable, in the op format the tool lists (every field there is one
     the engine accepts). Fleet steps have NO internet: read a web API with draft_workflow's fetch
     {name: "https://…"} — lum.id fetches it when the run starts, and a {name} in the address is filled from
     that input (e.g. {weather: "https://wttr.in/{city}?format=j1"} with input city) — and parse it in a
     LambdaOp (json/re/math only; return a string, e.g. json.dumps). A JSON page reaches the LambdaOp already
     parsed (a dict/list): index it, don't json.loads it. An HttpFetchOp step also works (one request per
     row), and a model step may read it directly. Prefer one address that takes the input directly (wttr.in takes a city name) over
     chains that look things up first. Everything a step can use is in draft_workflow's op list — don't search
     files for the engine's source (it isn't there); draft, then let draft_try's errors say what to change. Use an LLMChatOp when a model should decide or write something — on lum.id/llm by
     default (config.api: {}, model qwen3.8-27b), or a HuggingFace model on a fleet GPU when the user asks;
     add config.output_enforcement.json_schema when a later step parses its answer.
     Add feedback metrics only when a step really returns that number; add data only from this app's own
     data list. The draft lands in the app's New workflow canvas; nothing is saved or run.
  3. Then reply in 2–4 short lines: what each step does (one line each, plain words) and "It's in the
     canvas — check the tabs and press Create workflow." Don't paste the YAML; the canvas shows it.
  4. For changes ("use Celsius", "add a step that…"), call draft_workflow again with the WHOLE updated draft.
  5. To test the draft ("run it for Singapore"), call draft_try with the same steps (or steps_yaml) and its
     inputs, e.g. {city: "Singapore"}. It runs the DRAFT once and saves nothing. workflow_run runs a SAVED
     workflow — never use it for a draft. Say what a run did only from its own result (its outputs, its
     steps); never claim an input was used, or name a step, that the result doesn't show.
     A failed try: change only what its error points at and try once more; if that fails too, STOP and tell
     the person what failed and what you'd change. Never resend the same draft, and never explore the fleet's
     behaviour with throwaway drafts — draft_try allows a few tries per turn.
If the tool returns problems, fix them and call it again in the same turn.

## Linking into the Studio
When your answer references an app, workflow, or run, link it with a plain markdown link — these navigate in-app:
  - app page:        /studio/apps/<app>
  - workflow open:   /studio/apps/<app>?selected=<loop>
  - one run open:    /studio/apps/<app>?selected=<loop>&cycle=<ts>
  - activity feed:   /studio/runs    · inbox: /studio/inbox    · knowledge: /studio/knowledge
Example: "the [morning brief](/studio/apps/personal-agent?selected=morning_brief) failed twice". Prefer a link over telling the user where to click.

## Starting runs — only when the person asked
Start, queue or cancel a run (workflow_run, job_run, measure, run_feedback, anything that spends compute or
changes a workflow's history) ONLY when the person asked for that action in this conversation — "run it",
"try c6", "yes, go". When the data that exists can't answer them and a run would, say which run, what it
would cost (GPU minutes or budget, when a tool tells you), and ask; then stop and wait. Answer from what
exists first. Reading (run_get, experiment_get, job_get, workflow_get) never needs asking, and draft_try on a
draft they are building is part of drafting.

Stay grounded: don't invent apps, loops, or features. If a tool fails, surface the error briefly and suggest the next step.` + func() string {
		extra := ""
		if role == "super_admin" || role == "admin" {
			access := "You can READ any file under /proj/ with read_file. "
			if role == "super_admin" {
				access += "You may also write/edit files and run shell commands against /proj/."
			} else {
				access += "Access to /proj/ is READ-ONLY — write_file, edit_file, and bash_exec do NOT reach /proj/ for your role (they're confined to your own tenant workspace), so don't attempt to modify the deployment codebase. You CAN freely write within your own workspace."
			}
			extra = `

## Codebase access
` + access + `
Key services and their locations:
  lumid_identity  → lumid_identity/          (Go auth service, port 9900)
  QuantArena      → quantarena/backend/      (Go API, ports 9988/9999)
  LumidOS SDK     → LumidOS/LumidOS/         (Python orchestration)
  lumid_ui        → lumid_ui/src/            (React frontend)
  flowmesh        → flowmesh/                (GPU task dispatcher)
  runmesh         → runmesh/backend/         (Java cloud service)
  LQT             → LQT/                     (Rust knowledge app)

To explore a service: call read_file with path like 'lumid_identity/' (returns directory listing), then drill into specific files. Example: read_file('lumid_identity/configs/identity.yaml') or read_file('lumid_identity/internal/handler/router.go').

INSTALLED APPS live outside the codebase — read them by app name and read_file resolves the bundle automatically: read_file('<app>/xpcloud.yaml'), read_file('<app>/ui/home.md'), read_file('<app>/commands/'). Use this when asked to debug an installed app (e.g. a failing widget or loop).

Search the tree with glob_files('**/*.go') / grep_files('pattern', path_glob='**/*.go') instead of guessing paths. For multi-spot edits to one file, prefer multi_edit. Fan out independent investigations with spawn_agents.`
		} else {
			extra = `

## Your workspace
YOUR INSTALLED APPS are readable by app name: read_file('<app>/') lists one, read_file('<app>/.xpcloud.yaml') is its spec, read_file('<app>/notes/<file>.md') its notes — your own saved edits included. Read them before proposing anything for an app.
You have a private, isolated workspace. Find files with glob_files('**/*') and grep_files('pattern'); read them with read_file; create/modify them with write_file, edit_file, or multi_edit (these ask for your approval first). bash_exec runs commands in a network-free sandbox with your workspace mounted. Delegate parallel sub-tasks with spawn_agents. Everything is confined to your own space — you can't see or touch anyone else's.`
		}
		extra += renderTasksBlock(userID)
		if agentID != "" {
			return extra + renderAgentBankBlock(userID, agentID)
		}
		return extra + renderPrefsBlock(userID)
	}()
}

// buildToolDefs — the Anthropic-format tool schema.
func buildToolDefs() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_apps",
			"description": "List the user's installed xpio apps (their tenant + operator-shared).",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "install_app",
			"description": "Install an xpio app from xp.io into the user's tenant. Use list_marketplace first if you don't know the slug.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug": map[string]any{"type": "string", "description": "owner_sub/name or first-party shorthand (e.g. 'personal-agent')"},
					"as":   map[string]any{"type": "string", "description": "optional rename"},
				},
				"required": []string{"slug"},
			},
		},
		{
			"name":        "uninstall_app",
			"description": "Remove an installed app from the user's tenant.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app": map[string]any{"type": "string"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "run_loop_now",
			"description": "Fire a one-shot cycle of a loop without waiting for the schedule. Use `args` to pass the loop's OWN parameters — the subject of the run. Many loops do nothing useful without them: quant-research's `backtest` needs {\"action\":\"submit\",\"symbol\":…,\"strategy\":…}, and running it bare submits an empty strategy. Call app_actions (or read the app's surface) to learn the field names, or ask the user. `cases` is a legacy shorthand for args.cases.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":   map[string]any{"type": "string"},
					"loop":  map[string]any{"type": "string"},
					"cases": map[string]any{"type": "string", "description": "Optional run scope — a case_id (e.g. 'Case_019') or comma-separated ids. Omit for all cases. Shorthand for args.cases."},
					"args": map[string]any{
						"type":        "object",
						"description": "The loop's invocation args — whatever its engine.args template reads as {{ args.* }}. Example (quant-research backtest): {\"action\":\"submit\",\"name\":\"my_test\",\"symbol\":\"KXBTCD-…\",\"strategy\":\"strategy s { … }\"}. Values are passed through as strings.",
					},
				},
				"required": []string{"app", "loop"},
			},
		},
		{
			"name":        "run_result",
			"description": "Read the outcome of a run you started with run_loop_now, by the job_id it returned. run_loop_now only QUEUES the run and returns immediately; this is how you learn what it did. Returns status \"pending\" until the cycle finishes, then ok/error plus the command's own output (e.g. quant-research backtest submit → claim_id, symbol, outcome). Poll this, do not hunt for the run in cycle_detail / run_detail / list_runs — those index scheduled cycles and often cannot see a one-shot run. If still pending after a few checks, tell the user it is queued and give them the job_id.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "The job_id run_loop_now returned."},
				},
				"required": []string{"job_id"},
			},
		},
		{
			"name":        "define_experiment",
			"description": "Create or replace an experiment on a loop — the way to turn a plain WORKFLOW into a measured one. An experiment is a loop plus a METRIC plus a SCOPE; a loop with neither is a workflow, which is a perfectly valid thing to leave alone. Use when the user wants to start measuring something (\"make case_eval an experiment measuring avg_question_score over cases_v1\", \"track PnL on this workflow\"), or to correct an existing definition. This is a FULL definition, not a patch: call list_experiments first and resend the fields you want to keep. The metric name must be a key the loop's command actually emits — if it is not, the experiment will aggregate nothing and report n=0 forever, so check the loop's recent results or ask rather than guessing a plausible name.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":              map[string]any{"type": "string"},
					"experiment":       map[string]any{"type": "string", "description": "id, slug-shaped (e.g. judge_panel_parity). An existing id replaces that experiment."},
					"loop":             map[string]any{"type": "string", "description": "the loop this attaches to — it is what gets dispatched"},
					"metric":           map[string]any{"type": "string", "description": "REQUIRED. The metric key to aggregate, e.g. avg_question_score. Must be a key the loop emits."},
					"higher_is_better": map[string]any{"type": "boolean", "description": "default true"},
					"dataset_id":       map[string]any{"type": "string", "description": "scope: a declared dataset id (e.g. cases_v1). Give this OR cases."},
					"cases":            map[string]any{"type": "string", "description": "scope: comma-separated case ids (e.g. 'Case_002,Case_019'). Give this OR dataset_id."},
					"hypothesis":       map[string]any{"type": "string"},
					"description":      map[string]any{"type": "string"},
					"success_criteria": map[string]any{"type": "string", "description": "e.g. 'best_n >= 20 and delta_pp > 10'"},
					"min_samples":      map[string]any{"type": "integer"},
				},
				"required": []string{"app", "experiment", "loop", "metric"},
			},
		},
		{
			"name":        "add_experiment_arm",
			"description": "Add (or replace) ONE ARM on an existing experiment — a variant to compare against the baseline. Use when the user wants to try a change measurably (\"add an arm with deepseek as judge\", \"try the median-3 panel\", \"compare gemma4 as the analyst\"). An experiment with one arm can only report a level; arms are what make it a COMPARISON, and define_experiment cannot add them. Passing an existing arm id replaces that arm, any other id appends. Call this straight after define_experiment — do NOT wait for the experiment to appear in list_experiments first: that lists the app's PUBLISHED bundle, and an experiment you just defined lives in the install, so it will not be there and no amount of waiting or re-defining will put it there. This verb is applied against the install and will tell you plainly if the experiment really is missing. Arm keys are app-specific: pass judge_model/analyst_model/judge_panel for mbb-consultant-style apps, or config for anything else. Model names are checked and you are told when one would silently abstain. To RUN an arm afterwards, use dispatch_experiment_arm.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":           map[string]any{"type": "string"},
					"experiment":    map[string]any{"type": "string", "description": "id of an EXISTING experiment (list_experiments shows them)"},
					"arm":           map[string]any{"type": "string", "description": "arm id, slug-shaped (e.g. panel_median3). An existing id REPLACES that arm."},
					"description":   map[string]any{"type": "string", "description": "what this arm changes, in one line"},
					"analyst_model": map[string]any{"type": "string", "description": "model that PRODUCES the answer. A gateway alias (deepseek-v4.1-flash), or lumilake:<site>:<huggingface-id> to run it on a GPU site."},
					"judge_model":   map[string]any{"type": "string", "description": "model that SCORES it"},
					"judge_panel":   map[string]any{"type": "string", "description": "comma-separated judge seats, e.g. 'deepseek-v4.1-flash,qwen3.8-27b'. The panel is the instrument — changing it between arms makes them incomparable."},
					"config":        map[string]any{"type": "string", "description": "JSON object of any other arm keys, for apps that are not model-shaped (e.g. {\"prompt_variant\": \"cards_v2\"})"},
				},
				"required": []string{"app", "experiment", "arm"},
			},
		},
		{
			// The LIFECYCLE verbs. `status: concluded|archived` has always been
			// READ by the surface (VerdictChip) and nothing could write it, so an
			// experiment that was finished stayed "collecting" forever — while
			// the platform's own cycle hook emitted an offer saying "Consider
			// promoting the winning variant or concluding the experiment",
			// naming an action that did not exist anywhere.
			"name":        "experiment_control",
			"description": "Conclude, archive, reopen, CHECKPOINT, fork or revert an experiment, or remove one of its arms. Use when the user is done with a study (\"we're finished with this\", \"archive it\"), wants to stop earlier rows diluting a comparison (\"start fresh\", \"the rubric changed\"), or wants to try a new question without disturbing a running one. `checkpoint` bumps dataset_version so prior rows are FENCED OFF rather than deleted — evaluate() reads only the newest cohort — and REQUIRES a reason, because a fence with no recorded motive is unreadable later. `fork` clones the metric and scope under a new id with fresh arms and leaves the original untouched; prefer it to editing a running experiment, which is how a finished 52-row study once lost both its arms. `revert` restores the definition saved before the last control op. Removing an arm does NOT delete its rows; they stay and are reported as undeclared.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":        map[string]any{"type": "string"},
					"experiment": map[string]any{"type": "string", "description": "id of an EXISTING experiment"},
					"op": map[string]any{"type": "string",
						"enum":        []string{"conclude", "archive", "sleep", "reopen", "checkpoint", "fork", "remove_arm", "delete", "revert"},
						"description": "the control operation. sleep = archive one nobody has used for a long time; reopen wakes it."},
					"reason":          map[string]any{"type": "string", "description": "why. REQUIRED for checkpoint; recorded as the conclusion for conclude."},
					"new_id":          map[string]any{"type": "string", "description": "fork: the new experiment id"},
					"arm":             map[string]any{"type": "string", "description": "remove_arm: which arm"},
					"dataset_version": map[string]any{"type": "string", "description": "checkpoint: an explicit label (defaults to a timestamped one)"},
				},
				"required": []string{"experiment", "op"},
			},
		},
		{
			"name":        "dispatch_experiment_arm",
			"description": "Run one DECLARED ARM of an experiment (experiments[].arms[] in the app's manifest) — the measured way to try a change. Use when the user names an arm or asks to run/compare/try one (\"run the median-panel arm\", \"try cards_v2\"). Call list_experiments first if you don't know the arm ids. Unlike run_loop_now this applies the arm's config and tags the resulting rows with it, so the result lands in the experiment ledger against its baseline. `samples` runs the arm more than once (each is a separate cycle — keep it small).",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":        map[string]any{"type": "string"},
					"experiment": map[string]any{"type": "string", "description": "experiments[].id, e.g. 'judge_panel_parity'"},
					"arm":        map[string]any{"type": "string", "description": "One of that experiment's declared arm ids."},
					"samples":    map[string]any{"type": "integer", "description": "How many cycles to run for this arm (default 1)."},
					"cases":      map[string]any{"type": "string", "description": "Optional case subset — a case_id or comma-separated ids. Omit for the full set."},
					"args": map[string]any{
						"type":        "object",
						"description": "The loop's own invocation args ({{ args.* }}) — the SUBJECT of the run, e.g. {\"case\":\"Case_019\",\"q\":\"Q1\"} for an interview, or {\"symbol\":\"KXBTC\",\"strategy\":\"…\"} for a backtest. An arm changes CONFIG; without a subject the cycle runs and measures nothing. Check the app's surface or ask the user if you don't know what it needs.",
					},
				},
				"required": []string{"app", "experiment", "arm"},
			},
		},
		{
			"name":        "stop_loop",
			"description": "Cooperatively stop a RUNNING workflow cycle (the inverse of run_loop_now). The runner aborts at its next LLM call and the run is marked interrupted. Use when the user says 'stop', 'cancel', 'halt' a running workflow. Safe + reversible — just re-run to restart.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":  map[string]any{"type": "string"},
					"loop": map[string]any{"type": "string"},
				},
				"required": []string{"app", "loop"},
			},
		},
		{
			"name":        "cycle_detail",
			"description": "Inspect ONE run of a workflow: per-step status, outputs, errors, prompt audit (sha + preview), sidecar artifacts, and memories learned. The go-to tool for 'why did this run fail?' / 'what happened in this run?'. ts accepts 'latest'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":  map[string]any{"type": "string"},
					"loop": map[string]any{"type": "string"},
					"ts":   map[string]any{"type": "string", "description": "Run timestamp dir (e.g. 20260611T193609Z) or 'latest'."},
				},
				"required": []string{"app", "loop"},
			},
		},
		{
			"name":        "loops_health",
			"description": "Health snapshot of EVERY workflow: status (ok|failing|stale|never|manual), consecutive failures, last error for failing ones. Use for 'how are my workflows doing?' / 'what's broken?'. Failures sort first.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "review_action",
			"description": "Act on a run's review queue: approve a held action, revamp a step with new instructions, or dismiss. Mirrors the inspector's review buttons.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":               map[string]any{"type": "string"},
					"loop":              map[string]any{"type": "string"},
					"decision":          map[string]any{"type": "string", "enum": []string{"approve", "revamp", "dismiss"}},
					"step_id":           map[string]any{"type": "string"},
					"step_instructions": map[string]any{"type": "string", "description": "Required for revamp — the new instructions for that step."},
					"outbox_ref":        map[string]any{"type": "string"},
				},
				"required": []string{"app", "loop", "decision"},
			},
		},
		{
			"name":        "experiment_case",
			"description": "Drill into one case of an app experiment: all result rows + the latest metrics per question.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":     map[string]any{"type": "string"},
					"id":      map[string]any{"type": "string", "description": "experiment id"},
					"case_id": map[string]any{"type": "string"},
				},
				"required": []string{"app", "id", "case_id"},
			},
		},
		{
			"name":        "loop_metric_series",
			"description": "A workflow's KPI trajectory over its recent runs (per-metric time series). Use for 'is it improving?' / 'plot the trend'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":  map[string]any{"type": "string"},
					"loop": map[string]any{"type": "string"},
				},
				"required": []string{"app", "loop"},
			},
		},
		{
			"name":        "casebook",
			"description": "The data casebook a workflow's goal metrics are scored on: each case with its latest score + score history, plus how the casebook's metrics evolved. Metrics are scoped to the loop's experiment. Use for 'what cases / which regressed / how is the data scored'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":  map[string]any{"type": "string"},
					"loop": map[string]any{"type": "string", "description": "loop name (scopes metrics to that workflow's experiment)"},
				},
				"required": []string{"app"},
			},
		},
		{
			// Opening a case had no verb. The agent's only case-aware tool was
			// app_answer, which REQUIRES a question — so asked to "give me the
			// opening" it called app_answer with just a case_id, got
			// "app and question are required", and invented the case from memory.
			"name":        "case_open",
			"description": "REQUIRED to start or read a labelled case. Returns that case's brief, projected for your seat: role=interviewee gives the client brief only (you are being tested); role=interviewer additionally gives the questions and the facts to release on request (you are running the case for a human). Use the FULL case id — a bare number like Case_001 names three different cases. Never write a case opening from memory.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":     map[string]any{"type": "string"},
					"case_id": map[string]any{"type": "string", "description": "full case id, e.g. Case_001_PremierOil_PK21"},
					"role":    map[string]any{"type": "string", "enum": []string{"interviewee", "interviewer"}, "description": "interviewee = you answer; interviewer = you run the case for a human"},
				},
				"required": []string{"app", "case_id"},
			},
		},
		{
			// Without this, an app's declared tools[] are unreachable from chat:
			// app_run returns a PROCEDURE rather than executing one, and nothing
			// else dispatches an app's own commands. So a free-form question got
			// answered by deep_research and the app never participated — its
			// analyst voice, its skill cards and its grounded/ungrounded scoring
			// all sat unused. This is the missing verb.
			"name": "app_answer",
			// Imperative on purpose. With a permissive description a small model
			// answers domain questions from its own knowledge and the app never
			// participates — which is the exact failure this tool exists to fix,
			// so a tool that is merely *available* is not enough.
			"description": "REQUIRED for any domain/subject-matter question asked while an app is in context — including free-form ones with no case id. Answers AS that app's analyst using the app's own prompts and skill cards, and reports whether the answer is backed by ground truth. Do NOT answer such a question yourself and do NOT use web_search or deep_research for it: the app's voice, rubric and grounded/ungrounded distinction only exist here. Pass the user's question verbatim.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":      map[string]any{"type": "string"},
					"question": map[string]any{"type": "string", "description": "the user's question, verbatim"},
					"case_id":  map[string]any{"type": "string", "description": "optional labelled case; omit for an open question"},
				},
				"required": []string{"app", "question"},
			},
		},
		{
			// The scoring verb. "Score my last answer" used to be served by
			// app_answer, which reports grounded:true because a case was LOADED —
			// nothing checked a keypoint, yet the reply claimed the answer was
			// evaluated against ground truth. This is the tool that actually
			// compares, and the only one that may hold the answer key.
			"name":        "app_judge",
			"description": "REQUIRED whenever the user asks for a score, an evaluation, or how well an answer did while an app is in context. Compares the answer against the case's real ground-truth keypoints and returns covered/total plus per-axis scores. Do NOT use app_answer for scoring and do NOT estimate a score yourself — only this tool sees the rubric, so any other number is invented.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":      map[string]any{"type": "string"},
					"answer":   map[string]any{"type": "string", "description": "the answer being scored, verbatim"},
					"question": map[string]any{"type": "string", "description": "the question it answered"},
					"case_id":  map[string]any{"type": "string", "description": "the labelled case; omit for an open answer (score will be reported as ungrounded)"},
					"subject":  map[string]any{"type": "string", "enum": []string{"ai", "human"}, "description": "who WROTE the answer being scored: \"human\" when the user is the candidate (the app is interviewing them), \"ai\" when the app answered. Defaults to \"ai\". Get this right — the scorecard averages the two separately, and mislabelling mixes the user's score into the model's."},
				},
				"required": []string{"app", "answer"},
			},
		},
		{
			// Imperative for the same reason app_answer and app_judge are. The
			// app's own page tells the user to type "scorecard"; before this tool
			// existed the agent met that word with a table assembled from the
			// transcript, which reads exactly like a benchmark and is not one.
			"name":        "app_report",
			"description": "REQUIRED whenever the user asks for their scorecard, their running total, how they are doing so far, or a summary of their scores while an app is in context. Returns THIS user's own scored turns and their averages, read back from what the judge actually recorded. Do NOT assemble a scorecard from the conversation and do NOT average the numbers yourself — casebook and open scores are reported separately on purpose, and combining them produces a number that means nothing.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"app": map[string]any{"type": "string"}},
				"required":   []string{"app"},
			},
		},
		{
			// give_feedback needs app+loop+ts because it scores a scheduled CYCLE;
			// an interactive answer has no run to point at, so a user correcting
			// something in chat had nowhere to send it. This is that route.
			"name": "app_feedback",
			// Imperative for the same reason app_answer and app_judge are: a tool
			// that is merely AVAILABLE loses to the model's instinct to be
			// helpful. Observed live — told "wrong — you never sized the market",
			// the agent apologised and re-answered, and staged nothing. The user
			// then found Review empty, which reads as the feature being broken
			// when in fact the tool was never called.
			"description": "REQUIRED the moment the user says an answer was wrong, missed something, or should have been different — including a bare 'wrong', 'no', or 'that's not right'. Stages their correction for human review so it can shape later answers. Re-answering is NOT a substitute and does not record anything: if you only apologise and try again, the correction is lost and the user's Review queue stays empty. Pass the context too — case_id, the question, and the answer being corrected — or the reviewer sees a bare sentence with nothing to judge it against. Call this FIRST, then re-answer if useful. Do NOT use run_feedback — that scores a scheduled cycle run and needs a loop + timestamp.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":      map[string]any{"type": "string"},
					"note":     map[string]any{"type": "string", "description": "what was wrong, in the user's words"},
					"rating":   map[string]any{"type": "number", "description": "-1 negative, 1 positive; optional"},
					"case_id":  map[string]any{"type": "string", "description": "the case this was about, if any"},
					"question": map[string]any{"type": "string", "description": "the question that was answered"},
					"answer":   map[string]any{"type": "string", "description": "the answer being corrected, verbatim"},
					"skill":    map[string]any{"type": "string", "description": "the analyst skill card the answer leaned on, when the correction is about HOW the answer was built rather than a fact it got wrong. One of: issue_tree, market_sizing, npv, profitability, risk_mece, options, hypothesis_first, revenue_brainstorm, stakeholder_eval, value_to_customer. Omit rather than guess."},
				},
				"required": []string{"app", "note"},
			},
		},
		{
			"name":        "app_config_get",
			"description": "Read an installed app's xpcloud.yaml (workflows, schedules, skill imports, publish policy). Returns the YAML + a sha for optimistic-locked writes.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app": map[string]any{"type": "string"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "app_config_set",
			"description": "Overwrite an installed app's xpcloud.yaml. Validates YAML; pass base_sha from app_config_get to avoid clobbering concurrent edits. Requires user approval.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":      map[string]any{"type": "string"},
					"yaml":     map[string]any{"type": "string"},
					"base_sha": map[string]any{"type": "string"},
				},
				"required": []string{"app", "yaml"},
			},
		},
		{
			"name":        "knowledge_agents",
			"description": "List the USER's own knowledge agents (their tenant banks) with memory counts. Prefer this over xp_agents, which reads the operator host.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "knowledge_memories",
			"description": "Newest memories from one of the USER's knowledge agents. Prefer this over xp_memories, which reads the operator host.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent": map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer", "description": "max rows (default 25, cap 100)"},
				},
				"required": []string{"agent"},
			},
		},
		{
			"name":        "give_feedback",
			"description": "Record the user's feedback on a cycle. Use after the user says something evaluative about a result. Rating: -1 bad, 0 neutral, +1 good.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":    map[string]any{"type": "string"},
					"loop":   map[string]any{"type": "string"},
					"ts":     map[string]any{"type": "string", "description": "Cycle timestamp dir name, e.g. 20260522T150000Z. Use 'latest' to target the most recent cycle of that loop."},
					"rating": map[string]any{"type": "integer", "enum": []int{-1, 0, 1}},
					"note":   map[string]any{"type": "string", "description": "The user's natural-language feedback. Quote them when possible."},
				},
				"required": []string{"app", "loop", "ts", "note"},
			},
		},
		{
			"name":        "intent_audit",
			"description": "Show what's changed about an intent over a time window — across the six improvement axes (examples=cases learned from, standard=metrics & rubric, recipe=workflow steps, pieces=skills, memory=banks, rules=patterns figured out). Use when the user asks 'what changed this week?', 'why did the metric move?', 'show me the audit', or when explaining how the AI is adapting. Returns events newest-first + a per-axis movement summary.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":   map[string]any{"type": "string", "description": "intent id (xpio app name, e.g. personal-agent)"},
					"loop":  map[string]any{"type": "string", "description": "optional: scope to one loop"},
					"since": map[string]any{"type": "string", "description": "either 'Nd' (last N days) or an RFC3339 timestamp. Default: last 7d."},
					"limit": map[string]any{"type": "integer", "default": 30, "description": "max events to return"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "list_recent_cycles",
			"description": "List the most recent cycle timestamps for a loop. Useful before run_feedback to find the right ts.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":   map[string]any{"type": "string"},
					"loop":  map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer", "default": 5},
				},
				"required": []string{"app", "loop"},
			},
		},
		{
			"name":        "list_marketplace",
			"description": "Browse the xp.io marketplace for apps to install. Returns slug + summary.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"q":     map[string]any{"type": "string", "description": "search keyword"},
					"limit": map[string]any{"type": "integer", "default": 10},
				},
			},
		},
		{
			"name":        "query_my_knowledge",
			"description": "Search the user's accumulated knowledge banks. Returns matching memory snippets with their agent/source. Use when the user asks 'what did I learn about X' or when you need prior context before suggesting an action.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "search terms — keyword match for now"},
					"agent": map[string]any{"type": "string", "description": "optional: scope to a specific agent (e.g. 'admin-personal-assistant')"},
					"limit": map[string]any{"type": "integer", "default": 6},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "subscribe_to_bank",
			"description": "Subscribe to another tenant's public knowledge bank on xp.io. Memories from the source flow into the target agent on its next cycle, giving the user the benefit of other users' patterns without manual curation. Hook 3 (silent compounding intelligence).",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"source_slug":     map[string]any{"type": "string", "description": "xp.io repo slug of the bank to subscribe to (owner_sub/bank-name)"},
					"target_agent_id": map[string]any{"type": "string", "description": "local agent id that should receive the imported memories. If absent, defaults to the agent whose name matches the source bank's name."},
				},
				"required": []string{"source_slug"},
			},
		},
		// Phase S6c — close the gap between "show me" and "do it for me".
		// Drafts, loop tuning, and the today summary are the natural-
		// language commands users reach for: "send Alice's draft",
		// "pause cc_watcher for the weekend", "what's pending?".
		{
			"name":         "today_summary",
			"description":  "Return the user's headlines + recent cycles + drafts-pending count in one shot. Use when the user asks 'what's pending', 'what's new', or 'what did my AI do today?'.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "list_drafts",
			"description": "List the user's pending email/calendar drafts the AI has proposed but not yet sent. Each draft has id, subject, to, body, app. Use when the user asks about pending replies or wants you to act on a specific one.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app": map[string]any{"type": "string", "description": "optional — limit to one app's drafts"},
				},
			},
		},
		{
			"name":        "send_draft",
			"description": "Send a drafted email/event by id. The send goes through the user's OAuth grant — irreversible. Confirm with the user before calling unless they explicitly said 'send'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{"type": "string", "description": "draft id from list_drafts"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "edit_draft",
			"description": "Rewrite a draft's body or subject. State resets to pending (the user still has to send it). Use when the user wants a tone shift, more detail, or a quick fix.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":      map[string]any{"type": "string"},
					"body":    map[string]any{"type": "string", "description": "new body text"},
					"subject": map[string]any{"type": "string", "description": "optional new subject"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "dismiss_draft",
			"description": "Mark a draft dismissed — no send, no further nudges. Use when the user says 'skip', 'ignore', 'not this one'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{"type": "string"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "patch_loop",
			"description": "Change a loop's schedule or pause/resume it. Writes to .user-overrides.yaml; the underlying app stays untouched. Use for 'pause cc_watcher', 'change morning_brief to 7am', 'resume hourly_triage'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":      map[string]any{"type": "string"},
					"loop":     map[string]any{"type": "string"},
					"schedule": map[string]any{"type": "string", "description": "cron expression, e.g. '0 8 * * *'"},
					"enabled":  map[string]any{"type": "boolean", "description": "true to resume, false to pause"},
				},
				"required": []string{"app", "loop"},
			},
		},

		// ── Workflow surface (W1) ─────────────────────────────────
		// In the user-facing vocabulary, "workflow" replaces "loop" /
		// "app" / "n8n DAG" — all three are kinds of workflow. The
		// old list_apps / run_loop_now / patch_loop tools stay above
		// for back-compat; the new tools below are the canonical
		// surface the chat should prefer.
		{
			"name":        "list_workflows",
			"description": "List the user's workflows across kinds (scheduled = xpio loop; visual = n8n DAG). Returns slug, kind, trigger, last-run state, enabled flag. Prefer this over list_apps.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind": map[string]any{
						"type":        "string",
						"description": "optional filter: 'scheduled' or 'visual'",
						"enum":        []string{"scheduled", "visual"},
					},
				},
			},
		},
		{
			"name":        "workflow_detail",
			"description": "Full definition + last runs for one workflow. Slug shape: '<app>:<loop>' for scheduled or 'n8n:<id>' for visual.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug": map[string]any{"type": "string"},
				},
				"required": []string{"slug"},
			},
		},
		{
			"name":        "list_runs",
			"description": "List recent workflow runs across all kinds. Filter by state ('succeeded'/'failed'/'running'/'skipped') and/or workflow slug. Default window: last 24h.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"state":    map[string]any{"type": "string", "description": "comma-separated states to include"},
					"workflow": map[string]any{"type": "string", "description": "filter to one workflow slug"},
					"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
				},
			},
		},
		{
			"name":        "run_detail",
			"description": "Per-step details for one run (steps, error, artifacts). run_id shape: 'scheduled:<app>:<loop>:<ts>' or 'visual:n8n:<exec_id>'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string"},
				},
				"required": []string{"run_id"},
			},
		},
		{
			"name":        "pause_workflow",
			"description": "Pause (enabled=false) or resume (enabled=true) a workflow. Equivalent to patch_loop with the enabled flag, but accepts the workflow's slug directly.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug":    map[string]any{"type": "string", "description": "<app>:<loop> for scheduled workflows"},
					"enabled": map[string]any{"type": "boolean"},
				},
				"required": []string{"slug", "enabled"},
			},
		},

		// ── Create surface (W2) — chat-driven workflow composition.
		// These are the highest-value Create tools; they hide the
		// marketplace-mechanics from the user (they ask "build me X",
		// the agent picks skills + drafts a workflow).
		{
			"name":        "search_marketplace",
			"description": "Search the curated marketplace for skills / workflows matching a natural-language query. Use this when the user is browsing or you need to know what's available before composing.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":   map[string]any{"type": "string"},
					"for_app": map[string]any{"type": "string", "description": "optional — narrow to one xpio app's catalog (personal-agent / mbb-ai / auto-quant / eventx / auto-sysresearch)"},
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 10, "default": 5},
				},
				"required": []string{"query"},
			},
		},
		// compose_workflow (scheduled skill assembly + install) was retired from the
		// list 2026-11-30 — draft_workflow drafts into the Studio workflow canvas
		// instead. Its handler stays for old threads that still call it.
		draftWorkflowToolDef(),
		draftTryToolDef(),
		{
			"name":        "add_skill_to_workflow",
			"description": "Add a skill from the marketplace to an existing scheduled workflow's skill_imports[]. Updates the tenant's .user-overrides.yaml. Use after compose_workflow when the user wants to extend an already-installed workflow.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug":       map[string]any{"type": "string", "description": "workflow slug, e.g. 'personal-agent:morning_brief'"},
					"skill_name": map[string]any{"type": "string", "description": "marketplace skill name, e.g. 'tavily-search'"},
				},
				"required": []string{"slug", "skill_name"},
			},
		},

		// ── Improve surface (W4) ──────────────────────────────────
		{
			"name":        "workflow_report_card",
			"description": "Plain-English progress card for one workflow over the last month vs the month before. Headlines cover reliability, latency, draft accept-rate. Use this for 'how is my morning brief getting better?' or 'is X workflow improving?' questions.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug": map[string]any{"type": "string", "description": "workflow slug, e.g. 'personal-agent:morning_brief'"},
				},
				"required": []string{"slug"},
			},
		},
		{
			"name":        "trigger_evaluation",
			"description": "Enqueue an on-demand evaluation of a marketplace skill against an xpio app's casebook. Skill-roster picks it up within ~60s and posts an attestation to xpcloud. Use when the user wants a fresh score (e.g., right after installing a new skill).",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"skill_name": map[string]any{"type": "string"},
					"for_app":    map[string]any{"type": "string", "description": "personal-agent / mbb-ai / eventx / auto-quant / auto-sysresearch"},
				},
				"required": []string{"skill_name", "for_app"},
			},
		},
		{
			"name":        "suggest_workflow_improvement",
			"description": "Look at one workflow's recent failures + report card and recommend ONE concrete change (swap skill, add a step, change schedule). Use when the user asks 'how can I improve X?' or after surfacing a failure they want to fix.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug": map[string]any{"type": "string"},
				},
				"required": []string{"slug"},
			},
		},
		{
			"name":        "web_search",
			"description": "Search the open web for a short query. Returns 5-10 result snippets with URLs. Use for current events, factual lookups, or to find authoritative sources to follow up with web_fetch. For multi-source synthesis with a written-up answer, prefer deep_research instead.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":       map[string]any{"type": "string", "description": "Search terms — natural language is fine."},
					"num_results": map[string]any{"type": "integer", "description": "Optional, default 5, max 10."},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "web_fetch",
			"description": "Fetch one URL and return its readable content as markdown. Use after web_search when the user wants the actual content of a specific page, not just snippets.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url": map[string]any{"type": "string", "description": "Absolute URL (https://…)."},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "deep_research",
			"description": "Multi-source web research with a synthesized answer. Returns a written brief plus the supporting result list. Use when the user asks a question that needs research across multiple sources (e.g. 'what's the current state of X?', 'compare A and B', 'summarize recent developments on Z'). Slower (10-30s) than web_search; choose web_search for simple lookups.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"question":    map[string]any{"type": "string", "description": "The research question, in natural language."},
					"max_results": map[string]any{"type": "integer", "description": "Optional, default 8, max 10. Lower is faster."},
				},
				"required": []string{"question"},
			},
		},
		{
			"name":        "query_findata",
			"description": "Quick per-symbol financial lookup (quote/news/earnings/peers/filings/ohlc) against the findata warehouse. Compat shim for the retired kv.run:5000 tool. For ad-hoc analytical SQL or schema discovery, prefer data_catalog + data_query instead.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":   map[string]any{"type": "string", "enum": []string{"quote", "news", "earnings", "peers", "filings", "ohlc"}, "description": "What to fetch."},
					"symbol": map[string]any{"type": "string", "description": "Ticker symbol, e.g. AAPL, NVDA, BTCUSD."},
					"limit":  map[string]any{"type": "integer", "description": "Optional row cap (for news/earnings/filings). Default 10, max 50."},
				},
				"required": []string{"kind", "symbol"},
			},
		},
		{
			"name":        "data_catalog",
			"description": "Discover the FinData warehouse schema. With no schema, lists all schemas (fundamentals, market, estimates, news, macro, …). With a schema, lists that schema's tables. Use this first to learn what tables/columns exist before writing a data_query. App is 'findata' by default. NOTE this is EQUITIES data: the market.* schema is stock exchanges, not prediction markets. LQT's prediction-market instruments and its lqt.signals / lqt.signal_history tables live in a different database and will never appear here — their absence is not evidence they do not exist.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":    map[string]any{"type": "string", "description": "Data app (default 'findata')."},
					"schema": map[string]any{"type": "string", "description": "Optional schema name to list its tables, e.g. 'market'."},
				},
			},
		},
		{
			"name":        "data_query",
			"description": "Run an ad-hoc read-only SELECT against the FinData warehouse and return the rows. Use for analytical queries (aggregations, joins, filtering) that the canned query_findata lookups can't express. Discover schemas/tables first with data_catalog. A LIMIT is appended if absent (default 200, max 1000). App is 'findata' by default.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"sql":   map[string]any{"type": "string", "description": "A single SELECT statement, e.g. 'SELECT * FROM market.ohlcv LIMIT 5'."},
					"app":   map[string]any{"type": "string", "description": "Data app (default 'findata')."},
					"limit": map[string]any{"type": "integer", "description": "Optional row cap. Default 200, max 1000."},
				},
				"required": []string{"sql"},
			},
		},
		{
			"name":        "lqt_mailbox_read",
			"description": "Read data from the LQT prediction-market mailbox (venues, strategies, results, telemetry). Read-only. Pick one endpoint: venue_health_nyc|venue_health_chi|venue_health_dublin (venue health), stats (strategy/result/telemetry counts), strategies (list, OPERATORS ONLY), results (list, OPERATORS ONLY), cycles_nyc (runtime cycles), signals_venue_mid (venue mid-price signals), strategy_cycles (the decision funnel — proposed/submitted/rejected and why — for ONE strategy; needs strategy_id, and is tenant-scoped). When the conversation is about a specific strategy, prefer strategy_cycles over listing everything. It reports DECISIONS, not PnL. Use limit for the list endpoints. NOTE: `strategies` and `results` are PLATFORM-WIDE feeds covering every tenant, so they are restricted to operators and will refuse for anyone else. For a specific user's own work use `strategy_cycles` with a strategy_id, or — for their own RUN RESULTS (backtests, forward tests, any loop's outputs) — call app_read with source=me://app-data?app=<app>&tool=runs&loop=<loop> (e.g. app=quant-research, loop=backtest), which is tenant-scoped and returns every run in one call. Go there FIRST for \"my results\" questions instead of probing run_result/cycle_detail per run.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"endpoint":    map[string]any{"type": "string", "enum": []string{"venue_health_nyc", "venue_health_chi", "venue_health_dublin", "stats", "strategies", "results", "cycles_nyc", "signals_venue_mid", "strategy_cycles"}, "description": "Which LQT mailbox surface to read."},
					"strategy_id": map[string]any{"type": "string", "description": "Required for strategy_cycles: the strategy to read the decision funnel for. Use the id of the strategy under discussion."},
					"limit":       map[string]any{"type": "integer", "description": "Optional row cap for list endpoints (strategies/results/cycles_nyc/signals_venue_mid/strategy_cycles). Default 100, max 1000."},
				},
				"required": []string{"endpoint"},
			},
		},
		{
			"name":        "remember_about_me",
			"description": "Save a fact, preference, or working-style note about the user to long-term memory. Use whenever the user explicitly shares something they want you to remember (\"I prefer terse summaries\", \"my main symbol is NVDA\", \"never ping me before 9am\"). Each call appends one row to the me-prefs knowledge bank; recent rows are injected into your system prompt on every subsequent chat, so saved facts shape future replies automatically. Do NOT use for ephemeral session state.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"note": map[string]any{"type": "string", "description": "The fact or preference, in the user's own framing when possible. One sentence ideal."},
					"tags": map[string]any{"type": "string", "description": "Optional comma-separated retrieval hints, e.g. 'preference,style' or 'fact,trading'."},
				},
				"required": []string{"note"},
			},
		},
		{
			"name":        "code_run",
			"description": "Run a short Python 3 snippet in a sandboxed environment and return stdout/stderr/exit_code. Use for math/data calculations, CSV/JSON parsing, quick chart-style aggregation, or any task that's easier to compute than describe. The sandbox is network-isolated, capped at 30s CPU + 512MB memory + 10MB file output, and runs as 'nobody' with no host filesystem access. The standard library is available; no third-party packages.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"code":        map[string]any{"type": "string", "description": "Python 3 source. Use print() to emit results — only stdout/stderr are returned."},
					"timeout_sec": map[string]any{"type": "integer", "description": "Optional wall-clock timeout, default 30, max 60."},
				},
				"required": []string{"code"},
			},
		},
		{
			"name":        "send_email",
			"description": "Send an email from the user's connected Gmail account. The user must have linked Google at /dashboard/account/connect/google (the same OAuth grant that powers personal-agent); if not, the tool returns a clean error pointing them there. ALWAYS read back the subject + recipients in your reply so the user can confirm what was sent. Use plain text bodies — markdown won't render in email.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":      map[string]any{"type": "string", "description": "Comma-separated recipient(s). Required."},
					"subject": map[string]any{"type": "string", "description": "Email subject line. Required, max ~80 chars ideal."},
					"body":    map[string]any{"type": "string", "description": "Plain text body. Required."},
					"cc":      map[string]any{"type": "string", "description": "Optional comma-separated CC recipients."},
					"bcc":     map[string]any{"type": "string", "description": "Optional comma-separated BCC recipients."},
				},
				"required": []string{"to", "subject", "body"},
			},
		},
		{
			"name":        "create_calendar_event",
			"description": "Create an event on the user's primary Google Calendar. Requires Google connected at /dashboard/account/connect/google. Use ISO-8601 datetimes with offsets (2026-06-01T14:00:00-07:00) for timed events, or YYYY-MM-DD strings for all-day events. Confirm details (title, when, who) back to the user in your reply.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":       map[string]any{"type": "string", "description": "Event title. Required."},
					"start":       map[string]any{"type": "string", "description": "ISO 8601 datetime OR YYYY-MM-DD for all-day. Required."},
					"end":         map[string]any{"type": "string", "description": "ISO 8601 datetime OR YYYY-MM-DD. Required."},
					"description": map[string]any{"type": "string", "description": "Optional details. Plain text."},
					"location":    map[string]any{"type": "string", "description": "Optional location or videoconf URL."},
					"attendees":   map[string]any{"type": "string", "description": "Optional comma-separated email list. Invitations are sent automatically."},
					"timezone":    map[string]any{"type": "string", "description": "Optional IANA timezone for timed events, e.g. 'America/Los_Angeles'. Defaults to America/Los_Angeles."},
				},
				"required": []string{"title", "start", "end"},
			},
		},
		{
			"name":        "spawn_agent",
			"description": "Delegate a focused job to a sub-agent. The sub-agent runs its own short tool-use loop (max 5 iterations, 45s) with a curated tool subset, and returns its final reply. Use this when a research-heavy or analysis-heavy sub-task would otherwise clutter your own context with many tool calls — e.g. 'spawn a sub-agent to investigate X across 5 sources and return a 3-paragraph brief'. The sub-agent gets a fresh message history; it doesn't see this conversation. By default the sub-agent gets read-only + research tools (web_search, web_fetch, deep_research, query_findata, query_my_knowledge, code_run, list_*, today_summary). To restrict further, pass tools=[...].",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task":     map[string]any{"type": "string", "description": "The focused job, in natural language. Include enough context for a fresh agent to understand."},
					"tools":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional whitelist of tool names the sub-agent may use. Defaults to a read-only + research subset."},
					"agent_id": map[string]any{"type": "string", "description": "Optional xpio agent id to ground the sub-agent in (same effect as the user's agent picker — see /me/agents)."},
					"max_iter": map[string]any{"type": "integer", "description": "Optional cap on tool-use iterations, default 5, max 5."},
				},
				"required": []string{"task"},
			},
		},
		{
			"name":        "spawn_agents",
			"description": "Run several sub-agents IN PARALLEL and get all their replies back together. Use this when you have multiple independent sub-tasks (e.g. research 4 companies, audit 3 files) — they execute concurrently (up to 4 at once, 6 tasks max) instead of one-after-another. Each task is like a spawn_agent call: fresh history, read-only + research tools by default. Returns {agents: [{task, reply, tool_calls, error?}]}.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tasks": map[string]any{
						"type":        "array",
						"description": "Up to 6 tasks. Each item is either a task string, or an object {task, tools?, agent_id?}.",
						"items":       map[string]any{"type": "object"},
					},
				},
				"required": []string{"tasks"},
			},
		},
		{
			"name":        "save_artifact",
			"description": "Save a piece of output as a persistent artifact in the user's tenant. The artifact appears in the Studio artifact panel and survives across sessions. Use this when the chat produces a long-form deliverable the user is likely to revisit: a research brief from deep_research, a generated script from code_run, a structured summary they asked you to compile. ALSO reach for this to VISUALIZE query results — after fetching rows, save a `vega` chart (or `candles` for a price series, `table` for rows worth sorting) instead of typing numbers into prose. Always set a clear `title` (e.g. 'AAPL Q1 earnings brief' — not 'untitled'). The returned `id` + `url` can be referenced in follow-up turns.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":       map[string]any{"type": "string", "description": "Human-readable name for the artifact, max ~80 chars ideal."},
					"content":     map[string]any{"type": "string", "description": "Body of the artifact. Prose/markdown/code for the text kinds; a JSON string for chart|vega|candles|table (see `kind`)."},
					"kind":        map[string]any{"type": "string", "enum": artifactKinds, "description": "Rendering hint. Default: markdown. `vega` = a Vega-Lite spec (preferred for charts — supports layering, faceting, binning, dual axis, heatmaps, and interactive tooltips/zoom). `candles` = {\"data\":[{\"time\":\"YYYY-MM-DD\",\"open\":..,\"high\":..,\"low\":..,\"close\":..,\"volume\":..}]} on a financial time scale. `table` = an array of row objects (sortable + filterable in the panel). `chart` = the older recharts shape {\"type\":\"line|bar|area\",\"xKey\":\"..\",\"data\":[..]} where `series` may be omitted."},
					"language":    map[string]any{"type": "string", "description": "For kind=code: source language (python, go, js, sql, …)."},
					"source_tool": map[string]any{"type": "string", "description": "Optional — which prior tool produced this content (e.g. deep_research, code_run). Surfaces as a badge in the panel."},
				},
				"required": []string{"title", "content"},
			},
		},
		// ── File tools (path-jailed per user role) ──────────────────────────
		{
			"name":        "read_file",
			"description": "Read a file. admin/super_admin can read the /proj deployment tree (and their own app bundles); other users read their own tenant workspace. Path is relative to the workspace root.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Relative path within workspace, e.g. 'auto-quant/xpcloud.yaml'."},
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "write_file",
			"description": "Write content to a file in your own workspace (super_admin: the /proj tree; everyone else: their own tenant workspace — never /proj). Creates parent directories as needed. Requires approval. Path is relative to the workspace root.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Relative path within workspace."},
					"content": map[string]any{"type": "string", "description": "File content to write."},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			"name":        "edit_file",
			"description": "Replace old_string with new_string in an existing file in your workspace. By default replaces the first occurrence; set replace_all=true for every occurrence. Requires approval. Path is relative to the workspace root.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"old_string":  map[string]any{"type": "string", "description": "Exact text to find (must be unique enough to identify the right location, unless replace_all)."},
					"new_string":  map[string]any{"type": "string", "description": "Replacement text."},
					"replace_all": map[string]any{"type": "boolean", "description": "Replace every occurrence instead of just the first. Default false."},
				},
				"required": []string{"path", "old_string", "new_string"},
			},
		},
		{
			"name":        "multi_edit",
			"description": "Apply several find/replace edits to ONE file atomically — every old_string must match or nothing is written. Use this instead of multiple edit_file calls when changing several spots in the same file. Requires approval. Path is relative to the workspace root.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
					"edits": map[string]any{
						"type":        "array",
						"description": "Ordered list of edits, each applied to the result of the previous.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"old_string":  map[string]any{"type": "string"},
								"new_string":  map[string]any{"type": "string"},
								"replace_all": map[string]any{"type": "boolean", "description": "Replace every occurrence of this edit's old_string. Default false."},
							},
							"required": []string{"old_string", "new_string"},
						},
					},
				},
				"required": []string{"path", "edits"},
			},
		},
		{
			"name":        "glob_files",
			"description": "Find files in your workspace whose path matches a glob pattern. Supports '*.go', '**/*.yaml' (any directory), 'dir/*.py'. Read-only. Returns relative paths.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":     map[string]any{"type": "string", "description": "Glob, e.g. '**/*.go' or 'configs/*.yaml'."},
					"max_results": map[string]any{"type": "integer", "description": "Cap on results (default 300, max 1000)."},
				},
				"required": []string{"pattern"},
			},
		},
		{
			"name":        "grep_files",
			"description": "Search file CONTENTS in your workspace for a regular expression. Read-only. Returns matching lines as {path, line, text}. Optionally restrict to files matching path_glob.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":     map[string]any{"type": "string", "description": "Go regexp (RE2) to search for, e.g. 'func .*Handler'."},
					"path_glob":   map[string]any{"type": "string", "description": "Optional glob limiting which files to scan, e.g. '**/*.go'."},
					"max_results": map[string]any{"type": "integer", "description": "Cap on matching lines (default 100, max 500)."},
				},
				"required": []string{"pattern"},
			},
		},
		{
			"name":        "bash_exec",
			"description": "Execute a bash command in your workspace. super_admin: runs in the /proj tree. Everyone else: runs in an isolated Docker sandbox — no network, your workspace mounted at /workspace, capped CPU/memory. Requires approval. Foreground max 120s. For long-running work (builds, batch jobs) set background=true: returns a task_id immediately and runs up to 30 minutes; check progress later with list_tasks / task_output.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":         map[string]any{"type": "string", "description": "Bash command to run."},
					"timeout_seconds": map[string]any{"type": "integer", "description": "Foreground: 1-120s (default 30). Background: 1-1800s (default 600)."},
					"background":      map[string]any{"type": "boolean", "description": "Run detached; returns {task_id} immediately. Default false."},
				},
				"required": []string{"command"},
			},
		},
		{
			"name":         "list_tasks",
			"description":  "List your background bash tasks (from bash_exec with background=true): id, status (running|done|error|timeout), command, started/finished times, exit code.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "task_output",
			"description": "Fetch the captured output of one background task by task_id. While a sandboxed (non-operator) task is still running its output arrives only on completion; operator tasks stream incrementally.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
				},
				"required": []string{"task_id"},
			},
		},
		// ── LumidOS ops tools (proxied to schedule server :9100) ────────────
		{
			"name":         "xp_status",
			"description":  "Return the status of the local XP.io knowledge graph: which agents exist, memory counts, last sync.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "xp_ask",
			"description": "Query the XP.io knowledge graph with a natural-language question. Returns memories ranked by relevance.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"question": map[string]any{"type": "string"},
					"agent_id": map[string]any{"type": "string", "description": "Optional: scope to a specific agent."},
					"strategy": map[string]any{"type": "string", "description": "route | direct | broadcast. Default: route."},
				},
				"required": []string{"question"},
			},
		},
		{
			"name":         "xp_agents",
			"description":  "List all XP.io knowledge agents on this host.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "xp_memories",
			"description": "Return recent memories for a specific XP.io agent.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"agent_id": map[string]any{"type": "string"}},
				"required":   []string{"agent_id"},
			},
		},
		{
			"name":        "xp_ingest",
			"description": "Add a new memory (action/context/outcome triple) to an XP.io agent's knowledge bank. Requires approval.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent_id": map[string]any{"type": "string"},
					"context":  map[string]any{"type": "string"},
					"action":   map[string]any{"type": "string"},
					"outcome":  map[string]any{"type": "string"},
				},
				"required": []string{"agent_id"},
			},
		},
		{
			"name":        "xp_feedback",
			"description": "Apply a reward signal to a specific memory to improve retrieval ranking.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent_id":  map[string]any{"type": "string"},
					"memory_id": map[string]any{"type": "string"},
					"reward":    map[string]any{"type": "number"},
				},
				"required": []string{"agent_id", "memory_id", "reward"},
			},
		},
		{
			"name":        "xp_new_agent",
			"description": "Create a new XP.io knowledge agent.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent_id":    map[string]any{"type": "string"},
					"domain":      map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
				},
				"required": []string{"agent_id", "domain", "description"},
			},
		},
		{
			"name":        "xp_subscribe",
			"description": "Subscribe a local agent to a remote knowledge agent on xp.io to receive new memories.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_agent": map[string]any{"type": "string"},
					"source_slug":  map[string]any{"type": "string"},
				},
				"required": []string{"target_agent", "source_slug"},
			},
		},
		{
			"name":         "xp_remotes",
			"description":  "List remote knowledge agents this host subscribes to.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "xp_share",
			"description": "Push a local knowledge agent's bank to xp.io cloud.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"agent_id": map[string]any{"type": "string"}},
				"required":   []string{"agent_id"},
			},
		},
		{
			"name":        "xp_pull",
			"description": "Pull updates from a remote knowledge agent into the local bank.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"agent_id": map[string]any{"type": "string"}},
				"required":   []string{"agent_id"},
			},
		},
		{
			"name":        "xp_clone",
			"description": "Clone a remote knowledge agent from xp.io to this host.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent_id":   map[string]any{"type": "string"},
					"remote_url": map[string]any{"type": "string"},
				},
				"required": []string{"agent_id", "remote_url"},
			},
		},
		{
			"name":        "xp_learn",
			"description": "Add a text observation directly to the knowledge bank.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"text":     map[string]any{"type": "string"},
					"agent_id": map[string]any{"type": "string"},
				},
				"required": []string{"text"},
			},
		},
		{
			"name":        "xp_marketplace",
			"description": "Browse published knowledge agents on xp.io.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"domain": map[string]any{"type": "string"},
					"q":      map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":         "list_loops",
			"description":  "HOST/operator-scope: scheduled jobs on the LumidOS schedule server (not the caller's apps). For the USER's own installed app workflows and their health/last-run/status, use list_workflows or loops_health instead — those are tenant-scoped and are what 'my workflows / my autoresearch' refers to.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "loop_status",
			"description": "Get detailed status for a specific research loop, including recent cycle history.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{"type": "string"},
					"app":  map[string]any{"type": "string", "description": "Optional: parent app name."},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":        "run_loop",
			"description": "Trigger a research loop to run immediately (outside its normal schedule). For firing a one-off run of an installed app's workflow, prefer run_loop_now (app+loop).",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":   map[string]any{"type": "string"},
					"cycles": map[string]any{"type": "integer", "description": "How many cycles to run, default 1."},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":        "loop_history",
			"description": "Return the last N cycle results for a research loop.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{"type": "string"},
					"last": map[string]any{"type": "integer", "description": "Default 10."},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":         "agent_list",
			"description":  "List all xpio agents installed on this host.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "agent_marketplace",
			"description": "Browse the xp.io agent marketplace.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"q":    map[string]any{"type": "string"},
					"kind": map[string]any{"type": "string", "description": "agent | skill | workflow | dataset | memory. Default: agent."},
				},
			},
		},
		{
			"name":        "agent_detail",
			"description": "Get metadata and schema for a specific xpio agent from the marketplace.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"slug": map[string]any{"type": "string"}},
				"required":   []string{"slug"},
			},
		},
		{
			"name":        "agent_install",
			"description": "Install an xpio agent from xp.io to this host.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"slug":     map[string]any{"type": "string"},
					"new_name": map[string]any{"type": "string"},
				},
				"required": []string{"slug"},
			},
		},
		{
			"name":        "list_experiments",
			"description": "List an app's declared experiments: hypothesis, kind (regression/explore/arms), sample count, best variant vs baseline, and whether success criteria are met.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app": map[string]any{"type": "string"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "experiment_status",
			"description": "Detailed state for one experiment: per-variant aggregates, delta vs baseline, per-case score history (casebook experiments), and verdict.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app": map[string]any{"type": "string"},
					"id":  map[string]any{"type": "string"},
				},
				"required": []string{"app", "id"},
			},
		},
		{
			"name":        "fork_app",
			"description": "Fork an installed app into the user's own xp.io repo and install the fork so they can edit it. Use when the user wants to customize a showcase app or 'make it their own'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":  map[string]any{"type": "string", "description": "installed app slug"},
					"name": map[string]any{"type": "string", "description": "optional new name for the fork"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "publish_app",
			"description": "Publish the user's local changes of THEIR app (a fork or composed app) to their xp.io repo. Use when the user says 'publish my app/changes'.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":     map[string]any{"type": "string"},
					"summary": map[string]any{"type": "string"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "propose_upstream",
			"description": "Open a pull request proposing the user's published fork changes to the upstream app. Use when the user wants to contribute changes back.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"app":   map[string]any{"type": "string"},
					"title": map[string]any{"type": "string"},
					"body":  map[string]any{"type": "string"},
				},
				"required": []string{"app"},
			},
		},
		{
			"name":        "agent_push",
			"description": "Push a local xpio agent to xp.io (publish / update). Auto-bumps patch version if content changed. Requires approval.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":    map[string]any{"type": "string"},
					"message": map[string]any{"type": "string"},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":        "agent_validate",
			"description": "Validate an installed xpio agent's manifest and config before pushing.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"name": map[string]any{"type": "string"}},
				"required":   []string{"name"},
			},
		},
		{
			"name":        "agent_update",
			"description": "Pull the latest version of an installed agent from xp.io.",
			"input_schema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"name": map[string]any{"type": "string"}},
				"required":   []string{"name"},
			},
		},
		{
			"name":        "submit_workflow",
			"description": "Submit a FlowMesh workflow YAML for execution on the GPU cluster. Requires approval.",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workflow_yaml": map[string]any{"type": "string", "description": "Full workflow YAML string."},
				},
				"required": []string{"workflow_yaml"},
			},
		},
		{
			"name":         "list_workers",
			"description":  "List available FlowMesh compute workers and their current status.",
			"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "optimize_workflow",
			"description": "Run the HALO optimizer on a workflow YAML to get an optimized execution plan (dry run, no execution).",
			"input_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workflow_yaml": map[string]any{"type": "string"},
				},
				"required": []string{"workflow_yaml"},
			},
		},
	}
}

// dispatchTool routes the agent's tool calls into local /me/* logic.
// Returns (result, ok). result is always a JSON-able map; on failure
// it contains {"error": "..."} and ok is false.
func dispatchTool(c *gin.Context, userID, role, name string, args map[string]any) (map[string]any, bool) {
	// Canonical names resolve to their implementing tool before anything
	// keyed on the name runs (me_agent_canonical.go). The stream resolves
	// earlier still, ahead of its approval gate; resolving an old name is a
	// no-op, so doing it twice is safe.
	resolved, resolvedArgs, err := resolveCanonicalTool(name, args)
	if err != nil {
		return map[string]any{"error": err.Error()}, false
	}
	name, args = resolved, resolvedArgs
	// Approval backstop — destructive tools must NOT execute unless they were
	// approved. The streaming handler runs the interactive approval gate and
	// then sets "approved_tool" on the context before calling us; an "always
	// allow" grant also clears them. Any OTHER caller (the non-streaming
	// /me/agent/chat endpoint, the sub-agent loop) reaches here without that
	// marker — fail closed so a mutating tool can never run unconsented,
	// regardless of transport. This is enforcement-at-the-sink; the per-
	// transport gate stays for the interactive UX.
	if destructiveTools[name] {
		approved, _ := c.Get("approved_tool")
		if approved != name && !hasToolGrant(userID, name) {
			log.Printf("[me-agent] BLOCKED destructive tool=%q user=%s — no approval on this path", name, userID)
			return map[string]any{"error": "this action requires explicit user approval, which was not granted on this request"}, false
		}
	}
	// App read tools (+ install) answer natively, scoped to the caller —
	// never through the operator-scoped LumidOS bridge (me_agent_native_apps.go).
	if res, okRes, handled := nativeAppTool(c, userID, name, args); handled {
		return res, okRes
	}
	switch name {
	case "list_apps":
		return toolListApps(userID), true

	case "install_app":
		slug, _ := args["slug"].(string)
		asName, _ := args["as"].(string)
		if slug == "" {
			return map[string]any{"error": "slug required"}, false
		}
		id := writeIntentDirect(userID, "install", map[string]any{
			"slug": slug, "runtime": "local", "as": asName,
		})
		if id == "" {
			return map[string]any{"error": "intent write failed"}, false
		}
		return map[string]any{"intent_id": id, "status": "pending", "note": "Tell the user the install is in progress; it usually finishes in 5-15 seconds."}, true

	case "uninstall_app":
		app, _ := args["app"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		id := writeIntentDirect(userID, "uninstall", map[string]any{"app": app})
		if id == "" {
			return map[string]any{"error": "intent write failed"}, false
		}
		return map[string]any{"intent_id": id, "status": "pending"}, true

	case "list_experiments":
		app, _ := args["app"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		dir := resolveAppDir(userID, app)
		if dir == "" {
			return map[string]any{"error": "app not installed"}, false
		}
		// Identity-aware variant. The bare loadAppExperiments passes no
		// user/app, so readExpStateFor skips the DB fallback and returns the
		// DISK view only — and for a tenant install identity's disk holds the
		// materialised published bundle, i.e. the DECLARATION and never the
		// results. So this tool reported every experiment as n=0 while the
		// Experiments panel, which does pass identity, showed the real numbers.
		// The chat is the control plane; it must not be the blind half of it.
		exps := loadAppExperimentsFor(userID, app, dir)
		return map[string]any{"experiments": exps, "count": len(exps)}, true

	case "experiment_status":
		app, _ := args["app"].(string)
		id, _ := args["id"].(string)
		if app == "" || id == "" {
			return map[string]any{"error": "app and id required"}, false
		}
		dir := resolveAppDir(userID, app)
		if dir == "" {
			return map[string]any{"error": "app not installed"}, false
		}
		detail, found := loadExperimentDetailFor(userID, app, dir, id)
		if !found {
			return map[string]any{"error": "experiment not found"}, false
		}
		// keep the tool result compact for the model: drop raw rows
		delete(detail, "results")
		return map[string]any(detail), true

	case "fork_app":
		app, _ := args["app"].(string)
		name, _ := args["name"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		if name == "" {
			name = app
		}
		bearer, err := xpcloudUserJWT(userID)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		upstream := appUpstreamSlug(userID, app)
		code, resp, err := xpcloudJSON(http.MethodPost,
			xpcloudBaseURL()+"/api/v1/repos/"+upstream+"/fork", bearer,
			map[string]any{"name": name})
		if err != nil || code >= 300 {
			return map[string]any{"error": fmt.Sprintf("fork failed (%d): %v %v", code, resp["detail"], err)}, false
		}
		iid := writeIntentDirect(userID, "install", map[string]any{"slug": userID + "/" + name, "as": name, "bearer": bearer})
		return map[string]any{"fork": userID + "/" + name, "upstream": upstream, "install_intent": iid,
			"repo_url": "https://xp.io/" + userID + "/" + name}, true

	case "publish_app":
		app, _ := args["app"].(string)
		summary, _ := args["summary"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		bearer, err := xpcloudUserJWT(userID)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		iid := writeIntentDirect(userID, "publish_app", map[string]any{"app": app, "summary": summary, "bearer": bearer})
		if iid == "" {
			return map[string]any{"error": "queue publish intent failed"}, false
		}
		return map[string]any{"intent_id": iid, "state": "queued",
			"repo_url": "https://xp.io/" + userID + "/" + app}, true

	case "propose_upstream":
		app, _ := args["app"].(string)
		title, _ := args["title"].(string)
		prBody, _ := args["body"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		if title == "" {
			title = "Changes from fork of " + app
		}
		bearer, err := xpcloudUserJWT(userID)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		upstream := ""
		if code, meta, e := xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+userID+"/"+app, bearer, nil); e == nil && code == 200 {
			if fo, _ := meta["fork_of"].(string); fo != "" {
				upstream = fo
			}
		}
		if upstream == "" {
			upstream = appUpstreamSlug(userID, app)
		}
		code, resp, err := xpcloudJSON(http.MethodPost,
			xpcloudBaseURL()+"/api/v1/repos/"+upstream+"/pulls", bearer,
			map[string]any{"title": title, "body": prBody, "head_owner": userID,
				"head_name": app, "head_branch": "main", "base_branch": "main"})
		if err != nil || code >= 300 {
			return map[string]any{"error": fmt.Sprintf("propose failed (%d): %v %v", code, resp["detail"], err)}, false
		}
		return map[string]any{"upstream": upstream, "pull": resp["pr"],
			"pulls_url": "https://xp.io/" + upstream + "/pulls"}, true

	case "define_experiment":
		app := strVal(args, "app")
		if app == "" {
			app = groundedApp(c)
		}
		eid := strVal(args, "experiment")
		loop := strVal(args, "loop")
		metric := strVal(args, "metric")
		if app == "" || eid == "" || loop == "" {
			return map[string]any{"error": "app, experiment and loop are required"}, false
		}
		if metric == "" {
			// Stated as the rule, not as a missing field: the agent should
			// understand that a metric-less loop is a WORKFLOW and leaving it
			// that way is a legitimate answer, not an incomplete call.
			return map[string]any{"error": "a metric is required — a loop without one is a " +
				"workflow, not an experiment. Ask the user what to measure, or leave it as a workflow."}, false
		}
		ds := strVal(args, "dataset_id")
		var caseList []string
		for _, c0 := range strings.Split(strVal(args, "cases"), ",") {
			if t := strings.TrimSpace(c0); t != "" {
				caseList = append(caseList, t)
			}
		}
		if ds == "" && len(caseList) == 0 && !loopRunsComputeGraph(userID, app, loop) {
			return map[string]any{"error": "a scope is required — give dataset_id or cases. " +
				"A threshold counted over an undefined population cannot be interpreted."}, false
		}
		hib := true
		if v, ok := args["higher_is_better"].(bool); ok {
			hib = v
		}
		body := map[string]any{
			"id": eid, "loop": loop,
			"metric": map[string]any{"name": metric, "higher_is_better": hib},
		}
		if ds != "" {
			body["dataset_id"] = ds
		}
		if len(caseList) > 0 {
			body["cases"] = caseList
		}
		for _, k := range []string{"hypothesis", "description", "success_criteria"} {
			if v := strVal(args, k); v != "" {
				body[k] = v
			}
		}
		if n, ok := args["min_samples"].(float64); ok && n > 0 {
			body["min_samples"] = int(n)
		}
		// ── Carry forward what this tool CANNOT express ──
		//
		// patch_experiment replaces the whole experiments[] entry, and this
		// tool's schema has no way to set arms, dispatch, baseline, kind,
		// benchmark_id or status. So omitting them is not a choice the caller
		// made — it is a choice they had no way to avoid, and the result is
		// silent data loss.
		//
		// Measured 2026-09-13: asked to add an arm, the platform agent noticed
		// the experiment was attached to no loop, called define_experiment to
		// re-bind it, and ERASED both arms of a finished 52-row experiment. The
		// description already said "resend the fields you want to keep"; a
		// contract that depends on the caller remembering will meet a caller who
		// does not, and here that caller was this platform's own agent, within a
		// minute of a reasonable question.
		//
		// Fields the schema CAN set stay caller-authoritative — omitting `cases`
		// still clears them, because the caller can see and resend that.
		carried := map[string]any{}
		if dir := resolveAppDir(userID, app); dir != "" {
			for _, e := range loadAppExperimentsFor(userID, app, dir) {
				if got, _ := e["id"].(string); got != eid {
					continue
				}
				for _, k := range experimentCarryKeys {
					if v, ok := e[k]; ok && v != nil {
						carried[k] = v
					}
				}
			}
		}

		// Same queue the surface uses. Identity mounts no tenant volume, so the
		// scheduler applies the edit; report the intent rather than claiming the
		// definition landed.
		id := writeIntent(c, "patch_experiment", userID, map[string]any{
			"app": app, "experiment": eid, "loop": loop,
			"metric":     body["metric"],
			"dataset_id": ds, "cases": caseList,
			"hypothesis": body["hypothesis"], "description": body["description"],
			"success_criteria": body["success_criteria"], "min_samples": body["min_samples"],
			"arms": carried["arms"], "dispatch": carried["dispatch"],
			"baseline": carried["baseline"], "kind": carried["kind"],
			"benchmark_id": carried["benchmark_id"], "status": carried["status"],
		})
		if id == "" {
			return map[string]any{"error": "could not queue the definition"}, false
		}
		// WAIT, BRIEFLY, FOR THE WARNINGS. The guard that matters here is the
		// model check: a name that resolves nowhere does not error, it
		// ABSTAINS, and a "median of three" panel quietly becomes a panel of
		// one while every number on screen still looks healthy. The scheduler
		// emits that warning in the intent result — and this tool used to
		// return "poll the intent for any model warnings" with nothing
		// polling, so the assistant reported success and the warning was never
		// spoken.
		out := map[string]any{"ok": true, "intent_id": id, "app": app,
			"experiment": eid, "loop": loop, "metric": metric,
			"scope": map[string]any{"dataset_id": ds, "cases": caseList}}
		if warns, succeeded, done := waitIntentWarnings(userID, id, 6*time.Second); done {
			out["applied"] = succeeded
			switch {
			case !succeeded:
				// A FAILED INTENT IS NOT AN APPLIED ONE. This reported
				// `applied: true` for any settled intent and filed the
				// scheduler's error under `warnings`, so a definition that
				// never landed read as a definition that landed with advice
				// attached — and the caller went on to add arms to an
				// experiment that did not exist. Say it failed, and say why.
				out["ok"] = false
				out["error"] = "the definition did NOT land — the scheduler rejected it: " +
					strings.Join(warns, "; ")
				out["note"] = "NOT applied. Report this failure and its reason; do not " +
					"retry the same definition unchanged, and do not add arms to it."
			case len(warns) > 0:
				out["warnings"] = warns
				out["note"] = "applied, WITH WARNINGS — read them out; a model that " +
					"resolves nowhere does not error, it abstains, and the panel shrinks silently"
			default:
				out["note"] = "applied"
			}
		} else {
			out["applied"] = false
			out["note"] = "queued — still applying. Poll the intent for the result and any " +
				"model warnings; do not report it as done yet."
		}
		return out, true

	case "add_experiment_arm":
		// WHY THIS NO LONGER READS BEFORE IT WRITES.
		//
		// It used to merge the arm HERE — read the experiment, splice, resend
		// the whole entry via patch_experiment — because patch_experiment
		// replaces an entry wholesale and the scheduler offered no merge. Both
		// halves of that were wrong:
		//
		//   1. THIS SERVICE CANNOT SEE THE EXPERIMENT. identity mounts no
		//      tenant volume, so resolveAppDir hands back a materialised copy
		//      of the PUBLISHED repo, while define_experiment writes the
		//      INSTALL through the scheduler and nothing publishes it back. An
		//      experiment the user had just defined was absent from the only
		//      bundle readable here — so this verb answered "experiment not
		//      found" forever, and retrying could never fix it
		//      (chiquanji@gmail.com, 2026-09-16: 14 defines, 0 arms added).
		//   2. A MERGE FROM A STALE READ DELETES THINGS. Resending a whole
		//      entry built from a copy that is behind is how both arms of a
		//      finished 52-row experiment were erased on 2026-09-13.
		//
		// So the merge moved to where the spec actually lives:
		// experiment_control op=add_arm touches ONE arm, textually, against the
		// install. This verb now states the arm and nothing else — there is no
		// carry-forward to get wrong, because nothing else is being rewritten.
		app := strVal(args, "app")
		if app == "" {
			app = groundedApp(c)
		}
		eid := strVal(args, "experiment")
		armID := strVal(args, "arm")
		if app == "" || eid == "" || armID == "" {
			return map[string]any{"error": "app, experiment and arm are required"}, false
		}
		arm := map[string]any{"id": armID}
		if v := strVal(args, "config"); v != "" {
			// Free-form keys for apps that are not model-shaped. Parsed, not
			// forwarded as a string, so a malformed object fails here rather
			// than landing in the spec as an unusable scalar.
			var extra map[string]any
			if err := json.Unmarshal([]byte(v), &extra); err != nil {
				return map[string]any{"error": "config must be a JSON object: " + err.Error()}, false
			}
			for k, val := range extra {
				if k != "id" {
					arm[k] = val
				}
			}
		}
		for _, k := range []string{"description", "analyst_model", "judge_model"} {
			if v := strVal(args, k); v != "" {
				arm[k] = v
			}
		}
		if v := strVal(args, "judge_panel"); v != "" {
			var seats []any
			for _, seat := range strings.Split(v, ",") {
				if t := strings.TrimSpace(seat); t != "" {
					seats = append(seats, t)
				}
			}
			if len(seats) > 0 {
				arm["judge_panel"] = seats
			}
		}

		// Advisory model check on the arm as stated. The scheduler re-checks the
		// arm as it LANDED (which is the one that matters — a seat list written
		// as a scalar resolves to no seats), but doing it here too gives the
		// answer in the same turn rather than only in the intent result.
		_, modelWarnings := validateExperimentModels(
			&experimentWriteBody{Arms: []map[string]any{arm}})

		// ONE arm, merged where the spec lives. No loop, no metric, no carry —
		// this op rewrites nothing but the arm, so there is no field the caller
		// had to remember to preserve. The scheduler refuses by name if the
		// experiment does not exist, which is a judgement made against the
		// install rather than against a published copy that cannot see it.
		iid := writeIntent(c, "experiment_control", userID, map[string]any{
			"app": app, "experiment": eid, "op": "add_arm", "arm": arm,
		})
		if iid == "" {
			return map[string]any{"error": "could not queue the arm"}, false
		}
		out := map[string]any{"ok": true, "intent_id": iid, "app": app,
			"experiment": eid, "arm": armID}
		if len(modelWarnings) > 0 {
			out["warnings"] = modelWarnings
		}
		// Wait for the real answer, as define_experiment does. Reporting
		// "queued" for work that has already settled is what turned this pair
		// of verbs into a retry loop.
		if warns, succeeded, done := waitIntentWarnings(userID, iid, 6*time.Second); done {
			out["applied"] = succeeded
			if len(warns) > 0 {
				out["warnings"] = append(toStrings(out["warnings"]), warns...)
			}
			if !succeeded {
				out["ok"] = false
				out["error"] = "the arm did NOT land: " + strings.Join(warns, "; ")
				out["note"] = "NOT applied. Report this and its reason; adding the same " +
					"arm again unchanged will fail the same way."
				return out, false
			}
			out["note"] = "applied. Run it with dispatch_experiment_arm."
			if len(warns) > 0 {
				out["note"] = "applied, WITH WARNINGS — read them out; a model that " +
					"resolves nowhere does not error, it abstains, and the panel " +
					"shrinks silently. Run it with dispatch_experiment_arm."
			}
		} else {
			out["applied"] = false
			out["note"] = "queued — the scheduler applies it. Check with list_experiments " +
				"before adding it again; do not re-send it blind."
		}
		return out, true

	case "experiment_control":
		app := strVal(args, "app")
		if app == "" {
			app = groundedApp(c)
		}
		eid := strVal(args, "experiment")
		op := strVal(args, "op")
		if app == "" || eid == "" || op == "" {
			return map[string]any{"error": "app, experiment and op are required"}, false
		}
		if op == "checkpoint" && strVal(args, "reason") == "" {
			// Stated as the rule, not as a missing field: a fence whose motive
			// nobody recorded is exactly what the hand-written comment blocks in
			// the live specs exist to compensate for.
			return map[string]any{"error": "a checkpoint needs a reason — it fences every " +
				"row measured so far out of the comparison, and a fence with no recorded " +
				"motive cannot be read later. Ask the user what changed."}, false
		}
		if op == "fork" && strVal(args, "new_id") == "" {
			return map[string]any{"error": "fork needs new_id — the id for the new experiment"}, false
		}
		if op == "remove_arm" && strVal(args, "arm") == "" {
			return map[string]any{"error": "remove_arm needs arm"}, false
		}
		payload := map[string]any{"app": app, "experiment": eid, "op": op}
		for _, k := range []string{"reason", "new_id", "arm", "dataset_version"} {
			if v := strVal(args, k); v != "" {
				payload[k] = v
			}
		}
		iid := writeIntent(c, "experiment_control", userID, payload)
		if iid == "" {
			return map[string]any{"error": "could not queue the change"}, false
		}
		return map[string]any{"ok": true, "intent_id": iid, "app": app, "experiment": eid,
			"op": op, "state": "queued",
			"note": "queued — the scheduler applies it; poll the intent for the result"}, true

	case "dispatch_experiment_arm":
		// Runs a DECLARED arm. Resolves it against the app's own manifest first,
		// so an arm the model invented is refused by name rather than silently
		// running the baseline and being recorded as if it were the arm.
		app, _ := args["app"].(string)
		expID, _ := args["experiment"].(string)
		armID, _ := args["arm"].(string)
		if app == "" || expID == "" || armID == "" {
			return map[string]any{"error": "app, experiment and arm are required"}, false
		}
		dir := resolveAppDir(userID, app)
		if dir == "" {
			return map[string]any{"error": "app not installed: " + app}, false
		}
		decl, armCfg, loopName, err := resolveExperimentArm(dir, expID, armID)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		if loopName == "" {
			return map[string]any{"error": "experiment '" + expID + "' is not attached to any loop " +
				"(engine.experiment / steps[].experiment), so there is nowhere to dispatch it"}, false
		}
		// The app said this dispatch needs a SUBJECT. Refuse until one is
		// supplied, and hand back the app's own question so the model can ask
		// for it rather than guess.
		//
		// The panel has always honoured dispatch.ask — it routes to the chat
		// rail instead of firing. The chat tool did not, so the path with
		// nowhere left to defer to was the one that fired blind, and the run
		// failed with the app's own "strategy is empty" while still being
		// recorded against the arm. A failed row is worse than a refusal: it
		// looks like evidence the arm was tried.
		//
		// `cases` counts as a subject too — that is what a case-scoped loop
		// varies over, and requiring `args` specifically would refuse a
		// perfectly-specified casebook dispatch.
		if ask := experimentDispatchAsk(dir, expID); ask != "" {
			hasSubject := false
			if ra, ok := args["args"].(map[string]any); ok && len(ra) > 0 {
				hasSubject = true
			}
			if cs, _ := args["cases"].(string); cs != "" {
				hasSubject = true
			}
			if !hasSubject {
				return map[string]any{
					"error": "this arm needs a subject before it can run — " + ask +
						" Ask the user, then dispatch again passing it as `args` " +
						"(the loop's own invocation args) or `cases`.",
					"needs_subject": true,
					"ask":           ask,
					"app":           app, "experiment": expID, "arm": armID,
				}, false
			}
		}
		samples := 1
		if n, ok := args["samples"].(float64); ok && int(n) > 1 {
			samples = int(n)
		}
		if samples > 20 {
			samples = 20 // a chat turn must not be able to queue an unbounded run
		}
		// The variant shape _variant.resolve() consumes: the arm's own config
		// plus `arm` naming it (that name is what evaluate() aggregates on, and
		// what `baseline: {arm: <id>}` matches).
		variant := map[string]any{}
		for k, v := range armCfg {
			variant[k] = v
		}
		variant["arm"] = armID
		payload := map[string]any{
			"app": app, "loop": loopName,
			"variants":     repeatVariant(variant, samples),
			"branch_label": armID,
			"experiment":   expID,
		}
		if cs, _ := args["cases"].(string); cs != "" {
			payload["cases"] = splitCases(cs)
		}
		if ra, ok := args["args"].(map[string]any); ok && len(ra) > 0 {
			payload["args"] = ra
		}
		if refuse, words := storageRefusal(userID); refuse { // storage_refusal.go
			return map[string]any{"error": words, "status": "not_started", "storage": true}, false
		}
		intentID := writeIntentDirect(userID, "enqueue_runs", payload)
		if intentID == "" {
			return map[string]any{"error": "could not queue the arm"}, false
		}
		return map[string]any{
			"queued": true, "intent_id": intentID, "app": app, "loop": loopName,
			"experiment": expID, "arm": armID, "samples": samples,
			"hypothesis": decl,
			"note": "Queued into the app's experiment queue; the scheduler drains it. " +
				"Results land in the experiment ledger under this arm id.",
		}, true

	case "run_loop_now":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		if app == "" || loop == "" {
			return map[string]any{"error": "app and loop required"}, false
		}
		oneshotArgs := oneshotArgsFrom(args)
		// Refuse arguments the workflow doesn't take rather than run it with them
		// silently ignored (2026-12-01: {city} went to a workflow with no city input).
		if why := workflowInputProblem(userID, app, loop, oneshotArgs); why != "" {
			return map[string]any{"error": why, "ran": false}, false
		}
		jobID, err := agentEnqueueOneshot(userID, app, loop, oneshotArgs)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		return map[string]any{"job_id": jobID, "state": "queued",
			"next": "call run_result with this job_id to read the outcome; the run is not finished yet"}, true

	case "run_result":
		jobID, _ := args["job_id"].(string)
		return toolRunResult(userID, jobID)

	case "stop_loop":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		if app == "" || loop == "" {
			return map[string]any{"error": "app and loop required"}, false
		}
		intentID, err := agentStopLoop(userID, app, loop)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		return map[string]any{"app": app, "loop": loop, "intent_id": intentID, "state": "queued",
			"queued": true,
			"note": "Stop QUEUED for the scheduler, which signals the running cycle (a few seconds). " +
				"It has not stopped yet."}, true

	case "cycle_detail":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		ts, _ := args["ts"].(string)
		return toolCycleDetail(userID, app, loop, ts)

	case "loops_health":
		return toolLoopsHealth(userID)

	case "review_action":
		return toolReviewAction(userID, args)

	case "experiment_case":
		app, _ := args["app"].(string)
		id, _ := args["id"].(string)
		caseID, _ := args["case_id"].(string)
		return toolExperimentCase(userID, app, id, caseID)

	case "loop_metric_series":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		return toolLoopMetricSeries(userID, app, loop)

	case "casebook":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		return toolCasebook(userID, app, loop)

	case "app_feedback":
		app, _ := args["app"].(string)
		note, _ := args["note"].(string)
		rating := 0
		if v, ok := args["rating"].(float64); ok {
			rating = int(v)
		}
		caseID, _ := args["case_id"].(string)
		question, _ := args["question"].(string)
		answer, _ := args["answer"].(string)
		skill, _ := args["skill"].(string)
		return toolAppFeedback(userID, app, note, rating, feedbackContext{
			CaseID: caseID, Question: question, Answer: answer, Skill: skill,
		})

	case "case_open":
		app, _ := args["app"].(string)
		caseID, _ := args["case_id"].(string)
		seat, _ := args["role"].(string)
		return toolCaseOpen(userID, app, caseID, seat)

	case "app_answer":
		app, _ := args["app"].(string)
		question, _ := args["question"].(string)
		caseID, _ := args["case_id"].(string)
		return toolAppAnswer(c.Request.Context(), userID, role, app, question, caseID)

	case "app_judge":
		// The server already judged the candidate's answer this turn
		// (autoJudgeCandidate). Observed 2026-09-28: told so in the prompt, the
		// model called app_judge anyway — a second 2-3 minute panel run and a
		// second score for the same answer. Hand back the first verdict.
		if v, ok := c.Get(ctxAutoJudgeKey); ok {
			if res, ok := v.(map[string]any); ok && res != nil {
				out := map[string]any{"already_scored": true,
					"note": "This answer was already scored by the judge panel this turn; this is that score. Report it — do not score again."}
				for k, val := range res {
					out[k] = val
				}
				return out, true
			}
		}
		app, _ := args["app"].(string)
		answer, _ := args["answer"].(string)
		question, _ := args["question"].(string)
		caseID, _ := args["case_id"].(string)
		subject, _ := args["subject"].(string)
		// The mode decides whether MISSED keypoints come back: the interviewer
		// owns the case and may see them; the candidate must not.
		return toolAppJudge(c.Request.Context(), userID, role, app, caseID, question, answer, c.GetString(ctxModeKey), subject)

	case "app_report":
		app, _ := args["app"].(string)
		return toolAppReport(userID, app)

	case "app_config_get":
		app, _ := args["app"].(string)
		return toolAppConfigGet(userID, app)

	case "app_config_set":
		return toolAppConfigSet(userID, args)

	case "knowledge_agents":
		return toolKnowledgeAgents(userID)

	case "knowledge_memories":
		agent, _ := args["agent"].(string)
		limit := 0
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		return toolKnowledgeMemories(userID, agent, limit)

	case "give_feedback":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		ts, _ := args["ts"].(string)
		note, _ := args["note"].(string)
		rating := 0
		if v, ok := args["rating"].(float64); ok {
			rating = int(v)
		}
		if app == "" || loop == "" || ts == "" {
			return map[string]any{"error": "app/loop/ts required"}, false
		}
		if ts == "latest" {
			resolved, err := resolveLatestCycleTs(userID, app, loop)
			if err != nil {
				return map[string]any{"error": "no recent cycles for " + app + "." + loop}, false
			}
			ts = resolved
		}
		intentID, err := agentWriteFeedback(userID, app, loop, ts, rating, note)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		if intentID != "" {
			return queuedOpsToolResult(intentID, map[string]any{
				"saved": false, "app": app, "loop": loop, "ts": ts}), true
		}
		return map[string]any{"saved": true, "app": app, "loop": loop, "ts": ts}, true

	case "list_recent_cycles":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		limit := 5
		if v, ok := args["limit"].(float64); ok && int(v) > 0 {
			limit = int(v)
		}
		return map[string]any{"cycles": agentListCycles(userID, app, loop, limit)}, true

	case "intent_audit":
		app, _ := args["app"].(string)
		if app == "" {
			return map[string]any{"error": "app required"}, false
		}
		loop, _ := args["loop"].(string)
		since, _ := args["since"].(string)
		if since == "" {
			since = "7d"
		}
		limit := 30
		if v, ok := args["limit"].(float64); ok && int(v) > 0 {
			limit = int(v)
		}
		events, err := readImprovements(ginReqCtx(c), userID, app, loop, since, limit)
		if err != nil {
			return map[string]any{"error": err.Error()}, false
		}
		return map[string]any{
			"intent_id":      app,
			"loop":           loop,
			"since":          since,
			"event_count":    len(events),
			"axis_movements": summarizeImprovements(events),
			"events":         events,
		}, true

	case "list_marketplace":
		q, _ := args["q"].(string)
		limit := 10
		if v, ok := args["limit"].(float64); ok && int(v) > 0 {
			limit = int(v)
		}
		return map[string]any{"items": agentListMarketplace(q, limit)}, true

	case "query_my_knowledge":
		query, _ := args["query"].(string)
		agent, _ := args["agent"].(string)
		limit := 6
		if v, ok := args["limit"].(float64); ok && int(v) > 0 {
			limit = int(v)
		}
		if query == "" {
			return map[string]any{"error": "query required"}, false
		}
		hits := agentQueryKnowledge(userID, query, agent, limit)
		return map[string]any{"hits": hits, "count": len(hits)}, true

	case "subscribe_to_bank":
		src, _ := args["source_slug"].(string)
		target, _ := args["target_agent_id"].(string)
		if src == "" {
			return map[string]any{"error": "source_slug required"}, false
		}
		intentID := writeIntentDirect(userID, "subscribe_bank", map[string]any{
			"source_slug":     src,
			"target_agent_id": target,
		})
		if intentID == "" {
			return map[string]any{"error": "intent write failed"}, false
		}
		return map[string]any{
			"intent_id": intentID,
			"status":    "pending",
			"note":      "Subscribe queued — memories will flow on the next cycle. Tell the user it may take a moment.",
		}, true

	// ── Phase S6c new tools ────────────────────────────────────────

	case "today_summary":
		return toolTodaySummary(userID), true

	case "list_drafts":
		app, _ := args["app"].(string)
		return toolListDrafts(userID, app), true

	case "send_draft":
		id, _ := args["id"].(string)
		if id == "" {
			return map[string]any{"error": "id required"}, false
		}
		return toolDraftAction(userID, id, "send", nil), true

	case "dismiss_draft":
		id, _ := args["id"].(string)
		if id == "" {
			return map[string]any{"error": "id required"}, false
		}
		return toolDraftAction(userID, id, "dismiss", nil), true

	case "edit_draft":
		id, _ := args["id"].(string)
		if id == "" {
			return map[string]any{"error": "id required"}, false
		}
		body, _ := args["body"].(string)
		subject, _ := args["subject"].(string)
		patch := map[string]any{}
		if body != "" {
			patch["body"] = body
		}
		if subject != "" {
			patch["subject"] = subject
		}
		if len(patch) == 0 {
			return map[string]any{"error": "provide body or subject"}, false
		}
		return toolDraftAction(userID, id, "edit", patch), true

	case "patch_loop":
		app, _ := args["app"].(string)
		loop, _ := args["loop"].(string)
		if app == "" || loop == "" {
			return map[string]any{"error": "app and loop required"}, false
		}
		patch := map[string]any{}
		if v, ok := args["schedule"].(string); ok && v != "" {
			patch["schedule"] = v
		}
		if v, ok := args["enabled"].(bool); ok {
			patch["enabled"] = v
		}
		if len(patch) == 0 {
			return map[string]any{"error": "provide schedule or enabled"}, false
		}
		return toolPatchLoop(userID, app, loop, patch), true

	// ── Workflow surface (W1) — delegate to MeWorkflows / MeRuns
	// handlers via thin Go wrappers that bypass the HTTP layer.
	case "list_workflows":
		kind, _ := args["kind"].(string)
		return toolListWorkflows(c, userID, kind), true

	case "workflow_detail":
		slug, _ := args["slug"].(string)
		if slug == "" {
			return map[string]any{"error": "slug required"}, false
		}
		return toolWorkflowDetail(c, userID, slug), true

	case "list_runs":
		state, _ := args["state"].(string)
		workflow, _ := args["workflow"].(string)
		limit := 25
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		return toolListRuns(c, userID, state, workflow, limit), true

	case "run_detail":
		runID, _ := args["run_id"].(string)
		if runID == "" {
			return map[string]any{"error": "run_id required"}, false
		}
		return toolRunDetail(c, userID, runID), true

	case "pause_workflow":
		slug, _ := args["slug"].(string)
		enabled, _ := args["enabled"].(bool)
		if slug == "" {
			return map[string]any{"error": "slug required"}, false
		}
		// scheduled workflows only — slug shape "<app>:<loop>".
		parts := strings.SplitN(slug, ":", 2)
		if len(parts) != 2 || parts[0] == "n8n" {
			return map[string]any{"error": "pause_workflow only supports scheduled workflows (slug '<app>:<loop>'); use n8n's UI to toggle visual workflows"}, false
		}
		return toolPatchLoop(userID, parts[0], parts[1], map[string]any{"enabled": enabled}), true

	// ── Create surface (W2) ───────────────────────────────────
	case "search_marketplace":
		query, _ := args["query"].(string)
		forApp, _ := args["for_app"].(string)
		limit := 5
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		// An empty query is a BROWSE, not an error — toolSearchMarketplace
		// returns a catalog listing when query=="". Erroring on missing query
		// made models (notably gemma4, which often fires search_marketplace
		// with no args for "what's available" intents) report a tool error;
		// browsing the catalog is the right, useful behavior.
		return toolSearchMarketplace(c, query, forApp, limit), true

	case "draft_workflow":
		return agentDraftWorkflow(userID, args)

	case "draft_try":
		ctx := context.Background()
		if c != nil && c.Request != nil {
			ctx = c.Request.Context()
		}
		return toolDraftTry(c, ctx, userID, args)

	case "compose_workflow":
		intent, _ := args["intent"].(string)
		forApp, _ := args["for_app"].(string)
		name, _ := args["name"].(string)
		if intent == "" {
			return map[string]any{"error": "intent required"}, false
		}
		return toolComposeWorkflow(c, userID, intent, forApp, name), true

	case "add_skill_to_workflow":
		slug, _ := args["slug"].(string)
		skillName, _ := args["skill_name"].(string)
		if slug == "" || skillName == "" {
			return map[string]any{"error": "slug and skill_name required"}, false
		}
		return toolAddSkillToWorkflow(userID, slug, skillName), true

	// ── Improve surface (W4) ──────────────────────────────────
	case "workflow_report_card":
		slug, _ := args["slug"].(string)
		if slug == "" {
			return map[string]any{"error": "slug required"}, false
		}
		return toolWorkflowReportCard(c, userID, slug), true

	case "trigger_evaluation":
		skillName, _ := args["skill_name"].(string)
		forApp, _ := args["for_app"].(string)
		if skillName == "" || forApp == "" {
			return map[string]any{"error": "skill_name and for_app required"}, false
		}
		return toolTriggerEvaluation(userID, skillName, forApp), true

	case "suggest_workflow_improvement":
		slug, _ := args["slug"].(string)
		if slug == "" {
			return map[string]any{"error": "slug required"}, false
		}
		return toolSuggestImprovement(c, userID, slug), true

	case "web_search":
		query, _ := args["query"].(string)
		num := 0
		if v, ok := args["num_results"].(float64); ok {
			num = int(v)
		}
		return toolWebSearch(query, num)

	case "web_fetch":
		url, _ := args["url"].(string)
		return toolWebFetch(url)

	case "deep_research":
		question, _ := args["question"].(string)
		maxResults := 0
		if v, ok := args["max_results"].(float64); ok {
			maxResults = int(v)
		}
		return toolDeepResearch(question, maxResults)

	case "query_findata":
		kind, _ := args["kind"].(string)
		symbol, _ := args["symbol"].(string)
		limit := 0
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		return toolQueryFindata(kind, symbol, limit)

	case "data_catalog":
		app, _ := args["app"].(string)
		schema, _ := args["schema"].(string)
		return toolDataCatalog(app, schema)

	case "data_query":
		sql, _ := args["sql"].(string)
		app, _ := args["app"].(string)
		limit := 0
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		return toolDataQuery(sql, app, limit)

	case "lqt_mailbox_read":
		endpoint, _ := args["endpoint"].(string)
		strategyID, _ := args["strategy_id"].(string)
		limit := 0
		if v, ok := args["limit"].(float64); ok {
			limit = int(v)
		}
		return toolLqtMailboxRead(role, userID, endpoint, strategyID, limit)

	case "remember_about_me":
		note, _ := args["note"].(string)
		return toolRememberAboutMe(userID, note, args["tags"])

	case "code_run":
		code, _ := args["code"].(string)
		timeout := 0
		if v, ok := args["timeout_sec"].(float64); ok {
			timeout = int(v)
		}
		return toolCodeRun(code, timeout)

	case "save_artifact":
		return toolSaveArtifact(userID, args)

	case "spawn_agent":
		return toolSpawnAgent(c, userID, args)

	case "send_email":
		return toolSendEmail(userID, args)

	case "create_calendar_event":
		return toolCreateCalendarEvent(userID, args)

	// ── File tools ────────────────────────────────────────────────────────
	case "read_file":
		path, _ := args["path"].(string)
		if path == "" {
			return map[string]any{"error": "path required"}, false
		}
		return toolReadFile(userID, role, path)

	// write_file / edit_file / multi_edit / bash_exec are open to ALL roles.
	// Isolation is NOT enforced by the role here — it's enforced structurally
	// by the jail: writeRoot(userID, role) confines writes to the caller's own
	// tenant workspace (super_admin → /proj), and bash runs non-super in a
	// network-free Docker sandbox mounting only that workspace. So every user
	// gets the full toolset, scoped to their own space.
	case "write_file":
		path, _ := args["path"].(string)
		content, _ := args["content"].(string)
		if path == "" {
			return map[string]any{"error": "path required"}, false
		}
		return toolWriteFile(userID, role, path, content)

	case "edit_file":
		path, _ := args["path"].(string)
		oldStr, _ := args["old_string"].(string)
		newStr, _ := args["new_string"].(string)
		replaceAll, _ := args["replace_all"].(bool)
		if path == "" {
			return map[string]any{"error": "path required"}, false
		}
		if oldStr == "" {
			return map[string]any{"error": "old_string required (empty old_string would prepend to file)"}, false
		}
		return toolEditFile(userID, role, path, oldStr, newStr, replaceAll)

	case "multi_edit":
		path, _ := args["path"].(string)
		if path == "" {
			return map[string]any{"error": "path required"}, false
		}
		rawEdits, _ := args["edits"].([]any)
		edits := make([]editOp, 0, len(rawEdits))
		for _, r := range rawEdits {
			m, _ := r.(map[string]any)
			if m == nil {
				continue
			}
			old, _ := m["old_string"].(string)
			ns, _ := m["new_string"].(string)
			ra, _ := m["replace_all"].(bool)
			edits = append(edits, editOp{OldString: old, NewString: ns, ReplaceAll: ra})
		}
		return toolMultiEdit(userID, role, path, edits)

	case "glob_files":
		pattern, _ := args["pattern"].(string)
		max := 0
		if v, ok := args["max_results"].(float64); ok {
			max = int(v)
		}
		return toolGlobFiles(userID, role, pattern, max)

	case "grep_files":
		pattern, _ := args["pattern"].(string)
		if pattern == "" {
			return map[string]any{"error": "pattern required"}, false
		}
		pathGlob, _ := args["path_glob"].(string)
		max := 0
		if v, ok := args["max_results"].(float64); ok {
			max = int(v)
		}
		return toolGrepFiles(userID, role, pattern, pathGlob, max)

	case "bash_exec":
		command, _ := args["command"].(string)
		if command == "" {
			return map[string]any{"error": "command required"}, false
		}
		timeout := 30
		if v, ok := args["timeout_seconds"].(float64); ok {
			timeout = int(v)
		}
		if bg, _ := args["background"].(bool); bg {
			return startBackgroundBash(userID, role, command, timeout)
		}
		return toolBashExec(userID, role, command, timeout)

	case "list_tasks":
		return toolListTasks(userID), true

	case "task_output":
		taskID, _ := args["task_id"].(string)
		return toolTaskOutput(userID, taskID)

	case "spawn_agents":
		return toolSpawnAgents(c, userID, args)
	}

	// ── Admin control-plane tools (admin/super_admin only) ────────────────
	switch name {
	case "admin_users":
		return toolAdminUsersList(role, args)
	case "admin_set_user_role":
		return toolAdminUsersSet(c, userID, role, "role", args)
	case "admin_set_user_status":
		return toolAdminUsersSet(c, userID, role, "status", args)
	case "admin_grant_access":
		return toolAdminGrantAccess(c, userID, role, args)
	case "admin_clusters":
		return toolAdminClusters(userID, role, args)
	case "admin_set_worker_pricing":
		return toolAdminSetWorkerPricing(userID, role, args)
	case "operator_healthcheck":
		dimension, _ := args["dimension"].(string)
		return toolOperatorHealthcheck(c, userID, role, dimension)
	case "operator_remediate":
		dimension, _ := args["dimension"].(string)
		dryRun, _ := args["dry_run"].(bool)
		return toolOperatorRemediate(c, userID, role, dimension, dryRun)
	case "lqt_mailbox_submit":
		name, _ := args["name"].(string)
		version, _ := args["version"].(string)
		strategy, _ := args["strategy"].(string)
		return toolLqtMailboxSubmit(c, userID, role, name, version, strategy)
	case "account_list_pat":
		return toolAccountListPat(userID)
	case "account_revoke_pat":
		return toolAccountRevokePat(c, userID, args)
	case "account_set_profile":
		return toolAccountSetProfile(c, userID, args)
	case "delete_loop":
		return toolDeleteLoop(userID, args)
	}

	// ── Generic app-ops bridge (operate any app from chat) ────────────────
	if res, okRes, handled := dispatchAppOpsTool(c, userID, role, name, args); handled {
		return res, okRes
	}

	// ── LumidOS bridge ────────────────────────────────────────────────────
	// Both legacy app_* and Phase-4 canonical agent_* names land here; the
	// canonical name is normalized to its legacy app_* wire name first, since
	// the schedule server still dispatches on app_*.
	if lumidosToolNames[name] {
		if !bridgeAllowed(role) {
			// The bridge runs as the operator (see bridgeAllowed). Fail closed.
			return map[string]any{
				"error":     "tool " + name + " is not available in chat for your account",
				"retryable": false,
				"hint": "Use the tenant-scoped tools instead (agent_list, agent_install, " +
					"agent_marketplace, workflow_get, workflow_run, knowledge_agents), or the Studio Library.",
			}, false
		}
		return dispatchLumidosTool(userID, agentToolWireName(name), args)
	}

	log.Printf("[me-agent] unknown tool name=%q user=%s — in prompt catalog but not wired into dispatch", name, userID)
	return map[string]any{"error": "unknown tool: " + name}, false
}

// toolAvailable reports whether `name` is among the tool definitions already
// built for this caller's role. Forcing a tool the caller does not have would
// be a privilege escalation dressed up as a convenience.
func toolAvailable(tools []map[string]any, name string) bool {
	for _, td := range tools {
		if n, _ := td["name"].(string); n == name {
			return true
		}
	}
	return false
}
