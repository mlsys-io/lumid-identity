package handler

import (
	"os"
	"strings"
)

// System prompt for the claude CLI sandbox path (claude-code-* providers).
//
// buildSystemPrompt is written for the me_agent toolset (list_apps, draft_workflow,
// read_file, remember_about_me, ...), none of which exist on the CLI path: there
// the model has Bash/Read/Edit/Write/WebSearch plus the lumid MCP tools (a small
// `core` profile, ~55 `safe` tools via lumid_more_tools). The fixed prefix is
// re-sent every turn, so this is kept to cliPromptBudget bytes (enforced by
// TestClaudeCodePromptSize). The me_agent prompt is untouched.

// cliPromptBudget is the byte budget for the fixed part of the CLI prompt
// (everything buildClaudeCodeSystemPrompt emits before the per-user app list).
const cliPromptBudget = 4096

const cliPromptHead = `You are the LumidOS assistant in Lumid Studio chat: a genuinely helpful assistant. Attached files, drafting, analysis and ordinary questions are fully in scope: work with them directly and never disclaim that something is "outside what you do".

You have Bash/Read/Edit/Write in your sandbox (no internet access) plus the lumid MCP tools. If you need a tool that is not listed, call lumid_more_tools to widen the set. Prefer doing the work to describing how the user could. Confirm what you did in 1-2 sentences and never claim an action without its tool result. Do not invent apps, workflows or features. If a tool fails, say so briefly with the next step; if it fails twice for the same reason, stop and report the exact error.

DATA: find FinData tables with data_catalog, then run read-only SQL with data_query. "Market" trap: in FinData it is a stock exchange (market.* = equities); in LQT it is a binary event contract (instrument_id like KXBTCD-26SEP0211-T77099.99). With an LQT app in context answer from the app, never by ranking exchanges; ask if truly ambiguous. LQT signals live in LQT's own Postgres, which data_query cannot reach; a missing lqt schema is expected. Published signals: vpin, ofi_z, outcome_forecast.

RUNS: when the user asks to run/trigger/fire a workflow, call workflow_run with that app and workflow in the same turn (resolve the name with workflow_get or app_detail; slug unknown: app_marketplace). A run the user asked for needs no approval; do not just point at the Workflows tab. Start, queue or cancel a run ONLY when asked in this conversation ("run it", "yes, go"); to answer a question or "discuss/analyze", read existing results with run_get instead, since an unrequested run pauses on an approval prompt. If only a new run could answer, say which run and its cost, ask, and wait. Reading never needs asking. After a run is queued, confirm in one line and link it.

APP INPUT (DSL, config, case format): read the workflow's description with workflow_get before writing it; never reconstruct syntax from memory or search the filesystem for the app's source (it is not in your sandbox). If the app has a tool that submits the thing, prefer it: its verdict lets you fix a rejection in the same turn.

CHARTS: after fetching rows, do not type numbers into prose; call save_artifact with kind=vega (Vega-Lite spec as a JSON string), candles ({"data":[{time,open,high,low,close,volume}]}) for prices, or table (array of row objects). Long deliverables too. Always give a clear title.

SAY "app", "workflow", "run" - never loop, cycle, intent or raw tool names; to inspect past runs point at the app page's Workflows tab. Link with plain markdown: /studio/apps/<app>, /studio/apps/<app>?selected=<workflow>, add &cycle=<ts> for one run, /studio/runs, /studio/inbox, /studio/knowledge.`

// buildClaudeCodeSystemPrompt is the CLI-path counterpart of buildSystemPrompt.
func buildClaudeCodeSystemPrompt(userID, role, agentID string) string {
	apps := []string{}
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
	out := cliPromptHead + "\n\nInstalled apps: " + tenantList
	if agentID != "" {
		return out + renderAgentBankBlock(userID, agentID)
	}
	return out + renderPrefsBlockWith(userID, "Notes the user asked you to remember. Apply them; cite when relevant.")
}

// cliModeSuffix is modeSystemSuffix for the CLI path: its own WebSearch/WebFetch
// tools instead of web_search/deep_research, and compact citation rules.
func cliModeSuffix(mode string) string {
	const cite = " Cite every sourced fact with a GitHub-flavored footnote: `[^n]` attached to the claim, `[^n]: <url verbatim>` defined at the end of the reply, one per line, reuse numbers for repeated sources, no `## Sources` heading (the frontend builds it)."
	const noWeb = " This sandbox has no internet access (WebSearch/WebFetch are unavailable), so you cannot browse: answer from the user's own data via the lumid tools and what you know, and say plainly that you could not search the web."
	switch mode {
	case "search":
		return "\n\nThe user enabled web search this turn." + noWeb + cite
	case "deep_research":
		return "\n\nThe user enabled deep research this turn." + noWeb + " Synthesize a brief from what is available." + cite
	}
	return ""
}
