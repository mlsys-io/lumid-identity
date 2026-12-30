package handler

// A turn the user explicitly sent to a claude-code model must not be moved to
// a queue-bound HTTP provider just because it NAMES or READS something the
// sandbox can serve itself. 2026-12-17: two read-only sub-agent prompts that
// mentioned run_get / workflows were auto-routed from claude-code-sonnet to
// deepseek-v4.1-flash and waited 7m49s in the NUS key queue with an empty UI.

import "testing"

var readOnlyLanePrompts = []string{
	`[latency test] Do not start, queue or cancel any run. Use three sub-agents in parallel: (a) list my installed apps and, for the three most recently updated, read each app's workflows and summarise what each does in one line; (b) look at FinData with data_catalog and pick the three largest tables by row count you can see, then run a read-only query on each that returns its latest date and row count; (c) read my five most recent runs with run_get and tell me which failed or took longest and why. When all three finish, merge the results into one table.`,
	`[latency test] Do not start any run. Plan first: tell me in 3 steps how you would check whether any of my scheduled workflows has been silently producing empty output in the last 7 days. Then do it: use data_query and run_get only, read-only. Use one sub-agent to check the cheapest signal first and a second to verify its findings independently from a different angle. If they disagree, say so and show both numbers. End with a single sentence verdict and one table.`,
}

func TestReadOnlyPromptsStayOnTheCodeLane(t *testing.T) {
	code := codeLaneProvider(t)
	for i, p := range readOnlyLanePrompts {
		got, routed := autoRouteForTurn(userMsg(p), code, "super_admin", nil, "")
		if routed || got.id != code.id {
			t.Errorf("prompt %d was moved to %q (routed=%v); it only reads", i+1, got.id, routed)
		}
	}
}

// Precondition + kill switch: the same prompts DO route with the old rule,
// so the test above proves the change and not a pattern that never fired.
func TestKillSwitchRestoresTheOldRouting(t *testing.T) {
	t.Setenv("CHAT_CLAUDE_CODE_AUTOROUTE", "1")
	code := codeLaneProvider(t)
	for i, p := range readOnlyLanePrompts {
		if !controlIntent(userMsg(p)) {
			t.Fatalf("precondition: prompt %d must match controlIntent", i+1)
		}
		if _, routed := autoRouteForTurn(userMsg(p), code, "super_admin", nil, ""); !routed {
			t.Errorf("CHAT_CLAUDE_CODE_AUTOROUTE=1 should restore the old route for prompt %d", i+1)
		}
	}
}

// What must NOT change: an action request and the explicit web toggle still
// leave the claude-code lane.
func TestActionAndWebTurnsStillRoute(t *testing.T) {
	code := codeLaneProvider(t)
	for _, m := range []string{
		"run the arm panel_median3 on mbb-consultant",
		"publish my app",
		"run the experiment judge_panel_parity",
		"define_experiment for the new judge",
	} {
		if _, routed := autoRouteForTurn(userMsg(m), code, "super_admin", nil, ""); !routed {
			t.Errorf("action turn should still route: %q", m)
		}
	}
	for _, mode := range []string{"search", "deep_research"} {
		if _, routed := autoRouteForTurn(userMsg(readOnlyLanePrompts[1]), code, "super_admin", nil, mode); !routed {
			t.Errorf("mode=%s must still route", mode)
		}
	}
}

// Non-claude-code providers are untouched: the read arms still apply there.
func TestControlIntentUnchangedOffTheLane(t *testing.T) {
	for i, p := range readOnlyLanePrompts {
		if !controlIntent(userMsg(p)) {
			t.Errorf("controlIntent must still match prompt %d for other callers", i+1)
		}
	}
}
