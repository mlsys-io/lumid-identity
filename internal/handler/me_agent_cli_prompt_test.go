package handler

import (
	"os"
	"strings"
	"testing"
)

func cliPromptForTest(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	return buildClaudeCodeSystemPrompt("u-no-such-user", "user", "")
}

// Size regression: the fixed CLI prompt is re-sent every turn.
func TestClaudeCodePromptSize(t *testing.T) {
	got := cliPromptForTest(t)
	if len(got) > cliPromptBudget {
		t.Fatalf("CLI system prompt is %d bytes, budget %d: trim it or raise cliPromptBudget on purpose", len(got), cliPromptBudget)
	}
	if len(cliPromptHead) > cliPromptBudget-100 {
		t.Fatalf("cliPromptHead %d bytes leaves no room for the app list", len(cliPromptHead))
	}
	t.Logf("CLI prompt: %d / %d bytes", len(got), cliPromptBudget)
}

func TestClaudeCodePromptKeepsLoadBearingInstructions(t *testing.T) {
	got := cliPromptForTest(t)
	for _, want := range []string{
		"lumid_more_tools",                        // widen the tool set
		"workflow_run", "run_get", "workflow_get", // run + read results
		"ONLY when asked",                                // never start runs unasked
		"unrequested run pauses",                         // why
		"save_artifact", "kind=vega", "candles", "table", // charts
		"data_catalog", "data_query", "read-only", // data
		"never claim an action without its tool result",
		"Do not invent",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("CLI prompt lost %q", want)
		}
	}
	if !strings.Contains(got, "Installed apps: (none)") {
		t.Errorf("installed-apps line missing")
	}
}

// Tools that exist only in the me_agent catalog must not be advertised on the
// CLI path (the model would try to call them).
func TestClaudeCodePromptNamesNoMissingTools(t *testing.T) {
	got := cliPromptForTest(t) + cliModeSuffix("search") + cliModeSuffix("deep_research")
	for _, bad := range []string{
		"list_apps", "draft_workflow", "draft_try", "remember_about_me", "read_file",
		"write_file", "bash_exec", "spawn_agent", "query_findata", "lqt_mailbox_read",
		"agent_list", "list_experiments", "web_search", "deep_research(", "Codebase access",
	} {
		if strings.Contains(got, bad) {
			t.Errorf("CLI prompt references non-CLI tool %q", bad)
		}
	}
}

func TestClaudeCodeViewingContextHasNoMissingTools(t *testing.T) {
	ctx := map[string]any{
		"path": "/studio/apps/x", "app": "mbb-consultant", "loop": "case_cycle", "run_id": "r1",
		"mode": "interview", "case_id": "Case_001_X",
		"workflow_draft": "open: New workflow\ntitle: T",
	}
	got := renderViewingContextFor(ctx, true)
	for _, bad := range []string{"draft_workflow", "draft_try", "case_open", "app_answer", "app_judge", "casebook"} {
		if strings.Contains(got, bad) {
			t.Errorf("CLI viewing context references %q:\n%s", bad, got)
		}
	}
	for _, want := range []string{"Viewing context", "this app", "MODE: interviewer", "do not answer the questions yourself",
		"workflow canvas", "title: T", "Use this context silently", "pass app=mbb-consultant, loop=case_cycle"} {
		if !strings.Contains(got, want) {
			t.Errorf("CLI viewing context lost %q:\n%s", want, got)
		}
	}
	// me_agent rendering is unchanged.
	if renderViewingContext(ctx) != renderViewingContextFor(ctx, false) {
		t.Fatal("wrapper diverged")
	}
}

func TestResolvePromptAndToolsUsesCLIPromptOnlyWithoutTools(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cli, _, _ := resolvePromptAndTools("u-x", "user", meAgentChatBody{}, false)
	full, _, _ := resolvePromptAndTools("u-x", "user", meAgentChatBody{}, true)
	if !strings.HasPrefix(cli, cliPromptHead) {
		t.Fatal("CLI path does not use the CLI prompt")
	}
	if strings.Contains(full, "lumid_more_tools") || !strings.Contains(full, "draft_workflow") {
		t.Fatal("me_agent prompt changed")
	}
	_ = os.Getenv
}

func TestClaudeCodeModeSuffixCitations(t *testing.T) {
	if cliModeSuffix("") != "" || cliModeSuffix("x") != "" {
		t.Fatal("no mode, no suffix")
	}
	s := cliModeSuffix("search")
	if !strings.Contains(s, "no internet access") || !strings.Contains(s, "[^n]") {
		t.Fatalf("search suffix: %s", s)
	}
	if modeSystemSuffixFor("search", false) != modeSystemSuffix("search") {
		t.Fatal("me_agent suffix changed")
	}
}
