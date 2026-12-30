package handler

import "testing"

// A Chat model runs on its Code twin; users get DeepSeek on Code.
func TestCodeOnlyRunsAChatModelOnItsCodeTwin(t *testing.T) {
	t.Setenv("LUMID_CHAT_ENGINE", "")
	pa := poolAccess{Onprem: true}
	for chat, code := range codeTwinOf {
		got := codeOnlyProvider(mustProvider(t, chat), "user", pa)
		if got.id != code {
			t.Errorf("user %s → %s, want %s", chat, got.id, code)
		}
	}
	if d, ok := defaultCodeProviderForCaller("user", pa); !ok || !isClaudeCodeProvider(d) {
		t.Fatalf("a user's default must be a Code model, got %v", d.id)
	}
	if got := codeOnlyProvider(mustProvider(t, "claude-code-sonnet"), "admin", pa); got.id != "claude-code-sonnet" {
		t.Fatalf("a Code model stays: %s", got.id)
	}
}

// LUMID_CHAT_ENGINE=both restores the Chat engine untouched.
func TestBothEnginesIsTheFallback(t *testing.T) {
	t.Setenv("LUMID_CHAT_ENGINE", "both")
	p := mustProvider(t, "deepseek-v4.1-flash")
	if got := codeOnlyProvider(p, "user", poolAccess{Onprem: true}); got.id != p.id {
		t.Fatalf("both: %s must stay, got %s", p.id, got.id)
	}
}
