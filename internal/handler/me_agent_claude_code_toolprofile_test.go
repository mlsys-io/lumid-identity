package handler

import "testing"

func TestChatToolProfile(t *testing.T) {
	for in, want := range map[string]string{"": "core", "core": "core", " CORE ": "core", "safe": "safe", "all": "all", "off": "", "bogus": ""} {
		t.Setenv("CHAT_TOOL_PROFILE", in)
		if got := chatToolProfile(); got != want {
			t.Errorf("CHAT_TOOL_PROFILE=%q: got %q want %q", in, got, want)
		}
	}
}
