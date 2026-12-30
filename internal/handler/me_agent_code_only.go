package handler

// Studio chat is Claude Code only (2026-12-01, operator: "code only").
//
// Two engines served the one chat box: identity's own agent loop ("Chat":
// DeepSeek / Qwen, Studio's tools) and Claude Code in the user's sandbox
// ("Code": Claude, plus the same local models again). Claude Code now has
// Studio's tools over MCP (me_mcp.go), so the chat runs on Code alone: the
// model list offers only Code models, and a request that still names a Chat
// model (a choice remembered in a browser) runs on its Code twin.
//
// LUMID_CHAT_ENGINE=both restores the two engines (the fallback while Code-only
// settles); unset or "code" is Code-only.

import (
	"os"
	"strings"
)

func chatEngineCodeOnly() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("LUMID_CHAT_ENGINE")))
	return v == "" || v == "code"
}

// codeTwinOf: a Chat model → the same model on Claude Code.
var codeTwinOf = map[string]string{
	"deepseek-v4.1-flash": "claude-code-qwen35", // DeepSeek-V4.1-Flash (Code)
	"lumid-qwen38-27b":    "claude-code-qwen38",
	"lumid-flash-next":    "claude-code-flash-next",
}

func codeTwin(p llmProvider, role string, pa poolAccess) (llmProvider, bool) {
	if id, ok := codeTwinOf[p.id]; ok {
		if t, found := providerByID(id); found && providerPoolAllowed(role, pa, t) {
			return t, true
		}
	}
	return llmProvider{}, false
}

// defaultCodeProviderForCaller: the caller's default, on Claude Code.
func defaultCodeProviderForCaller(role string, pa poolAccess) (llmProvider, bool) {
	d, ok := defaultProviderForCaller(role, pa)
	if ok && isClaudeCodeProvider(d) {
		return d, true
	}
	if ok {
		if t, has := codeTwin(d, role, pa); has {
			return t, true
		}
	}
	for _, p := range llmProviders {
		if isClaudeCodeProvider(p) && providerPoolAllowed(role, pa, p) {
			return p, true
		}
	}
	return llmProvider{}, false
}

// codeOnlyProvider: the provider a Studio turn runs on (its Code twin, else the
// caller's default Code model). Unchanged when the chat isn't Code-only.
func codeOnlyProvider(p llmProvider, role string, pa poolAccess) llmProvider {
	if !chatEngineCodeOnly() || isClaudeCodeProvider(p) {
		return p
	}
	if t, ok := codeTwin(p, role, pa); ok {
		return t
	}
	if d, ok := defaultCodeProviderForCaller(role, pa); ok {
		return d
	}
	return p
}
