package handler

import (
	"fmt"
	"testing"
)

// The studio MCP server serves Studio's own tools — not Claude Code's built-ins,
// not what LumidOS's MCP server serves, and not tools that need approval.
func TestMCPServesStudioToolsOnly(t *testing.T) {
	names := map[string]bool{}
	for _, d := range mcpToolDefs("admin") {
		names[fmt.Sprint(d["name"])] = true
		if d["inputSchema"] == nil {
			t.Fatalf("%v has no inputSchema", d["name"])
		}
	}
	for _, want := range []string{"draft_workflow", "draft_try", "workflow_run", "run_get", "app_config_get", "web_fetch", "web_search"} {
		if !names[want] {
			t.Errorf("missing %s", want)
		}
	}
	for _, not := range []string{"bash_exec", "read_file", "write_file", "spawn_agent", "xp_ask", "data_query", "save_artifact", "app_config_set", "delete_loop", "submit_workflow"} {
		if names[not] {
			t.Errorf("%s must not be served here", not)
		}
	}
}
