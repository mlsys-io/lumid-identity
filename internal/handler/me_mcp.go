package handler

// Studio's tools over MCP (2026-12-01, operator: "code only" — the Studio chat
// runs on Claude Code alone). Claude Code in the user's sandbox attaches this as
// MCP server "studio" (claude-sandbox writes it into each turn's .mcp.json), so
// the tools identity's own chat loop has — draft_workflow, draft_try,
// workflow_run, the app and run tools, web_fetch/web_search — are the same
// tools Claude Code calls. One catalog, one implementation (dispatchTool).
//
// Streamable-HTTP MCP, JSON responses: POST /api/v1/me/mcp with a JSON-RPC
// request. Auth is the user's own bearer (the sandbox's per-turn token).
//
// Not served here: tools Claude Code has built in (shell, files, sub-agents),
// tools LumidOS's MCP server already serves (xp_*, data, workers, artifacts),
// and tools that need the person's approval (destructiveTools) — those wait
// for approval cards that work over MCP.
//
// Per-turn limits (draft_try's budget) need the turn: the sandbox sends
// X-Lumid-Turn, and the counters live in Redis for that turn.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

const mcpProtocolVersion = "2025-06-18"

// Claude Code's built-ins, and what LumidOS's MCP server already serves.
var mcpNotServed = map[string]bool{
	"bash_exec": true, "read_file": true, "write_file": true, "edit_file": true, "multi_edit": true,
	"glob_files": true, "grep_files": true, "code_run": true, "spawn_agent": true, "spawn_agents": true,
	"task_output": true, "list_tasks": true,
	"data_catalog": true, "data_query": true, "list_workers": true, "optimize_workflow": true,
	"submit_workflow": true, "save_artifact": true,
}

func mcpServed(name string) bool {
	return !destructiveTools[name] && !mcpNotServed[name] && !strings.HasPrefix(name, "xp_")
}

// mcpToolDefs: the role's tool catalog in MCP's shape.
func mcpToolDefs(role string) []map[string]any {
	var out []map[string]any
	for _, d := range buildToolDefsForRole(role) {
		name := fmt.Sprint(d["name"])
		if !mcpServed(name) {
			continue
		}
		schema := d["input_schema"]
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out = append(out, map[string]any{"name": name, "description": d["description"], "inputSchema": schema})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"]) })
	return out
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

var mcpTurnRe = regexp.MustCompile(`^[A-Za-z0-9-]{6,64}$`)

// MeMCP — POST /api/v1/me/mcp.
func MeMCP(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"jsonrpc": "2.0", "error": gin.H{"code": -32001, "message": "not authenticated"}})
		return
	}
	role := currentUserRole(c)
	var req mcpRequest
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)).Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"jsonrpc": "2.0", "error": gin.H{"code": -32700, "message": "parse error"}})
		return
	}
	if len(req.ID) == 0 || strings.HasPrefix(req.Method, "notifications/") {
		c.Status(http.StatusAccepted) // a notification gets no response body
		return
	}
	reply := func(result any) { c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "result": result}) }
	replyErr := func(code int, msg string) {
		c.JSON(http.StatusOK, gin.H{"jsonrpc": "2.0", "id": req.ID, "error": gin.H{"code": code, "message": msg}})
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := p.ProtocolVersion
		if v == "" {
			v = mcpProtocolVersion
		}
		reply(gin.H{
			"protocolVersion": v,
			"capabilities":    gin.H{"tools": gin.H{"listChanged": false}},
			"serverInfo":      gin.H{"name": "lumid-studio", "version": "1"},
			"instructions":    "Studio's tools: draft and try workflows (draft_workflow, draft_try), run them (workflow_run, run_result), read apps and runs, fetch the web (web_fetch, web_search).",
		})
	case "ping":
		reply(gin.H{})
	case "tools/list":
		reply(gin.H{"tools": mcpToolDefs(role)})
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			replyErr(-32602, "params.name is required")
			return
		}
		if !mcpServed(p.Name) || !mcpRoleHasTool(role, p.Name) {
			replyErr(-32602, "no such tool here: "+p.Name)
			return
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		turn := c.GetHeader("X-Lumid-Turn")
		if !mcpTurnRe.MatchString(turn) {
			turn = ""
		}
		mcpLoadTurn(c, userID, turn)
		result, callOK := dispatchTool(c, userID, role, p.Name, p.Arguments)
		mcpSaveTurn(c, userID, turn)
		b, _ := json.Marshal(result)
		reply(gin.H{"content": []gin.H{{"type": "text", "text": string(b)}}, "isError": !callOK})
	default:
		replyErr(-32601, "method not found: "+req.Method)
	}
}

func mcpRoleHasTool(role, name string) bool {
	for _, d := range buildToolDefsForRole(role) {
		if fmt.Sprint(d["name"]) == name {
			return true
		}
	}
	return false
}

// Per-turn counters (draft_try's budget) across this turn's MCP calls.
var mcpTurnKeys = []string{draftTryKeyCount, draftTryKeyReads}

func mcpTurnRedisKey(userID, turn string) string { return "mcpturn:" + userID + ":" + turn }

func mcpLoadTurn(c *gin.Context, userID, turn string) {
	if turn == "" || common.Redis == nil {
		return
	}
	ctx, done := context.WithTimeout(c.Request.Context(), time.Second)
	defer done()
	m, err := common.Redis.HGetAll(ctx, mcpTurnRedisKey(userID, turn)).Result()
	if err != nil {
		return
	}
	for _, k := range mcpTurnKeys {
		var n int
		fmt.Sscan(m[k], &n)
		c.Set(k, n)
	}
	if raw := m[draftTryKeyFailures]; raw != "" {
		var f map[string]string
		if json.Unmarshal([]byte(raw), &f) == nil {
			c.Set(draftTryKeyFailures, f)
		}
	}
}

func mcpSaveTurn(c *gin.Context, userID, turn string) {
	if turn == "" || common.Redis == nil {
		return
	}
	vals := map[string]any{}
	for _, k := range mcpTurnKeys {
		vals[k] = c.GetInt(k)
	}
	if v, ok := c.Get(draftTryKeyFailures); ok {
		if b, err := json.Marshal(v); err == nil {
			vals[draftTryKeyFailures] = string(b)
		}
	}
	ctx, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	key := mcpTurnRedisKey(userID, turn)
	pipe := common.Redis.TxPipeline()
	pipe.HSet(ctx, key, vals)
	pipe.Expire(ctx, key, time.Hour)
	_, _ = pipe.Exec(ctx)
}
