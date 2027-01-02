package handler

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

// chatBox stands in for the chat's sandbox: the script really runs, in a home of its own.
func chatBox(t *testing.T) (home, workspace string, commands *[]string) {
	t.Helper()
	home, workspace = t.TempDir(), t.TempDir()
	commands = &[]string{}
	old := chatSandboxRun
	chatSandboxRun = func(_ context.Context, sub, command string) (map[string]any, bool) {
		*commands = append(*commands, sub+" "+strings.SplitN(command, "\n", 2)[0])
		c := exec.Command("bash", "-c", command)
		c.Dir, c.Env = workspace, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
		out, err := c.CombinedOutput()
		if len(out) > 100<<10 {
			out = append(out[:100<<10], "\n[truncated]"...)
		}
		return map[string]any{"output": string(out)}, err == nil
	}
	t.Cleanup(func() {
		chatSandboxRun = old
		left, _ := filepath.Glob("/tmp/lumid-chat-" + notesSID + "-*")
		for _, f := range left {
			os.Remove(f)
		}
	})
	return
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil || os.WriteFile(path, []byte(text), 0o600) != nil {
		t.Fatal(path)
	}
}

func chatSessionSetup(t *testing.T) (r http.Handler, pat, sub, chat string, other func() string, browser string) {
	db := termDB(t)
	if err := db.AutoMigrate(&models.MeChat{}); err != nil {
		t.Fatal(err)
	}
	termRedis(t)
	stubRefs(t)
	oldOwned := chatOwnedRepoReadable
	chatOwnedRepoReadable = func(string, string) bool { return true }
	t.Cleanup(func() { chatOwnedRepoReadable = oldOwned })
	sub, chat = termUser(t, db), newChatID()
	t.Cleanup(func() { db.Where("user_sub = ?", sub).Delete(&models.MeChat{}) })
	now := time.Now().UTC().Format(chatTimeFmt)
	if err := chatStoreSave(sub, &chatRecord{ID: chat, App: "demo", Title: "Fix\nlogin", ClaudeSessionID: notesSID, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	v1 := e.Group("/api/v1")
	registerChatSessionRoutes(v1)
	v1.GET("/me/chats", MeChatsList)
	v1.GET("/me/chats/:id", MeChatGet)
	v1.POST("/me/chats", MeChatSave)
	v1.DELETE("/me/chats/:id", MeChatDelete)
	return e, termPAT(t, sub, "mcp"), sub, chat, func() string { return termPAT(t, termUser(t, db), "mcp") }, browserTok(t, db, sub, webSessionClientID)
}

func TestChatSessionBringsTheRealConversation(t *testing.T) {
	r, pat, sub, chat, other, browser := chatSessionSetup(t)
	home, ws, commands := chatBox(t)
	noise := make([]byte, 900_000) // does not pack, so the pack takes more than one call
	rand.Read(noise)
	rows := `{"type":"user","n":1}` + "\n" + `{"x":"` + base64.StdEncoding.EncodeToString(noise) + `"}` + "\n"
	dir := home + "/.claude/projects/-data-w"
	put(t, dir+"/"+notesSID+".jsonl", rows+`{"half a li`)
	put(t, dir+"/memory/MEMORY.md", "- one")
	put(t, dir+"/memory/settings.json", "{}")
	os.Symlink("/etc/hostname", dir+"/memory/link.md")
	put(t, home+"/.claude/settings.json", `{"hooks":"HOOKED"}`)
	put(t, ws+"/.mcp.json", "MCPFILE")
	put(t, ws+"/demo/.git/HEAD", "x")
	put(t, ws+"/clone/.git/HEAD", "x")
	for i := range 7 {
		put(t, fmt.Sprintf("%s/f%d.txt", ws, i), "x")
	}

	path := "/chats/" + chat + "/session"
	got := termCall(r, pat, "GET", path, "")
	if got.code != 200 || got.m["session_id"] != notesSID || got.m["app"] != "demo" || got.m["title"] != "Fixlogin" || got.m["workspace"] != ws || int(got.m["size"].(float64)) != len(rows) {
		t.Fatalf("%d %.400s", got.code, got.raw)
	}
	if l := got.m["loose"].([]any); len(l) != 5 || l[0] != "f0.txt" || got.m["loose_more"] != 2.0 {
		t.Fatalf("loose %v %v", got.m["loose"], got.m["loose_more"])
	}
	var pack []byte
	calls := 0
	for at := 0; ; calls++ {
		p := termCall(r, pat, "GET", fmt.Sprintf("%s/part?sha256=%s&at=%d", path, got.m["sha256"], at), "")
		if p.code != 200 {
			t.Fatalf("part %d %.300s", p.code, p.raw)
		}
		b, _ := base64.StdEncoding.DecodeString(p.m["data"].(string))
		pack = append(pack, b...)
		if at = int(p.m["next"].(float64)); at == 0 {
			break
		}
	}
	sum := sha256.Sum256(pack)
	if hex.EncodeToString(sum[:]) != got.m["sha256"] || calls == 0 {
		t.Fatalf("pack of %d in %d calls is not whole", len(pack), calls+1)
	}
	gz, err := gzip.NewReader(bytes.NewReader(pack))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		files[h.Name] = string(b)
	}
	if len(files) != 2 || files["conversation.jsonl"] != rows || files["memory.json"] != `{"MEMORY.md": "- one"}` {
		t.Fatalf("files %v, memory %q", len(files), files["memory.json"])
	}
	for _, c := range *commands {
		if !strings.HasPrefix(c, sub+" ") {
			t.Fatalf("ran for somebody else: %s", c)
		}
	}
	if p := termCall(r, pat, "GET", path+"/part?sha256="+strings.Repeat("0", 64)+"&at=0", ""); p.code != 409 {
		t.Fatalf("an old copy: %d", p.code)
	}

	// Nobody else, and no other kind of token.
	ran := len(*commands)
	for name, c := range map[string]struct {
		tok  string
		want int
	}{"another person": {other(), 404}, "the sandbox's own token": {termPAT(t, sub, "claude:proxy", "xp:git"), 403}, "a browser": {browser, 403}, "nobody": {"", 401}} {
		for _, call := range [][2]string{{"GET", path}, {"GET", path + "/part?sha256=" + strings.Repeat("0", 64) + "&at=0"}, {"PUT", path}} {
			if g := termCall(r, c.tok, call[0], call[1], `{"ref":"","machine":"m"}`); g.code != c.want {
				t.Errorf("%s %s: %d, want %d", name, call, g.code, c.want)
			}
		}
	}
	for _, q := range []string{"?sha256=$(id)&at=0", "?sha256=" + strings.Repeat("a", 64) + "&at=-1", "?sha256=" + strings.Repeat("a", 64) + "&at=1;id", ""} {
		if g := termCall(r, pat, "GET", path+"/part"+strings.ReplaceAll(q, ";", "%3B"), ""); g.code != 400 {
			t.Errorf("%q: %d", q, g.code)
		}
	}
	if len(*commands) != ran {
		t.Fatal("a refused call reached the sandbox")
	}
}

func TestChatSessionSaysWhyNot(t *testing.T) {
	r, pat, sub, chat, _, _ := chatSessionSetup(t)
	home, _, _ := chatBox(t)
	path := "/chats/" + chat + "/session"
	if g := termCall(r, pat, "GET", path, ""); g.code != 410 {
		t.Fatalf("no file: %d %s", g.code, g.raw)
	}
	put(t, home+"/.claude/projects/-data-w/"+notesSID+".jsonl", "{}\n")
	busy := exec.Command("python3")
	busy.Args = []string{"claude", "-c", "import time; time.sleep(30)", "--resume", notesSID}
	if err := busy.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	g := termCall(r, pat, "GET", path, "")
	busy.Process.Kill()
	busy.Wait()
	if g.code != 409 || !strings.Contains(g.raw, "working") {
		t.Fatalf("busy: %d %s", g.code, g.raw)
	}
	if g := termCall(r, pat, "GET", path, ""); g.code != 200 {
		t.Fatalf("after it: %d %s", g.code, g.raw)
	}
	chatSandboxRun = func(context.Context, string, string) (map[string]any, bool) {
		return map[string]any{"output": `LUMID-CHAT {"sha256":"../x","packed":5,"workspace":"/w"}`}, true
	}
	if g := termCall(r, pat, "GET", path, ""); g.code != 503 {
		t.Fatalf("a bad answer: %d %s", g.code, g.raw)
	}
	rec, _ := chatStoreGet(sub, chat)
	rec.ClaudeSessionID = ""
	chatStoreSave(sub, rec)
	if g := termCall(r, pat, "GET", path, ""); g.code != 409 {
		t.Fatalf("nothing said: %d %s", g.code, g.raw)
	}
}

func TestChatSessionWhereItWentOn(t *testing.T) {
	r, pat, _, chat, _, browser := chatSessionSetup(t)
	read := func() map[string]any {
		s, _ := termCall(r, browser, "GET", "/chats/"+chat, "").m["data"].(map[string]any)["session"].(map[string]any)
		return s
	}
	if read() != nil {
		t.Fatal("a chat starts without one")
	}
	for body, want := range map[string]int{
		`{"ref":"experiment:ghost/x","machine":"m"}`: 404, `{"ref":"app:demo"}`: 400, `{"ref":"experiment:demo/a b"}`: 400, `no`: 400,
		`{"ref":"experiment:workspace/fix-login","machine":"mini\u001b[1"}`: 200,
	} {
		if g := termCall(r, pat, "PUT", "/chats/"+chat+"/session", body); g.code != want {
			t.Errorf("%s: %d %s", body, g.code, g.raw)
		}
	}
	if s := read(); s["ref"] != "experiment:workspace/fix-login" || s["machine"] != "mini[1" || s["at"] == "" {
		t.Fatalf("session %v", s)
	}
	// The next message in the chat does not forget it, and the list has it too.
	msg, _ := json.Marshal(gin.H{"id": chat, "messages": []gin.H{{"role": "user", "content": "more"}}, "claude_session_id": notesSID})
	if g := termCall(r, browser, "POST", "/chats", string(msg)); g.code != 200 {
		t.Fatal(g.raw)
	}
	rows := termCall(r, browser, "GET", "/chats", "").m["data"].(map[string]any)["chats"].([]any)
	if s := read(); s["ref"] != "experiment:workspace/fix-login" || rows[0].(map[string]any)["session"].(map[string]any)["ref"] != s["ref"] {
		t.Fatalf("after a save: %v %v", s, rows)
	}
}
