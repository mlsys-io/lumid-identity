package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func cloudRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerCloudSessionRoutes(r.Group("/api/v1"))
	return r
}

func cloudBody(extra string) string {
	return `{"sandbox_id":"abcdef123456","claude_session_id":"` + notesSID + `","name":"fix login","machine":"m"` + extra + `}`
}

func cloudStart(t *testing.T, r http.Handler, tok string) (id, own string) {
	t.Helper()
	got := termCall(r, tok, "POST", "/cloud-sessions", cloudBody(`,"ref":"experiment:workspace/a"`))
	if got.code != http.StatusCreated {
		t.Fatalf("start: %d %s", got.code, got.raw)
	}
	return got.m["session"].(map[string]any)["id"].(string), got.m["token"].(string)
}

func TestCloudSessionLife(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub, other := termUser(t, db), termUser(t, db)
	home, stranger := termPAT(t, sub, "mcp", "xp:git"), termPAT(t, other, "mcp")
	browser := browserTok(t, db, sub, webSessionClientID)

	if got := termCall(r, home, "GET", "/cloud-sessions", ""); got.code != 200 || got.m["session"] != nil {
		t.Fatalf("none yet: %d %s", got.code, got.raw)
	}
	id, own := cloudStart(t, r, home)

	// The token: Claude and nothing else, for as long as the session, and listed under its name.
	var row models.Token
	if err := db.Where("user_id = ? AND source = ?", sub, cloudSessionSource).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if left := time.Until(*row.ExpiresAt); row.Scopes != "claude:proxy" || row.Name != "Cloud session: fix login" ||
		left > cloudSessionLife || left < cloudSessionLife-time.Minute {
		t.Fatalf("token: %q %q %v", row.Scopes, row.Name, left)
	}
	if got := termCall(r, home, "POST", "/cloud-sessions", cloudBody("")); got.code != 409 ||
		got.m["session"].(map[string]any)["id"] != id || strings.Contains(got.raw, "lm_pat") {
		t.Fatalf("a second one: %d %s", got.code, got.raw)
	}

	// Who may report: only its own token, only on itself.
	state := "/cloud-sessions/" + id + "/state"
	for name, c := range map[string]struct {
		tok, path, body string
		want            int
	}{
		"itself":              {own, state, `{"state":"busy"}`, 200},
		"another id":          {own, "/cloud-sessions/" + uuid.NewString() + "/state", `{"state":"busy"}`, 404},
		"a broken id":         {own, "/cloud-sessions/x/state", `{"state":"busy"}`, 404},
		"the owner's token":   {home, state, `{"state":"busy"}`, 403},
		"the owner's browser": {browser, state, `{"state":"busy"}`, 403},
		"a stranger":          {stranger, state, `{"state":"busy"}`, 403},
		"nobody":              {"", state, `{"state":"busy"}`, 403},
		"an unknown state":    {own, state, `{"state":"root"}`, 400},
		"too much":            {own, state, `{"state":"busy","needs":"` + strings.Repeat("a", 9000) + `"}`, 413},
	} {
		if got := termCall(r, c.tok, "POST", c.path, c.body); got.code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, got.code, c.want, got.raw)
		}
	}
	// And that token opens none of the other doors here.
	for _, c := range [][3]string{{"GET", "/cloud-sessions", ""}, {"POST", "/cloud-sessions", cloudBody("")}, {"DELETE", "/cloud-sessions/" + id, ""}} {
		if got := termCall(r, own, c[0], c[1], c[2]); got.code != 403 {
			t.Errorf("own token, %s %s: %d", c[0], c[1], got.code)
		}
	}

	termCall(r, own, "POST", state, `{"state":"waiting","needs":"Bash\u001b[31m\u202e"}`)
	got := termCall(r, browser, "GET", "/cloud-sessions", "")
	s, _ := got.m["session"].(map[string]any)
	if s["state"] != "waiting" || s["needs"] != "Bash[31m" || s["ref"] != "experiment:workspace/a" || s["sandbox_id"] != "abcdef123456" || strings.Contains(got.raw, "tok") {
		t.Fatalf("read: %s", got.raw)
	}
	termCall(r, own, "POST", state, `{"state":"idle","needs":"old"}`)
	if got := termCall(r, home, "GET", "/cloud-sessions", ""); got.m["session"].(map[string]any)["needs"] != "" {
		t.Fatalf("needs stays only while it waits: %s", got.raw)
	}
	if got := termCall(r, stranger, "GET", "/cloud-sessions", ""); got.m["session"] != nil {
		t.Fatalf("a stranger sees it: %s", got.raw)
	}
	if got := termCall(r, stranger, "DELETE", "/cloud-sessions/"+id, ""); got.code != 404 {
		t.Fatalf("a stranger ends it: %d", got.code)
	}

	if got := termCall(r, browser, "DELETE", "/cloud-sessions/"+id, ""); got.code != 200 || got.m["sandbox_id"] != "abcdef123456" {
		t.Fatalf("end: %d %s", got.code, got.raw)
	}
	if got := termCall(r, own, "POST", state, `{"state":"busy"}`); got.code != 401 {
		t.Fatalf("its token after the end: %d", got.code)
	}
	if _, usable := lookupPAT(home); !usable {
		t.Fatal("the owner's own token was revoked too")
	}
	if got := termCall(r, home, "DELETE", "/cloud-sessions/"+id, ""); got.code != 404 {
		t.Fatalf("ended twice: %d", got.code)
	}
	cloudStart(t, r, home) // there is room for the next
}

func TestCloudSessionOneAtATime(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub := termUser(t, db)
	home := termPAT(t, sub, "mcp")
	var wg sync.WaitGroup
	codes := make([]int, 5)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i] = termCall(r, home, "POST", "/cloud-sessions", cloudBody("")).code }()
	}
	wg.Wait()
	made := 0
	for _, c := range codes {
		if c == 201 {
			made++
		} else if c != 409 {
			t.Errorf("unexpected %d", c)
		}
	}
	var live int64
	db.Model(&models.Token{}).Where("user_id = ? AND source = ? AND revoked_at IS NULL", sub, cloudSessionSource).Count(&live)
	if made != 1 || live != 1 {
		t.Fatalf("%d sessions, %d live tokens: %v", made, live, codes)
	}
}

func TestCloudSessionRefused(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub := termUser(t, db)
	home := termPAT(t, sub, "mcp")
	for name, c := range map[string]struct {
		tok, body string
		want      int
	}{
		"browser":        {browserTok(t, db, sub, webSessionClientID), cloudBody(""), 403},
		"token, no mcp":  {termPAT(t, sub, "xp:git"), cloudBody(""), 403},
		"bad sandbox id": {home, strings.Replace(cloudBody(""), "abcdef123456", "../../x", 1), 400},
		"bad session id": {home, strings.Replace(cloudBody(""), notesSID, "latest", 1), 400},
		"bad ref":        {home, cloudBody(`,"ref":"rm -rf /"`), 400},
		"not JSON":       {home, "x", 400},
	} {
		if got := termCall(r, c.tok, "POST", "/cloud-sessions", c.body); got.code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, got.code, c.want, got.raw)
		}
	}
	// An app the person does not have is left out, the session still starts.
	got := termCall(r, home, "POST", "/cloud-sessions", cloudBody(`,"ref":"experiment:ghost/a"`))
	if got.code != 201 || got.m["session"].(map[string]any)["ref"] != "" {
		t.Fatalf("ghost ref: %d %s", got.code, got.raw)
	}
	var n int64
	db.Model(&models.Token{}).Where("user_id = ? AND source = ?", sub, cloudSessionSource).Count(&n)
	if n != 1 {
		t.Fatalf("%d tokens, want 1: a refused start must leave none", n)
	}
}

func TestCloudSessionNoRedis(t *testing.T) {
	db := termDB(t)
	old := common.Redis
	common.Redis = nil
	t.Cleanup(func() { common.Redis = old })
	r := cloudRouter()
	sub := termUser(t, db)
	if got := termCall(r, termPAT(t, sub, "mcp"), "POST", "/cloud-sessions", cloudBody("")); got.code != 503 {
		t.Fatalf("no Redis: %d %s", got.code, got.raw)
	}
	var n int64
	db.Model(&models.Token{}).Where("user_id = ? AND source = ?", sub, cloudSessionSource).Count(&n)
	if n != 0 {
		t.Fatal("a token was made without a session")
	}
}

func TestCloudSessionFrame(t *testing.T) {
	b, _ := json.Marshal(gin.H{"session": (*cloudSession)(nil)})
	if string(b) != `{"session":null}` {
		t.Fatal(string(b))
	}
}
