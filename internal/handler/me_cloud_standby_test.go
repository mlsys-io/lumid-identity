package handler

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const standbyPath = "/cloud-standby/" + notesSID

// standbyWorld is one person with a terminal on notesSID and a standby of it.
type standbyWorld struct {
	t       *testing.T
	db      *gorm.DB
	r       *gin.Engine
	sub     string
	home    string
	browser string
	door    *fakeSandboxDoor
	code    string
	term    string
}

func standbyBody(extra string) string {
	return `{"sandbox_id":"abcdef123456","name":"fix login","machine":"m","ref":"experiment:workspace/a","state":"working"` + extra + `}`
}

func newStandbyWorld(t *testing.T) *standbyWorld {
	t.Helper()
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	w := &standbyWorld{t: t, db: db, r: cloudRouter(), term: uuid.NewString()}
	registerTerminalRoutes(w.r.Group("/api/v1"))
	w.sub = termUser(t, db)
	w.home, w.browser = termPAT(t, w.sub, "mcp"), browserTok(t, db, w.sub, webSessionClientID)
	w.door = sandboxDoor(t, w.sub)
	got := termCall(w.r, w.home, "PUT", standbyPath, standbyBody(`,"agreed":true,"synced":true`))
	if got.code != 201 {
		t.Fatalf("agree: %d %s", got.code, got.raw)
	}
	w.code = got.m["code"].(string)
	return w
}

func (w *standbyWorld) set(key, field string, v any) {
	w.t.Helper()
	if err := common.Redis.HSet(context.Background(), key, field, v).Err(); err != nil {
		w.t.Fatal(err)
	}
}
func (w *standbyWorld) standbyKey() string { return "me:standby:" + w.sub + ":1" }
func (w *standbyWorld) looks(n int) {
	for range n {
		cloudLook(w.t)
	}
}

// waited: the start was so long ago.
func (w *standbyWorld) waited(ago time.Duration) {
	w.set(cloudKey(w.sub), "opened", time.Now().Add(-ago).UnixMilli())
}
func (w *standbyWorld) trade(code string) termResp {
	return termCall(w.r, code, "POST", "/cloud-standby/exchange", "")
}
func (w *standbyWorld) standby() map[string]any {
	l := termCall(w.r, w.browser, "GET", "/cloud-standby", "").m["standbys"].([]any)
	if len(l) == 0 {
		return nil
	}
	return l[0].(map[string]any)
}
func (w *standbyWorld) session() map[string]any {
	s, _ := termCall(w.r, w.home, "GET", "/cloud-sessions", "").m["session"].(map[string]any)
	return s
}
func (w *standbyWorld) beat(state string) {
	w.t.Helper()
	body := strings.Replace(beat(w.term, ""), `"state":"idle"`, `"state":"`+state+`"`, 1)
	if got := termCall(w.r, w.home, "POST", "/terminals/heartbeat", body); got.code != 200 {
		w.t.Fatalf("beat: %d %s", got.code, got.raw)
	}
}
func (w *standbyWorld) leave() { termCall(w.r, w.home, "DELETE", "/terminals/"+w.term, "") }
func (w *standbyWorld) tools(what string) (n int) {
	w.door.mu.Lock()
	defer w.door.mu.Unlock()
	for _, x := range w.door.tools {
		if x == what {
			n++
		}
	}
	return n
}
func (w *standbyWorld) liveTokens() (n int64) {
	w.db.Model(&models.Token{}).Where("user_id = ? AND source = ? AND revoked_at IS NULL", w.sub, cloudSessionSource).Count(&n)
	return n
}

// started is a standby that lum.id woke; the 30 seconds are over.
func (w *standbyWorld) started() {
	w.t.Helper()
	w.looks(standbyLooks)
	eventually(w.t, "woken", func() bool { return w.tools("sandbox_resume") == 1 && sleepTokensGone(w.db, w.sub, 1) })
	w.waited(31 * time.Second)
}

func TestStandbyGoesOnByItself(t *testing.T) {
	w := newStandbyWorld(t)
	if w.standby()["agreed_at"] == "" || strings.Contains(fmt.Sprint(w.standby()), "code") {
		t.Fatalf("%v", w.standby())
	}
	if raw := common.Redis.HGet(context.Background(), w.standbyKey(), "code").Val(); raw != standbyHash(w.code) {
		t.Fatal("the code is not kept as a hash")
	}
	if got := w.trade(w.code); got.code != 202 || got.m["wait_sec"] == nil {
		t.Fatalf("a code before any start: %d %s", got.code, got.raw)
	}

	// Not while the terminal is there, and not when Claude was waiting there.
	w.set(w.standbyKey(), "said", 0) // the PUT came in the same second as the heartbeats
	w.beat("busy")
	w.looks(7)
	w.beat("waiting")
	w.looks(1)
	if w.standby()["state"] != "waiting" {
		t.Fatalf("the heartbeat's state: %v", w.standby())
	}
	w.leave()
	w.looks(7)
	if w.session() != nil {
		t.Fatal("started although Claude was waiting")
	}
	// A clean exit in the middle of something.
	termCall(w.r, w.home, "PUT", standbyPath, standbyBody(""))
	w.looks(standbyLooks - 1)
	if w.session() != nil {
		t.Fatal("started too early")
	}
	w.looks(1)
	s := w.session()
	if s["state"] != "starting" || s["by_itself"] != true || s["sandbox_id"] != "abcdef123456" || s["claude_session_id"] != notesSID || s["name"] != "fix login" {
		t.Fatalf("session: %v", s)
	}
	eventually(t, "woken", func() bool { return w.tools("sandbox_resume") == 1 })
	if got := termCall(w.r, w.home, "PUT", standbyPath, standbyBody(`,"synced":true`)); got.code != 409 || got.m["session"].(map[string]any)["id"] != s["id"] {
		t.Fatalf("a sync now: %d %s", got.code, got.raw)
	}
	if got := w.trade(w.code); got.code != 202 {
		t.Fatalf("in the first 30 seconds: %d", got.code)
	}
	w.waited(31 * time.Second)
	got := w.trade(w.code)
	if got.code != 200 || got.m["session"].(map[string]any)["id"] != s["id"] || got.m["code"] == w.code {
		t.Fatalf("trade: %d %s", got.code, got.raw)
	}
	tok, next := got.m["token"].(string), got.m["code"].(string)
	row, usable := lookupPAT(tok)
	if !usable || row.Scopes != "claude:model" || row.UserID != w.sub || time.Until(*row.ExpiresAt) > cloudSessionLife {
		t.Fatalf("token: %+v", row)
	}
	if got := w.trade(w.code); got.code != 404 {
		t.Fatalf("the code again: %d %s", got.code, got.raw)
	}
	if got := w.trade(next); got.code != 202 {
		t.Fatalf("the next code while it runs: %d %s", got.code, got.raw)
	}
	state := "/cloud-sessions/" + s["id"].(string) + "/state"
	if got := termCall(w.r, tok, "POST", state, `{"state":"busy"}`); got.code != 200 {
		t.Fatalf("report: %d %s", got.code, got.raw)
	}
	w.looks(7)
	if w.tools("sandbox_resume") != 1 {
		t.Fatal("started twice")
	}

	// The 8 hours are over in the middle of it: it goes on, with the next code.
	termCall(w.r, tok, "POST", state, `{"state":"ended","time_up":true}`)
	w.looks(1)
	if w.tools("sandbox_resume") != 1 {
		t.Fatal("went on before its time was over")
	}
	rec := common.Redis.HGet(context.Background(), cloudKey(w.sub), "rec").Val()
	w.set(cloudKey(w.sub), "rec", strings.Replace(rec, s["ends_at"].(string), time.Now().Add(-6*time.Minute).UTC().Format(time.RFC3339), 1))
	w.looks(1)
	eventually(t, "woken again", func() bool { return w.tools("sandbox_resume") == 2 })
	if now := w.session(); now["id"] == s["id"] || now["state"] != "starting" || w.standby()["starts"] != float64(2) {
		t.Fatalf("%v %v", now, w.standby())
	}
	w.waited(31 * time.Second)
	if got := w.trade(next); got.code != 200 {
		t.Fatalf("the next code: %d %s", got.code, got.raw)
	}

	// The person ends it: it stays ended until a terminal was there.
	if got := termCall(w.r, w.browser, "DELETE", "/cloud-sessions/"+w.session()["id"].(string), ""); got.code != 200 {
		t.Fatal(got.raw)
	}
	w.looks(7)
	if w.session() != nil {
		t.Fatal("started again after the person ended it")
	}
	if len(w.door.wrong) > 0 {
		t.Fatal(w.door.wrong)
	}
}

// Only a yes makes one; ending it ends the code, the session and its token at once.
func TestStandbyAgreedAndEnded(t *testing.T) {
	w := newStandbyWorld(t)
	other := "/cloud-standby/" + uuid.NewString()
	if got := termCall(w.r, w.home, "PUT", other, standbyBody(`,"synced":true`)); got.code != 404 {
		t.Fatalf("without a yes: %d %s", got.code, got.raw)
	}
	for name, c := range map[string]struct {
		tok, body string
		want      int
	}{
		"browser":         {w.browser, standbyBody(`,"agreed":true`), 403},
		"a code":          {w.code, standbyBody(`,"agreed":true`), 401},
		"no mcp":          {termPAT(t, w.sub, "claude:proxy"), standbyBody(`,"agreed":true`), 403},
		"unknown state":   {w.home, strings.Replace(standbyBody(`,"agreed":true`), "working", "busy", 1), 400},
		"no sandbox id":   {w.home, `{"agreed":true,"state":"idle"}`, 400},
		"a ref like that": {w.home, strings.Replace(standbyBody(`,"agreed":true`), "experiment:workspace/a", "rm -rf", 1), 400},
	} {
		if got := termCall(w.r, c.tok, "PUT", other, c.body); got.code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, got.code, c.want, got.raw)
		}
	}
	others := []string{uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()}
	for i, conversation := range others {
		if got := termCall(w.r, w.home, "PUT", "/cloud-standby/"+conversation, standbyBody(`,"agreed":true`)); got.code != 201 {
			t.Fatalf("%d: %d %s", i+2, got.code, got.raw)
		}
	}
	if got := termCall(w.r, w.home, "PUT", other, standbyBody(`,"agreed":true`)); got.code != 409 || got.m["session"] != nil {
		t.Fatalf("a sixth: %d %s", got.code, got.raw)
	}
	for _, conversation := range others {
		termCall(w.r, w.home, "DELETE", "/cloud-standby/"+conversation, "")
	}

	// A new code takes the place of the old one.
	if got := termCall(w.r, w.home, "PUT", standbyPath, standbyBody("")); got.code != 200 || got.m["code"] != nil {
		t.Fatalf("an update: %d %s", got.code, got.raw)
	}
	got := termCall(w.r, w.home, "PUT", standbyPath, standbyBody(`,"new_code":true`))
	if old := w.trade(w.code); got.code != 200 || old.code != 404 {
		t.Fatalf("new code: %d, the old one: %d", got.code, old.code)
	}
	w.code = got.m["code"].(string)
	got = termCall(w.r, w.home, "PUT", standbyPath, strings.Replace(standbyBody(""), "abcdef123456", "abcdef999999", 1))
	if got.m["code"] == nil {
		t.Fatalf("another sandbox needs a code: %s", got.raw)
	}
	got = termCall(w.r, w.home, "PUT", standbyPath, standbyBody(""))
	w.code = got.m["code"].(string)

	w.started()
	sid, tok := w.standby()["session_id"].(string), ""
	if got := w.trade(w.code); got.code != 200 {
		t.Fatalf("trade: %d %s", got.code, got.raw)
	} else {
		tok, w.code = got.m["token"].(string), got.m["code"].(string)
	}
	if got := termCall(w.r, w.browser, "DELETE", standbyPath, ""); got.code != 200 || got.m["sandbox_id"] != "abcdef123456" {
		t.Fatalf("end: %d %s", got.code, got.raw)
	}
	if _, usable := lookupPAT(tok); usable || w.liveTokens() != 0 {
		t.Fatal("its token still works")
	}
	if got := w.trade(w.code); got.code != 404 {
		t.Fatalf("its code still works: %d", got.code)
	}
	if got := termCall(w.r, tok, "POST", "/cloud-sessions/"+sid+"/state", `{"state":"busy"}`); got.code != 401 {
		t.Fatalf("its session goes on: %d", got.code)
	}
	if got := termCall(w.r, w.home, "PUT", standbyPath, standbyBody(`,"synced":true`)); got.code != 404 {
		t.Fatalf("a late sync brought it back: %d", got.code)
	}
	if got := termCall(w.r, w.home, "DELETE", standbyPath, ""); got.code != 404 {
		t.Fatalf("twice: %d", got.code)
	}
	eventually(t, "its sandbox sleeps", func() bool { return w.tools("sandbox_set_timeout") == 1 })
}

// Two identities, and a code that comes twice at once.
func TestStandbyRaces(t *testing.T) {
	w := newStandbyWorld(t)
	w.looks(standbyLooks - 1)
	w.set(w.standbyKey(), "missed", standbyLooks)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := lookAtPerson(context.Background(), w.sub, time.Now(), false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	eventually(t, "woken", func() bool { return sleepTokensGone(w.db, w.sub, 1) })
	if n := len(termCall(w.r, w.home, "GET", "/cloud-sessions", "").m["sessions"].([]any)); n != 1 || w.tools("sandbox_resume") != 1 || w.standby()["starts"] != float64(1) {
		t.Fatalf("%d sessions, %d wakes, %v", n, w.tools("sandbox_resume"), w.standby())
	}
	w.waited(31 * time.Second)
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i] = w.trade(w.code).code }()
	}
	wg.Wait()
	slices.Sort(codes)
	if codes[0] != 200 || codes[1] != 404 || w.liveTokens() != 1 {
		t.Fatalf("%v, %d tokens", codes, w.liveTokens())
	}
}

// The code is traded while the person ends it: either way no token is left.
func TestStandbyEndedDuringTrade(t *testing.T) {
	for i := range 5 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			w := newStandbyWorld(t)
			w.started()
			var wg sync.WaitGroup
			wg.Add(2)
			var got termResp
			go func() { defer wg.Done(); got = w.trade(w.code) }()
			go func() { defer wg.Done(); termCall(w.r, w.home, "DELETE", standbyPath, "") }()
			wg.Wait()
			if got.code != 200 && got.code != 404 || w.liveTokens() != 0 || w.session() != nil || w.standby() != nil {
				t.Fatalf("%d, %d live tokens, %v, %v", got.code, w.liveTokens(), w.session(), w.standby())
			}
		})
	}
}

// The terminal is there again before Claude started: the start is undone.
func TestStandbyTerminalComesBack(t *testing.T) {
	for _, seenBy := range []string{"the code", "the job"} {
		t.Run(seenBy, func(t *testing.T) {
			w := newStandbyWorld(t)
			w.started()
			w.beat("busy")
			if seenBy == "the code" {
				if got := w.trade(w.code); got.code != 202 {
					t.Fatalf("%s: %d %s", seenBy, got.code, got.raw)
				}
			} else {
				w.looks(1)
			}
			if s := w.standby(); w.session() != nil || w.liveTokens() != 0 || s["starts"] != float64(0) || s["session_id"] != "" {
				t.Fatalf("%s: %v %v", seenBy, w.session(), s)
			}
			eventually(t, "asleep again", func() bool { return w.tools("sandbox_set_timeout") == 1 && sleepTokensGone(w.db, w.sub, 2) })
			w.looks(7)
			if w.session() != nil {
				t.Fatal("started while the terminal is there")
			}
			// Gone once more: the same code is still good.
			w.leave()
			w.looks(standbyLooks)
			eventually(t, "woken again", func() bool { return w.tools("sandbox_resume") == 2 })
			w.waited(31 * time.Second)
			if got := w.trade(w.code); got.code != 200 {
				t.Fatalf("%s: then: %d %s", seenBy, got.code, got.raw)
			}
		})
	}
}

func TestStandbyThreeStarts(t *testing.T) {
	w := newStandbyWorld(t)
	w.door.say(func(rw http.ResponseWriter) bool { return doorRefuses(rw, "insufficient_funds: add credit") })
	again := func(n int) {
		t.Helper()
		w.looks(standbyLooks)
		eventually(t, fmt.Sprint("try ", n), func() bool {
			return w.tools("sandbox_resume") == n && w.session() == nil && w.standby()["problem"] == "insufficient_funds"
		})
	}
	again(1)
	w.looks(7)
	if w.tools("sandbox_resume") != 1 {
		t.Fatal("tried again at once")
	}
	for n := 2; n <= 3; n++ {
		w.set(w.standbyKey(), "next", 0)
		again(n)
	}
	w.set(w.standbyKey(), "next", 0)
	w.looks(7)
	if w.tools("sandbox_resume") != 3 || w.standby()["starts"] != float64(3) {
		t.Fatalf("%d tries: %v", w.tools("sandbox_resume"), w.standby())
	}
	if got := termCall(w.r, w.browser, "POST", standbyPath+"/seen", ""); got.code != 200 {
		t.Fatal(got.raw)
	}
	// Woken, but its runner never asked.
	w.door.say(nil)
	w.looks(1)
	eventually(t, "a fourth, after the person looked", func() bool { return w.tools("sandbox_resume") == 4 })
	w.waited(11 * time.Minute)
	if got := w.trade(w.code); got.code != 202 {
		t.Fatalf("too late: %d", got.code)
	}
	w.set(cloudKey(w.sub), "seen", time.Now().Add(-11*time.Minute).UTC().Format(time.RFC3339))
	w.looks(1)
	eventually(t, "asleep", func() bool { return w.tools("sandbox_set_timeout") == 1 })
	if w.session() != nil || w.standby()["problem"] != "did_not_start" {
		t.Fatalf("%v", w.standby())
	}
}

// After a pause of the job everybody looks silent, and nobody was listened to.
func TestStandbyAfterPause(t *testing.T) {
	w := newStandbyWorld(t)
	w.looks(standbyLooks - 1)
	common.Redis.Set(context.Background(), cloudJobKey, time.Now().Add(-time.Hour).UnixMilli(), 0)
	lookAtCloud(time.Now())
	w.looks(standbyLooks - 1)
	if w.session() != nil {
		t.Fatal("started right after the pause")
	}
	w.looks(1)
	eventually(t, "then", func() bool { return w.session() != nil && w.tools("sandbox_resume") == 1 })
}

func TestStandbyOfSomebodyElse(t *testing.T) {
	w := newStandbyWorld(t)
	stranger := termUser(t, w.db)
	tok := termPAT(t, stranger, "mcp")
	if got := termCall(w.r, tok, "GET", "/cloud-standby", ""); got.raw != `{"standbys":[]}` {
		t.Fatalf("sees it: %s", got.raw)
	}
	for _, c := range [][3]string{{"PUT", standbyPath, standbyBody(`,"synced":true`)}, {"POST", standbyPath + "/seen", ""}, {"DELETE", standbyPath, ""}} {
		if got := termCall(w.r, tok, c[0], c[1], c[2]); got.code != 404 {
			t.Errorf("%s %s: %d", c[0], c[1], got.code)
		}
	}
	// The same conversation of another person is another standby, and its terminal another terminal.
	got := termCall(w.r, tok, "PUT", standbyPath, standbyBody(`,"agreed":true`))
	theirs := got.m["code"].(string)
	termCall(w.r, tok, "DELETE", standbyPath, "")
	termCall(w.r, tok, "POST", "/terminals/heartbeat", beat(uuid.NewString(), ""))
	w.started()
	mixed := strings.Replace(theirs, stranger, w.sub, 1)
	parts := strings.Split(w.code, ".")
	parts[3] = strings.Repeat("0", 64)
	for name, code := range map[string]string{"theirs": theirs, "theirs as mine": mixed, "a guess": strings.Join(parts, "."),
		"my token": w.home, "none": "", "mine for them": strings.Replace(w.code, w.sub, stranger, 1)} {
		if got := w.trade(code); got.code != 404 {
			t.Errorf("%s: %d %s", name, got.code, got.raw)
		}
	}
	if got := w.trade(w.code); got.code != 200 {
		t.Fatalf("mine: %d %s", got.code, got.raw)
	}
}

// lum.id is cut off: everybody falls silent together, and nobody's computer is gone.
func TestStandbyWhenCutOff(t *testing.T) {
	ctx := context.Background()
	everybody := func(w *standbyWorld, people, each int, expired time.Duration) {
		for p := range people {
			for i := range each {
				common.Redis.ZAdd(ctx, termEverybodyKey, &redis.Z{Member: fmt.Sprintf("cut-%d:%d", p, i), Score: float64(time.Now().Add(-expired).UnixMilli())})
			}
		}
	}
	for name, c := range map[string]struct {
		people, each, here int
		isCut              bool
	}{
		"two people":           {2, 2, 0, true},
		"more than half":       {3, 1, 2, true},
		"only half":            {3, 1, 3, false},
		"too few":              {2, 1, 0, false},
		"one person's machine": {1, 4, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newStandbyWorld(t)
			clean := func() { common.Redis.Del(ctx, termEverybodyKey, cloudCutKey) }
			clean()
			t.Cleanup(clean)
			for i := range c.here {
				common.Redis.ZAdd(ctx, termEverybodyKey, &redis.Z{Member: fmt.Sprintf("here:%d", i), Score: float64(time.Now().Add(time.Hour).UnixMilli())})
			}
			w.looks(standbyLooks - 1)
			everybody(w, c.people, c.each, 10*time.Second)
			w.looks(1)
			if started := w.session() != nil; started == c.isCut {
				t.Fatalf("started: %v", started)
			}
			if !c.isCut {
				return
			}
			everybody(w, c.people, c.each, time.Hour) // the cut goes on for longer than the looks
			w.looks(standbyLooks + 2)
			if w.session() != nil {
				t.Fatal("started while cut off")
			}
			everybody(w, c.people, c.each, -time.Hour) // they are back; this one is not
			w.looks(standbyLooks - 1)
			if w.session() != nil {
				t.Fatal("the looks of the cut count")
			}
			w.looks(1)
			if w.session() == nil {
				t.Fatal("never started after the cut")
			}
		})
	}
	t.Run("not for ever, and a clean exit is no cut", func(t *testing.T) {
		w := newStandbyWorld(t)
		common.Redis.Del(ctx, termEverybodyKey)
		common.Redis.Set(ctx, cloudCutKey, 9, cloudCutMost)
		w.looks(1)
		if ttl := common.Redis.TTL(ctx, cloudCutKey).Val(); ttl <= 0 || ttl > cloudCutMost {
			t.Fatalf("%v", ttl)
		}
		common.Redis.Del(ctx, cloudCutKey)
		w.beat("busy")
		if n := common.Redis.ZCard(ctx, termEverybodyKey).Val(); n != 1 {
			t.Fatalf("%d", n)
		}
		w.leave()
		if n := common.Redis.ZCard(ctx, termEverybodyKey).Val(); n != 0 {
			t.Fatalf("%d after a clean exit", n)
		}
	})
}
