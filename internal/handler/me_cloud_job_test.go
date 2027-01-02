package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// fakeSandboxDoor is lum.id/mcp with one sandbox, abcdef123456, that belongs to owner.
type fakeSandboxDoor struct {
	mu     sync.Mutex
	calls  int
	tokens []models.Token
	tools  []string
	wrong  []string
	answer func(w http.ResponseWriter) bool // true: it answered
}

func (f *fakeSandboxDoor) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }
func (f *fakeSandboxDoor) say(a func(http.ResponseWriter) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = a
}

func sandboxDoor(t *testing.T, owner string) *fakeSandboxDoor {
	t.Helper()
	f := &fakeSandboxDoor{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		var q struct {
			Method string
			Params struct {
				Name      string
				Arguments map[string]any
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		row, usable := lookupPAT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !usable {
			f.wrong = append(f.wrong, "token not usable")
			w.WriteHeader(401)
			return
		}
		f.tokens = append(f.tokens, *row)
		f.tools = append(f.tools, q.Params.Name)
		want := map[string]float64{"sandbox_set_timeout": 60, "sandbox_resume": 8 * 3600}[q.Params.Name]
		if r.URL.Path != "/mcp/" || q.Method != "tools/call" || want == 0 || q.Params.Arguments["timeout_s"] != want {
			f.wrong = append(f.wrong, r.URL.Path+" "+q.Params.Name)
		}
		if f.answer != nil && f.answer(w) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if row.UserID != owner || q.Params.Arguments["sandbox_id"] != "abcdef123456" {
			doorRefuses(w, "not_found: sandbox not found")
			return
		}
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{}\"}],\"isError\":false}}\n\n"))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("MEASURE_LLM_PROXY_URL", srv.URL)
	t.Cleanup(cloudWork.Wait) // first of all: what still goes on needs the address
	return f
}

func doorRefuses(w http.ResponseWriter, text string) bool {
	_, _ = w.Write([]byte(`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + text + `"}],"isError":true}}` + "\n\n"))
	return true
}

// cloudAgo moves a time of the record into the past.
func cloudAgo(t *testing.T, sub, field string, ago time.Duration) {
	t.Helper()
	var v any = time.Now().Add(-ago).UnixMilli()
	if field == "seen" {
		v = time.Now().Add(-ago).UTC().Format(time.RFC3339)
	}
	if err := common.Redis.HSet(context.Background(), cloudKey(sub), field, v).Err(); err != nil {
		t.Fatal(err)
	}
}

// cloudLook is one look of the job, as if the last was a minute ago.
func cloudLook(t *testing.T) {
	t.Helper()
	if err := common.Redis.Set(context.Background(), cloudJobKey, time.Now().Add(-cloudJobEvery).UnixMilli(), 0).Err(); err != nil {
		t.Fatal(err)
	}
	lookAtCloud(time.Now())
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never: %s", what)
}

// sleepTokensGone: every token that was made for a call is revoked.
func sleepTokensGone(db *gorm.DB, sub string, made int64) bool {
	var all, live int64
	db.Model(&models.Token{}).Where("user_id = ? AND source = ?", sub, cloudSleepSource).Count(&all)
	db.Model(&models.Token{}).Where("user_id = ? AND source = ? AND revoked_at IS NULL", sub, cloudSleepSource).Count(&live)
	return all == made && live == 0
}

func TestCloudSessionFallsAsleep(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub := termUser(t, db)
	home := termPAT(t, sub, "mcp")
	door := sandboxDoor(t, sub)
	id, own := cloudStart(t, r, home)
	say := func(body string) {
		t.Helper()
		if got := termCall(r, own, "POST", "/cloud-sessions/"+id+"/state", body); got.code != 200 {
			t.Fatalf("%s: %d %s", body, got.code, got.raw)
		}
	}
	session := func() map[string]any {
		s, _ := termCall(r, home, "GET", "/cloud-sessions", "").m["session"].(map[string]any)
		return s
	}
	started, _ := time.Parse(time.RFC3339, session()["started_at"].(string))
	if session()["kept_until"] != started.Add(30*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("kept_until: %v", session())
	}
	if ttl := common.Redis.TTL(context.Background(), cloudKey(sub)).Val(); ttl < 30*24*time.Hour+7*time.Hour {
		t.Fatalf("the record goes before the sandbox: %v", ttl)
	}

	// Not while it works, not before five minutes, and a change starts the count again.
	say(`{"state":"busy"}`)
	cloudAgo(t, sub, "quiet", time.Hour)
	say(`{"state":"busy"}`)
	say(`{"state":"idle"}`)
	say(`{"state":"idle"}`)
	cloudAgo(t, sub, "quiet", 6*time.Minute)
	say(`{"state":"waiting","needs":"Bash"}`)
	cloudAgo(t, sub, "quiet", 4*time.Minute)
	say(`{"state":"waiting","needs":"Bash"}`)
	cloudLook(t)
	time.Sleep(100 * time.Millisecond)
	if n := door.count(); n != 0 || session()["state"] != "waiting" {
		t.Fatalf("too early: %d calls, %v", n, session())
	}

	// A failure is not the session's problem, and is tried again, but not at every look.
	door.say(func(w http.ResponseWriter) bool { w.WriteHeader(502); return true })
	cloudAgo(t, sub, "quiet", 6*time.Minute)
	cloudLook(t)
	eventually(t, "first try", func() bool { return door.count() == 1 && sleepTokensGone(db, sub, 1) })
	say(`{"state":"waiting","needs":"Bash"}`)
	cloudLook(t)
	time.Sleep(100 * time.Millisecond)
	if door.count() != 1 || session()["state"] != "waiting" {
		t.Fatalf("after a failure: %d calls, %v", door.count(), session())
	}

	// Two identities at once: one looks, and even if both did, one asks.
	door.say(nil)
	cloudAgo(t, sub, "ask", 0)
	common.Redis.Del(context.Background(), cloudJobKey)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				lookAtCloud(time.Now())
			} else if err := lookAtPerson(context.Background(), sub, time.Now(), false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	eventually(t, "asleep", func() bool { return session()["state"] == "asleep" && sleepTokensGone(db, sub, 2) })
	if s := session(); s["needs"] != "Bash" || door.count() != 2 {
		t.Fatalf("asleep: %v after %d calls", s, door.count())
	}
	// The minute it still has changes nothing; working again does, and it can fall asleep again.
	cloudAgo(t, sub, "ask", 0)
	say(`{"state":"waiting","needs":"Bash"}`)
	cloudLook(t)
	if session()["state"] != "asleep" {
		t.Fatalf("woken by a beat: %v", session())
	}
	say(`{"state":"busy"}`)
	if session()["state"] != "busy" {
		t.Fatalf("still asleep: %v", session())
	}
	say(`{"state":"ended"}`) // and nothing more, as its runner stops
	cloudAgo(t, sub, "quiet", 6*time.Minute)
	cloudLook(t)
	eventually(t, "asleep again", func() bool { return session()["state"] == "asleep" && sleepTokensGone(db, sub, 3) })

	door.mu.Lock()
	defer door.mu.Unlock()
	if door.calls != 3 || len(door.wrong) > 0 {
		t.Fatalf("%d calls, %v", door.calls, door.wrong)
	}
	for _, tok := range door.tokens {
		if tok.UserID != sub || tok.Source != cloudSleepSource || tok.Scopes != "mcp" || tok.ExpiresAt == nil || time.Until(*tok.ExpiresAt) > 2*time.Minute {
			t.Fatalf("token: %q %q %v", tok.Source, tok.Scopes, tok.ExpiresAt)
		}
	}
	if got := termCall(r, own, "POST", "/cloud-sessions/"+id+"/state", `{"state":"asleep"}`); got.code != 400 {
		t.Fatalf("the sandbox says asleep itself: %d", got.code)
	}
}

// It went on working while the sandbox service was asked: that is what stays.
func TestCloudSessionBusyWhileAsked(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub := termUser(t, db)
	home := termPAT(t, sub, "mcp")
	door := sandboxDoor(t, sub)
	id, own := cloudStart(t, r, home)
	state := "/cloud-sessions/" + id + "/state"
	asked, goOn := make(chan struct{}), make(chan struct{})
	door.say(func(http.ResponseWriter) bool { close(asked); <-goOn; return false })
	termCall(r, own, "POST", state, `{"state":"idle"}`)
	cloudAgo(t, sub, "quiet", 6*time.Minute)
	cloudLook(t)
	<-asked
	termCall(r, own, "POST", state, `{"state":"busy"}`)
	close(goOn)
	eventually(t, "the call ends", func() bool { return sleepTokensGone(db, sub, 1) })
	time.Sleep(100 * time.Millisecond)
	if s := termCall(r, home, "GET", "/cloud-sessions", "").m["session"].(map[string]any); s["state"] != "busy" {
		t.Fatalf("%v", s)
	}
}

func TestCloudSessionUnheard(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub := termUser(t, db)
	home := termPAT(t, sub, "mcp")
	door := sandboxDoor(t, sub)
	id, own := cloudStart(t, r, home)
	session := func() map[string]any {
		return termCall(r, home, "GET", "/cloud-sessions", "").m["session"].(map[string]any)
	}
	if _, is := session()["silent"]; is {
		t.Fatal("silent at once")
	}
	cloudAgo(t, sub, "seen", 6*time.Minute)
	if s := session(); s["silent"] != true || s["state"] != "starting" {
		t.Fatalf("six minutes: %v", s)
	}
	cloudLook(t)
	time.Sleep(100 * time.Millisecond)
	if door.count() != 0 {
		t.Fatal("asked before ten minutes")
	}
	termCall(r, own, "POST", "/cloud-sessions/"+id+"/state", `{"state":"busy"}`)
	cloudAgo(t, sub, "seen", 11*time.Minute)
	session()
	cloudLook(t)
	cloudLook(t)
	eventually(t, "asleep", func() bool { return session()["state"] == "asleep" && sleepTokensGone(db, sub, 1) })
	if s := session(); s["silent"] != nil || door.count() != 1 {
		t.Fatalf("%v after %d calls", s, door.count())
	}
}

// A sandbox that is gone, or was never this person's, is asked for once.
func TestCloudSessionSleepOfGoneSandbox(t *testing.T) {
	db := termDB(t)
	termRedis(t)
	stubRefs(t)
	r := cloudRouter()
	sub, other := termUser(t, db), termUser(t, db)
	home := termPAT(t, sub, "mcp")
	door := sandboxDoor(t, other)
	cloudStart(t, r, home)
	cloudAgo(t, sub, "seen", 11*time.Minute)
	get := func() termResp { return termCall(r, home, "GET", "/cloud-sessions", "") }
	cloudLook(t)
	eventually(t, "never again", func() bool {
		return common.Redis.HGet(context.Background(), cloudKey(sub), "ask").Val() == "9000000000000000"
	})
	cloudLook(t)
	time.Sleep(100 * time.Millisecond)
	if door.count() != 1 || get().m["session"].(map[string]any)["state"] != "starting" || !sleepTokensGone(db, sub, 1) {
		t.Fatalf("%d calls: %s", door.count(), get().raw)
	}
}
