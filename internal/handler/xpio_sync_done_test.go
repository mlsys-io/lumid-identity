package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

const syncedResult = `{"ok":true,"action":"sync_install","data":{"app":"onboarding","ok":true,"sync":"synced","sha":"abcdef1234567","changed":true}}`
const conflictResult = `{"ok":false,"action":"sync_install","data":{"app":"onboarding","ok":false,"sync":"conflict",` +
	`"error":"local history diverged from origin/main: 1 local commit(s) not on it","sha":"1111111",` +
	`"local_commits":[{"sha":"1111111","subject":"edit prompt"}],"conflict_files":["prompts/a.md"],"local_files":[]}}`
const tagMissingResult = `{"ok":false,"action":"sync_install","data":{"app":"onboarding","ok":false,"sync":"error",` +
	`"error":"version v9.9.9 is not on this install's repo (own/onboarding); nothing was changed"}}`

func syncRow(status, result string) models.MeAppIntent {
	return models.MeAppIntent{
		ID: "s1", Action: "sync_install", UserSub: "own", Status: status, Result: result,
		Payload:   `{"app":"onboarding","as":"onboarding","slug":"own/onboarding","follow":"main","ref":"refs/heads/main","sha":"abcdef1234567","event_id":"e1"}`,
		CreatedAt: time.Date(2026, 12, 21, 10, 0, 5, 0, time.UTC),
	}
}

func TestSyncDoneMsgShapes(t *testing.T) {
	head := &models.XpioAppHead{Repo: "own/onboarding", Ref: "refs/heads/main", HeadSha: "abcdef1234567",
		Client: "studio", PushedAt: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}

	m, ok := syncDoneMsg(syncRow("done", syncedResult), head)
	if !ok {
		t.Fatal("synced row gave no frame")
	}
	b, _ := json.Marshal(m.appGit)
	want := `{"app":"onboarding","ref":"refs/heads/main","sha":"abcdef1234567","tag":null,"published":false,` +
		`"pushed_at":"2026-12-21T10:00:00Z","client":"studio","sync":"synced"}`
	if string(b) != want {
		t.Fatalf("synced frame\n got %s\nwant %s", b, want)
	}
	if m.EventID != "e1" || m.OwnerSub != "own" || m.Repo != "own/onboarding" {
		t.Fatalf("bus fields = %+v", m)
	}

	m, _ = syncDoneMsg(syncRow("failed", conflictResult), head)
	if m.Sync != "conflict" || m.Conflict == nil || len(m.Conflict.ConflictFiles) != 1 ||
		!strings.Contains(m.Conflict.Error, "diverged") {
		t.Fatalf("conflict frame = %+v / %+v", m.appGit, m.Conflict)
	}

	// A failure that is not a diverged history still says why, in words.
	m, _ = syncDoneMsg(syncRow("failed", tagMissingResult), head)
	if m.Sync != "conflict" || m.Conflict == nil || !strings.Contains(m.Conflict.Error, "v9.9.9 is not on this install") ||
		m.Conflict.LocalCommits == nil || m.Conflict.ConflictFiles == nil {
		t.Fatalf("failed frame = %+v / %+v", m.appGit, m.Conflict)
	}
	// The scheduler crashed: the envelope's own error.
	m, _ = syncDoneMsg(syncRow("failed", `{"ok":false,"error":"boom"}`), nil)
	if m.Conflict == nil || m.Conflict.Error != "boom" {
		t.Fatalf("crash frame conflict = %+v", m.Conflict)
	}

	// No head row (or a head that moved on): pushed_at falls back to when the sync was queued.
	m, _ = syncDoneMsg(syncRow("done", syncedResult), nil)
	if m.PushedAt != "2026-12-21T10:00:05Z" || m.Client != "" {
		t.Fatalf("no-head frame = %+v", m.appGit)
	}

	// A tag follower: tag and published come from the payload's tag ref.
	r := syncRow("done", syncedResult)
	r.Payload = `{"app":"mine","as":"mine","slug":"own/onboarding","follow":"v0.3.7","tag":"v0.3.7","ref":"refs/tags/v0.3.7","sha":"abcdef1234567","event_id":"e2"}`
	m, _ = syncDoneMsg(r, nil)
	if m.App != "mine" || m.Tag == nil || *m.Tag != "v0.3.7" || !m.Published {
		t.Fatalf("tag frame = %+v", m.appGit)
	}

	// Match git with no head recorded: the result's sha; nothing to place → no frame.
	r = syncRow("done", syncedResult)
	r.Payload = `{"app":"onboarding","as":"onboarding","slug":"own/onboarding","ref":"refs/heads/main","drop_local":true}`
	if m, ok = syncDoneMsg(r, nil); !ok || m.Sha != "abcdef1234567" {
		t.Fatalf("result-sha frame = %+v ok=%v", m.appGit, ok)
	}
	r.Payload = `{"app":"onboarding","as":"onboarding","slug":"own/onboarding","drop_local":true}`
	if _, ok = syncDoneMsg(r, nil); ok {
		t.Fatal("a sync with no ref must not send a frame")
	}
}

// The handler: posting a sync_install result publishes the frame on the
// person's channel, which their /me/runs/stream renders through appGitFrame.
// An older sync finishing after a newer one was queued stays quiet.
func TestIntentResultAnnouncesSyncDone(t *testing.T) {
	db := setupSeriesDB(t)
	if err := db.AutoMigrate(&models.XpioAppHead{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	withMiniRedis(t)
	sub := fmt.Sprintf("syncdone-%d", time.Now().UnixNano())
	slug := sub + "/onboarding"
	pushed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	if err := db.Create(&models.XpioAppHead{Repo: slug, Ref: "refs/heads/main", App: "onboarding", OwnerSub: sub,
		HeadSha: "abcdef1234567", Client: "git", PushedAt: pushed}).Error; err != nil {
		t.Fatalf("seed head: %v", err)
	}
	mk := func(id, sha string, age time.Duration) {
		if err := db.Create(&models.MeAppIntent{ID: id, Action: "sync_install", UserSub: sub, Status: "claimed",
			Payload: `{"app":"onboarding","as":"onboarding","slug":"` + slug + `","follow":"main","ref":"refs/heads/main","sha":"` +
				sha + `","event_id":"` + id + `"}`,
			CreatedAt: time.Now().Add(-age)}).Error; err != nil {
			t.Fatalf("seed intent: %v", err)
		}
	}
	idOld, idNew := sub[len(sub)-20:]+"-o", sub[len(sub)-20:]+"-n"
	mk(idOld, "0000000aaaaaaa", 2*time.Minute)
	mk(idNew, "abcdef1234567", time.Minute)
	t.Cleanup(func() {
		db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{})
		db.Where("repo = ?", slug).Delete(&models.XpioAppHead{})
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := subscribeAppGit(ctx, sub)
	time.Sleep(100 * time.Millisecond) // let SUBSCRIBE land

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/internal/me-intents/:id/result", InternalMeIntentResult)
	post := func(id, body string) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/internal/me-intents/"+id+"/result", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("POST result %s: %d %s", id, w.Code, w.Body.String())
		}
	}

	post(idOld, syncedResult) // superseded: no frame
	post(idNew, conflictResult)
	select {
	case m := <-ch:
		if m.EventID != idNew || m.Sha != "abcdef1234567" || m.Sync != "conflict" || m.Conflict == nil ||
			m.PushedAt != "2026-12-21T10:00:00Z" || m.Client != "git" {
			t.Fatalf("frame = %+v conflict=%+v", m.appGit, m.Conflict)
		}
		var out map[string]any
		json.Unmarshal(appGitFrame(sub, m, liveSyncLookup), &out)
		ag := out["app_git"].(map[string]any)
		if out["type"] != "app_git" || ag["sync"] != "conflict" || ag["conflict"] == nil {
			t.Fatalf("stream frame = %v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no app_git frame after the sync finished")
	}
	select {
	case m := <-ch:
		t.Fatalf("unexpected second frame %+v", m.appGit)
	case <-time.After(200 * time.Millisecond):
	}

	// A synced result for the newest sync says synced.
	db.Model(&models.MeAppIntent{}).Where("id = ?", idNew).Update("status", "claimed")
	post(idNew, syncedResult)
	select {
	case m := <-ch:
		if m.Sync != "synced" || m.Conflict != nil {
			t.Fatalf("synced frame = %+v", m.appGit)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no synced frame")
	}
}
