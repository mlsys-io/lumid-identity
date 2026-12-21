package handler

// The second `app_git` frame: the one that says an install's sync landed.
//
// processXpioEvent publishes `app_git` once, at push time, with sync "pending"
// for every tenant it queued a sync_install for. Nothing said when that sync
// finished, so Studio's badge read "updating your app…" until it re-asked
// GET /me/apps/:app/git every 5 s (lumid-ui useAppGit settleSync). Now, when
// the scheduler posts a sync_install result (InternalMeIntentResult), the
// person whose install it was hears one more frame of the same shape on their
// /me/runs/stream: sync "synced", or "conflict" with `conflict` saying why. The
// UI's poll stays as the fallback (no Redis, a dropped stream).
//
// "conflict" covers every failed sync, as GET /me/apps/:app/git and
// syncStateOfIntent already map it (the wire states are pending | synced |
// conflict, and the UI knows no other). A failure that is not a diverged
// history (fetch failed, the tag is not on this repo, not a git install) is
// told apart by its words: conflict.error with empty file/commit lists.

import (
	"encoding/json"
	"log"
	"strings"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// syncProblem is what a failed sync_install's result says: the scheduler's
// conflict report when it is one, else its error in words. nil for a result
// that is not a failure report at all.
func syncProblem(result string) *syncConflict {
	if c := parseSyncConflict(result); c != nil {
		return c
	}
	if result == "" {
		return nil
	}
	ok, msg := installResultOK([]byte(result))
	if ok {
		return nil
	}
	// The picker's envelope is {ok:false, data:{error, sync}}: installResultOK
	// reads only the envelope's own error when ok is false.
	var env struct {
		Data struct {
			Error string `json:"error"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(result), &env) == nil && strings.TrimSpace(env.Data.Error) != "" {
		msg = env.Data.Error
	}
	if strings.TrimSpace(msg) == "" || strings.HasPrefix(msg, "install failed") {
		msg = "the sync failed"
	}
	return &syncConflict{Error: msg, LocalCommits: []syncLocalCommit{}, ConflictFiles: []string{}, LocalFiles: []string{}}
}

// syncDoneMsg builds the frame for a finished sync_install row. head is the
// stored git head of the ref it synced (xpio_app_heads), nil when unknown.
// false when the row cannot be shown as a git head (no app, ref or sha).
func syncDoneMsg(row models.MeAppIntent, head *models.XpioAppHead) (xpioBusMsg, bool) {
	var p map[string]any
	if json.Unmarshal([]byte(row.Payload), &p) != nil {
		return xpioBusMsg{}, false
	}
	str := func(k string) string { s, _ := p[k].(string); return strings.TrimSpace(s) }
	app := str("app")
	if app == "" {
		app = str("as")
	}
	ref, sha := str("ref"), str("sha")
	if sha == "" {
		// A "Match git" sync queued before any head was recorded: the result
		// says where the install ended up.
		var env struct {
			Data struct {
				Sha string `json:"sha"`
			} `json:"data"`
		}
		_ = json.Unmarshal([]byte(row.Result), &env)
		sha = env.Data.Sha
	}
	if app == "" || !xpioRefRe.MatchString(ref) || !xpioShaRe.MatchString(sha) {
		return xpioBusMsg{}, false
	}
	var tag *string
	if t := str("tag"); t != "" {
		tag = &t
	} else if strings.HasPrefix(ref, "refs/tags/") {
		t := strings.TrimPrefix(ref, "refs/tags/")
		tag = &t
	}
	// pushed_at and client are the push's, so the badge keeps saying when and
	// how the commit arrived; the head row has them when it is this commit.
	pushedAt := row.CreatedAt.UTC().Format(time.RFC3339)
	client := ""
	if head != nil && head.HeadSha == sha {
		pushedAt = head.PushedAt.UTC().Format(time.RFC3339)
		client = head.Client
	}
	ag := appGit{
		App: app, Ref: ref, Sha: sha, Tag: tag, Published: strings.HasPrefix(ref, "refs/tags/"),
		PushedAt: pushedAt, Client: client, Sync: syncStateOfIntent(row.Status),
	}
	if ag.Sync == "conflict" {
		ag.Conflict = syncProblem(row.Result)
	}
	return xpioBusMsg{EventID: str("event_id"), OwnerSub: row.UserSub, Repo: str("slug"), appGit: ag}, true
}

// announceSyncDone is the production hook InternalMeIntentResult calls once a
// sync_install row is done or failed. A var so the handler can be tested
// without Redis.
var announceSyncDone = liveAnnounceSyncDone

func liveAnnounceSyncDone(id string) {
	if common.DB == nil {
		return
	}
	var row models.MeAppIntent
	if common.DB.Select("id", "action", "user_sub", "payload", "status", "result", "created_at").
		Where("id = ?", id).First(&row).Error != nil || row.Action != "sync_install" {
		return
	}
	if row.Status != "done" && row.Status != "failed" {
		return
	}
	msg, ok := syncDoneMsg(row, nil)
	if !ok {
		return
	}
	// Only the person's NEWEST sync for this app speaks: an older one finishing
	// late would move the badge back to an older commit while a newer sync is
	// still pending (that one sends its own frame).
	var newest models.MeAppIntent
	if common.DB.Select("id").
		Where("user_sub = ? AND action = ? AND payload LIKE ?", row.UserSub, "sync_install", "%\"app\":\""+msg.App+"\"%").
		Order("created_at desc").First(&newest).Error == nil && newest.ID != row.ID {
		return
	}
	if msg.Repo != "" {
		var h models.XpioAppHead
		if common.DB.Where("repo = ? AND ref = ?", msg.Repo, msg.Ref).First(&h).Error == nil {
			msg, _ = syncDoneMsg(row, &h)
		}
	}
	if err := (liveXpioDeps{}).Publish(xpioChannel(row.UserSub), msg); err != nil {
		log.Printf("[xpio] sync_install %s finished (%s) but the app_git frame was not sent: %v", id, msg.Sync, err)
	}
}
