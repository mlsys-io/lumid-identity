package handler

// The `app_git` SSE event on GET /me/runs/stream (CLAUDE-CODE.md section 8),
// fed by Redis `xpio:events:<owner_sub>` and by a 60 s head-poll fallback that
// runs only while a stream is open.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const xpioHeadPollEvery = 60 * time.Second

// xpioHeadPollInterval is the fallback poll period: 60 s, or XPIO_HEAD_POLL_SEC
// (1..3600) so an integration run can exercise the fallback in seconds.
func xpioHeadPollInterval() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("XPIO_HEAD_POLL_SEC")); err == nil && n >= 1 && n <= 3600 {
		return time.Duration(n) * time.Second
	}
	return xpioHeadPollEvery
}

// syncStateOfIntent maps a sync_install intent status to the wire state.
func syncStateOfIntent(status string) string {
	switch status {
	case "done":
		return "synced"
	case "failed":
		return "conflict"
	default: // pending, claimed
		return "pending"
	}
}

// syncLookup returns the status of the caller's sync_install intent for an
// event, or "" when none was queued.
type syncLookup func(userSub, eventID string) string

func liveSyncLookup(userSub, eventID string) string {
	if common.DB == nil || eventID == "" {
		return ""
	}
	var row models.MeAppIntent
	err := common.DB.Select("status").
		Where("user_sub = ? AND action = ? AND payload LIKE ?", userSub, "sync_install", "%"+eventID+"%").
		Order("created_at desc").First(&row).Error
	if err != nil {
		return ""
	}
	return row.Status
}

// appGitFrame renders one bus message as an SSE data line payload for userSub.
// The bus message carries the state at publish time; a queued sync is
// re-read so a late subscriber sees pending -> synced/conflict truthfully.
func appGitFrame(userSub string, m xpioBusMsg, look syncLookup) []byte {
	ag := m.appGit
	if st := look(userSub, m.EventID); st != "" {
		ag.Sync = syncStateOfIntent(st)
	} else if ag.Sync == "" {
		ag.Sync = "synced"
	}
	b, _ := json.Marshal(map[string]any{"type": "app_git", "app_git": ag})
	return b
}

// subscribeAppGit returns a channel of events for userSub, closed when ctx
// ends. With no Redis it returns nil (a nil channel blocks forever in select).
func subscribeAppGit(ctx context.Context, userSub string) <-chan xpioBusMsg {
	if common.Redis == nil {
		return nil
	}
	sub := common.Redis.Subscribe(ctx, xpioChannel(userSub))
	out := make(chan xpioBusMsg, 32)
	go func() {
		defer close(out)
		defer sub.Close()
		for m := range sub.Channel() {
			var msg xpioBusMsg
			if json.Unmarshal([]byte(m.Payload), &msg) != nil {
				continue
			}
			select {
			case out <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// ── head-poll fallback ───────────────────────────────────────────────────────

type headPollDeps interface {
	Apps(userSub string) []string
	Branches(owner, name string) []xpcloudBranch
	GetHead(repo, ref string) (sha string, ok bool)
	SetHead(ev xpioEvent) error
}

// pollHeadsOnce compares each of the user's own apps' default-branch head with
// the stored one. A first sight is a silent baseline; a change yields an event.
func pollHeadsOnce(d headPollDeps, userSub string, now time.Time) []xpioEvent {
	var out []xpioEvent
	for _, app := range d.Apps(userSub) {
		for _, br := range d.Branches(userSub, app) {
			if !br.IsDefault || br.SHA == "" {
				continue
			}
			ev := xpioEvent{
				Repo: userSub + "/" + app, OwnerSub: userSub, App: app,
				Ref: "refs/heads/" + br.Name, NewSha: br.SHA, PusherSub: userSub, Client: "git",
				At: now.UTC().Format(time.RFC3339), EventID: "poll-" + app + "-" + br.SHA,
			}
			if len(ev.EventID) > 64 {
				ev.EventID = ev.EventID[:64]
			}
			old, ok := d.GetHead(ev.Repo, ev.Ref)
			switch {
			case !ok:
				_ = d.SetHead(ev) // baseline, no event
			case old != br.SHA:
				ev.OldSha = old
				out = append(out, ev)
			}
		}
	}
	return out
}

type liveHeadPoll struct{}

func (liveHeadPoll) Apps(userSub string) []string { return tenantInstalledAppNames(userSub) }
func (liveHeadPoll) Branches(o, n string) []xpcloudBranch {
	return xpcloudBranchesOwned(o, n)
}
func (liveHeadPoll) GetHead(repo, ref string) (string, bool) {
	var h models.XpioAppHead
	if common.DB.Where("repo = ? AND ref = ?", repo, ref).First(&h).Error != nil {
		return "", false
	}
	return h.HeadSha, true
}
func (liveHeadPoll) SetHead(ev xpioEvent) error {
	return common.DB.Clauses(clause.OnConflict{UpdateAll: true}).Create(&models.XpioAppHead{
		Repo: ev.repoSlug(), Ref: ev.Ref, App: ev.App, OwnerSub: ev.OwnerSub, HeadSha: ev.NewSha,
		Client: ev.Client, PushedAt: parseEventTime(ev.At),
	}).Error
}

// runHeadPoll polls every xpioHeadPollEvery until ctx ends, handing each
// synthesized event to emit (which runs the normal events flow).
func runHeadPoll(ctx context.Context, d headPollDeps, userSub string, every time.Duration, emit func(xpioEvent)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, ev := range pollHeadsOnce(d, userSub, time.Now()) {
				emit(ev)
			}
		}
	}
}

// startAppGit wires both sources for one open stream and returns the channel
// the stream loop reads. Events from the poll go through processXpioEvent, so
// they are stored, deduped, sync-queued and published exactly like a push; if
// Redis is down they are delivered to this stream directly.
func startAppGit(ctx context.Context, userSub string) <-chan xpioBusMsg {
	bus := subscribeAppGit(ctx, userSub)
	if common.DB == nil {
		return bus
	}
	direct := make(chan xpioBusMsg, 8)
	go runHeadPoll(ctx, liveHeadPoll{}, userSub, xpioHeadPollInterval(), func(ev xpioEvent) {
		if _, _, err := processXpioEvent(liveXpioDeps{}, ev); err != nil {
			return
		}
		if bus == nil { // no Redis: deliver locally
			select {
			case direct <- ev.bus("pending"):
			default:
			}
		}
	})
	if bus == nil {
		return direct
	}
	return bus
}

func writeAppGit(c *gin.Context, userSub string, m xpioBusMsg) {
	fmt.Fprintf(c.Writer, "data: %s\n\n", appGitFrame(userSub, m, liveSyncLookup))
	c.Writer.Flush()
}
