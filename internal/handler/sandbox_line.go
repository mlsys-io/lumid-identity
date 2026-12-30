package handler

// The GPU sandbox line (services Phase 5 step 2, 2026-12-10; operator: "fail
// open, async ok, go").
//
// Before it makes a whole-GPU sandbox, sandbox-control at a site with a line
// asks POST /api/v1/identity/sandbox-admit (its sandbox-role secret). The order
// is every line's: your running quota first, then first come, first served.
//
//   - Admitted: it creates the sandbox as before.
//   - Not yet: the answer says where it stands ("#2 in line for GPU sandboxes ·
//     office"); sandbox-control answers the create 202 "waiting", and the
//     caller asks again with the same create. A ticket nobody asks for within
//     sandboxLineAlive leaves the line.
//   - lum.id unreachable, or this endpoint failing: sandbox-control creates as
//     today (fail open). The namespace quota stays the hard cap.
//
// What holds a GPU is sandbox-control's report (holders: Running or Pending
// GPU sandboxes, with owner emails), sent with every ask and as a heartbeat.
// Identity keeps the newest one per site (SandboxLineSite) for the views.
//
// A sandbox is not a job that finishes on its own, so there is no ETA, and a
// running sandbox is not cancelled here (it is deleted on the Sandboxes page).
// Only a waiting create can be cancelled from the Services page.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	sandboxLineExecutor = "sandbox-gpu"
	sandboxLineIDPrefix = "sandbox-gpu."
	// A waiting ticket nobody asked for in this long has left the line.
	sandboxLineAlive = 90 * time.Second
	// An admitted ticket that never shows up among the holders is let go after this. The pod exists
	// as soon as the create returns, and every ask and heartbeat (30 s) reports it, so this is two
	// heartbeats and a margin. Longer, a box deleted before any report held its slot (live check 12-10).
	sandboxLineStartBy = 75 * time.Second
	// A site report older than this says nothing about who holds a GPU now.
	sandboxLineReportFresh = 3 * time.Minute
	sandboxLineRetryS      = 10
)

var (
	sandboxLineKeyRe  = regexp.MustCompile(`^sbx-[0-9a-f]{32}$`)
	sandboxLineSiteRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

func isSandboxLine(s models.ServiceCatalog) bool { return s.Executor == sandboxLineExecutor }

// sandboxLineKey: one key for a create and the sandbox it becomes.
func sandboxLineKey(site, who, name string) string {
	h := sha256.Sum256([]byte(site + "\x00" + who + "\x00" + name))
	return "sbx-" + hex.EncodeToString(h[:16])
}

type sandboxHolder struct {
	Sub     string    `json:"sub,omitempty"`
	Email   string    `json:"email"`
	Name    string    `json:"name"`
	GPUs    int       `json:"gpus"`
	Product string    `json:"product,omitempty"`
	Phase   string    `json:"phase,omitempty"`
	Since   time.Time `json:"since,omitempty"`
}

// holderKey: the line key of a holder (its owner's sub; the email when lum.id
// does not know the person).
func (h sandboxHolder) key(site string) string {
	who := h.Sub
	if who == "" {
		who = "email:" + strings.ToLower(h.Email)
	}
	return sandboxLineKey(site, who, h.Name)
}

// ── The rule (pure) ─────────────────────────────────────────────────────

// sbxItem is one GPU sandbox or create, as admission sees it.
type sbxItem struct {
	Key      string
	Sub      string
	Want     string // the card it asked for; "" = any it may use
	Fits     bool   // at its last ask a card it can use was free
	Arrived  time.Time
	Admitted bool // holds a GPU (a holder, or admitted and starting)
}

// sandboxDecide: may `me` (a waiting item) start now? If not, why:
// "paused" · "your_quota" · "full" (the line's capacity) · "no_card" (no card
// it can use is free) · "behind" (an earlier create wants the same card).
//
// An earlier waiting create stands in the way unless its owner is at their
// running quota, or it asked for a different named card and none was free for
// it at its last ask — so a free RTX 5080 is not held back for someone waiting
// on an RTX 5090.
func sandboxDecide(items []sbxItem, s lineSupply, me string) (bool, string) {
	if s.Paused {
		return false, "paused"
	}
	items = append([]sbxItem(nil), items...)
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].Arrived.Equal(items[j].Arrived) {
			return items[i].Arrived.Before(items[j].Arrived)
		}
		return items[i].Key < items[j].Key
	})
	busy := 0
	running := map[string]int{}
	var mine *sbxItem
	for i := range items {
		if items[i].Admitted {
			busy++
			running[items[i].Sub]++
		}
		if items[i].Key == me {
			mine = &items[i]
		}
	}
	if mine == nil || mine.Admitted {
		return mine != nil, ""
	}
	if lim := personLimit(mine.Sub, s.PerUserRunning); lim > 0 && running[mine.Sub] >= lim {
		return false, "your_quota"
	}
	if busy >= s.Capacity {
		return false, "full"
	}
	if !mine.Fits {
		return false, "no_card"
	}
	for _, it := range items {
		if it.Key == me {
			break
		}
		if lim := personLimit(it.Sub, s.PerUserRunning); it.Admitted || (lim > 0 && running[it.Sub] >= lim) {
			continue
		}
		if it.Fits || it.Want == "" || it.Want == mine.Want {
			return false, "behind"
		}
	}
	return true, ""
}

// ── State ───────────────────────────────────────────────────────────────

func sandboxSiteOf(s models.ServiceCatalog) string {
	return strings.TrimPrefix(s.ID, sandboxLineIDPrefix)
}

// sandboxHolders: the site's newest report, if fresh enough to stand behind.
func sandboxHolders(site string) ([]sandboxHolder, models.SandboxLineSite, bool) {
	var st models.SandboxLineSite
	if common.DB.First(&st, "site = ?", site).Error != nil || time.Since(st.AsOf) > sandboxLineReportFresh {
		return nil, st, false
	}
	var hs []sandboxHolder
	_ = json.Unmarshal([]byte(st.Holders), &hs)
	return hs, st, true
}

// sandboxTickets: the live tickets of a line (waiting and seen lately, or admitted).
func sandboxTickets(id string) []models.SandboxLineTicket {
	var rows []models.SandboxLineTicket
	now := time.Now()
	common.DB.Where("service = ? AND ended = ? AND (admitted_at > ? OR (admitted_at IS NULL AND last_seen > ?))",
		id, false, now.Add(-sandboxLineStartBy), now.Add(-sandboxLineAlive)).Order("arrived, id").Find(&rows)
	return rows
}

// sandboxItems: holders and live tickets as one line. A ticket whose sandbox
// is already among the holders is the holder.
func sandboxItems(s models.ServiceCatalog) ([]sbxItem, map[string]models.SandboxLineTicket, []sandboxHolder) {
	site := sandboxSiteOf(s)
	hs, st, _ := sandboxHolders(site)
	seen := map[string]bool{}
	var items []sbxItem
	for _, h := range hs {
		k := h.key(site)
		seen[k] = true
		since := h.Since
		if since.IsZero() {
			since = st.AsOf
		}
		items = append(items, sbxItem{Key: k, Sub: h.Sub, Want: h.Product, Fits: true, Arrived: since, Admitted: true})
	}
	tickets := map[string]models.SandboxLineTicket{}
	for _, t := range sandboxTickets(s.ID) {
		if seen[t.Key] {
			continue
		}
		tickets[t.Key] = t
		items = append(items, sbxItem{Key: t.Key, Sub: t.UserSub, Want: t.Want, Fits: t.Fits, Arrived: t.Arrived,
			Admitted: t.AdmittedAt != nil})
	}
	return items, tickets, hs
}

// sandboxSupply: the catalog's supply, its capacity no more than the site's
// GPU count when the site reported one.
func sandboxSupply(s models.ServiceCatalog) lineSupply {
	sup := supplyOf(s)
	if _, st, fresh := sandboxHolders(sandboxSiteOf(s)); fresh && st.Total > 0 && st.Total < sup.Capacity {
		sup.Capacity = st.Total
	}
	return sup
}

// sandboxLineAsMeasure: the line in the shape the service views read.
func sandboxLineAsMeasure(s models.ServiceCatalog) []models.MeasureResult {
	items, tickets, _ := sandboxItems(s)
	out := make([]models.MeasureResult, 0, len(items))
	for _, it := range items {
		r := models.MeasureResult{Key: it.Key, ExecutorSub: it.Sub, ClaimedAt: it.Arrived, Status: "queued", Service: s.ID}
		if it.Admitted {
			at := it.Arrived
			if t, ok := tickets[it.Key]; ok && t.AdmittedAt != nil {
				at = *t.AdmittedAt
			}
			r.AdmittedAt, r.Status = &at, "running"
		} else if t, ok := tickets[it.Key]; ok {
			r.HeldReason = t.Reason
		}
		out = append(out, r)
	}
	return out
}

// sandboxTidy ends tickets that left the line, started, or never started.
// Call it holding the line's lock.
func sandboxTidy(s models.ServiceCatalog, holders []sandboxHolder) {
	site := sandboxSiteOf(s)
	now := time.Now()
	held := map[string]bool{}
	for _, h := range holders {
		held[h.key(site)] = true
	}
	var rows []models.SandboxLineTicket
	common.DB.Where("service = ? AND ended = ?", s.ID, false).Find(&rows)
	for _, t := range rows {
		why := ""
		switch {
		case held[t.Key]:
			why = "started"
		case t.AdmittedAt == nil && now.Sub(t.LastSeen) > sandboxLineAlive:
			why = "left the line: nobody asked for it for 90 s"
		case t.AdmittedAt != nil && now.Sub(*t.AdmittedAt) >= sandboxLineStartBy:
			why = "admitted, but the sandbox never appeared"
		default:
			continue
		}
		common.DB.Model(&models.SandboxLineTicket{}).Where("id = ? AND ended = ?", t.ID, false).
			Updates(map[string]any{"ended": true, "ended_at": now, "end_reason": why})
	}
}

// ── The endpoint ────────────────────────────────────────────────────────

type sandboxAdmitBody struct {
	Site string `json:"site"`
	// Report: a heartbeat — the holders only, no create.
	Report bool `json:"report"`
	// Join: the asker waits in line and will ask again (lum.id's Sandboxes
	// page). Without it (SSH, scripts) the answer is the same, but a create
	// that is not admitted leaves no ticket, so it holds no one up.
	Join    bool            `json:"join"`
	Email   string          `json:"email"`
	Name    string          `json:"name"`
	GPUs    int             `json:"gpus"`
	Product string          `json:"product"`
	Fits    bool            `json:"fits"`
	Reason  string          `json:"reason"`
	Free    int             `json:"free"`
	Total   int             `json:"total"`
	Holders []sandboxHolder `json:"holders"`
}

// subsByEmail: lum.id user ids for these emails (lowercased keys).
func subsByEmail(emails []string) map[string]string {
	out := map[string]string{}
	if len(emails) == 0 {
		return out
	}
	var us []models.User
	common.DB.Select("id", "email").Where("LOWER(email) IN ?", emails).Find(&us)
	for _, u := range us {
		out[strings.ToLower(u.Email)] = u.ID
	}
	return out
}

// SandboxAdmit: POST /api/v1/identity/sandbox-admit (X-Sandbox-Role-Secret).
// Answers {admit: true} or {admit: false, waiting|cancelled|refused, words, …}.
// Anything it cannot judge is admitted: the line must never stop a create the
// site would have made without it.
func SandboxAdmit(c *gin.Context) {
	var b sandboxAdmitBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	b.Site = strings.ToLower(strings.TrimSpace(b.Site))
	if !sandboxLineSiteRe.MatchString(b.Site) {
		fail(c, http.StatusBadRequest, 1400, "site required")
		return
	}
	s, found := serviceByIDFresh(sandboxLineIDPrefix + b.Site)
	if !found || !isSandboxLine(s) || !serviceLineOn() {
		ok(c, "", gin.H{"admit": true, "line": false})
		return
	}
	// The site's picture, owners resolved to lum.id users.
	emails := []string{strings.ToLower(strings.TrimSpace(b.Email))}
	for _, h := range b.Holders {
		emails = append(emails, strings.ToLower(strings.TrimSpace(h.Email)))
	}
	subs := subsByEmail(emails)
	for i := range b.Holders {
		b.Holders[i].Sub = subs[strings.ToLower(strings.TrimSpace(b.Holders[i].Email))]
		if len(b.Holders[i].Name) > 64 {
			b.Holders[i].Name = b.Holders[i].Name[:64]
		}
	}
	raw, _ := json.Marshal(b.Holders)
	common.DB.Save(&models.SandboxLineSite{Site: b.Site, Holders: string(raw), Free: b.Free, Total: b.Total, AsOf: time.Now()})

	var out gin.H
	got := withServiceLock(s.ID, 3, func() {
		sandboxTidy(s, b.Holders)
		if b.Report {
			out = gin.H{"ok": true}
			return
		}
		out = sandboxAsk(s, b, subs[emails[0]])
	})
	if !got {
		// Another replica holds the line; admitting is what the site would have done.
		ok(c, "", gin.H{"admit": true, "line": false, "why": "line busy"})
		return
	}
	ok(c, "", out)
}

// sandboxAsk: one create's turn. Holding the line's lock.
func sandboxAsk(s models.ServiceCatalog, b sandboxAdmitBody, sub string) gin.H {
	name := strings.TrimSpace(b.Name)
	if sub == "" || name == "" || len(name) > 64 {
		return gin.H{"admit": true, "line": false} // someone lum.id doesn't know: as before
	}
	key := sandboxLineKey(b.Site, sub, name)
	now := time.Now()

	var told models.SandboxLineTicket
	if common.DB.Where("lkey = ? AND service = ? AND cancel_notice = ?", key, s.ID, true).
		Order("id DESC").First(&told).Error == nil {
		common.DB.Model(&models.SandboxLineTicket{}).Where("id = ?", told.ID).Update("cancel_notice", false)
		return gin.H{"admit": false, "cancelled": true, "key": key, "words": told.EndReason}
	}

	var t models.SandboxLineTicket
	if common.DB.Where("lkey = ? AND service = ? AND ended = ?", key, s.ID, false).First(&t).Error != nil {
		if line := personLimit(sub, s.PerUserLine); b.Join && line > 0 {
			var n int64
			common.DB.Model(&models.SandboxLineTicket{}).
				Where("service = ? AND user_sub = ? AND ended = ? AND admitted_at IS NULL AND last_seen > ?",
					s.ID, sub, false, now.Add(-sandboxLineAlive)).Count(&n)
			if int(n) >= line {
				return gin.H{"admit": false, "refused": true, "key": key,
					"words": fmt.Sprintf("you already have %d GPU sandbox(es) waiting for %s; wait for those, or cancel one",
						n, s.Title)}
			}
		}
		t = models.SandboxLineTicket{Key: key, Service: s.ID, Site: b.Site, UserSub: sub, Name: name, Arrived: now}
	}
	if t.AdmittedAt != nil {
		return gin.H{"admit": true, "line": true, "key": key} // asked again after its turn came: still its turn
	}
	t.GPUs, t.Want, t.Fits, t.LastSeen = b.GPUs, b.Product, b.Fits, now
	t.Reason = ""
	if !b.Fits {
		t.Reason = trimTo(b.Reason, 300)
	}
	if t.ID == 0 && !b.Join {
		// Judged as a new arrival at the end of the line; a ticket only if admitted.
		items, _, _ := sandboxItems(s)
		items = append(items, sbxItem{Key: key, Sub: sub, Want: t.Want, Fits: t.Fits, Arrived: now})
		sup := sandboxSupply(s)
		yes, held := sandboxDecide(items, sup, key)
		if yes {
			t.AdmittedAt = &now
			common.DB.Create(&t)
			return gin.H{"admit": true, "line": true, "key": key}
		}
		info := lineView(lineRowsOfItems(items), sup, key, nil)
		info.Service, info.Title = s.ID, s.Title
		if info.Held == "paused" {
			info.PausedReason = s.PausedReason
		}
		return gin.H{"admit": false, "joined": false, "key": key, "line": info, "held": held,
			"words": sandboxWaitWords(info, held, t.Reason)}
	}
	if t.ID == 0 {
		common.DB.Create(&t)
	} else {
		common.DB.Model(&models.SandboxLineTicket{}).Where("id = ?", t.ID).
			Updates(map[string]any{"gpus": t.GPUs, "want": t.Want, "fits": t.Fits, "last_seen": now, "reason": t.Reason})
	}

	items, _, _ := sandboxItems(s)
	sup := sandboxSupply(s)
	if yes, _ := sandboxDecide(items, sup, key); yes {
		res := common.DB.Model(&models.SandboxLineTicket{}).Where("id = ? AND admitted_at IS NULL", t.ID).
			Update("admitted_at", now)
		if res.Error == nil {
			return gin.H{"admit": true, "line": true, "key": key}
		}
	}
	_, held := sandboxDecide(items, sup, key)
	info := lineView(lineRowsOfItems(items), sup, key, nil)
	info.Service, info.Title = s.ID, s.Title
	if info.Held == "paused" {
		info.PausedReason = s.PausedReason
	}
	return gin.H{"admit": false, "waiting": true, "key": key, "line": info, "held": held,
		"words": sandboxWaitWords(info, held, t.Reason), "retry_after_s": sandboxLineRetryS}
}

func lineRowsOfItems(items []sbxItem) []lineRow {
	out := make([]lineRow, 0, len(items))
	for _, it := range items {
		out = append(out, lineRow{Key: it.Key, Sub: it.Sub, Arrived: it.Arrived, Admitted: it.Admitted})
	}
	return out
}

// sandboxWaitWords: why a create waits, for the person who asked.
func sandboxWaitWords(info lineInfo, held, reason string) string {
	switch held {
	case "paused", "your_quota":
		return serviceLineWords(info)
	case "no_card":
		w := fmt.Sprintf("#%d in line for %s · no GPU you can use is free yet", info.Position, info.Title)
		if reason != "" {
			w += " (" + reason + ")"
		}
		return w
	case "full":
		return fmt.Sprintf("#%d in line for %s · all %d are in use", info.Position, info.Title, info.Capacity)
	}
	return serviceLineWords(info)
}

// ── Views and actions ───────────────────────────────────────────────────

// sandboxTicketByKey: the live ticket behind a line key, if any.
func sandboxTicketByKey(key string) (models.SandboxLineTicket, bool) {
	var t models.SandboxLineTicket
	if !sandboxLineKeyRe.MatchString(key) {
		return t, false
	}
	err := common.DB.Where("lkey = ? AND ended = ?", key, false).Order("id DESC").First(&t).Error
	return t, err == nil
}

// sandboxLineLabels: what a sandbox item says about itself to its owner.
func sandboxLineLabels(sub, key string) (app, workflow, runID string) {
	if t, ok := sandboxTicketByKey(key); ok {
		return "", "GPU sandbox " + t.Name, ""
	}
	for _, s := range serviceCatalog() {
		if !isSandboxLine(s) {
			continue
		}
		site := sandboxSiteOf(s)
		hs, _, _ := sandboxHolders(site)
		for _, h := range hs {
			if h.Sub == sub && h.key(site) == key {
				return "", "GPU sandbox " + h.Name, ""
			}
		}
	}
	return "", "", ""
}

// serviceCancelSandbox: POST /me/services/cancel for a waiting GPU sandbox.
func serviceCancelSandbox(c *gin.Context, sub, key string) {
	t, found := sandboxTicketByKey(key)
	if !found {
		fail(c, http.StatusNotFound, 1404,
			"no waiting GPU sandbox with that key; a running sandbox is deleted on the Sandboxes page")
		return
	}
	s, _ := serviceByID(t.Service)
	if t.UserSub != sub && !serviceCanManage(sub, s) {
		fail(c, http.StatusForbidden, 1403, "only the person who asked for it or the operator can cancel it")
		return
	}
	if t.AdmittedAt != nil {
		fail(c, http.StatusConflict, 1409, "its turn came and it is starting; delete it on the Sandboxes page")
		return
	}
	why := "cancelled in line"
	if sub != t.UserSub {
		why = "cancelled in line by the operator"
	}
	now := time.Now()
	res := common.DB.Model(&models.SandboxLineTicket{}).Where("id = ? AND ended = ? AND admitted_at IS NULL", t.ID, false).
		Updates(map[string]any{"ended": true, "ended_at": now, "end_reason": why, "ended_by": sub, "cancel_notice": true})
	if res.Error != nil || res.RowsAffected == 0 {
		fail(c, http.StatusConflict, 1409, "it started or left the line while you were cancelling it")
		return
	}
	ok(c, "", gin.H{"key": key, "status": "canceled", "words": why})
}

// sandboxMineItems: `sub`'s GPU sandboxes in the lines, waiting and running,
// as /me/services/mine lists them (a sandbox belongs to no app).
func sandboxMineItems(sub string) []gin.H {
	items := []gin.H{}
	for _, s := range serviceCatalog() {
		if !isSandboxLine(s) {
			continue
		}
		all, tickets, hs := sandboxItems(s)
		mineAny := false
		for _, it := range all {
			if it.Sub == sub {
				mineAny = true
				break
			}
		}
		if !mineAny {
			continue
		}
		site := sandboxSiteOf(s)
		names := map[string]string{}
		for _, h := range hs {
			names[h.key(site)] = h.Name
		}
		for k, t := range tickets {
			names[k] = t.Name
		}
		sup := sandboxSupply(s)
		rows := lineRowsOfItems(all)
		for _, it := range all {
			if it.Sub != sub {
				continue
			}
			info := lineView(rows, sup, it.Key, nil)
			info.Service, info.Title = s.ID, s.Title
			if info.Held == "paused" {
				info.PausedReason = s.PausedReason
			}
			status := "queued"
			if it.Admitted {
				status = "running"
			}
			e := gin.H{"key": it.Key, "service": s.ID, "title": s.Title, "status": status,
				"app": "", "workflow": "GPU sandbox " + names[it.Key], "run_id": "", "line": info,
				"sandbox": names[it.Key], "arrived_at": it.Arrived.UTC().Format(time.RFC3339)}
			if !it.Admitted {
				_, held := sandboxDecide(all, sup, it.Key)
				e["words"] = sandboxWaitWords(info, held, tickets[it.Key].Reason)
			}
			items = append(items, e)
		}
	}
	return items
}
