package handler

// A Claude Code chat's working branch, cc/<thread>, lives on the app's xp.io repo. Two things keep a
// user's repo from collecting one branch per conversation:
//
//   - deleting the chat removes its branch, and
//   - a sweep (every 6 h) removes branches whose last commit is more than 30 days old and whose chat
//     has not been touched in that time.
//
// Removing never loses work. A branch with nothing ahead of the default branch is deleted; one with
// commits is first kept as the tag archive/cc/<thread> (xpcloud POST .../archive-branch) and then
// deleted, so `git checkout archive/cc/<thread>` brings the commits back. All of it is best effort
// and runs off the request path: it never fails or slows the chat delete.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

var chatBranchRe = regexp.MustCompile(`^cc/chat-[a-f0-9]{16}$`)

const (
	chatBranchSweepEvery = 6 * time.Hour
	chatBranchStaleAfter = 30 * 24 * time.Hour
	chatBranchSweepLock  = "chat-branch-sweep:lock"
	chatBranchSweepMax   = 400 // (user, app) pairs per pass
)

// chatApp is the app a chat is grounded on, read from the chat record alone (no network).
func chatApp(userSub, thread string) string {
	app, _, ok := liveRefSource{}.Chat(userSub, thread)
	if !ok {
		return ""
	}
	return app
}

// chatBranchRepoOf: (owner_sub, repo name) holding an app's repo when it is the caller's own, else
// "" (a non-owner's pushes are refused, so there is no branch of theirs to clean). Makes network calls.
var chatBranchRepoOf = func(userSub, app string) (string, string) {
	slug, ownerSub, _, found := liveRefSource{}.Repo(userSub, app)
	if !found {
		log.Printf("[chat-branch] no repo for app %q of user %.8s; leaving its cc/ branch", app, userSub)
		return "", ""
	}
	if ownerSub != userSub {
		return "", ""
	}
	_, name := splitSlug(slug)
	return ownerSub, name
}

// chatBranchDeleter is a var so tests can stub the final call.
var chatBranchDeleter func(owner, name, branch string) bool = deleteChatBranchOnXpcloud

// chatBranchRetryAfter: a "Continue in terminal" push can land after the chat is deleted (it takes up
// to ~100 s), so the cleanup runs a second time later. A var so tests need not wait.
var chatBranchRetryAfter = 3 * time.Minute

// cleanupChatBranch runs after the chat row is gone, off the request path.
func cleanupChatBranch(userSub, app, thread string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[chat-branch] cleanup of %s panicked: %v", thread, r)
		}
	}()
	if app == "" {
		return
	}
	branch := "cc/" + thread
	// The common case: the app's repo is the user's own, named like the app. Try it directly (one
	// call) before the slower lookup, which also covers an app installed under another name.
	if chatBranchDeleter(userSub, app, branch) {
		return
	}
	owner, name := chatBranchRepoOf(userSub, app)
	if owner == "" || (owner == userSub && name == app) {
		return
	}
	chatBranchDeleter(owner, name, branch)
}

// scheduleChatBranchCleanup cleans now and once more later (see chatBranchRetryAfter).
func scheduleChatBranchCleanup(userSub, app, thread string) {
	go func() {
		cleanupChatBranch(userSub, app, thread)
		time.Sleep(chatBranchRetryAfter)
		cleanupChatBranch(userSub, app, thread)
	}()
}

type xpBranch struct {
	Name  string
	Ahead int
	Date  time.Time // last commit
}

func xpcloudDo(method, u, bearer string, body []byte) (*http.Response, error) {
	var rd *bytes.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if rd != nil {
		req, err = http.NewRequest(method, u, rd)
	} else {
		req, err = http.NewRequest(method, u, nil)
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return (&http.Client{Timeout: 10 * time.Second}).Do(req)
}

func xpReposBase(owner, name string) string {
	return xpcloudBaseURL() + "/api/v1/repos/" + owner + "/" + name
}

// xpListBranches: the repo's branches with ahead-of-default and last-commit date. repoOK is false for
// a repo that does not exist under owner/name (404); err covers everything else that went wrong.
func xpListBranches(owner, name, bearer string) (bs []xpBranch, repoOK bool, err error) {
	resp, err := xpcloudDo("GET", xpReposBase(owner, name)+"/branches", bearer, nil)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	var doc struct {
		Branches []struct {
			Name       string `json:"name"`
			Ahead      int    `json:"ahead"`
			LastCommit struct {
				Date string `json:"date"`
			} `json:"last_commit"`
		} `json:"branches"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&doc) != nil {
		return nil, true, errHTTP(resp.StatusCode)
	}
	for _, b := range doc.Branches {
		t, _ := time.Parse(time.RFC3339, b.LastCommit.Date)
		bs = append(bs, xpBranch{Name: b.Name, Ahead: b.Ahead, Date: t})
	}
	return bs, true, nil
}

type errHTTP int

func (e errHTTP) Error() string { return "HTTP " + http.StatusText(int(e)) }

// removeCcBranch takes a branch off the repo without losing commits: nothing ahead -> delete;
// otherwise tag it as archive/<branch> first (xpcloud does both in one call).
func removeCcBranch(owner, name, bearer string, b xpBranch) {
	if b.Ahead > 0 {
		body, _ := json.Marshal(map[string]string{"branch": b.Name})
		resp, err := xpcloudDo("POST", xpReposBase(owner, name)+"/archive-branch", bearer, body)
		if err != nil {
			log.Printf("[chat-branch] archive %s/%s %s: %v", owner, name, b.Name, err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
			log.Printf("[chat-branch] archive %s/%s %s: HTTP %d", owner, name, b.Name, resp.StatusCode)
		}
		return
	}
	resp, err := xpcloudDo("DELETE", xpReposBase(owner, name)+"/branches/"+url.PathEscape(b.Name), bearer, nil)
	if err != nil {
		log.Printf("[chat-branch] delete %s/%s %s: %v", owner, name, b.Name, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound { // 404: gone already
		log.Printf("[chat-branch] delete %s/%s %s: HTTP %d", owner, name, b.Name, resp.StatusCode)
	}
}

// deleteChatBranchOnXpcloud removes one branch (archiving it first when it carries commits). It reports
// whether the repo owner/name exists, so the caller knows whether to look elsewhere.
func deleteChatBranchOnXpcloud(owner, name, branch string) bool {
	bearer, err := xpcloudOwnerBearer(owner)
	if err != nil {
		log.Printf("[chat-branch] no bearer for %.8s: %v", owner, err)
		return true
	}
	bs, repoOK, err := xpListBranches(owner, name, bearer)
	if !repoOK {
		return false
	}
	if err != nil {
		log.Printf("[chat-branch] list %s/%s: %v; leaving %s", owner, name, err, branch)
		return true
	}
	for _, b := range bs {
		if b.Name == branch {
			removeCcBranch(owner, name, bearer, b)
			break
		}
	}
	return true
}

// ── the sweep ────────────────────────────────────────────────────────────────

type chatAppPair struct{ UserSub, App string }

// chatBranchPairs: every (user, app) that has a chat on an app. A var so tests can stub it.
var chatBranchPairs = func() []chatAppPair {
	var rows []chatAppPair
	common.DB.Model(&models.MeChat{}).Where("app <> ''").
		Select("DISTINCT user_sub, app").Limit(chatBranchSweepMax).Scan(&rows)
	return rows
}

// chatTouchedAt: when the chat was last updated; ok=false when no such chat exists any more.
var chatTouchedAt = func(userSub, thread string) (time.Time, bool) {
	var c models.MeChat
	if err := common.DB.Select("updated_at").Where("id = ? AND user_sub = ?", thread, userSub).
		First(&c).Error; err != nil {
		return time.Time{}, false
	}
	return c.UpdatedAt, true
}

// sweepChatBranches archives or deletes stale cc/chat-* branches of every (user, app) pair. Returns
// how many branches it removed.
func sweepChatBranches(now time.Time) int {
	removed := 0
	for _, p := range chatBranchPairs() {
		owner, name := p.UserSub, p.App
		bearer, err := xpcloudOwnerBearer(owner)
		if err != nil {
			continue
		}
		bs, repoOK, err := xpListBranches(owner, name, bearer)
		if !repoOK {
			o, n := chatBranchRepoOf(p.UserSub, p.App)
			if o == "" {
				continue
			}
			owner, name = o, n
			if bs, repoOK, err = xpListBranches(owner, name, bearer); !repoOK {
				continue
			}
		}
		if err != nil {
			continue
		}
		for _, b := range bs {
			if !chatBranchRe.MatchString(b.Name) || b.Date.IsZero() || now.Sub(b.Date) < chatBranchStaleAfter {
				continue
			}
			if t, ok := chatTouchedAt(p.UserSub, b.Name[len("cc/"):]); ok && now.Sub(t) < chatBranchStaleAfter {
				continue // the chat is still in use
			}
			removeCcBranch(owner, name, bearer, b)
			removed++
		}
		time.Sleep(100 * time.Millisecond) // be gentle with xpcloud
	}
	return removed
}

// StartChatBranchSweep runs the sweep every chatBranchSweepEvery. One replica per pass (Redis lock).
func StartChatBranchSweep() {
	go func() {
		time.Sleep(10 * time.Minute)
		t := time.NewTicker(chatBranchSweepEvery)
		defer t.Stop()
		for {
			runChatBranchSweepOnce()
			<-t.C
		}
	}()
}

func runChatBranchSweepOnce() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[chat-branch] sweep panicked: %v", r)
		}
	}()
	if common.DB == nil {
		return
	}
	if common.Redis != nil {
		ok, err := common.Redis.SetNX(context.Background(), chatBranchSweepLock, "1", chatBranchSweepEvery-time.Minute).Result()
		if err != nil || !ok {
			return
		}
	}
	if n := sweepChatBranches(time.Now().UTC()); n > 0 {
		log.Printf("[chat-branch] sweep removed %d stale cc/ branch(es)", n)
	}
}
