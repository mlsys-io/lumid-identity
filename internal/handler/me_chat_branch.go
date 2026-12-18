package handler

// Deleting a Claude Code chat also deletes its working branch, cc/<thread>, on the app's xp.io repo,
// so a user's repo does not collect one branch per conversation. Best effort: it never fails or
// slows the chat delete, and it only removes a branch that has nothing of its own on it (no commits
// ahead of the default branch). A branch with unmerged work is left for its owner.

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"time"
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
var chatBranchDeleter = deleteChatBranchOnXpcloud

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
	owner, name := chatBranchRepoOf(userSub, app)
	if owner == "" {
		return
	}
	chatBranchDeleter(owner, name, "cc/"+thread)
}

func xpcloudDo(method, u, bearer string) (*http.Response, error) {
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	return (&http.Client{Timeout: 10 * time.Second}).Do(req)
}

func deleteChatBranchOnXpcloud(owner, name, branch string) {
	bearer, err := xpcloudOwnerBearer(owner)
	if err != nil {
		log.Printf("[chat-branch] no bearer for %.8s: %v", owner, err)
		return
	}
	base := xpcloudBaseURL() + "/api/v1/repos/" + owner + "/" + name + "/branches"
	// Look first: only a branch with nothing ahead of the default branch is safe to remove.
	resp, err := xpcloudDo("GET", base, bearer)
	if err != nil {
		log.Printf("[chat-branch] list %s/%s: %v", owner, name, err)
		return
	}
	var doc struct {
		Branches []struct {
			Name  string `json:"name"`
			Ahead int    `json:"ahead"`
		} `json:"branches"`
	}
	ok := resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&doc) == nil
	resp.Body.Close()
	if !ok {
		log.Printf("[chat-branch] list %s/%s: HTTP %d; leaving %s", owner, name, resp.StatusCode, branch)
		return
	}
	found := false
	for _, b := range doc.Branches {
		if b.Name != branch {
			continue
		}
		found = true
		if b.Ahead > 0 {
			log.Printf("[chat-branch] %s/%s %s has %d unmerged commit(s); leaving it", owner, name, branch, b.Ahead)
			return
		}
	}
	if !found {
		return
	}
	resp, err = xpcloudDo("DELETE", base+"/"+url.PathEscape(branch), bearer)
	if err != nil {
		log.Printf("[chat-branch] delete %s/%s %s: %v", owner, name, branch, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[chat-branch] delete %s/%s %s: HTTP %d", owner, name, branch, resp.StatusCode)
	}
}
