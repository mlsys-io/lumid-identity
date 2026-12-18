package handler

// Deleting a Claude Code chat also deletes its working branch, cc/<thread>, on the app's xp.io repo,
// so a user's repo does not collect one branch per conversation. Best effort: a missing branch, a
// repo the user does not own, or xpcloud being down never fails the chat delete.

import (
	"log"
	"net/http"
	"net/url"
	"time"
)

// chatBranchRepo: (owner_sub, repo name) holding the chat's branch, or "" when the chat is a
// general chat, has no app, or the app's repo is not the caller's own (a non-owner's pushes are
// refused, so there is no branch of theirs to clean).
func chatBranchRepo(userSub, thread string) (string, string) {
	app, _, ok := liveRefSource{}.Chat(userSub, thread)
	if !ok || app == "" {
		return "", ""
	}
	slug, ownerSub, _, found := liveRefSource{}.Repo(userSub, app)
	if !found || ownerSub != userSub {
		return "", ""
	}
	_, name := splitSlug(slug)
	return ownerSub, name
}

// chatBranchDeleter is a var so tests can stub the call.
var chatBranchDeleter = deleteChatBranchOnXpcloud

func deleteChatBranchOnXpcloud(owner, name, branch string) {
	bearer, err := xpcloudOwnerBearer(owner)
	if err != nil {
		return
	}
	u := xpcloudBaseURL() + "/api/v1/repos/" + owner + "/" + name + "/branches/" + url.PathEscape(branch)
	req, err := http.NewRequest("DELETE", u, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		log.Printf("[chat-branch] delete %s/%s %s: %v", owner, name, branch, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		log.Printf("[chat-branch] delete %s/%s %s: HTTP %d", owner, name, branch, resp.StatusCode)
	}
}
