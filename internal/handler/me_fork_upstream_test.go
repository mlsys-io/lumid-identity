package handler

import (
	"testing"
	"time"

	"lumid_identity/models"
)

// The upstream of an installed app is the slug the person installed, before
// manifest lineage or the showcase owner. Found 2026-12-19: a student's copy
// of onboarding (published by 4886ae45-…) resolved to the showcase owner, so
// "Make my own copy" and refs/resolve pointed at the wrong repo.
func TestAppUpstreamIsTheInstalledSlug(t *testing.T) {
	db := setupClaudePoolTestDB(t) // skips without TEST_MYSQL_DSN
	const user = "u-fork-up-1"
	t.Cleanup(func() { db.Where("user_sub = ?", user).Delete(&models.MeAppIntent{}) })
	db.Where("user_sub = ?", user).Delete(&models.MeAppIntent{})

	showcase := "a3f48236-ffe9-4fb9-9548-6e044d5cd9c7/onboarding"
	if got := appUpstreamSlug(user, "onboarding"); got != showcase {
		t.Fatalf("no install record: %q, want the showcase fallback", got)
	}
	db.Create(&models.MeAppIntent{ID: "i-fork-up-1", UserSub: user, Action: "install", Status: "done",
		Payload: `{"slug":"4886ae45-8471-4e6d-87a5-b8e8257ad112/onboarding"}`, CreatedAt: time.Now().Add(-time.Hour)})
	if got := appUpstreamSlug(user, "onboarding"); got != "4886ae45-8471-4e6d-87a5-b8e8257ad112/onboarding" {
		t.Fatalf("installed from its publisher: %q", got)
	}
	// Once the person installs their own copy, their copy is not its own upstream.
	db.Create(&models.MeAppIntent{ID: "i-fork-up-2", UserSub: user, Action: "install", Status: "done",
		Payload: `{"slug":"` + user + `/onboarding","as":"onboarding"}`, CreatedAt: time.Now()})
	if got := appUpstreamSlug(user, "onboarding"); got != showcase {
		t.Fatalf("own copy installed: %q, want the lineage/showcase path", got)
	}
	// Removed B/foo, then made their own foo: the old install no longer says where foo came from.
	db.Create(&models.MeAppIntent{ID: "i-fork-up-3", UserSub: user, Action: "install", Status: "done",
		Payload: `{"slug":"b-owner/foo"}`, CreatedAt: time.Now().Add(-2 * time.Hour)})
	if got := appUpstreamSlug(user, "foo"); got != "b-owner/foo" {
		t.Fatalf("installed foo: %q", got)
	}
	db.Create(&models.MeAppIntent{ID: "i-fork-up-4", UserSub: user, Action: "new_app", Status: "done",
		Payload: `{"as":"foo"}`, CreatedAt: time.Now().Add(-time.Hour)})
	if got := appUpstreamSlug(user, "foo"); got != "a3f48236-ffe9-4fb9-9548-6e044d5cd9c7/foo" {
		t.Fatalf("made their own foo after installing b-owner/foo: %q", got)
	}
}
