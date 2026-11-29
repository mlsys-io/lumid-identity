package handler

import (
	"strings"
	"testing"
)

// A brand-new app (POST /me/apps/new → a `new_app` intent) must be writable by
// its owner: ownerWriteTarget routes cross-node owner edits through the names
// tenantInstalledAppNames returns, and that list used to read `install` rows
// only, so a fresh app's every edit failed 403 "operator-shared (read-only)".
func TestNewAppCountsAsInstalledForOwnerWrites(t *testing.T) {
	block := fnBlock(t, "me_workflows.go", "tenantInstalledAppNames")
	if !strings.Contains(block, `"new_app"`) {
		t.Fatal(`tenantInstalledAppNames must count completed "new_app" intents as installs`)
	}
	if !strings.Contains(block, `"install"`) {
		t.Fatal(`tenantInstalledAppNames must still count "install" intents`)
	}
	// The new-app intent carries the app name where installAppName reads it.
	if got := installAppName(map[string]any{"as": "my-serving-lab", "name": "my-serving-lab"}); got != "my-serving-lab" {
		t.Fatalf("installAppName(new_app payload) = %q", got)
	}
}
