package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

func binRow(action, status, payload string, at time.Time) models.MeAppIntent {
	return models.MeAppIntent{Action: action, Status: status, Payload: payload, CreatedAt: at}
}

func TestDeletedAppsFromIntents(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Hour) }
	// Newest first, as the query returns them.
	rows := []models.MeAppIntent{
		binRow("uninstall", "done", `{"app":"my-serving-lab"}`, h(9)),
		binRow("restore_app", "done", `{"app":"umbrella"}`, h(8)),     // restored: not in the bin
		binRow("uninstall", "failed", `{"app":"quant"}`, h(7)),        // failed delete: still installed
		binRow("uninstall", "pending", `{"app":"pending-app"}`, h(6)), // not gone yet
		binRow("uninstall", "done", `{"app":"umbrella"}`, h(5)),
		binRow("restore_app", "failed", `{"app":"old-lab"}`, h(4)), // failed restore: still binned
		binRow("new_app", "done", `{"name":"my-serving-lab","as":"my-serving-lab","title":"My Serving Lab"}`, h(3)),
		binRow("uninstall", "done", `{"app":"old-lab"}`, h(2)),
		binRow("install", "done", `{"slug":"quant","as":"quant"}`, h(1)),
		binRow("new_app", "done", `{"as":"old-lab","name":"old-lab","title":"Old Lab"}`, h(0)),
	}
	got := deletedAppsFromIntents(rows)
	if len(got) != 2 {
		t.Fatalf("want my-serving-lab and old-lab, got %+v", got)
	}
	if got[0].App != "my-serving-lab" || got[0].Title != "My Serving Lab" || !got[0].DeletedAt.Equal(h(9)) {
		t.Fatalf("first: %+v", got[0])
	}
	if got[1].App != "old-lab" || got[1].Title != "Old Lab" || !got[1].DeletedAt.Equal(h(2)) {
		t.Fatalf("second (a failed restore leaves it in the bin): %+v", got[1])
	}
	// Delete permanently: a done or pending purge leaves the bin; a failed one stays.
	purged := deletedAppsFromIntents([]models.MeAppIntent{
		binRow("purge_app", "done", `{"app":"gone"}`, h(12)),
		binRow("purge_app", "pending", `{"app":"going"}`, h(11)),
		binRow("purge_app", "failed", `{"app":"stuck"}`, h(10)),
		binRow("uninstall", "done", `{"app":"gone"}`, h(3)),
		binRow("uninstall", "done", `{"app":"going"}`, h(2)),
		binRow("uninstall", "done", `{"app":"stuck"}`, h(1)),
	})
	if len(purged) != 1 || purged[0].App != "stuck" {
		t.Fatalf("after purges, only the failed one stays: %+v", purged)
	}
	if out := deletedAppsFromIntents(nil); len(out) != 0 {
		t.Fatalf("empty: %+v", out)
	}
}

// /apps/deleted must route beside /apps/:app/... (gin allows a fixed segment
// next to a parameter); the restore route must still see its :app.
func TestDeletedAppsRouteBesideAppParam(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	hit := ""
	r.GET("/apps/deleted", func(c *gin.Context) { hit = "deleted" })
	r.POST("/apps/:app/restore", func(c *gin.Context) { hit = "restore:" + c.Param("app") })
	r.GET("/apps/:app/ui", func(c *gin.Context) { hit = "ui:" + c.Param("app") })
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/apps/deleted", "deleted"},
		{"POST", "/apps/deleted/restore", "restore:deleted"},
		{"POST", "/apps/my-serving-lab/restore", "restore:my-serving-lab"},
		{"GET", "/apps/x/ui", "ui:x"},
	} {
		hit = ""
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.path, nil))
		if hit != tc.want {
			t.Fatalf("%s %s: got %q want %q", tc.method, tc.path, hit, tc.want)
		}
	}
	_ = http.StatusOK
}
