package handler

// installed_at on /me/apps cards: when the person's CURRENT install completed.
// lumid-ui's guide anchors "this take" on it (lib/guide guideAnchor), so it must
// move on an uninstall + re-install and must NOT move when "Make my copy"
// switches the install to a fork in place.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

func doneAt(r models.MeAppIntent, at time.Time) models.MeAppIntent {
	r.CompletedAt = &at
	r.CreatedAt = at.Add(-30 * time.Second)
	return r
}

func TestInstalledAtFromIntents(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	fork := doneAt(intentRow("install", "app", "done", 0), at(30))
	fork.Payload = `{"slug":"user-A/app","as":"app","fork_of":"owner-sub/app"}`
	badDone := doneAt(intentRow("install", "app", "done", 0), at(40))
	badDone.Result = `{"ok":true,"data":{"status":409,"error":"app already installed"}}`
	noTime := intentRow("install", "app", "done", 0)

	tests := []struct {
		name string
		rows []models.MeAppIntent // newest first
		want string               // "" = absent
	}{
		{"one install", []models.MeAppIntent{doneAt(intentRow("install", "app", "done", 0), at(0))},
			"2026-12-20T09:00:00Z"},
		{"a re-install after an uninstall gets the new time", []models.MeAppIntent{
			doneAt(intentRow("install", "app", "done", 0), at(60)),
			doneAt(intentRow("uninstall", "app", "done", 0), at(50)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T10:00:00Z"},
		{"a fork switched in place keeps the install's time", []models.MeAppIntent{
			fork, doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T09:00:00Z"},
		{"a fork after a re-install keeps the re-install's time", []models.MeAppIntent{
			fork,
			doneAt(intentRow("install", "app", "done", 0), at(20)),
			doneAt(intentRow("uninstall", "app", "done", 0), at(10)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T09:20:00Z"},
		{"a failed uninstall removed nothing", []models.MeAppIntent{
			doneAt(intentRow("uninstall", "app", "failed", 0), at(10)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T09:00:00Z"},
		{"a refused or failed re-install is not an install", []models.MeAppIntent{
			badDone,
			doneAt(intentRow("install", "app", "failed", 0), at(35)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T09:00:00Z"},
		{"a pending install has no time yet", []models.MeAppIntent{intentRow("install", "app", "pending", 0)}, ""},
		{"uninstalled", []models.MeAppIntent{
			doneAt(intentRow("uninstall", "app", "done", 0), at(10)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, ""},
		{"a restore after an uninstall is the install now", []models.MeAppIntent{
			doneAt(intentRow("restore_app", "app", "done", 0), at(30)),
			doneAt(intentRow("uninstall", "app", "done", 0), at(10)),
			doneAt(intentRow("install", "app", "done", 0), at(0)),
		}, "2026-12-20T09:30:00Z"},
		{"the deciding row has no completed_at: unknown, not zero", []models.MeAppIntent{
			doneAt(intentRow("install", "app", "done", 0), at(60)),
			doneAt(intentRow("uninstall", "app", "done", 0), at(50)),
			noTime,
		}, "2026-12-20T10:00:00Z"},
		{"only an untimed install: absent", []models.MeAppIntent{noTime}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := installedAtFromIntents(tc.rows)["app"]
			if tc.want == "" {
				if ok {
					t.Fatalf("want absent, got %v", got)
				}
				return
			}
			if !ok || got.Format(time.RFC3339) != tc.want {
				t.Fatalf("got %v (present %v), want %s", got, ok, tc.want)
			}
		})
	}
}

// The handler: the card says it in RFC3339 UTC, and a card without one omits the key.
func TestMeAppsListCarriesInstalledAt(t *testing.T) {
	db := setupSeriesDB(t)
	if err := db.AutoMigrate(&models.MeAppSpec{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	xp := httptest.NewServer(http.NotFoundHandler())
	defer xp.Close()
	t.Setenv("XPCLOUD_URL", xp.URL)
	t.Setenv("LUMID_OPERATOR_HOME", t.TempDir())

	sub := fmt.Sprintf("instat-%d", time.Now().UnixNano())
	pat := "rm_pat_live_" + sub
	sum := sha256.Sum256([]byte(pat))
	if err := db.Create(&models.Token{ID: sub, UserID: sub, Prefix: "rm_pat_", Hash: hex.EncodeToString(sum[:]),
		HashAlg: "sha256", Source: "legacy-lqa"}).Error; err != nil {
		t.Fatalf("seed token: %v", err)
	}
	// A pod in UTC+8 must still answer in UTC.
	inst := time.Date(2026, 12, 20, 17, 4, 5, 0, time.FixedZone("+08", 8*3600))
	for i, r := range []models.MeAppIntent{
		{ID: sub + "-1", Action: "install", Payload: `{"slug":"owner/onboarding"}`, Status: "done", CompletedAt: &inst,
			CreatedAt: inst.Add(-time.Minute)},
		{ID: sub + "-2", Action: "install", Payload: `{"slug":"owner/other"}`, Status: "pending",
			CreatedAt: time.Now()},
	} {
		r.UserSub = sub
		if err := db.Create(&r).Error; err != nil {
			t.Fatalf("seed intent %d: %v", i, err)
		}
	}
	t.Cleanup(func() {
		db.Where("id = ?", sub).Delete(&models.Token{})
		db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{})
	})

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/apps", MeAppsList)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me/apps", nil)
	req.Header.Set("Authorization", "Bearer "+pat)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /me/apps: %d %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Apps []map[string]any `json:"apps"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	cards := map[string]map[string]any{}
	for _, c := range env.Data.Apps {
		cards[c["name"].(string)] = c
	}
	if got := cards["onboarding"]["installed_at"]; got != "2026-12-20T09:04:05Z" {
		t.Fatalf("onboarding installed_at = %v (cards %v)", got, env.Data.Apps)
	}
	if c, ok := cards["other"]; !ok || c["status"] != "installing" {
		t.Fatalf("other card = %v", c)
	} else if _, has := c["installed_at"]; has {
		t.Fatalf("an installing card must omit installed_at: %v", c)
	}
}
