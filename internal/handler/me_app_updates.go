package handler

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// "Update available · v0.10.6 → v0.10.8" (services plan §4): an app installed
// from SOMEONE ELSE's published repo whose published version is newer than the
// installed one. The installed version is the spec the scheduler echoed
// (me_app_specs); the source is the newest finished install intent for that
// name; the published version is the repo's manifest (cached 10 min). An app
// you published yourself says it too, when a newer version of it is published
// than the one installed (2026-12-16: a push from a script or another machine
// left the owner's own install stale, and nothing said so).

type appUpdate struct {
	From string `json:"from"`
	To   string `json:"to"`
	Slug string `json:"slug"`
}

// installSources: installed app name → the slug it was installed from.
// repoSlugRe is one xp.io repo, "<owner>/<name>": each part starts with a
// letter or digit, so neither can be "." or "..".
var repoSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// repoSlugOK says whether s may be pasted into an xp.io /repos/ path. Install
// payloads and an install's manifest are written by the user, so a slug read
// from either is checked before it reaches a URL.
func repoSlugOK(s string) bool {
	return repoSlugRe.MatchString(s) && !strings.Contains(s, "..")
}

func installSources(sub string) map[string]string {
	out := map[string]string{}
	if common.DB == nil {
		return out
	}
	var rows []models.MeAppIntent
	common.DB.Select("payload, created_at").
		Where("user_sub = ? AND action = ? AND status = ?", sub, "install", "done").
		Order("created_at ASC").Limit(500).Find(&rows)
	for _, r := range rows {
		var p struct{ Slug, As string }
		if json.Unmarshal([]byte(r.Payload), &p) != nil || !repoSlugOK(p.Slug) {
			continue
		}
		name := p.As
		if name == "" {
			name = p.Slug[strings.LastIndex(p.Slug, "/")+1:]
		}
		out[name] = p.Slug // newest wins (ascending order)
	}
	return out
}

var publishedVersions = struct {
	sync.Mutex
	m map[string]struct {
		v  string
		at time.Time
	}
}{m: map[string]struct {
	v  string
	at time.Time
}{}}

// publishedVersionOf: a published repo's manifest version, cached; "" unknown.
var publishedVersionOf = func(sub, slug string) string {
	publishedVersions.Lock()
	if e, hit := publishedVersions.m[slug]; hit && time.Since(e.at) < 10*time.Minute {
		publishedVersions.Unlock()
		return e.v
	}
	publishedVersions.Unlock()
	v := ""
	if bearer, err := xpcloudUserJWT(sub); err == nil {
		code, resp, err := xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+slug, bearer, nil)
		if err == nil && code < 300 && resp != nil {
			if m, isMap := resp["manifest"].(map[string]any); isMap {
				v, _ = m["version"].(string)
			}
			if v == "" {
				v, _ = resp["version"].(string)
			}
		}
	}
	publishedVersions.Lock()
	publishedVersions.m[slug] = struct {
		v  string
		at time.Time
	}{v, time.Now()}
	publishedVersions.Unlock()
	return v
}

// installedVersion: the version in the installed spec the scheduler echoed.
func installedVersion(sub, app string) string {
	row := storedAppSpec(sub, app)
	if row == nil {
		return ""
	}
	var doc struct {
		Version any `yaml:"version"`
	}
	if yaml.Unmarshal([]byte(row.SpecYAML), &doc) != nil || doc.Version == nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(specStr(doc.Version), "v"))
}

// versionNewer: b is a later dotted version than a (numeric parts compared;
// a non-numeric part makes the answer false — never claim an update we can't read).
func versionNewer(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := 0, 0
		var err error
		if i < len(pa) {
			if x, err = strconv.Atoi(pa[i]); err != nil {
				return false
			}
		}
		if i < len(pb) {
			if y, err = strconv.Atoi(pb[i]); err != nil {
				return false
			}
		}
		if x != y {
			return y > x
		}
	}
	return false
}

// appUpdatesFor: name → update, for the given installed names (concurrent,
// each source fetched at most once per 10 min).
func appUpdatesFor(sub string, names []string) map[string]*appUpdate {
	sources := installSources(sub)
	out := map[string]*appUpdate{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, name := range names {
		slug := sources[name]
		if slug == "" {
			continue // not installed from a repo
		}
		from := installedVersion(sub, name)
		if from == "" {
			continue
		}
		wg.Add(1)
		go func(name, slug, from string) {
			defer wg.Done()
			to := strings.TrimPrefix(publishedVersionOf(sub, slug), "v")
			if to != "" && versionNewer(from, to) {
				mu.Lock()
				out[name] = &appUpdate{From: from, To: to, Slug: slug}
				mu.Unlock()
			}
		}(name, slug, from)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		// A slow xp.io leaves the rest out this time; the cache fills for next.
	}
	mu.Lock()
	defer mu.Unlock()
	res := make(map[string]*appUpdate, len(out))
	for k, v := range out {
		res[k] = v
	}
	return res
}
