package handler

// Read-only views of an app's xp.io repo for Studio's folder pop-up (the ⋯ menu):
//   GET /me/apps/:app/repo/tree?ref=&path=
//   GET /me/apps/:app/repo/commits?ref=&path=&limit=
//   GET /me/apps/:app/repo/commits/:sha?path=
// Identity asks xpcloud as the caller (short-lived user JWT), so xpcloud's own
// visibility rules decide what is readable. Author e-mails never leave identity.

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

var (
	repoRefRe = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,100}$`)
	repoShaRe = regexp.MustCompile(`^[0-9a-fA-F]{4,64}$`)
)

// appRepoSource resolves the caller's app to its xpcloud repo slug ("owner/name") and a bearer.
// A variable so tests can stand in for the live lookups.
var appRepoSource = func(userSub, app string) (slug, bearer string, ok bool) {
	slug, _, _, found := liveRefSource{}.Repo(userSub, app)
	if !found {
		return "", "", false
	}
	b, err := xpcloudUserJWT(userSub)
	if err != nil {
		return "", "", false
	}
	return slug, b, true
}

func cleanRepoPath(p string) (string, bool) {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if len(p) > 300 || strings.Contains(p, "\x00") {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return p, true
}

func cleanRepoRef(r string) (string, bool) {
	if r == "" {
		return "main", true
	}
	if !repoRefRe.MatchString(r) || strings.HasPrefix(r, "-") || strings.Contains(r, "..") {
		return "", false
	}
	return r, true
}

// stripEmails removes author e-mail from a decoded xpcloud commit (or list of them).
func stripEmails(v any) any {
	switch t := v.(type) {
	case map[string]any:
		delete(t, "email")
		for k, x := range t {
			t[k] = stripEmails(x)
		}
	case []any:
		for i, x := range t {
			t[i] = stripEmails(x)
		}
	}
	return v
}

// appRepoGet performs one view. kind: tree | commits | commit.
func appRepoGet(userSub, app, kind, sha string, q url.Values) (int, map[string]any, string) {
	slug, bearer, ok := appRepoSource(userSub, app)
	if !ok {
		return http.StatusNotFound, nil, "app not found"
	}
	ref, ok := cleanRepoRef(q.Get("ref"))
	if !ok {
		return http.StatusBadRequest, nil, "invalid ref"
	}
	path, ok := cleanRepoPath(q.Get("path"))
	if !ok {
		return http.StatusBadRequest, nil, "invalid path"
	}
	base := xpcloudBaseURL() + "/api/v1/repos/" + slug
	var u string
	switch kind {
	case "tree":
		u = base + "/tree/" + url.PathEscape(ref)
		if path != "" {
			u += "/" + (&url.URL{Path: path}).EscapedPath()
		}
	case "commits":
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit < 1 || limit > 100 {
			limit = 30
		}
		v := url.Values{"ref": {ref}, "limit": {strconv.Itoa(limit)}}
		if path != "" {
			v.Set("path", path)
		}
		if off, _ := strconv.Atoi(q.Get("offset")); off > 0 {
			v.Set("offset", strconv.Itoa(off))
		}
		u = base + "/commits?" + v.Encode()
	case "commit":
		if !repoShaRe.MatchString(sha) {
			return http.StatusBadRequest, nil, "invalid sha"
		}
		v := url.Values{"patch": {"1"}}
		if path != "" {
			v.Set("path", path)
		}
		u = base + "/commits/" + sha + "?" + v.Encode()
	default:
		return http.StatusNotFound, nil, "unknown view"
	}
	code, body, err := xpcloudJSON(http.MethodGet, u, bearer, nil)
	if err != nil {
		return http.StatusBadGateway, nil, "xp.io is unreachable"
	}
	if code == http.StatusNotFound {
		return http.StatusNotFound, nil, "not found in the repo"
	}
	if code != http.StatusOK {
		return http.StatusBadGateway, nil, "xp.io answered " + strconv.Itoa(code)
	}
	return http.StatusOK, stripEmails(body).(map[string]any), ""
}

func meAppRepo(kind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userSub, ok := currentUserID(c)
		if !ok {
			fail(c, http.StatusUnauthorized, 1003, "not authenticated")
			return
		}
		app := c.Param("app")
		if !slugRe.MatchString(app) {
			fail(c, http.StatusBadRequest, 1400, "invalid app")
			return
		}
		code, body, msg := appRepoGet(userSub, app, kind, c.Param("sha"), c.Request.URL.Query())
		if code != http.StatusOK {
			fail(c, code, 1000+code, msg)
			return
		}
		ok_(c, "ok", body)
	}
}

// MeAppRepoTree, MeAppRepoCommits, MeAppRepoCommit — the three read-only views.
var (
	MeAppRepoTree    = meAppRepo("tree")
	MeAppRepoCommits = meAppRepo("commits")
	MeAppRepoCommit  = meAppRepo("commit")
)
