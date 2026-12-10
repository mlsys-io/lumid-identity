package handler

import (
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

// GET /me/marketplace/services?slug=<owner>/<name> — what a published app
// OFFERS (its catalog lines, as /me/services shows them) and what it USES (its
// spec's `services:` aliases, each with the app's setup and the service's own
// defaults and inputs), for the marketplace page and the install dialog
// (services plan §4). A spec that can't be read gives empty lists, never a 500.
func MeMarketplaceServices(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	slug := strings.TrimSpace(c.Query("slug"))
	owner, name, found := strings.Cut(slug, "/")
	if !found || !moduleOwnerRe.MatchString(owner) || !moduleAppRe.MatchString(name) {
		fail(c, http.StatusBadRequest, 1400, "slug is <owner>/<app>")
		return
	}
	offers := []gin.H{}
	for _, s := range serviceCatalog() {
		if s.Tier == "app" && s.OwnerSub == owner && s.OwnerApp == name {
			offers = append(offers, serviceView(s, sub, serviceActiveRows(s.ID)))
		}
	}
	uses := []gin.H{}
	if spec, ok := moduleSpecSource(sub, owner, name); ok {
		uses = specServiceUses(sub, spec)
	}
	ok(c, "", gin.H{"slug": slug, "offers": offers, "uses": uses})
}

// specServiceUses: one entry per `services:` alias, resolved where lum.id
// knows the service (a catalog line, else a module it can read).
func specServiceUses(sub string, spec []byte) []gin.H {
	var doc map[string]any
	out := []gin.H{}
	if yaml.Unmarshal(spec, &doc) != nil {
		return out
	}
	m := asMap(doc["services"])
	aliases := make([]string, 0, len(m))
	for a := range m {
		aliases = append(aliases, a)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		e := asMap(m[alias])
		if e == nil {
			continue
		}
		use := strings.TrimSpace(specStr(e["use"]))
		item := gin.H{"alias": alias, "use": use}
		if st := asMap(e["setup"]); st != nil {
			item["setup"] = st
		} else {
			item["setup"] = map[string]any{}
		}
		if row, known := catalogFor(use); known {
			item["service_id"], item["title"], item["offered_by_app"] = row.ID, row.Title, row.OwnerApp
			if st := decodeSetup(row.DefaultSetup); st != nil {
				item["default_setup"] = st
			} else {
				item["default_setup"] = map[string]any{}
			}
			if inst, ok := measureRegistry[row.Executor]; ok {
				item["inputs"] = inst.Inputs
			}
		}
		if _, has := item["inputs"]; !has {
			if mod, _, isModule, refusal := resolveModule(sub, use, ""); isModule && refusal == nil {
				if mod.Executor != "" {
					item["inputs"] = measureRegistry[mod.Executor].Inputs
				} else {
					item["inputs"] = mod.Inputs
				}
				if _, has := item["title"]; !has {
					item["title"] = mod.Title
				}
				if _, has := item["offered_by_app"]; !has {
					_, app, _, _ := parseModuleName(use)
					item["offered_by_app"] = app
				}
				if _, has := item["default_setup"]; !has && mod.Setup != nil {
					item["default_setup"] = mod.Setup
				}
			}
		}
		out = append(out, item)
	}
	return out
}
