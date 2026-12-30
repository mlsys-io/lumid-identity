package handler

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// POST /api/v1/internal/app-offers (X-Bridge-Secret) — publishing an app
// registers the services it OFFERS (2026-12-10, operator: "each app in
// marketplace offers its central service"). LumidOS's publish sends the
// app's `modules:` entries that carry `executor:` or `supply:`.
//
// Rules:
//   - An offer on a built-in executor joins THE line of that executor (one line
//     per executor: the catalog row whose executor it is), and only an admin
//     publisher may offer one — the executor is Lumid's supply. The row takes
//     the publisher as its owner and the app's words; its id stays.
//   - An image module with `supply:` gets its own row, "<owner_sub>/<app>.<id>".
//   - Live edits win: a row its owner or the operator changed (edited) keeps its
//     supply and setup; the answer lists it under "kept".
//   - An offer that stops being offered is left as it is (said in notes).

type appOffer struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	About    string `json:"about"`
	Executor string `json:"executor"`
	// Command: an app-command service (round 12): the path of the command in
	// the app's bundle. It gets its own line "<app>.<id>" on the executor
	// app-command. An admin's may be public; anyone else's serves only its own
	// app's workflows (commandOfferFor).
	Command string            `json:"command"`
	Inputs  map[string]string `json:"inputs"`
	Setup   map[string]any    `json:"setup"`
	Supply  map[string]any    `json:"supply"`
	Public  bool              `json:"public"`
}

type appOffersBody struct {
	UserSub string     `json:"user_sub"`
	App     string     `json:"app"`
	Offers  []appOffer `json:"offers"`
}

type offersResult struct {
	Registered []string `json:"registered"`
	Kept       []string `json:"kept"`
	Notes      []string `json:"notes"`
}

func InternalAppOffers(c *gin.Context) {
	var b appOffersBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if b.UserSub == "" || !moduleAppRe.MatchString(b.App) {
		fail(c, http.StatusBadRequest, 1400, "user_sub and app required")
		return
	}
	if len(b.Offers) > 32 {
		fail(c, http.StatusBadRequest, 1400, "at most 32 offers per app")
		return
	}
	res, err := registerOffers(common.DB, b.UserSub, b.App, b.Offers, measureIsAdmin(b.UserSub))
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "save: "+err.Error())
		return
	}
	ok(c, "registered", res)
}

// offerRow builds the catalog row an offer registers as (pure): its id, the
// columns a publish sets, and the supply columns (applied unless edited).
func offerRow(sub, app string, o appOffer, admin bool, rows []models.ServiceCatalog) (
	id string, words, supply map[string]any, why string) {
	if !moduleIDRe.MatchString(o.ID) {
		return "", nil, nil, fmt.Sprintf("offer %q: not a module id", o.ID)
	}
	name := app + "." + o.ID
	title := strings.TrimSpace(o.Title)
	if title == "" {
		title = o.ID
	}
	words = map[string]any{"title": trimTo(title, 120), "about": trimTo(o.About, 1024), "owner_sub": sub, "owner_app": app}
	if o.Executor == appCommandExecutor && o.Command == "" {
		o.Command = o.ID // the command of the module's own name
	}
	if o.Command != "" {
		if o.Executor != "" && o.Executor != appCommandExecutor {
			return "", nil, nil, fmt.Sprintf("%s: a command service runs on %s, not %s", name, appCommandExecutor,
				o.Executor)
		}
		if !admin && o.Public {
			return "", nil, nil, fmt.Sprintf("%s: only apps Lumid publishes (an admin's) may offer a command "+
				"service to other apps; drop public to offer it to this app's own workflows", name)
		}
		if len(o.Inputs) == 0 {
			return "", nil, nil, fmt.Sprintf("%s: a command service declares its inputs (inputs: {name: what it "+
				"is}); only those names are passed to the command, so it was not registered", name)
		}
		id = name
		words["executor"], words["tier"], words["aliases"] = appCommandExecutor, "app", name
		if o.Supply == nil {
			// A new line starts small: two at a time, one per person.
			o.Supply = map[string]any{"capacity": 2, "per_user": map[string]any{"running": 1}}
		}
	} else if o.Executor != "" {
		if !isOfferableExecutor(o.Executor) {
			return "", nil, nil, fmt.Sprintf("%s: %q is not an executor Lumid runs", name, o.Executor)
		}
		if !admin {
			return "", nil, nil, fmt.Sprintf("%s: only Lumid's own apps offer a service on %s; use it instead "+
				"(services: {%s: {use: …}})", name, o.Executor, o.ID)
		}
		for _, r := range rows {
			if r.Tier == "app" && r.Executor == o.Executor {
				id = r.ID
				words["aliases"] = withAlias(r.Aliases, name)
				break
			}
		}
		if id == "" {
			return "", nil, nil, fmt.Sprintf("%s: no line runs %s", name, o.Executor)
		}
	} else {
		if o.Supply == nil {
			return "", nil, nil, fmt.Sprintf("%s: an image module joins a line only with supply", name)
		}
		id = sub + "/" + name
		words["executor"], words["tier"] = "module", "app"
	}
	supply = map[string]any{}
	if o.Supply != nil {
		sup, err := parseModuleSupply(o.ID, o.Supply)
		if err != nil {
			return "", nil, nil, err.Error()
		}
		set := func(col string, v *int) {
			if v != nil {
				supply[col] = *v
			}
		}
		set("capacity", sup.Capacity)
		set("per_user_running", sup.Running)
		set("per_user_daily", sup.Daily)
		set("per_user_line", sup.Line)
	}
	if o.Setup != nil {
		if o.Executor != "" {
			if p := setupProblem(models.ServiceCatalog{Title: title, Executor: o.Executor}, o.Setup); p != "" {
				return "", nil, nil, name + ": " + p
			}
		}
		canon, _ := canonicalJSON(o.Setup)
		if len(canon) > 8<<10 {
			return "", nil, nil, name + ": the setup is at most 8 KiB"
		}
		supply["default_setup"] = canon
	}
	return id, words, supply, ""
}

func registerOffers(db *gorm.DB, sub, app string, offers []appOffer, admin bool) (offersResult, error) {
	res := offersResult{Registered: []string{}, Kept: []string{}, Notes: []string{}}
	if db == nil {
		return res, nil
	}
	var rows []models.ServiceCatalog
	if err := db.Find(&rows).Error; err != nil {
		return res, err
	}
	offered := map[string]bool{}
	for _, o := range offers {
		id, words, supply, why := offerRow(sub, app, o, admin, rows)
		if why != "" {
			res.Notes = append(res.Notes, why)
			continue
		}
		offered[id] = true
		var cur models.ServiceCatalog
		if db.First(&cur, "id = ?", id).Error != nil {
			executor, aliases := "module", id
			if e, has := words["executor"].(string); has && e != "" {
				executor = e
			}
			if a, has := words["aliases"].(string); has && a != "" {
				aliases = a
			}
			row := models.ServiceCatalog{ID: id, Tier: "app", Title: words["title"].(string),
				About: words["about"].(string), Executor: executor, Aliases: aliases, OwnerSub: sub, OwnerApp: app,
				Capacity: 1, PerUserRunning: 1, DefaultSetup: "{}"}
			if err := db.Create(&row).Error; err != nil {
				return res, err
			}
			if err := db.Model(&models.ServiceCatalog{}).Where("id = ?", id).Updates(supply).Error; err != nil {
				return res, err
			}
			res.Registered = append(res.Registered, id)
			continue
		}
		if cur.OwnerSub != "" && cur.OwnerSub != sub {
			res.Notes = append(res.Notes, fmt.Sprintf("%s.%s: %s is offered by another app's owner", app, o.ID, cur.Title))
			continue
		}
		upd := words
		if cur.Edited && len(supply) > 0 {
			res.Kept = append(res.Kept, id)
		} else {
			for k, v := range supply {
				upd[k] = v
			}
		}
		if err := db.Model(&models.ServiceCatalog{}).Where("id = ?", id).Updates(upd).Error; err != nil {
			return res, err
		}
		res.Registered = append(res.Registered, id)
	}
	for _, r := range rows {
		if r.OwnerSub == sub && r.OwnerApp == app && !offered[r.ID] {
			res.Notes = append(res.Notes, fmt.Sprintf("%s is no longer in the app's modules; its line stays as it is", r.Title))
		}
	}
	sort.Strings(res.Notes)
	serviceCatalogCache.drop()
	return res, nil
}

// withAlias adds each comma-separated name to aliases once.
func withAlias(aliases, names string) string {
	have := map[string]bool{}
	var out []string
	for _, a := range strings.Split(aliases+","+names, ",") {
		if a = strings.TrimSpace(a); a != "" && !have[a] {
			have[a] = true
			out = append(out, a)
		}
	}
	return strings.Join(out, ",")
}

func trimTo(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
