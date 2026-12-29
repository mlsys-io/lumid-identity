package handler

// App templates and agents (round 12, contract C1, 2026-12-14).
//
// A published app's spec may declare `agents:` (the app's own no-code agents:
// model + prompt + cards, versioned) and `templates:` (starting points for New
// app — "Analyst agent on MBB cases"):
//
//	agents:
//	  analyst:
//	    title: My analyst
//	    model: claude-sonnet-4-6          # one MEASURE_LLM_MODELS accepts
//	    prompt: agents/analyst/prompt.md
//	    cards: [agents/analyst/cards/structure.md]
//	    version: 1
//
//	templates:
//	  - id: analyst-agent
//	    title: Analyst agent on MBB cases
//	    about: Build an analyst and grade it on MBB's cases.
//	    dir: templates/analyst-agent      # the new app's files, in the offering app
//	    data: …                           # as the app declares it
//	    fields:                           # what the New-app form asks
//	      - {name: agents.analyst.title, label: Agent name, default: My analyst}
//	      - {name: agents.analyst.model, label: Model, default: claude-sonnet-4-6, choices: [claude-sonnet-4-6]}
//
// GET /me/app-templates lists the templates of the apps an admin published, as
// declared plus app/owner (from the public module index, which already reads
// every published spec). POST /me/apps/new {title, template: {app, owner?, id},
// fields: {<path>: value}} queues the usual new_app intent with template
// {app, owner, id} and fields (every declared field: the value given or its
// default); the scheduler (LumidOS) builds the app from the template's dir.

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	maxAgentCards    = 32
	maxSpecTemplates = 16
)

var agentIDRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// specRelPathOK: a path inside the app's bundle.
func specRelPathOK(p string) bool {
	if p == "" || len(p) > 256 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\n\r\x00") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "" {
			return false
		}
	}
	return true
}

func llmModelAccepted(model string) bool {
	for _, m := range llmAcceptedModels() {
		if m == model {
			return true
		}
	}
	return false
}

// agentError checks one agent mapping. where names it in the words ("agent
// analyst", "template x's agent"); needPrompt: a spec agent must have one.
func agentError(where string, a map[string]any, needModel bool) error {
	if a == nil {
		return fmt.Errorf("%s: write it as {title, model, prompt, cards}", where)
	}
	if t := specStr(a["title"]); len(t) > 120 {
		return fmt.Errorf("%s: the title is at most 120 characters", where)
	}
	model := strings.TrimSpace(specStr(a["model"]))
	switch {
	case model == "" && needModel:
		return fmt.Errorf("%s: model is required (one of %s)", where, strings.Join(llmAcceptedModels(), ", "))
	case model != "" && !llmModelAccepted(model):
		return fmt.Errorf("%s: model %q is not one the pooled model line serves (%s)", where, model,
			strings.Join(llmAcceptedModels(), ", "))
	}
	prompt := strings.TrimSpace(specStr(a["prompt"]))
	if prompt == "" {
		return fmt.Errorf("%s: prompt is required (the path of its prompt file in the app, e.g. "+
			"agents/analyst/prompt.md)", where)
	}
	if !specRelPathOK(prompt) {
		return fmt.Errorf("%s: prompt %q must be a path inside the app (no leading /, no ..)", where, prompt)
	}
	if raw, has := a["cards"]; has && raw != nil {
		list := asList(raw)
		if list == nil {
			return fmt.Errorf("%s: cards is a list of card files in the app", where)
		}
		if len(list) > maxAgentCards {
			return fmt.Errorf("%s: at most %d cards", where, maxAgentCards)
		}
		seen := map[string]bool{}
		for i, x := range list {
			p, isStr := x.(string)
			p = strings.TrimSpace(p)
			switch {
			case !isStr || !specRelPathOK(p):
				return fmt.Errorf("%s: card %d must be a path inside the app (no leading /, no ..)", where, i+1)
			case seen[p]:
				return fmt.Errorf("%s: card %s is listed twice", where, p)
			}
			seen[p] = true
		}
	}
	if raw, has := a["version"]; has && raw != nil {
		f, isNum := moduleNumber(raw)
		if !isNum || f < 1 || f != float64(int(f)) {
			return fmt.Errorf("%s: version is a whole number from 1 (Keep moves it on)", where)
		}
	}
	return nil
}

// specAgentsError is the save-time check of `agents:` (LumidOS's spec check
// says the same).
func specAgentsError(doc map[string]any) error {
	raw, has := doc["agents"]
	if !has || raw == nil {
		return nil
	}
	m := asMap(raw)
	if m == nil {
		return errors.New("agents is a mapping of an agent id to {title, model, prompt, cards, version}")
	}
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if !agentIDRe.MatchString(id) {
			return fmt.Errorf("agent %q: its id must be a short slug (lowercase letters, digits, _ or -)", id)
		}
		if err := agentError("agent "+id, asMap(m[id]), true); err != nil {
			return err
		}
	}
	return nil
}

// appTemplate is one validated `templates:` entry; Declared is the entry as
// the app wrote it (the listing returns it so).
type appTemplate struct {
	ID       string
	Fields   []templateField
	Declared map[string]any
}

// templateField is one thing the New-app form asks: a spec key path the new
// app's spec gets (e.g. agents.analyst.model), its label, default and choices.
type templateField struct {
	Name    string
	Default any
	Choices []any
}

var templateFieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}(\.[A-Za-z_][A-Za-z0-9_-]{0,63}){0,7}$`)

func plainValue(v any) bool {
	switch v.(type) {
	case string, bool, int, int64, uint64, float64:
		return true
	}
	return false
}

// specTemplates parses `templates:` (a list, or a mapping of id → entry):
// {id, title, about, dir, data, fields: [{name, label, default, choices?}]}.
func specTemplates(doc map[string]any) ([]appTemplate, error) {
	raw, has := doc["templates"]
	if !has || raw == nil {
		return nil, nil
	}
	var entries []map[string]any
	if m := asMap(raw); m != nil {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e := asMap(m[k])
			if e == nil {
				return nil, fmt.Errorf("template %s: write it as {title, about, dir, data, fields}", k)
			}
			cp := map[string]any{"id": k}
			for kk, v := range e {
				cp[kk] = v
			}
			entries = append(entries, cp)
		}
	} else if list := asList(raw); list != nil {
		for i, x := range list {
			e := asMap(x)
			if e == nil {
				return nil, fmt.Errorf("templates[%d] must be a mapping {id, title, about, dir, data, fields}", i)
			}
			entries = append(entries, e)
		}
	} else {
		return nil, errors.New("templates is a list of {id, title, about, dir, data, fields}")
	}
	if len(entries) > maxSpecTemplates {
		return nil, fmt.Errorf("at most %d templates", maxSpecTemplates)
	}
	seen := map[string]bool{}
	var out []appTemplate
	for _, e := range entries {
		id := strings.TrimSpace(specStr(e["id"]))
		title := strings.TrimSpace(specStr(e["title"]))
		switch {
		case !moduleIDRe.MatchString(id):
			return nil, fmt.Errorf("template %q: its id must be a short slug (lowercase letters, digits, _ or -)", id)
		case seen[id]:
			return nil, fmt.Errorf("template %s is declared twice", id)
		case title == "" || len(title) > 120:
			return nil, fmt.Errorf("template %s: a title of 1 to 120 characters is required", id)
		case len(specStr(e["about"])) > 1024:
			return nil, fmt.Errorf("template %s: about is at most 1024 characters", id)
		}
		seen[id] = true
		if dir, has := e["dir"]; has && dir != nil {
			if d := strings.TrimRight(strings.TrimSpace(specStr(dir)), "/"); !specRelPathOK(d) {
				return nil, fmt.Errorf("template %s: dir %q must be a folder inside the app (no leading /, no ..)", id, d)
			}
		}
		t := appTemplate{ID: id, Declared: e}
		if raw, has := e["fields"]; has && raw != nil {
			list := asList(raw)
			if list == nil {
				return nil, fmt.Errorf("template %s: fields is a list of {name, label, default, choices}", id)
			}
			names := map[string]bool{}
			for i, x := range list {
				f := asMap(x)
				if f == nil {
					return nil, fmt.Errorf("template %s: field %d is {name, label, default, choices}", id, i+1)
				}
				tf := templateField{Name: strings.TrimSpace(specStr(f["name"])), Default: f["default"]}
				switch {
				case !templateFieldRe.MatchString(tf.Name):
					return nil, fmt.Errorf("template %s: field %d's name %q must be a spec key path like "+
						"agents.analyst.model", id, i+1, tf.Name)
				case names[tf.Name]:
					return nil, fmt.Errorf("template %s: field %s is declared twice", id, tf.Name)
				case len(specStr(f["label"])) > 120:
					return nil, fmt.Errorf("template %s: field %s's label is at most 120 characters", id, tf.Name)
				case tf.Default != nil && !plainValue(tf.Default):
					return nil, fmt.Errorf("template %s: field %s's default is a plain text, number or true/false", id, tf.Name)
				}
				names[tf.Name] = true
				if c, has := f["choices"]; has && c != nil {
					choices := asList(c)
					if choices == nil || len(choices) == 0 || len(choices) > 64 {
						return nil, fmt.Errorf("template %s: field %s's choices is a list of 1 to 64 values", id, tf.Name)
					}
					for _, ch := range choices {
						if !plainValue(ch) {
							return nil, fmt.Errorf("template %s: field %s's choices are plain texts, numbers or true/false", id, tf.Name)
						}
					}
					tf.Choices = choices
				}
				t.Fields = append(t.Fields, tf)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

func specTemplatesError(doc map[string]any) error {
	_, err := specTemplates(doc)
	return err
}

// ── Templates that ship with LumidOS ─────────────────────────────────────

// builtinTemplateApp stands where a published app's name stands. No app can
// take it: a published template always has an owner, a built-in one never.
const builtinTemplateApp = "lumid"

// builtinTemplates are starters of LumidOS itself (sdk/apps/templates/
// autoresearch/<id>), so there is no published app to read them from. The
// scheduler makes them by id. private_repo asks New app to publish the new app
// privately at once: a Workspace is written through its git repository.
var builtinTemplates = []publishedTemplate{{
	App: builtinTemplateApp,
	appTemplate: appTemplate{
		ID:     "workspace",
		Fields: []templateField{{Name: "title", Default: "Workspace"}},
		Declared: map[string]any{
			"id":    "workspace",
			"title": "Workspace",
			"about": "Keep track of your Claude Code sessions. Each one is a node with its goal, notes and pull requests, " +
				"and a button opens it in your terminal. Needs the Lumid plugin for Claude Code.",
			"fields":       []any{map[string]any{"name": "title", "label": "Name", "default": "Workspace"}},
			"private_repo": true,
		},
	},
}}

// builtinSummary is a new app's summary when the person wrote none.
var builtinSummary = map[string]string{
	"workspace": "Your Claude Code sessions as a research graph.",
}

// ── The listing ──────────────────────────────────────────────────────────

// publishedTemplate is a listed template: its declared entry plus where it
// comes from.
type publishedTemplate struct {
	appTemplate
	App      string
	AppTitle string
	Owner    string
}

// listing: the declared entry, as written, with app, owner and app_title.
func (t publishedTemplate) listing() gin.H {
	out := gin.H{}
	for k, v := range t.Declared {
		out[k] = v
	}
	out["id"], out["app"], out["owner"], out["key"] = t.ID, t.App, t.Owner, t.App+"/"+t.ID
	if t.AppTitle != "" {
		out["app_title"] = t.AppTitle
	}
	return out
}

// publishedTemplates: the templates of the apps an admin published, by app
// then id. A var so tests need no xp.io.
var publishedTemplates = func() ([]publishedTemplate, gin.H) {
	_, status := publicModules.snapshot()
	publicModules.mu.Lock()
	type src struct {
		owner, app, title string
		ts                []appTemplate
	}
	var srcs []src
	for key, a := range publicModules.apps {
		if len(a.templates) > 0 {
			owner, app := splitOwnerApp(key)
			srcs = append(srcs, src{owner, app, a.title, a.templates})
		}
	}
	publicModules.mu.Unlock()
	admins := map[string]bool{}
	var out []publishedTemplate
	for _, s := range srcs {
		admin, known := admins[s.owner]
		if !known {
			admin = measureIsAdmin(s.owner)
			admins[s.owner] = admin
		}
		if !admin {
			continue // only Lumid's own apps offer New-app templates
		}
		for _, t := range s.ts {
			out = append(out, publishedTemplate{appTemplate: t, App: s.app, AppTitle: s.title, Owner: s.owner})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].App != out[j].App {
			return out[i].App < out[j].App
		}
		return out[i].ID < out[j].ID
	})
	return out, status
}

// MeAppTemplates: GET /me/app-templates.
func MeAppTemplates(c *gin.Context) {
	if _, authed := currentUserID(c); !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	list, status := publishedTemplates()
	out := make([]gin.H, 0, len(builtinTemplates)+len(list))
	for _, t := range builtinTemplates {
		out = append(out, t.listing())
	}
	for _, t := range list {
		out = append(out, t.listing())
	}
	ok(c, "", gin.H{"templates": out, "index": status})
}

// findTemplate: the listed template app/id (owner, when given, must match).
func findTemplate(app, id, owner string) (publishedTemplate, bool) {
	if app == builtinTemplateApp && owner == "" {
		for _, t := range builtinTemplates {
			if t.ID == id {
				return t, true
			}
		}
	}
	list, _ := publishedTemplates()
	for _, t := range list {
		if t.App == app && t.ID == id && (owner == "" || owner == t.Owner) {
			return t, true
		}
	}
	return publishedTemplate{}, false
}

// ── New app from a template ──────────────────────────────────────────────

// newAppTemplateBody is the New-app form's template part.
type newAppTemplateBody struct {
	Template *struct {
		App   string `json:"app"`
		ID    string `json:"id"`
		Owner string `json:"owner"`
	} `json:"template"`
	Fields map[string]any `json:"fields"`
}

// templateIntentFields validates the template part of a New-app request and
// returns the intent fields it adds: template {app, owner, id} and fields
// {<path>: value} — every declared field, the person's value or its default.
// why != "" is a refusal in words, with its HTTP code.
func templateIntentFields(b newAppTemplateBody) (map[string]any, int, string) {
	if b.Template == nil {
		if len(b.Fields) > 0 {
			return nil, http.StatusBadRequest, "fields are filled in only when the app starts from a template"
		}
		return nil, 0, ""
	}
	app, id := strings.TrimSpace(b.Template.App), strings.TrimSpace(b.Template.ID)
	if !moduleAppRe.MatchString(app) || !moduleIDRe.MatchString(id) {
		return nil, http.StatusBadRequest, "template is {app, owner, id} of a template GET /me/app-templates lists"
	}
	t, found := findTemplate(app, id, strings.TrimSpace(b.Template.Owner))
	if !found {
		return nil, http.StatusNotFound, "there is no template " + id + " in " + app +
			" (GET /me/app-templates lists them)"
	}
	declared := map[string]templateField{}
	for _, f := range t.Fields {
		declared[f.Name] = f
	}
	fields := map[string]any{}
	for name, v := range b.Fields {
		f, ok := declared[name]
		if !ok {
			return nil, http.StatusBadRequest, fmt.Sprintf("the template %s asks for no field %q", t.ID, name)
		}
		if s, isStr := v.(string); isStr {
			v = strings.TrimSpace(s)
			if len(s) > 20000 {
				return nil, http.StatusBadRequest, "a field's value is at most 20000 characters"
			}
		}
		if !plainValue(v) {
			return nil, http.StatusBadRequest, "field " + name + " takes a plain text, number or true/false"
		}
		if len(f.Choices) > 0 {
			found := false
			for _, ch := range f.Choices {
				if fmt.Sprint(ch) == fmt.Sprint(v) {
					found, v = true, ch
				}
			}
			if !found {
				words := make([]string, 0, len(f.Choices))
				for _, ch := range f.Choices {
					words = append(words, fmt.Sprint(ch))
				}
				return nil, http.StatusBadRequest, fmt.Sprintf("field %s is one of %s, not %v", name,
					strings.Join(words, ", "), v)
			}
		}
		fields[name] = v
	}
	for _, f := range t.Fields {
		if _, set := fields[f.Name]; !set && f.Default != nil {
			fields[f.Name] = f.Default
		}
	}
	if t.App == builtinTemplateApp && t.Owner == "" {
		// By its id; the title and summary travel as they do for an empty app.
		return map[string]any{"template": t.ID}, 0, ""
	}
	return map[string]any{"template": map[string]any{"app": t.App, "owner": t.Owner, "id": t.ID},
		"fields": fields}, 0, ""
}

// newAppNameFrom: a free app name from a title ("My Analyst Lab" →
// my-analyst-lab, then -2 … -9 when taken).
func newAppNameFrom(userID, title string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(title) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" || base[0] < 'a' || base[0] > 'z' {
		base = "app-" + base
	}
	if len(base) > 60 {
		base = strings.TrimRight(base[:60], "-")
	}
	for len(base) < 3 {
		base += "-app"
	}
	base = strings.Trim(base, "-")
	for i := 1; i <= 9; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if newAppNameRe.MatchString(name) && !tenantHasApp(userID, name) {
			return name
		}
	}
	return ""
}
