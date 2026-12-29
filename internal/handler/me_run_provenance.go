package handler

// Run provenance (docs/architecture/CLAUDE-CODE.md section 6): the scheduler
// writes {git, version, inputs, client} into each run record at dispatch;
// identity only reads them through. Every field is optional, because records
// written before the scheduler change carry none of them.

// runProvenance is the section-6 block as identity returns it.
type runProvenance struct {
	Git    map[string]any `json:"git,omitempty"`
	Inputs map[string]any `json:"inputs,omitempty"`
	Client string         `json:"client,omitempty"`
}

func (p runProvenance) empty() bool {
	return len(p.Git) == 0 && len(p.Inputs) == 0 && p.Client == ""
}

// provenanceOf reads the block from a run record (journal line, summary.json
// or store metrics). The keys may sit at the top level or under "metrics".
// Absent or wrongly-typed values are skipped, never an error.
func provenanceOf(rec map[string]any) runProvenance {
	var p runProvenance
	if rec == nil {
		return p
	}
	m, _ := rec["metrics"].(map[string]any)
	for _, src := range []map[string]any{rec, m} {
		if src == nil {
			continue
		}
		if p.Git == nil {
			if g, ok := src["git"].(map[string]any); ok && len(g) > 0 {
				p.Git = g
			}
		}
		if p.Inputs == nil {
			if in, ok := src["inputs"].(map[string]any); ok && len(in) > 0 {
				p.Inputs = in
			}
		}
		if p.Client == "" {
			if s, ok := src["client"].(string); ok {
				p.Client = s
			}
		}
	}
	return p
}

// provenanceOfAny is provenanceOf for a decoded JSON value of unknown shape.
func provenanceOfAny(v any) runProvenance {
	m, _ := v.(map[string]any)
	return provenanceOf(m)
}

func (r *RunRow) setProvenance(p runProvenance) {
	r.Git, r.Inputs, r.Client = p.Git, p.Inputs, p.Client
}

// detailProvenance adds git/version/inputs/client to a run-detail payload,
// reading the summary written by the scheduler. Absent fields are omitted.
func detailProvenance(d map[string]any, summary any) {
	p := provenanceOfAny(summary)
	if p.Git != nil {
		d["git"] = p.Git
	}
	if p.Inputs != nil {
		d["inputs"] = p.Inputs
	}
	if p.Client != "" {
		d["client"] = p.Client
	}
	if sm, ok := summary.(map[string]any); ok {
		if v := runVersionOf(sm); v != "" {
			d["version"] = v
		} else if v, _ := sm["version"].(string); v != "" {
			d["version"] = v
		}
	}
}

// filterRunsByApp keeps the rows of one app; "" keeps all.
func filterRunsByApp(rows []RunRow, app string) []RunRow {
	if app == "" {
		return rows
	}
	out := make([]RunRow, 0, len(rows))
	for _, r := range rows {
		if r.App == app {
			out = append(out, r)
		}
	}
	return out
}

// filterRunsByGitRef keeps rows whose git.ref equals ref (draft runs:
// ?git_ref=cc/topic). An empty ref keeps everything; rows without git data
// never match a non-empty ref.
func filterRunsByGitRef(rows []RunRow, ref string) []RunRow {
	if ref == "" {
		return rows
	}
	out := make([]RunRow, 0, len(rows))
	for _, r := range rows {
		if g, _ := r.Git["ref"].(string); g == ref {
			out = append(out, r)
		}
	}
	return out
}

// tailRows returns the last n rows (n clamped to 1..cycleLogTailCap).
func tailRows(rows []map[string]any, n int) []map[string]any {
	if n < 1 {
		n = 200
	}
	if n > cycleLogTailCap {
		n = cycleLogTailCap
	}
	if len(rows) > n {
		return rows[len(rows)-n:]
	}
	return rows
}
