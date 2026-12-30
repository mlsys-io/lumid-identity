package handler

// 2026-12-20, ylu's onboarding fork (a layout-v2 app): the first Studio save of an input
// landed (the scheduler split it into workflows/solve_case.yaml), and every save after it
// conflicted. The write's payload, Studio's rendering of the merged spec, was served back as
// the .xpcloud.yaml overlay, so GET /config hashed to a sha the scheduler never has. A split
// save's spec text is not a file on disk: the scheduler's echo is the truth.

import (
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	v2StudioText = "name: a\nworkflows:\n- id: solve_case\n  inputs: {case: DieselTruck}\n"
	splitResult  = `{"ok":true,"data":{"ok":true,"files":[{"path":"workflows/solve_case.yaml","sha":"f1"}],` +
		`"split":["workflows/solve_case.yaml"],"sha":"merged"}}`
)

func afwDone(id string, at int, payload, result string) models.MeAppIntent {
	w := afwWrite(id, "done", afwAt(at), payload)
	w.Result = result
	return w
}

func specPayload(text string) string {
	return `{"app":"a","path":".xpcloud.yaml","op":"write","content":` + mustJSON(text) + `}`
}

func TestSplitSaveDropsTheSpecOverlay(t *testing.T) {
	writes := []models.MeAppIntent{ // newest first, as the query orders them
		afwDone("split", 9, specPayload(v2StudioText), splitResult),
		// An older v1-era save of the spec must not resurface from under the split save.
		afwDone("old", 3, specPayload("name: a\nversion: old\n"), `{"ok":true,"data":{"ok":true,"sha":"x"}}`),
	}
	if e, ok := overlaysFromIntents(writes, nil, "a")[appFileSpecRel]; ok {
		t.Fatalf("a split save left a spec overlay (intent %s, %q): GET /config would hash to Studio's "+
			"text, not the merged spec, and the next save conflicts", e.IntentID, e.Content)
	}
}

func TestUnchangedSplitSaveDropsTheSpecOverlay(t *testing.T) {
	writes := []models.MeAppIntent{
		afwDone("same", 9, specPayload(v2StudioText), `{"ok":true,"data":{"ok":true,"unchanged":true,"sha":"merged","files":[]}}`),
	}
	if _, ok := overlaysFromIntents(writes, nil, "a")[appFileSpecRel]; ok {
		t.Fatal("an unchanged v2 save left a spec overlay")
	}
}

// v1 apps keep today's behaviour: a single-file spec write also answers with a sha (of the
// file it wrote), so `sha` is no sign of a split.
func TestNonSplitSaveKeepsTheSpecOverlay(t *testing.T) {
	text := "name: a\nloops: []\n"
	for name, result := range map[string]string{
		"single file with its sha": `{"ok":true,"data":{"ok":true,"path":".xpcloud.yaml","sha":"abc","bytes":19}}`,
		"batch":                    `{"ok":true,"data":{"ok":true,"files":[{"path":".xpcloud.yaml","sha":"abc"}]}}`,
		"no result stored":         "",
	} {
		writes := []models.MeAppIntent{afwDone("w", 5, specPayload(text), result)}
		if e, ok := overlaysFromIntents(writes, nil, "a")[appFileSpecRel]; !ok || string(e.Content) != text {
			t.Errorf("%s: overlay found=%v %q; want the saved text", name, ok, e.Content)
		}
	}
}

// The files a split save wrote are not in its payload; an older overlay of one of them
// (an earlier save that sent the file itself) must not be served over what landed.
func TestSplitPathsHideOlderOverlaysOfTheSameFile(t *testing.T) {
	writes := []models.MeAppIntent{
		afwDone("split", 9, specPayload(v2StudioText), splitResult),
		afwDone("old", 3, `{"app":"a","files":[{"path":"workflows/solve_case.yaml","op":"write","content":"OLD"},`+
			`{"path":"notes/n.md","op":"write","content":"N"}]}`, `{"ok":true,"data":{"ok":true,"files":[]}}`),
	}
	all := overlaysFromIntents(writes, nil, "a")
	if e, ok := all["workflows/solve_case.yaml"]; ok {
		t.Fatalf("workflows/solve_case.yaml still overlaid with %q after a split save rewrote it", e.Content)
	}
	if e, ok := all["notes/n.md"]; !ok || string(e.Content) != "N" {
		t.Fatalf("an untouched file's overlay went too: %v", all)
	}
}

// Files sent alongside a split spec save pass through the scheduler unchanged: they stay overlaid.
func TestSplitSaveKeepsItsOtherFilesOverlaid(t *testing.T) {
	writes := []models.MeAppIntent{
		afwDone("split", 9, `{"app":"a","files":[{"path":".xpcloud.yaml","op":"write","content":"name: a\n"},`+
			`{"path":"notes/new.md","op":"write","content":"NEW"}]}`, splitResult),
	}
	all := overlaysFromIntents(writes, nil, "a")
	if _, ok := all[appFileSpecRel]; ok {
		t.Fatal("spec overlay kept on a split save")
	}
	if e, ok := all["notes/new.md"]; !ok || string(e.Content) != "NEW" {
		t.Fatalf("notes/new.md overlay = %v; want NEW", all)
	}
}

func TestSplitWriteOf(t *testing.T) {
	cases := map[string]struct {
		result string
		split  bool
		paths  int
	}{
		"split":           {splitResult, true, 1},
		"split, no files": {`{"data":{"split":[],"sha":"m"}}`, true, 0},
		"unchanged":       {`{"data":{"unchanged":true,"sha":"m"}}`, true, 0},
		"v1 single file":  {`{"data":{"path":".xpcloud.yaml","sha":"m"}}`, false, 0},
		"empty":           {"", false, 0},
		"garbage":         {"{", false, 0},
	}
	for name, c := range cases {
		paths, split := splitWriteOf(c.result)
		if split != c.split || len(paths) != c.paths {
			t.Errorf("%s: split=%v paths=%v; want %v, %d", name, split, paths, c.split, c.paths)
		}
	}
}

// Two saves in a row on a v2 app: after each, the spec GET /config serves is the scheduler's
// merged echo, whose sha is the `sha` the write answered — so the next save's base_sha
// matches what the scheduler locks against, with no reload.
func TestTwoSplitSavesInARowBothMatch(t *testing.T) {
	setupSpecOverlayDB(t)
	const sub, app = qrSub, "quant-research"
	merged := []string{
		"name: quant-research\nworkflows:\n- id: solve_case\n  inputs:\n    case: DieselTruck\n",
		"name: quant-research\nworkflows:\n- id: solve_case\n  inputs:\n    case: PremierOil\n",
	}
	studio := []string{ // Studio's own rendering: same document, other bytes
		"name: quant-research\nworkflows:\n  - id: solve_case\n    inputs: {case: DieselTruck}\n",
		"name: quant-research\nworkflows:\n  - id: solve_case\n    inputs: {case: PremierOil}\n",
	}
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)
	baseSHA := "" // what the editor would send
	for i := range merged {
		at := base.Add(time.Duration(i) * time.Minute)
		// The scheduler echoes the merged spec just before the intent completes.
		if err := upsertStoredAppSpec(sub, app, merged[i], ""); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		common.DB.Model(&models.MeAppSpec{}).Where("user_sub = ? AND app = ?", sub, app).
			Update("updated_at", at.Add(-200*time.Millisecond))
		want := contentSHA([]byte(merged[i]))
		row := models.MeAppIntent{ID: "split-save-" + string(rune('a'+i)), Action: appFileWriteAction, UserSub: sub, Status: "done",
			Payload: `{"app":"quant-research","path":".xpcloud.yaml","op":"write","base_sha":` + mustJSON(baseSHA) +
				`,"content":` + mustJSON(studio[i]) + `}`,
			Result:    `{"ok":true,"data":{"ok":true,"files":[],"split":["workflows/solve_case.yaml"],"sha":` + mustJSON(want) + `}}`,
			CreatedAt: at, CompletedAt: &at}
		if err := common.DB.Create(&row).Error; err != nil {
			t.Fatalf("seed save %d: %v", i, err)
		}
		got := readAppSpecBytes(sub, app, "")
		if string(got) != merged[i] {
			t.Fatalf("save %d: GET /config would serve %q; want the merged echo", i+1, got)
		}
		if contentSHA(got) != want {
			t.Fatalf("save %d: served sha != the write's merged sha", i+1)
		}
		baseSHA = contentSHA(got)
	}
}
