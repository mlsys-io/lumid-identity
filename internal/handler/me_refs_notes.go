package handler

// Working notes of an experiment (docs/architecture/CLAUDE-CODE.md section 12.2).
//
// A Workspace app keeps the state of one piece of work in notes/<experiment>.md
// on branch cc/<experiment>. refs/resolve for the app's OWNER then points at that
// branch and file, and says which Claude Code session, machine and folder it was.
// Anything unexpected (no branch, no file, too big, too slow, a header we cannot
// read) means "no notes", and the answer is the ordinary one for an experiment.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

const (
	notesMaxBytes = 64 << 10
	// The file travels as a JSON string, where a quote or a newline takes two bytes.
	notesMaxWireBytes = 2*notesMaxBytes + 4<<10
)

// notesReadTimeout covers both xp.io calls together. A var so tests can shorten it.
var notesReadTimeout = 3 * time.Second

// experimentNotes is the part of the header refs/resolve hands out. Empty when
// the work has no recorded Claude Code session yet.
type experimentNotes struct {
	SessionID  string
	Machine    string
	ProjectDir string
}

// notesReader is an optional refSource capability; ok=false means "no notes".
type notesReader interface {
	ExperimentNotes(slug, experiment string) (experimentNotes, bool)
}

func notesBranch(experiment string) string { return "cc/" + experiment }
func notesPath(experiment string) string   { return "notes/" + experiment + ".md" }

var (
	errNotesHeader = errors.New("notes header not usable")
	windowsAbsRe   = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
)

// printable: no control or invisible characters. These values end up in a shell
// command shown to the person, so a newline or an escape must never get through.
func printable(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func absPathOK(p string) bool {
	return len(p) <= 1024 && printable(p) && (strings.HasPrefix(p, "/") || windowsAbsRe.MatchString(p))
}

// claudeSessionIDOK: Claude Code session ids are UUIDs in the 36-character form.
func claudeSessionIDOK(s string) bool { return len(s) == 36 && uuid.Validate(s) == nil }

// parseNotesHeader reads the `---` header of a notes file.
func parseNotesHeader(content, experiment string) (n experimentNotes, err error) {
	defer func() {
		if recover() != nil { // a YAML library fault must not turn into a 500
			n, err = experimentNotes{}, errNotesHeader
		}
	}()
	s := strings.ReplaceAll(strings.TrimPrefix(content, "\ufeff"), "\r\n", "\n")
	if !strings.HasPrefix(s, "---\n") {
		return n, errNotesHeader
	}
	header, _, found := strings.Cut(s[len("---\n"):]+"\n", "\n---\n")
	if !found {
		return n, errNotesHeader
	}
	var h struct {
		Experiment     string `yaml:"experiment"`
		ClaudeSessions []struct {
			ID         string `yaml:"id"`
			Machine    string `yaml:"machine"`
			ProjectDir string `yaml:"project_dir"`
		} `yaml:"claude_sessions"` // newest first
	}
	if yaml.Unmarshal([]byte(header), &h) != nil || h.Experiment != experiment {
		return n, errNotesHeader
	}
	if len(h.ClaudeSessions) == 0 {
		return n, nil
	}
	c := h.ClaudeSessions[0]
	if !claudeSessionIDOK(c.ID) || len(c.Machine) > 255 || !printable(c.Machine) || !absPathOK(c.ProjectDir) {
		return n, errNotesHeader
	}
	return experimentNotes{SessionID: c.ID, Machine: c.Machine, ProjectDir: c.ProjectDir}, nil
}

// xpcloudGetBounded is one GET with a deadline and a size limit.
func xpcloudGetBounded(ctx context.Context, u, bearer string, limit int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errRefNotFound
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return errors.New("answer too large")
	}
	return json.Unmarshal(raw, out)
}

// ExperimentNotes reads the notes as the repo's owner. Two calls, because
// xpcloud's blob route takes its ref as ONE path segment, which a branch name
// with a slash is not: branch → sha, then the file at that sha. The full ref name
// keeps a tag called cc/<experiment> from standing in for the branch.
func (liveRefSource) ExperimentNotes(slug, experiment string) (experimentNotes, bool) {
	owner, _ := splitSlug(slug)
	bearer, err := xpcloudOwnerBearer(owner)
	if err != nil {
		return experimentNotes{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), notesReadTimeout)
	defer cancel()
	base := xpcloudBaseURL() + "/api/v1/repos/" + slug
	var ref struct {
		SHA string `json:"sha"`
	}
	spec := url.QueryEscape("refs/heads/" + notesBranch(experiment))
	if xpcloudGetBounded(ctx, base+"/resolve_ref?spec="+spec, bearer, 4<<10, &ref) != nil || !repoShaRe.MatchString(ref.SHA) {
		return experimentNotes{}, false
	}
	var blob struct {
		Content string `json:"content"`
	}
	if xpcloudGetBounded(ctx, base+"/blob/"+ref.SHA+"/"+notesPath(experiment), bearer, notesMaxWireBytes, &blob) != nil ||
		len(blob.Content) > notesMaxBytes {
		return experimentNotes{}, false
	}
	n, err := parseNotesHeader(blob.Content, experiment)
	return n, err == nil
}
