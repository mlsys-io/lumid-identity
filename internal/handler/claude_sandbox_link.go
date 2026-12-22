package handler

import (
	"regexp"
	"strings"
)

// sandboxIDRe is the runmesh sandbox id shape accepted on a Claude transcript
// turn and on the ?sandbox_id= session filter. claude-proxy validates the
// X-Lumid-Sandbox header with the same pattern before forwarding; this is the
// second check, because the column is fed by an internal route and read back
// into URLs on /code.
var sandboxIDRe = regexp.MustCompile(`^[a-z0-9]{8,40}$`)

// cleanSandboxID returns a pointer to the trimmed id when it is well-formed,
// nil otherwise (empty or malformed). nil maps to a NULL column.
func cleanSandboxID(v string) *string {
	v = strings.TrimSpace(v)
	if !sandboxIDRe.MatchString(v) {
		return nil
	}
	return &v
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
