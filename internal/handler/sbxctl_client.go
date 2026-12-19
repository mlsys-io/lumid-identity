package handler

// sandbox-control (deploy_infra k8s-lift/sandbox-control), called by lum.id as
// ONE platform account (2026-12-19, onboarding v0.2 C1/C3): GPU sandbox
// sessions and GPU measurements are that account's sandboxes, never the
// caller's. Configured per site:
//
//	SANDBOX_SESSION_SBXCTL_URLS   "office=https://…/sbx/office,home=https://…"  (the /api/… base per site)
//	SANDBOX_SESSION_SBXCTL_TOKEN  the platform account's bearer (a PAT with
//	                              sandbox:sandboxes:write); a hand-made Secret
//
// Routes used: POST /api/sandboxes (SandboxSpec), POST /api/sandboxes/{name}/exec
// (C2: {command, background, timeout_s} → {exit_code, stdout, stderr, timed_out}
// or {pid, started}), DELETE /api/sandboxes/{name}. The command travels in the
// request body; sandbox-control passes it on stdin and never logs it. The
// token is never logged here.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type sbxctlSite struct {
	Site, URL, Token string
}

func sbxctlToken() string { return strings.TrimSpace(os.Getenv("SANDBOX_SESSION_SBXCTL_TOKEN")) }

// sbxctlSites: the configured sites, by name.
func sbxctlSites() map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("SANDBOX_SESSION_SBXCTL_URLS"), ",") {
		site, u, ok := strings.Cut(strings.TrimSpace(pair), "=")
		site, u = strings.TrimSpace(site), strings.TrimRight(strings.TrimSpace(u), "/")
		if ok && site != "" && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) {
			out[site] = u
		}
	}
	return out
}

// sbxctlSiteFor: the site's sandbox-control, when it and the platform token are configured.
func sbxctlSiteFor(site string) (sbxctlSite, bool) {
	tok := sbxctlToken()
	u, ok := sbxctlSites()[site]
	if !ok || tok == "" {
		return sbxctlSite{}, false
	}
	return sbxctlSite{Site: site, URL: u, Token: tok}, true
}

// sbxctlError: sandbox-control answered with an HTTP error; Detail is its own words.
type sbxctlError struct {
	Code   int
	Detail string
}

func (e *sbxctlError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("sandbox-control: HTTP %d: %s", e.Code, e.Detail)
	}
	return fmt.Sprintf("sandbox-control: HTTP %d", e.Code)
}

var sbxctlHTTP = &http.Client{Timeout: 11 * time.Minute} // an exec runs up to 600 s

func (s sbxctlSite) call(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.URL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := sbxctlHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sandbox-control at %s did not answer", s.Site)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode/100 != 2 {
		detail := ""
		if d, ok := out["detail"].(string); ok {
			detail = fleetClip(d, 300)
		}
		return out, &sbxctlError{Code: resp.StatusCode, Detail: detail}
	}
	if resp.StatusCode == http.StatusAccepted {
		// The GPU line answered "waiting": no sandbox was made.
		return out, &sbxctlError{Code: http.StatusAccepted, Detail: "waiting in the GPU line"}
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// create makes a sandbox; spec is SandboxSpec's fields.
func (s sbxctlSite) create(ctx context.Context, spec map[string]any) (map[string]any, error) {
	return s.call(ctx, http.MethodPost, "/api/sandboxes", spec)
}

func (s sbxctlSite) del(ctx context.Context, name string) error {
	_, err := s.call(ctx, http.MethodDelete, "/api/sandboxes/"+url.PathEscape(name), nil)
	if e, ok := err.(*sbxctlError); ok && e.Code == http.StatusNotFound {
		return nil
	}
	return err
}

// sbxctlExec is C2's answer.
type sbxctlExec struct {
	ExitCode *int   `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	TimedOut bool   `json:"timed_out"`
	PID      *int   `json:"pid,omitempty"`
	Started  bool   `json:"started,omitempty"`
}

func (s sbxctlSite) exec(ctx context.Context, name, command string, background bool, timeoutS int) (sbxctlExec, error) {
	out, err := s.call(ctx, http.MethodPost, "/api/sandboxes/"+url.PathEscape(name)+"/exec",
		map[string]any{"command": command, "background": background, "timeout_s": timeoutS})
	if err != nil {
		return sbxctlExec{}, err
	}
	var r sbxctlExec
	b, _ := json.Marshal(out)
	if json.Unmarshal(b, &r) != nil {
		return sbxctlExec{}, fmt.Errorf("sandbox-control answered an exec with something unreadable")
	}
	return r, nil
}

// sbxctlNotRunningYet: sandbox-control's 409 for a box that is still starting.
func sbxctlNotRunningYet(err error) bool {
	e, ok := err.(*sbxctlError)
	return ok && e.Code == http.StatusConflict &&
		(strings.Contains(e.Detail, "not running yet") || strings.Contains(e.Detail, "container is not running"))
}

// waitRunning asks the box to run `true` until it can (it is Running), for at most wait.
func (s sbxctlSite) waitRunning(ctx context.Context, name string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		_, err := s.exec(ctx, name, "true", false, 10)
		if err == nil {
			return nil
		}
		if !sbxctlNotRunningYet(err) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the sandbox did not start within %d minutes", int(wait.Minutes()))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sbxctlPoll):
		}
	}
}

// sbxctlPoll: how often a starting box is asked again (a var so tests are quick).
var sbxctlPoll = 5 * time.Second
