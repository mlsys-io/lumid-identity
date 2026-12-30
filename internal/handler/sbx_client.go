package handler

// The runmesh sandbox service's native API (api.sbx.runmesh.ai), as one client
// (2026-12-19, onboarding v0.2 C1/C3). It was me_measure_sbx.go's own code;
// sandbox sessions (me_sandbox_sessions.go) and the measure executors that run
// in a CPU sandbox (me_measure_dispatch.go) use it too.
//
//	create   POST {api}/api/v1/sandboxes  (X-API-Key)  → {id, envd_url, envd_access_token}
//	kill     DELETE {api}/api/v1/sandboxes/{id}
//	list     GET {api}/api/v1/sandboxes?state=live  (each with its metadata)
//	files    POST/GET {envd}/files?path=…  (X-Access-Token)
//	process  POST {envd}/process.Process/Start  (Connect, JSON envelopes)
//
// The account key never leaves this process and is never logged; neither is a
// sandbox's envd token.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	sbxCreateTries   = 3
	sbxConnectHeader = 5
	// The most one Connect envelope may claim to be: a sane bound on a length
	// read off the wire (envd sends output in small chunks).
	sbxMaxEnvelope = 8 << 20
	sbxMaxResponse = 16 << 20
)

// sbxAccount: one account on the sandbox service. Timeout bounds every call
// (0 = only the context does).
type sbxAccount struct {
	API, Key string
	Timeout  time.Duration
}

type sbxBox struct {
	ID, EnvdURL, Token string
}

func (a sbxAccount) client() *http.Client { return &http.Client{Timeout: a.Timeout} }

func (a sbxAccount) do(ctx context.Context, method, u string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return a.client().Do(req)
}

// call: one request, its body read up to max bytes (over = an error).
func (a sbxAccount) call(ctx context.Context, method, u string, body io.Reader, hdr map[string]string, max int) ([]byte, int, error) {
	resp, err := a.do(ctx, method, u, body, hdr)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if err == nil && len(raw) > max {
		return nil, resp.StatusCode, fmt.Errorf("the answer is over %d MiB", max>>20)
	}
	return raw, resp.StatusCode, err
}

// sbxCreateError: the service answered a create with an HTTP status (a refusal
// when < 500 and not 429: scope, template, budget). Slug is the service's own
// error code when its answer names one (e.g. "no_capacity" on a 503).
type sbxCreateError struct {
	Code int
	Slug string
}

func (e *sbxCreateError) Error() string { return fmt.Sprintf("sandbox create: HTTP %d", e.Code) }

// sbxErrorSlug: the error code a refusal body names ({"code": …} or {"error": …}), else "".
func sbxErrorSlug(raw []byte) string {
	var r struct {
		Code  any `json:"code"`
		Error any `json:"error"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	for _, v := range []any{r.Code, r.Error} {
		if s, isStr := v.(string); isStr && sbxSlugRe.MatchString(s) {
			return s
		}
		if m, isMap := v.(map[string]any); isMap {
			if s, isStr := m["code"].(string); isStr && sbxSlugRe.MatchString(s) {
				return s
			}
		}
	}
	return ""
}

var sbxSlugRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)

// create makes a sandbox of template that the service itself kills after
// timeoutS. A server error or 429 is retried (3 tries); a refusal is not.
func (a sbxAccount) create(ctx context.Context, template string, timeoutS int, metadata map[string]string) (sbxBox, error) {
	return a.createWith(ctx, template, timeoutS, metadata, nil)
}

// createWith is create with extra fields in the body (a GPU sandbox's "gpu").
// A 503 that says no_capacity is an answer, not a fault: it is not retried.
func (a sbxAccount) createWith(ctx context.Context, template string, timeoutS int, metadata map[string]string,
	extra map[string]any) (sbxBox, error) {
	if a.Key == "" {
		return sbxBox{}, errors.New("no sandbox service key is configured")
	}
	fields := map[string]any{"template": template, "timeout_s": timeoutS, "metadata": metadata}
	for k, v := range extra {
		fields[k] = v
	}
	body, _ := json.Marshal(fields)
	var last error
	for i := 0; i < sbxCreateTries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return sbxBox{}, ctx.Err()
			case <-time.After(time.Duration(i) * 2 * time.Second):
			}
		}
		raw, code, err := a.call(ctx, http.MethodPost, a.API+"/api/v1/sandboxes", bytes.NewReader(body),
			map[string]string{"X-API-Key": a.Key, "Content-Type": "application/json"}, 1<<20)
		if err != nil {
			last = err
			continue
		}
		if code == http.StatusCreated || code == http.StatusOK {
			var r struct {
				ID      string `json:"id"`
				EnvdURL string `json:"envd_url"`
				Token   string `json:"envd_access_token"`
			}
			if json.Unmarshal(raw, &r) != nil || r.ID == "" || r.EnvdURL == "" {
				return sbxBox{}, errors.New("sandbox create returned no usable sandbox")
			}
			return sbxBox{ID: r.ID, EnvdURL: strings.TrimRight(r.EnvdURL, "/"), Token: r.Token}, nil
		}
		slug := sbxErrorSlug(raw)
		last = &sbxCreateError{Code: code, Slug: slug}
		if code < 500 && code != http.StatusTooManyRequests {
			break // a refusal (scope, template, budget) will not change by asking again
		}
		if slug == "no_capacity" {
			break // every card is busy: the caller says so and its app retries later
		}
	}
	return sbxBox{}, last
}

// killNow deletes a sandbox and waits for the answer (404 = already gone).
func (a sbxAccount) killNow(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	_, code, err := a.call(ctx, http.MethodDelete, a.API+"/api/v1/sandboxes/"+url.PathEscape(id), nil,
		map[string]string{"X-API-Key": a.Key}, 1<<20)
	if err != nil {
		return err
	}
	if code/100 != 2 && code != http.StatusNotFound {
		return fmt.Errorf("sandbox delete: HTTP %d", code)
	}
	return nil
}

// findByTag: the ids of this account's live sandboxes whose metadata[key] is
// value. The service's list has no metadata filter, so the match is made here,
// over at most sbxListPages pages of 200.
func (a sbxAccount) findByTag(ctx context.Context, key, value string) ([]string, error) {
	if a.Key == "" || value == "" {
		return nil, nil
	}
	var ids []string
	cursor := ""
	for page := 0; page < sbxListPages; page++ {
		q := url.Values{"state": {"live"}, "limit": {"200"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		raw, code, err := a.call(ctx, http.MethodGet, a.API+"/api/v1/sandboxes?"+q.Encode(), nil,
			map[string]string{"X-API-Key": a.Key}, 8<<20)
		if err != nil {
			return ids, err
		}
		if code != http.StatusOK {
			return ids, fmt.Errorf("sandbox list: HTTP %d", code)
		}
		var r struct {
			Sandboxes []struct {
				ID       string            `json:"id"`
				Metadata map[string]string `json:"metadata"`
			} `json:"sandboxes"`
			NextCursor string `json:"next_cursor"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return ids, fmt.Errorf("sandbox list: %v", err)
		}
		for _, sb := range r.Sandboxes {
			if sb.ID != "" && sb.Metadata[key] == value {
				ids = append(ids, sb.ID)
			}
		}
		if r.NextCursor == "" {
			break
		}
		cursor = r.NextCursor
	}
	return ids, nil
}

const sbxListPages = 10

// kill deletes in the background: nothing waits for it.
func (a sbxAccount) kill(box sbxBox) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = a.killNow(ctx, box.ID)
	}()
}

func (a sbxAccount) envdHeaders(box sbxBox, contentType string) map[string]string {
	h := map[string]string{"X-Access-Token": box.Token}
	if contentType != "" {
		h["Content-Type"] = contentType
	}
	return h
}

// writeFile writes data at path in the sandbox (as the template's user).
func (a sbxAccount) writeFile(ctx context.Context, box sbxBox, path string, data []byte) error {
	_, code, err := a.call(ctx, http.MethodPost, box.EnvdURL+"/files?username=user&path="+url.QueryEscape(path),
		bytes.NewReader(data), a.envdHeaders(box, "application/octet-stream"), 1<<20)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return fmt.Errorf("HTTP %d", code)
	}
	return nil
}

// readFile reads path from the sandbox, at most max bytes (over = an error).
func (a sbxAccount) readFile(ctx context.Context, box sbxBox, path string, max int) ([]byte, error) {
	raw, code, err := a.call(ctx, http.MethodGet, box.EnvdURL+"/files?username=user&path="+url.QueryEscape(path),
		nil, a.envdHeaders(box, ""), max)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, errSbxNoFile
	}
	if code/100 != 2 {
		return nil, fmt.Errorf("HTTP %d", code)
	}
	return raw, nil
}

var errSbxNoFile = errors.New("no such file in the sandbox")

func (a sbxAccount) startBody(cmd string, envs map[string]string, cwd string) []byte {
	proc := map[string]any{"cmd": "/bin/bash", "args": []string{"-c", cmd}}
	if len(envs) > 0 {
		proc["envs"] = envs
	}
	if cwd != "" {
		proc["cwd"] = cwd
	}
	start, _ := json.Marshal(map[string]any{"process": proc})
	frame := make([]byte, sbxConnectHeader, sbxConnectHeader+len(start))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(start)))
	return append(frame, start...)
}

func (a sbxAccount) startRequest(ctx context.Context, box sbxBox, cmd string, envs map[string]string, cwd string) (*http.Response, error) {
	resp, err := a.do(ctx, http.MethodPost, box.EnvdURL+"/process.Process/Start",
		bytes.NewReader(a.startBody(cmd, envs, cwd)),
		map[string]string{"X-Access-Token": box.Token, "Content-Type": "application/connect+json",
			"Connect-Protocol-Version": "1", "Authorization": "Basic dXNlcjo="})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// start runs `bash -c cmd` and returns the raw process stream (at most 16 MiB).
func (a sbxAccount) start(ctx context.Context, box sbxBox, cmd string, envs map[string]string, cwd string) ([]byte, error) {
	resp, err := a.startRequest(ctx, box, cmd, envs, cwd)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, sbxMaxResponse))
}

// sbxExec is what one command did. Exit is -1 when it did not exit on its own
// (killed by a signal, or the stream ended first).
type sbxExec struct {
	Stdout, Stderr         string
	Exit                   int
	Status                 string // envd's words: "exit status 0", "signal: killed"
	TimedOut               bool
	StdoutOver, StderrOver bool // more than the cap was written; the rest was dropped
}

var sbxExitRe = regexp.MustCompile(`^exit status (-?\d+)$`)

// exec runs `bash -c cmd` and reads its output as it comes, keeping at most
// outCap bytes of each stream (the rest is read and dropped, so a chatty
// command never stalls). A context that ends first is TimedOut.
func (a sbxAccount) exec(ctx context.Context, box sbxBox, cmd string, envs map[string]string, cwd string, outCap int) (sbxExec, error) {
	resp, err := a.startRequest(ctx, box, cmd, envs, cwd)
	if err != nil {
		if ctx.Err() != nil {
			return sbxExec{Exit: -1, TimedOut: true}, nil
		}
		return sbxExec{}, err
	}
	defer resp.Body.Close()
	var so, se capBuffer
	so.cap, se.cap = outCap, outCap
	status, ended, err := sbxDecode(bufio.NewReader(resp.Body), &so, &se)
	r := sbxExec{Stdout: so.String(), Stderr: se.String(), Exit: -1, Status: status,
		StdoutOver: so.over, StderrOver: se.over}
	if err != nil || !ended {
		if ctx.Err() != nil {
			r.TimedOut = true
			return r, nil
		}
		if err == nil {
			err = errors.New("the process stream ended without an exit")
		}
		return r, err
	}
	if m := sbxExitRe.FindStringSubmatch(status); m != nil {
		r.Exit, _ = strconv.Atoi(m[1])
	}
	return r, nil
}

// capBuffer keeps the first cap bytes written to it and remembers if more came.
type capBuffer struct {
	bytes.Buffer
	cap  int
	over bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := b.cap - b.Len(); room < len(p) {
		b.over = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// sbxFrames decodes a whole envd Connect stream (5-byte envelopes of JSON events).
func sbxFrames(raw []byte) (stdout, stderr, exit string, err error) {
	var so, se bytes.Buffer
	status, ended, err := sbxDecode(bytes.NewReader(raw), &so, &se)
	if err != nil {
		return "", "", "", err
	}
	if !ended {
		return "", "", "", errors.New("the process stream ended without an exit")
	}
	return so.String(), se.String(), status, nil
}

// sbxDecode reads envelopes until the stream ends, writing the process's
// output to so/se. ended: an end event came (status is its words).
func sbxDecode(r io.Reader, so, se io.Writer) (status string, ended bool, err error) {
	hdr := make([]byte, sbxConnectHeader)
	for {
		if _, e := io.ReadFull(r, hdr); e != nil {
			if e == io.EOF || e == io.ErrUnexpectedEOF {
				return status, ended, nil // a stray tail shorter than a header is ignored, as before
			}
			return status, ended, e
		}
		n := int(binary.BigEndian.Uint32(hdr[1:]))
		if n < 0 || n > sbxMaxEnvelope {
			return status, ended, errors.New("an unreadable process stream")
		}
		msg := make([]byte, n)
		if _, e := io.ReadFull(r, msg); e != nil {
			return status, ended, errors.New("a truncated process stream")
		}
		if hdr[0]&2 != 0 { // end-of-stream: {} or {"error":{...}}
			var tail struct {
				Error *struct{ Code, Message string } `json:"error"`
			}
			if json.Unmarshal(msg, &tail) == nil && tail.Error != nil {
				return status, ended, fmt.Errorf("process stream error: %s %s", tail.Error.Code, tail.Error.Message)
			}
			continue
		}
		var ev struct {
			Event struct {
				Data *struct{ Stdout, Stderr string } `json:"data"`
				End  *struct{ Status string }         `json:"end"`
			} `json:"event"`
		}
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		if d := ev.Event.Data; d != nil {
			if b, e := base64.StdEncoding.DecodeString(d.Stdout); e == nil {
				_, _ = so.Write(b)
			}
			if b, e := base64.StdEncoding.DecodeString(d.Stderr); e == nil {
				_, _ = se.Write(b)
			}
		}
		if e := ev.Event.End; e != nil {
			status, ended = e.Status, true
		}
	}
}

// shQuote: s as one single-quoted shell word.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
