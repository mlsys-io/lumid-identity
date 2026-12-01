package handler

// Web inputs for a step graph (2026-11-30).
//
// Lumilake's fleet workers have no internet — no DNS, no proxy (measured on the
// home site: api.open-meteo.com, lum.id and pypi.org all fail to resolve) — so a
// LambdaOp that calls an HTTP API fails at run time ("Temporary failure in name
// resolution"). The workflow gets web data the way it gets any other input
// instead: a row written `fetch:https://…` is fetched by lum.id when the job is
// submitted, and the step receives the response text in its place.
//
// lum.id fetches as a guarded client: https only, public addresses only (the
// check runs on the dialled IP, so DNS rebinding and redirects can't reach the
// cluster), a size cap and a deadline. A dry run fetches nothing.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	fleetFetchPrefix   = "fetch:"
	fleetFetchMaxBytes = 512 << 10
	fleetFetchMaxRows  = 8
	fleetFetchTimeout  = 15 * time.Second
)

// fleetFetchAllowedIP: a global unicast address that is not private, loopback,
// link-local, CGNAT (100.64/10 — the tailnet) or otherwise reserved.
func fleetFetchAllowedIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10
			return false
		}
		if v4[0] == 0 || v4[0] >= 240 {
			return false
		}
	}
	return true
}

var errFleetFetchBlocked = errors.New("only public internet addresses can be fetched")

// fleetFetchClient checks every dialled address, so a hostname that resolves
// (or redirects) to an internal address is refused at connect time.
var fleetFetchClient = &http.Client{
	Timeout: fleetFetchTimeout,
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
			Control: func(network, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				if !fleetFetchAllowedIP(net.ParseIP(host)) {
					return errFleetFetchBlocked
				}
				return nil
			},
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          4,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("redirected away from https")
		}
		return nil
	},
}

// fleetFetchURL parses the address after `fetch:` and refuses anything but a
// plain https URL to a named or public host.
func fleetFetchURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("isn't a web address (write fetch:https://…)")
	}
	if u.Scheme != "https" {
		return nil, errors.New("must be https")
	}
	if u.User != nil {
		return nil, errors.New("can't carry a user name or password")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !fleetFetchAllowedIP(ip) {
		return nil, errFleetFetchBlocked
	}
	return u, nil
}

// fleetFetchOne GETs one address and returns its body as text.
var fleetFetchOne = func(ctx context.Context, u *url.URL) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "lumid-fleet-fetch/1")
	req.Header.Set("Accept", "application/json, text/*;q=0.9, */*;q=0.1")
	resp, err := fleetFetchClient.Do(req)
	if err != nil {
		if errors.Is(err, errFleetFetchBlocked) {
			return "", errFleetFetchBlocked
		}
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("it answered HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, fleetFetchMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > fleetFetchMaxBytes {
		return "", fmt.Errorf("the answer is over %d KB", fleetFetchMaxBytes>>10)
	}
	if !utf8.Valid(b) {
		return "", errors.New("the answer isn't text")
	}
	return string(b), nil
}

// fleetHasFetch reports whether any input row asks for a fetch.
func fleetHasFetch(inputs map[string]any) bool {
	for _, v := range inputs {
		for _, s := range fleetRows(v) {
			if strings.HasPrefix(strings.TrimSpace(s), fleetFetchPrefix) {
				return true
			}
		}
	}
	return false
}

func fleetRows(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}

// fleetResolveFetches returns inputs with every `fetch:https://…` row replaced
// by the fetched text. With dryRun it only checks the addresses. The error
// names the input and the address, in words a person can act on.
func fleetResolveFetches(ctx context.Context, inputs map[string]any, dryRun bool) (map[string]any, error) {
	if !fleetHasFetch(inputs) {
		return inputs, nil
	}
	out := make(map[string]any, len(inputs))
	fetched := 0
	for name, v := range inputs {
		list, isList := v.([]any)
		if !isList {
			if ss, ok := v.([]string); ok {
				list = make([]any, len(ss))
				for i, s := range ss {
					list[i] = s
				}
				isList = true
			}
		}
		if !isList {
			s, isStr := v.(string)
			if !isStr || !strings.HasPrefix(strings.TrimSpace(s), fleetFetchPrefix) {
				out[name] = v
				continue
			}
			list = []any{s}
		}
		// An address may name other inputs — fetch:https://wttr.in/{city}?format=j1
		// (2026-12-01: a web request step upstream of a model step crashes
		// Lumilake, so the web data a model reads comes in as a web input; the
		// city has to reach its address). Each {name} is filled from that input,
		// one fetched row per value of it.
		expanded := make([]any, 0, len(list))
		for _, x := range list {
			s, isStr := x.(string)
			if !isStr || !strings.HasPrefix(strings.TrimSpace(s), fleetFetchPrefix) {
				expanded = append(expanded, x)
				continue
			}
			for _, addr := range fleetFillAddress(strings.TrimPrefix(strings.TrimSpace(s), fleetFetchPrefix), inputs) {
				expanded = append(expanded, fleetFetchPrefix+addr)
			}
		}
		rows := make([]any, 0, len(expanded))
		for _, x := range expanded {
			s, isStr := x.(string)
			if !isStr || !strings.HasPrefix(strings.TrimSpace(s), fleetFetchPrefix) {
				rows = append(rows, x)
				continue
			}
			addr := strings.TrimPrefix(strings.TrimSpace(s), fleetFetchPrefix)
			if fleetPlaceholderRe.MatchString(addr) {
				return nil, fmt.Errorf("input %s: %s names an input this run doesn't have (%s)", name, addr, fleetPlaceholderRe.FindString(addr))
			}
			u, err := fleetFetchURL(addr)
			if err != nil {
				return nil, fmt.Errorf("input %s: %s %s", name, addr, err.Error())
			}
			fetched++
			if fetched > fleetFetchMaxRows {
				return nil, fmt.Errorf("a run can fetch at most %d web addresses", fleetFetchMaxRows)
			}
			if dryRun {
				rows = append(rows, "{}")
				continue
			}
			text, err := fleetFetchOne(ctx, u)
			if err != nil {
				return nil, fmt.Errorf("input %s: couldn't fetch %s: %s", name, u.Host, err.Error())
			}
			rows = append(rows, text)
		}
		out[name] = rows
	}
	return out, nil
}

var fleetPlaceholderRe = regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*\}`)

// fleetFillAddress fills each {name} in addr from the run's input `name` (a
// plain value, not another web input), URL-escaped. An input with several
// values gives one address per value (the first such input; others use their
// first value). No placeholders → addr unchanged.
func fleetFillAddress(addr string, inputs map[string]any) []string {
	names := fleetPlaceholderRe.FindAllString(addr, -1)
	if len(names) == 0 {
		return []string{addr}
	}
	valuesOf := func(n string) []string {
		var vals []string
		switch v := inputs[n].(type) {
		case string:
			vals = []string{v}
		case []any:
			for _, x := range v {
				vals = append(vals, fmt.Sprint(x))
			}
		case []string:
			vals = v
		}
		var out []string
		for _, s := range vals {
			if !strings.HasPrefix(strings.TrimSpace(s), fleetFetchPrefix) {
				out = append(out, s)
			}
		}
		return out
	}
	fill := func(a, ph, val string) string { return strings.ReplaceAll(a, ph, url.QueryEscape(val)) }
	// The first placeholder with several values sets the rows.
	var rowsFrom string
	for _, ph := range names {
		if len(valuesOf(strings.Trim(ph, "{}"))) > 1 {
			rowsFrom = ph
			break
		}
	}
	base := addr
	for _, ph := range names {
		if ph == rowsFrom {
			continue
		}
		if vals := valuesOf(strings.Trim(ph, "{}")); len(vals) > 0 {
			base = fill(base, ph, vals[0])
		}
	}
	if rowsFrom == "" {
		return []string{base}
	}
	var out []string
	for _, v := range valuesOf(strings.Trim(rowsFrom, "{}")) {
		out = append(out, fill(base, rowsFrom, v))
	}
	return out
}
