package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestFleetFetchURLRefusesWhatItShould(t *testing.T) {
	for raw, want := range map[string]string{
		"http://api.example.com/x":    "must be https",
		"https://127.0.0.1/x":         "only public",
		"https://10.1.2.3/x":          "only public",
		"https://100.89.73.50:31201/": "only public", // the tailnet
		"https://169.254.169.254/":    "only public", // cloud metadata
		"https://[::1]/":              "only public",
		"https://u:p@example.com/":    "user name",
		"not a url":                   "isn't a web address",
	} {
		if _, err := fleetFetchURL(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", raw, want, err)
		}
	}
	if _, err := fleetFetchURL("https://api.open-meteo.com/v1/forecast?latitude=1.29"); err != nil {
		t.Fatalf("a public https address is fine: %v", err)
	}
}

// A hostname is checked on the address actually dialled, so one that resolves
// to the cluster (here: a local test server) is refused at connect time.
func TestFleetFetchClientRefusesALocalAddressAtDial(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("secret")) }))
	defer srv.Close()
	u, _ := url.Parse(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	_, err := fleetFetchOne(context.Background(), u)
	if !errors.Is(err, errFleetFetchBlocked) {
		t.Fatalf("want blocked, got %v", err)
	}
}

func TestFleetResolveFetches(t *testing.T) {
	orig := fleetFetchOne
	defer func() { fleetFetchOne = orig }()
	var got []string
	fleetFetchOne = func(_ context.Context, u *url.URL) (string, error) {
		got = append(got, u.String())
		if u.Host == "down.example.com" {
			return "", errors.New("it answered HTTP 503")
		}
		return `{"rain":80}`, nil
	}
	in := map[string]any{
		"forecast": []any{"fetch:https://api.example.com/f?x=1"},
		"city":     []any{"Singapore"},
		"one":      "fetch:https://api.example.com/one",
	}
	out, err := fleetResolveFetches(context.Background(), in, false)
	if err != nil {
		t.Fatal(err)
	}
	if r := out["forecast"].([]any); len(r) != 1 || r[0] != `{"rain":80}` {
		t.Fatalf("forecast: %v", out["forecast"])
	}
	if r := out["one"].([]any); len(r) != 1 || r[0] != `{"rain":80}` {
		t.Fatalf("a bare string row is fetched too: %v", out["one"])
	}
	if r := out["city"].([]any); r[0] != "Singapore" {
		t.Fatalf("plain rows stay: %v", out["city"])
	}
	if len(got) != 2 {
		t.Fatalf("fetched %v", got)
	}

	// A dry run fetches nothing but still checks the address.
	got = nil
	if _, err := fleetResolveFetches(context.Background(), in, true); err != nil || len(got) != 0 {
		t.Fatalf("dry run: err=%v fetched=%v", err, got)
	}
	if _, err := fleetResolveFetches(context.Background(), map[string]any{"x": []any{"fetch:http://a.example.com"}}, true); err == nil || !strings.Contains(err.Error(), "input x") {
		t.Fatalf("dry run still checks: %v", err)
	}

	// A failed fetch names the input and the host.
	_, err = fleetResolveFetches(context.Background(), map[string]any{"forecast": []any{"fetch:https://down.example.com/"}}, false)
	if err == nil || err.Error() != "input forecast: couldn't fetch down.example.com: it answered HTTP 503" {
		t.Fatalf("error: %v", err)
	}

	// Inputs with no fetch pass through untouched.
	plain := map[string]any{"run": []any{"1"}}
	if out, _ := fleetResolveFetches(context.Background(), plain, false); out["run"].([]any)[0] != "1" {
		t.Fatalf("plain: %v", out)
	}
}
