package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// claude-proxy reports SOC_KEY_MAX_INFLIGHT as given, which may be fractional
// (2.5). Decoding it into an int failed the whole decode, so lum.id/code's
// live SoC panel read all zeros.
func TestFetchSocRelayLiveFractionalPerKeyMax(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"streams":{"deepseek-v4.1-flash":3},"busy_keys":[0,4],"waiting":8,"per_key_max":2.5,"claude_streams":{"claude-opus-5-5":3},"source":"redis","observed_at":"2026-12-09T03:31:10.372092716Z"}`))
	}))
	defer srv.Close()
	t.Setenv("SOC_RELAY_STATUS_URL", srv.URL)
	live := fetchSocRelayLive()
	if live == nil {
		t.Fatal("live = nil for a fractional per_key_max")
	}
	if live.PerKeyMax != 2.5 || live.Streams["deepseek-v4.1-flash"] != 3 || live.Waiting != 8 || len(live.BusyKeys) != 2 {
		t.Fatalf("decoded %+v", live)
	}
}
