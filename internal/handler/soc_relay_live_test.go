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

func TestFetchSocRelayLiveExits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"streams":{"deepseek-v4.1-flash":3},"busy_keys":[1,4],"waiting":0,"per_key_max":12}`))
	})
	mux.HandleFunc("/egress", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"exits":[` +
			`{"name":"chicago","relay":true,"in_flight":2,"cap":24,"out_tps":180,"tps_cap":3000,"served":40},` +
			`{"name":"nightly-dk","relay":true,"cap":24,"benched_for":"1h59m","bench_reason":"HTTP 429 ip_api_key_limit_exceeded","blocks":2},` +
			`{"name":"office","relay":false,"cap":24}],"replicas":2,"shared":true,"waiting":0}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("SOC_RELAY_STATUS_URL", srv.URL+"/status")
	live := fetchSocRelayLive()
	if live == nil || len(live.Exits) != 3 {
		t.Fatalf("exits not decoded: %+v", live)
	}
	if e := live.Exits[1]; e.Name != "nightly-dk" || e.BenchedFor == "" || e.Blocks != 2 {
		t.Fatalf("benched exit wrong: %+v", e)
	}
	if e := live.Exits[2]; e.Relay || e.Name != "office" {
		t.Fatalf("office exit wrong: %+v", e)
	}
}

// An older relay without /egress must still yield the rest of the live block.
func TestFetchSocRelayLiveWithoutEgress(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"streams":{},"busy_keys":[],"waiting":0,"per_key_max":2.5}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("SOC_RELAY_STATUS_URL", srv.URL+"/status")
	live := fetchSocRelayLive()
	if live == nil || live.Exits != nil || live.PerKeyMax != 2.5 {
		t.Fatalf("missing /egress broke the live block: %+v", live)
	}
}
