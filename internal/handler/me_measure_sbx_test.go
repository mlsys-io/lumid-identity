package handler

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lumid_identity/models"
)

func connectFrame(flags byte, v any) []byte {
	b, _ := json.Marshal(v)
	h := make([]byte, 5)
	h[0] = flags
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	return append(h, b...)
}

// fakeSandbox: the sandbox API and its envd on one server.
func fakeSandbox(t *testing.T, creates *int32, failCreates int32, stdout, exit string) *httptest.Server {
	var srv *httptest.Server
	var got atomic.Value
	var killed, handed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(403)
			return
		}
		if atomic.AddInt32(creates, 1) <= failCreates {
			w.WriteHeader(503)
			return
		}
		handed.Add(1)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "envd_url": srv.URL, "envd_access_token": "tok"})
	})
	mux.HandleFunc("/api/v1/sandboxes/sb1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			killed.Add(1)
		}
		w.WriteHeader(200)
	})
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("X-Access-Token") != "tok" {
			w.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		w.WriteHeader(200)
	})
	mux.HandleFunc("/process.Process/Start", func(w http.ResponseWriter, r *http.Request) {
		if got.Load() != `{"a":1}` {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
		w.Write(connectFrame(0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 7}}}))
		w.Write(connectFrame(0, map[string]any{"event": map[string]any{"data": map[string]any{
			"stdout": base64.StdEncoding.EncodeToString([]byte(stdout))}}}))
		w.Write(connectFrame(0, map[string]any{"event": map[string]any{"end": map[string]any{"exited": true, "status": exit}}}))
		w.Write(connectFrame(2, map[string]any{}))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		for i := 0; i < 100 && handed.Load() > 0 && killed.Load() == 0; i++ {
			time.Sleep(20 * time.Millisecond) // the kill runs after msbxRun returns
		}
		srv.Close()
		if handed.Load() > 0 && killed.Load() == 0 {
			t.Errorf("the sandbox was never killed")
		}
	})
	return srv
}

func TestMsbxRunReturnsStdoutAndKills(t *testing.T) {
	var creates int32
	srv := fakeSandbox(t, &creates, 0, `{"schema":"mlab.jobs.v1","ok":true}`, "exit status 0")
	t.Setenv("MEASURE_SBX_KEY", "k")
	t.Setenv("MEASURE_SBX_API", srv.URL)
	out, wall, err := msbxRun(context.Background(), `{"a":1}`)
	if err != nil || !strings.Contains(out, `"ok":true`) || wall <= 0 {
		t.Fatalf("out=%q wall=%v err=%v", out, wall, err)
	}
}

func TestMsbxCreateRetriesAServerError(t *testing.T) {
	var creates int32
	srv := fakeSandbox(t, &creates, 1, `{"schema":"x"}`, "exit status 0")
	t.Setenv("MEASURE_SBX_KEY", "k")
	t.Setenv("MEASURE_SBX_API", srv.URL)
	if _, _, err := msbxRun(context.Background(), `{"a":1}`); err != nil || creates != 2 {
		t.Fatalf("creates=%d err=%v", creates, err)
	}
}

func TestMsbxRefusalIsNotRetried(t *testing.T) {
	var creates int32
	srv := fakeSandbox(t, &creates, 0, "", "exit status 0")
	t.Setenv("MEASURE_SBX_KEY", "wrong")
	t.Setenv("MEASURE_SBX_API", srv.URL)
	if _, _, err := msbxRun(context.Background(), `{"a":1}`); err == nil || creates != 0 {
		t.Fatalf("a 403 must fail at once: creates=%d err=%v", creates, err)
	}
	_ = srv
}

func TestMsbxNonZeroExitIsAnError(t *testing.T) {
	var creates int32
	srv := fakeSandbox(t, &creates, 0, "", "exit status 2")
	t.Setenv("MEASURE_SBX_KEY", "k")
	t.Setenv("MEASURE_SBX_API", srv.URL)
	if _, _, err := msbxRun(context.Background(), `{"a":1}`); err == nil || !strings.Contains(err.Error(), "exit status 2") {
		t.Fatalf("err=%v", err)
	}
}

func TestMsbxFramesNeedAnExit(t *testing.T) {
	raw := connectFrame(0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 1}}})
	if _, _, _, err := msbxFrames(raw); err == nil {
		t.Fatal("a stream with no end event must be an error")
	}
	if _, _, _, err := msbxFrames(raw[:3]); err != nil && !strings.Contains(err.Error(), "exit") {
		t.Fatalf("err=%v", err)
	}
}

func TestMsbxEligible(t *testing.T) {
	// The plan a queued row gets back from the service line has NO label; the row's version decides.
	const digest = "sha256:c0fe3c0f9b379553be127a40cb1b44bf7fdb1519fd7558f6905d7173481f0e14" // v0.1.4
	row := &models.MeasureResult{Key: "abc", Instrument: "mlsys-simulator", Version: digest}
	plan := measurePlan{material: map[string]any{"job": "evaluate"}}
	t.Setenv("MEASURE_SBX_KEY", "")
	if msbxEligible(row, plan) {
		t.Fatal("no key = never")
	}
	t.Setenv("MEASURE_SBX_KEY", "k")
	if !msbxEligible(row, plan) {
		t.Fatal("key set, evaluate, pinned tag = eligible")
	}
	t.Setenv("MEASURE_BACKEND", "fleet")
	if msbxEligible(row, plan) {
		t.Fatal("MEASURE_BACKEND=fleet is the kill switch")
	}
	t.Setenv("MEASURE_BACKEND", "")
	if msbxEligible(row, measurePlan{material: map[string]any{"job": "design"}}) {
		t.Fatal("a design job must stay on the fleet")
	}
	other := *row
	other.Version = "sha256:0f9b82477a6fe9f881e81a8c63e6a9a298b4a65d50a5fa32d5ef51f9ca7f78c5" // v0.1.5
	if msbxEligible(&other, plan) {
		t.Fatal("another tool tag must stay on the fleet")
	}
	other.Version = ""
	if msbxEligible(&other, plan) {
		t.Fatal("an unknown version must stay on the fleet")
	}
	t.Setenv("MEASURE_SBX_PERCENT", "0")
	if msbxEligible(row, plan) {
		t.Fatal("0 percent = nobody")
	}
}
