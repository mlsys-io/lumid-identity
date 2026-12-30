package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The probe's verdict must depend on authentication, never on whether its model id is still served.
func TestVerifyAnthropicStatuses(t *testing.T) {
	var lastBody string
	cases := []struct {
		status int
		body   string
		valid  bool
	}{
		{200, `{"type":"message"}`, true},
		{404, `{"type":"error","error":{"type":"not_found_error","message":"model: claude-sonnet-4-5-20250929"}}`, true},
		{400, `{"type":"error","error":{"type":"invalid_request_error","message":"x"}}`, true},
		{429, `{}`, true},
		{401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, false},
		{500, `{"type":"error","error":{"type":"api_error","message":"boom"}}`, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			lastBody = string(b)
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		anthropicMessagesURL = srv.URL
		valid, status, reason := verifyAnthropic("sk-ant-api03-test")
		srv.Close()
		if valid != c.valid || status != c.status {
			t.Errorf("status %d: got valid=%v status=%d reason=%q, want valid=%v", c.status, valid, status, reason, c.valid)
		}
	}
	if !strings.Contains(lastBody, `"model":"`+verifyProbeModel+`"`) {
		t.Errorf("probe body does not name verifyProbeModel: %s", lastBody)
	}
}
