package handler

import (
	"testing"
	"time"
)

func TestXpioHeadPollInterval(t *testing.T) {
	cases := map[string]time.Duration{
		"": 60 * time.Second, "5": 5 * time.Second, "0": 60 * time.Second,
		"-3": 60 * time.Second, "x": 60 * time.Second, "99999": 60 * time.Second,
	}
	for in, want := range cases {
		t.Setenv("XPIO_HEAD_POLL_SEC", in)
		if got := xpioHeadPollInterval(); got != want {
			t.Errorf("XPIO_HEAD_POLL_SEC=%q: got %v want %v", in, got, want)
		}
	}
}
