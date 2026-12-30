package handler

// A per-user bus of extra frames for GET /me/runs/stream (onboarding v0.2,
// 2026-12-19). The first user is guide progress: a tick from the CLI must light
// up the step in the browser the user has open, which may be held by the OTHER
// identity replica — so frames travel over Redis `me:stream:<sub>`, as app_git
// does over `xpio:events:<sub>`. Each frame is one ready JSON object, written
// verbatim as an SSE `data:` line; it must carry its own "type".
//
// Without Redis (dev, or a publish that fails) the frame goes to this pod's own
// streams only, so a single-replica setup still works; a stream on the other
// replica then sees it on its next reload instead.

import (
	"context"
	"log"
	"sync"
	"time"

	"lumid_identity/internal/common"
)

func meStreamChannel(sub string) string { return "me:stream:" + sub }

type meStreamHub struct {
	mu   sync.Mutex
	subs map[string]map[chan []byte]struct{}
}

var meStreamLocal = &meStreamHub{subs: map[string]map[chan []byte]struct{}{}}

func (h *meStreamHub) add(sub string) chan []byte {
	ch := make(chan []byte, 16)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs[sub] == nil {
		h.subs[sub] = map[chan []byte]struct{}{}
	}
	h.subs[sub][ch] = struct{}{}
	return ch
}

func (h *meStreamHub) remove(sub string, ch chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs[sub], ch)
	if len(h.subs[sub]) == 0 {
		delete(h.subs, sub)
	}
}

// publish never blocks: a stream too slow to take a frame loses it (the UI
// re-reads the guide on load anyway).
func (h *meStreamHub) publish(sub string, frame []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[sub] {
		select {
		case ch <- frame:
		default:
		}
	}
}

// publishMeStreamFrame sends one frame to every open /me/runs/stream of sub.
func publishMeStreamFrame(sub string, frame []byte) {
	if common.Redis != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := common.Redis.Publish(ctx, meStreamChannel(sub), frame).Err()
		cancel()
		if err == nil {
			return
		}
		log.Printf("[me-stream] redis publish failed, local only: %v", err)
	}
	meStreamLocal.publish(sub, frame)
}

// subscribeMeStream returns the frames for sub (Redis and this pod's local
// fallback, merged) until ctx ends; the channel is then closed.
func subscribeMeStream(ctx context.Context, sub string) <-chan []byte {
	out := make(chan []byte, 32)
	local := meStreamLocal.add(sub)
	var remote <-chan []byte
	if common.Redis != nil {
		ps := common.Redis.Subscribe(ctx, meStreamChannel(sub))
		r := make(chan []byte, 32)
		remote = r
		go func() {
			defer close(r)
			defer ps.Close()
			msgs := ps.Channel()
			for {
				select {
				case <-ctx.Done():
					return
				case m, ok := <-msgs:
					if !ok {
						return
					}
					select {
					case r <- []byte(m.Payload):
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	go func() {
		defer close(out)
		defer meStreamLocal.remove(sub, local)
		for {
			var frame []byte
			select {
			case <-ctx.Done():
				return
			case frame = <-local:
			case f, ok := <-remote:
				if !ok {
					remote = nil // Redis gone; local frames still flow
					continue
				}
				frame = f
			}
			select {
			case out <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}
