package handler

// A chat turn that outlives its browser tab (2026-12-01, operator: a refresh
// during a 4-minute "build the steps" turn lost the whole turn).
//
// A client that names its turn (`stream_id` in the body) gets a DETACHED turn:
// the work no longer runs on the browser request's context, so a reload, a
// closed laptop lid or a proxy hiccup doesn't cancel it. Every event it emits is
// also appended to Redis (`chatstream:<id>`, 2 h), so whichever identity replica
// the browser reaches next can replay the turn from the start and follow it
// live: GET /me/agent/chat/stream/:id. Because hanging up no longer stops a
// detached turn, Stop is explicit: POST /me/agent/chat/stream/:id/stop.
//
// Clients that send no stream_id keep the old behaviour exactly (request-bound).

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

const (
	chatStreamTTL       = 2 * time.Hour
	chatStreamFlushEach = 250 * time.Millisecond
	chatStreamPollEach  = 300 * time.Millisecond
	chatStreamFollowMax = 35 * time.Minute // a turn's own cap is 30 min
)

var chatStreamIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

func chatStreamKey(id string) string      { return "chatstream:" + id }
func chatStreamOwnerKey(id string) string { return "chatstream:" + id + ":owner" }
func chatStreamStopKey(id string) string  { return "chatstream:" + id + ":stop" }

// chatStreamSink buffers a detached turn's events and flushes them to Redis in
// batches (a turn emits a delta per token; one RPUSH each would be wasteful).
type chatStreamSink struct {
	id      string
	mu      sync.Mutex
	pending []string
	sawDone bool
	quit    chan struct{}
	wg      sync.WaitGroup
	cancel  context.CancelFunc

	stopMu      sync.Mutex
	stopChecked time.Time
	stopped     bool
}

var (
	chatSinksMu sync.Mutex
	chatSinks   = map[string]*chatStreamSink{} // this replica's live turns, for an immediate Stop
)

// openChatStreamSink claims `id` for `userID`. False when Redis is off or the
// id is taken (by anyone) — the caller then runs the turn request-bound.
func openChatStreamSink(userID, id string, cancel context.CancelFunc) (*chatStreamSink, bool) {
	if common.Redis == nil || !chatStreamIDRe.MatchString(id) {
		return nil, false
	}
	ctx, done := context.WithTimeout(context.Background(), 2*time.Second)
	defer done()
	ok, err := common.Redis.SetNX(ctx, chatStreamOwnerKey(id), userID, chatStreamTTL).Result()
	if err != nil || !ok {
		return nil, false
	}
	s := &chatStreamSink{id: id, quit: make(chan struct{}), cancel: cancel}
	s.wg.Add(1)
	go s.loop()
	chatSinksMu.Lock()
	chatSinks[id] = s
	chatSinksMu.Unlock()
	return s, true
}

func (s *chatStreamSink) add(event []byte, isDone bool) {
	s.mu.Lock()
	s.pending = append(s.pending, string(event))
	if isDone {
		s.sawDone = true
	}
	s.mu.Unlock()
}

func (s *chatStreamSink) flush() {
	s.mu.Lock()
	batch := s.pending
	s.pending = nil
	s.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	vals := make([]any, len(batch))
	for i, b := range batch {
		vals[i] = b
	}
	ctx, done := context.WithTimeout(context.Background(), 3*time.Second)
	defer done()
	pipe := common.Redis.TxPipeline()
	pipe.RPush(ctx, chatStreamKey(s.id), vals...)
	pipe.Expire(ctx, chatStreamKey(s.id), chatStreamTTL)
	pipe.Expire(ctx, chatStreamOwnerKey(s.id), chatStreamTTL)
	_, _ = pipe.Exec(ctx)
}

func (s *chatStreamSink) loop() {
	defer s.wg.Done()
	t := time.NewTicker(chatStreamFlushEach)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			s.flush()
			return
		case <-t.C:
			s.flush()
		}
	}
}

// stopRequested is true once someone pressed Stop — checked at most once a second.
func (s *chatStreamSink) stopRequested() bool {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.stopped {
		return true
	}
	if time.Since(s.stopChecked) < time.Second {
		return false
	}
	s.stopChecked = time.Now()
	ctx, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	if n, _ := common.Redis.Exists(ctx, chatStreamStopKey(s.id)).Result(); n > 0 {
		s.stopped = true
	}
	return s.stopped
}

func (s *chatStreamSink) markStopped() {
	s.stopMu.Lock()
	s.stopped = true
	s.stopMu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// close ends the turn's record: a final "done" if the turn never said one (an
// early return), then the last flush. Readers stop at "done".
func (s *chatStreamSink) close() {
	s.mu.Lock()
	needDone := !s.sawDone
	s.mu.Unlock()
	if needDone {
		s.add([]byte(`{"type":"done"}`), true)
	}
	close(s.quit)
	s.wg.Wait()
	chatSinksMu.Lock()
	delete(chatSinks, s.id)
	chatSinksMu.Unlock()
}

func chatStreamOwner(c *gin.Context, id string) (string, bool) {
	if common.Redis == nil || !chatStreamIDRe.MatchString(id) {
		return "", false
	}
	ctx, done := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer done()
	owner, err := common.Redis.Get(ctx, chatStreamOwnerKey(id)).Result()
	return owner, err == nil && owner != ""
}

// MeAgentChatStreamResume — GET /me/agent/chat/stream/:id. Replays a detached
// turn from its first event and follows it live until "done".
func MeAgentChatStreamResume(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	owner, found := chatStreamOwner(c, id)
	if !found || owner != userID {
		// Someone else's turn reads exactly like an expired one.
		fail(c, http.StatusNotFound, 1404, "no such turn (it finished more than 2 hours ago, or never started)")
		return
	}
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)
	c.Writer.Flush()

	ctx := c.Request.Context()
	deadline := time.Now().Add(chatStreamFollowMax)
	var next int64
	lastWrite := time.Now()
	lastEvent := time.Now()
	for time.Now().Before(deadline) || codeChatRuns(id) { // one that can ask may wait for the person
		if codeChatLost(id, lastEvent) {
			fmt.Fprintf(c.Writer, "data: %s\n\ndata: {\"type\":\"done\"}\n\n", codeChatLostFrame)
			c.Writer.Flush()
			return
		}
		rctx, done := context.WithTimeout(ctx, 3*time.Second)
		events, err := common.Redis.LRange(rctx, chatStreamKey(id), next, -1).Result()
		done()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			for _, ev := range events {
				if _, werr := fmt.Fprintf(c.Writer, "data: %s\n\n", ev); werr != nil {
					return
				}
				next++
				if isDoneEvent(ev) {
					c.Writer.Flush()
					return
				}
			}
			if len(events) > 0 {
				c.Writer.Flush()
				lastWrite = time.Now()
				lastEvent = lastWrite
			}
		}
		if time.Since(lastEvent) > 20*time.Second && time.Since(lastWrite) > 5*time.Second && codeChatRuns(id) {
			if _, werr := fmt.Fprint(c.Writer, codeChatQuiet(lastEvent)); werr != nil {
				return
			}
			c.Writer.Flush()
			lastWrite = time.Now()
		}
		// Keep intermediaries from idling the connection out during long tools.
		if time.Since(lastWrite) > 15*time.Second {
			if _, werr := fmt.Fprint(c.Writer, "data: {\"type\":\"ping\"}\n\n"); werr != nil {
				return
			}
			c.Writer.Flush()
			lastWrite = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(chatStreamPollEach):
		}
	}
}

func isDoneEvent(ev string) bool { return ev == `{"type":"done"}` }

// MeAgentChatStreamStop — POST /me/agent/chat/stream/:id/stop. A detached turn
// no longer ends when the browser hangs up, so Stop has to be said.
func MeAgentChatStreamStop(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	owner, found := chatStreamOwner(c, id)
	if !found || owner != userID {
		fail(c, http.StatusNotFound, 1404, "no such turn")
		return
	}
	ctx, done := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer done()
	common.Redis.Set(ctx, chatStreamStopKey(id), "1", 10*time.Minute)
	chatSinksMu.Lock()
	s := chatSinks[id]
	chatSinksMu.Unlock()
	if s != nil {
		s.markStopped()
	}
	c.JSON(http.StatusOK, gin.H{"code": 0, "data": gin.H{"ok": true}, "message": "ok"})
}
