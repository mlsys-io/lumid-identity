package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"lumid_identity/internal/common"
)

// The scheduler runs as several parts ("shards"); each owns its own tenants and
// publishes only their loops. They all used to write ONE Redis key, so whoever
// wrote last hid everybody else's loops (found 2027-01-02: three parts, a third
// of the schedules visible at a time). Now each part has its own key, and this
// file joins them for the readers.

// loopsShardMax bounds the keys a reader asks for (and an index a writer may claim).
const loopsShardMax = 64

// loopsShardKey: the doc of one scheduler part. A scheduler that does not name
// its part (before v0.4.227) keeps the old key.
func loopsShardKey(index, count int) string {
	if count < 1 || count > loopsShardMax || index < 0 || index >= count {
		return loopsSummaryKey
	}
	return fmt.Sprintf("%s:%d", loopsSummaryKey, index)
}

const loopsSummaryMemo = 10 * time.Second

var loopsMemo struct {
	sync.Mutex
	at  time.Time
	doc *loopsSummaryDoc
}

// loadLoopsSummary joins every part's doc. The joined GeneratedAt is the OLDEST
// part's: one silent part makes the whole picture stale, which is the truth for
// its tenants. Readers must not modify the returned loops in place.
func loadLoopsSummary(ctx context.Context) (loopsSummaryDoc, bool) {
	if common.Redis == nil {
		return loopsSummaryDoc{}, false
	}
	loopsMemo.Lock()
	defer loopsMemo.Unlock()
	if loopsMemo.doc != nil && time.Since(loopsMemo.at) < loopsSummaryMemo {
		return *loopsMemo.doc, true
	}
	docs := readLoopsDocs(ctx)
	if len(docs) == 0 {
		return loopsSummaryDoc{}, false
	}
	doc := joinLoopsDocs(docs)
	loopsMemo.doc, loopsMemo.at = &doc, time.Now()
	return doc, true
}

func readLoopsDocs(ctx context.Context) []loopsSummaryDoc {
	ctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	keys := make([]string, 0, loopsShardMax+1)
	for i := 0; i < loopsShardMax; i++ {
		keys = append(keys, loopsShardKey(i, loopsShardMax))
	}
	keys = append(keys, loopsSummaryKey)
	vals, err := common.Redis.MGet(ctx, keys...).Result()
	if err != nil {
		return nil
	}
	var docs []loopsSummaryDoc
	for i, v := range vals {
		raw, _ := v.(string)
		// The old key only counts while no part has its own.
		if raw == "" || (i == loopsShardMax && len(docs) > 0) {
			continue
		}
		var d loopsSummaryDoc
		if json.Unmarshal([]byte(raw), &d) == nil {
			docs = append(docs, d)
		}
	}
	return docs
}

func joinLoopsDocs(docs []loopsSummaryDoc) loopsSummaryDoc {
	newest := docs[0]
	for _, d := range docs[1:] {
		if d.GeneratedAt.After(newest.GeneratedAt) {
			newest = d
		}
	}
	out := loopsSummaryDoc{GeneratedAt: newest.GeneratedAt, OperatorHome: newest.OperatorHome, ShardCount: newest.ShardCount}
	apps := map[string]bool{}
	for _, d := range docs {
		// Left behind when the scheduler was scaled to fewer parts: its tenants
		// moved to a part that still publishes.
		if newest.ShardCount > 0 && d.ShardCount != newest.ShardCount {
			continue
		}
		if d.GeneratedAt.Before(out.GeneratedAt) {
			out.GeneratedAt = d.GeneratedAt
		}
		for _, l := range d.Loops {
			l.reportedAt = d.GeneratedAt
			out.Loops = append(out.Loops, l)
		}
		for _, a := range d.Apps {
			if !apps[a.App] {
				apps[a.App] = true
				out.Apps = append(out.Apps, a)
			}
		}
	}
	return out
}

// applyScheduleState puts the scheduler's own word on each row: when it runs
// next, and whether it will run at all. Enabled only says what the owner asked
// for. Only a fresh report counts: an old one says nothing about now.
func applyScheduleState(ctx context.Context, userID string, rows []WorkflowRow, now time.Time) {
	doc, found := loadLoopsSummary(ctx)
	if !found {
		return
	}
	type key struct{ sub, app, loop string }
	byKey := make(map[key]loopRow, 16)
	for _, l := range doc.Loops {
		if (l.TenantSub == userID || l.TenantSub == "") && now.Sub(l.reportedAt) <= loopsSummaryFresh {
			byKey[key{l.TenantSub, l.App, l.Loop}] = l
		}
	}
	for i := range rows {
		if rows[i].Kind != "scheduled" {
			continue
		}
		sub := ""
		if rows[i].Tenant {
			sub = userID
		}
		l, ok := byKey[key{sub, rows[i].App, rows[i].Name}]
		if !ok || !rows[i].Enabled {
			continue
		}
		rows[i].NextRunTS = l.NextRunTS
		rows[i].ScheduleProblem = l.ScheduleProblem
		// The reason quotes the app's own code: only for the person's own copy.
		if rows[i].Tenant {
			rows[i].ScheduleProblemReason = l.ScheduleProblemReason
		}
	}
}
