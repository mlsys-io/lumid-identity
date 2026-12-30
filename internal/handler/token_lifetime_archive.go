package handler

// One-time backfill of token_lifetime_totals from history older than the minute
// tables (operator, 2026-12-09: "all time from 2026-1-1").
//
// The lifetime totals were seeded from soc_key_usages + model_usage_minutes, which
// are pruned at 30 days, so they start 2026-11-09. Older traffic survives only in
// usage_events, the per-request charge log claude-proxy writes (kind
// "claude_proxy"). Its rows are swept after 35 days, but the sweep ARCHIVES each
// batch to object storage first (retention_archive.go). Live rows plus archive
// together hold every charged request back to the start of usage_events.
//
// What is counted, and where it lands:
//   - kind=claude_proxy, model claude-*, ts before the earliest minute of source
//     "claude" -> source "claude" (the same requests the minute table counts
//     after that point: input = input + cache read + cache write, as claude-proxy
//     meters it).
//   - kind=claude_proxy, any other model, ts before the earliest minute of source
//     "soc" -> source "proxy" ("Other models"): SoC and lumid-llm models reached
//     through claude-proxy. Labelled separately because before the SoC meter
//     existed nothing says which upstream answered.
// SoC traffic that never passed claude-proxy (lumid-llm's own SoC backends) and
// on-prem GPU traffic before 11-09 were never recorded anywhere; they stay out.
//
// Exactly once: the deltas are computed in memory and committed in ONE
// transaction with a marker row (_meta/archive). A failed pass commits nothing
// and the next boot retries; a second replica finds the marker and skips.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	lifetimeArchiveMarker = "archive"
	lifetimeProxySource   = "proxy"
)

type archiveReader interface {
	ListArchive(relPrefix string) ([]string, error)
	GetArchive(relKey string) ([]byte, error)
}

// StartTokenLifetimeArchiveBackfill runs the backfill once, off the boot path.
func StartTokenLifetimeArchiveBackfill(db *gorm.DB) {
	go func() {
		time.Sleep(2 * time.Minute)
		// Checked after the sleep, not at the call: v0.5.589 called this before
		// InitBlobStore and skipped on a nil store that was seconds from ready.
		if common.Blobs == nil {
			log.Printf("[token-lifetime] archive backfill skipped: no blob store")
			return
		}
		err := withNamedLock(db, "token_lifetime_archive", time.Second, func() error {
			return backfillLifetimeFromArchive(db, common.Blobs)
		})
		if err != nil && !errors.Is(err, errLockBusy) {
			log.Printf("[token-lifetime] archive backfill failed (retries next boot): %v", err)
		}
	}()
}

func lifetimeMarkerSet(db *gorm.DB, model string) (bool, error) {
	var n int64
	err := db.Model(&models.TokenLifetime{}).
		Where("source = ? AND model = ?", lifetimeMetaSource, model).Count(&n).Error
	return n > 0, err
}

// lifetimeCutoffs: where each source's counting already begins.
func lifetimeCutoffs(db *gorm.DB) (claude, soc time.Time, err error) {
	var rows []models.TokenLifetime
	if err = db.Where("source IN ?", []string{"claude", "soc", lifetimeMetaSource}).Find(&rows).Error; err != nil {
		return
	}
	var seeded time.Time
	for _, r := range rows {
		switch {
		case r.Source == lifetimeMetaSource && r.Model == lifetimeMetaModel:
			seeded = r.Since
		case r.Source == "claude" && (claude.IsZero() || r.Since.Before(claude)):
			claude = r.Since
		case r.Source == "soc" && (soc.IsZero() || r.Since.Before(soc)):
			soc = r.Since
		}
	}
	// A source with no rows yet counts from the seed.
	if claude.IsZero() {
		claude = seeded
	}
	if soc.IsZero() {
		soc = seeded
	}
	if claude.IsZero() || soc.IsZero() {
		err = fmt.Errorf("lifetime totals not seeded yet")
	}
	return
}

// usageRow is the slice of an archived usage_events row the backfill reads.
type usageRow struct {
	id                        uint64
	ts                        time.Time
	kind, model               string
	in, cacheRead, cacheWrite int64
	out                       int64
}

func anyInt(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	case float64:
		return int64(x)
	}
	return 0
}

func anyStr(v any) string {
	s, _ := v.(string)
	return s
}

func decodeUsageArchive(gz []byte, fn func(usageRow)) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	defer zr.Close()
	dec := json.NewDecoder(zr)
	dec.UseNumber()
	for {
		var m map[string]any
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		ts, err := time.Parse(time.RFC3339Nano, anyStr(m["ts"]))
		if err != nil {
			continue // a row without a readable time cannot be placed before a cutoff
		}
		fn(usageRow{
			id: uint64(anyInt(m["id"])), ts: ts.UTC(),
			kind: anyStr(m["kind"]), model: anyStr(m["model"]),
			in: anyInt(m["input_tokens"]), cacheRead: anyInt(m["cache_read_tokens"]),
			cacheWrite: anyInt(m["cache_creation_tokens"]), out: anyInt(m["output_tokens"]),
		})
	}
}

// archiveKeyMinID parses usage_events/<when>-<minID>-<maxID>.ndjson.gz.
func archiveKeyMinID(key string) uint64 {
	base := strings.TrimSuffix(key[strings.LastIndex(key, "/")+1:], ".ndjson.gz")
	parts := strings.Split(base, "-")
	if len(parts) < 3 {
		return 0
	}
	n, _ := strconv.ParseUint(parts[len(parts)-2], 10, 64)
	return n
}

type lifetimeAcc struct {
	claudeCut, socCut time.Time
	deltas            map[[2]string]*lifetimeDelta
	maxID             uint64
	rows              int64
}

func (a *lifetimeAcc) add(r usageRow) {
	if r.kind != "claude_proxy" || r.model == "" {
		return
	}
	src, cut := lifetimeProxySource, a.socCut
	if strings.HasPrefix(r.model, "claude-") {
		src, cut = "claude", a.claudeCut
	}
	if !r.ts.Before(cut) {
		return
	}
	k := [2]string{src, r.model}
	d := a.deltas[k]
	if d == nil {
		d = &lifetimeDelta{source: src, model: r.model, minute: r.ts}
		a.deltas[k] = d
	}
	d.requests++
	d.in += r.in + r.cacheRead + r.cacheWrite
	d.out += r.out
	if r.ts.Before(d.minute) {
		d.minute = r.ts
	}
	a.rows++
}

func backfillLifetimeFromArchive(db *gorm.DB, blobs archiveReader) error {
	if done, err := lifetimeMarkerSet(db, lifetimeArchiveMarker); err != nil || done {
		return err
	}
	claudeCut, socCut, err := lifetimeCutoffs(db)
	if err != nil {
		return err
	}
	acc := &lifetimeAcc{claudeCut: claudeCut, socCut: socCut, deltas: map[[2]string]*lifetimeDelta{}}

	keys, err := blobs.ListArchive("usage_events/")
	if err != nil {
		return fmt.Errorf("list archive: %w", err)
	}
	// Oldest range first. A batch whose delete failed after its upload is
	// archived again under a new key; skipping ids already seen drops the copy.
	sort.Slice(keys, func(i, j int) bool { return archiveKeyMinID(keys[i]) < archiveKeyMinID(keys[j]) })
	started := time.Now()
	for i, k := range keys {
		gz, err := blobs.GetArchive(k)
		if err != nil {
			return fmt.Errorf("get %s: %w", k, err)
		}
		hi := acc.maxID
		if err := decodeUsageArchive(gz, func(r usageRow) {
			if r.id != 0 && r.id <= acc.maxID {
				return
			}
			if r.id > hi {
				hi = r.id
			}
			acc.add(r)
		}); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		acc.maxID = hi
		if (i+1)%200 == 0 {
			log.Printf("[token-lifetime] archive backfill: %d/%d objects, %d rows counted", i+1, len(keys), acc.rows)
		}
	}

	// Rows still in the live table from before the cutoffs (not yet swept).
	var live []struct {
		Model             string
		Requests, In, Out int64
		First             time.Time
		Claude            bool
	}
	cut := claudeCut
	if socCut.After(cut) {
		cut = socCut
	}
	if err := db.Raw(`SELECT model, COUNT(*) AS requests,
		COALESCE(SUM(input_tokens + cache_read_tokens + cache_creation_tokens),0) AS `+"`in`"+`,
		COALESCE(SUM(output_tokens),0) AS `+"`out`"+`, MIN(ts) AS first, model LIKE 'claude-%' AS claude
		FROM usage_events
		WHERE kind = 'claude_proxy' AND model <> '' AND id > ? AND ts < ?
		  AND ((model LIKE 'claude-%' AND ts < ?) OR (model NOT LIKE 'claude-%' AND ts < ?))
		GROUP BY model`, acc.maxID, cut, claudeCut, socCut).Scan(&live).Error; err != nil {
		return fmt.Errorf("live usage_events: %w", err)
	}
	for _, l := range live {
		src := lifetimeProxySource
		if l.Claude {
			src = "claude"
		}
		k := [2]string{src, l.Model}
		d := acc.deltas[k]
		if d == nil {
			d = &lifetimeDelta{source: src, model: l.Model, minute: l.First.UTC()}
			acc.deltas[k] = d
		}
		d.requests += l.Requests
		d.in += l.In
		d.out += l.Out
		if l.First.Before(d.minute) {
			d.minute = l.First.UTC()
		}
		acc.rows += l.Requests
	}

	deltas := make([]lifetimeDelta, 0, len(acc.deltas))
	var earliest time.Time
	for _, d := range acc.deltas {
		deltas = append(deltas, *d)
		if earliest.IsZero() || d.minute.Before(earliest) {
			earliest = d.minute
		}
	}
	sort.Slice(deltas, func(i, j int) bool {
		if deltas[i].source != deltas[j].source {
			return deltas[i].source < deltas[j].source
		}
		return deltas[i].model < deltas[j].model
	})
	err = db.Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.TokenLifetime{
			Source: lifetimeMetaSource, Model: lifetimeArchiveMarker, Since: now, UpdatedAt: now,
		})
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error // another pass got here first
		}
		return addLifetimeRows(tx, deltas, false)
	})
	if err == nil {
		log.Printf("[token-lifetime] archive backfill done: %d objects, %d requests, %d source/models, earliest %s, cutoffs claude %s soc %s, %s",
			len(keys), acc.rows, len(deltas), earliest.Format(time.RFC3339), claudeCut.Format(time.RFC3339),
			socCut.Format(time.RFC3339), time.Since(started).Round(time.Second))
	}
	return err
}
