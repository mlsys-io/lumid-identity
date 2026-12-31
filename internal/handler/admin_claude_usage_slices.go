package handler

// The per-user pool table's read of usage_events.
//
// It was two queries over the whole week. At 864k rows a week (2026-12-31) each
// took 10-17 s against a 9.5 s limit: the first made the page a 500, and the
// second's error was dropped, so the page came back without its per-model split.
//
// Now: one query per UTC day, grouped so that the same rows answer every total,
// and a finished day is kept in memory. A refresh reads only the two partial
// days at the ends of the week.

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// claudeUsageSlice sums the events of one user and model that lie on the same
// side of every cutoff the table asks about.
type claudeUsageSlice struct {
	UserSub   string
	Model     string
	InFive    bool // at or after the live short-window anchor
	InSeven   bool // at or after the live 7d anchor
	InTrail4h bool // in the rolling short window

	Reqs         int
	InputTokens  int
	OutputTokens int
	CacheRead    int
	CacheWrite   int
	CacheWrite1h int
	CostCents    int
	LastTs       time.Time
}

func (s claudeUsageSlice) raw() int {
	return s.InputTokens + s.OutputTokens + s.CacheRead + s.CacheWrite
}

// weighted is the quota unit, from the gate's own formula (the Go twin of
// ClaudeWeightedTokensSQL). It rounds once per slice where the gate rounds per
// event: at most half a unit per event apart, on totals in the millions.
func (s claudeUsageSlice) weighted() int {
	return common.ClaudeWeightedTokens(s.Model, s.InputTokens, s.OutputTokens, s.CacheRead, s.CacheWrite, s.CacheWrite1h)
}

type claudeUsageDay struct {
	anchors string
	slices  []claudeUsageSlice
}

var (
	claudeUsageDaysMu sync.Mutex
	claudeUsageDays   = map[time.Time]claudeUsageDay{} // UTC day -> its slices
)

// claudeUsageSlices returns the last 7 days in slices. A live anchor is never
// older than its window, so nothing before now-7d can count anywhere.
func claudeUsageSlices(now time.Time, anchors []models.ClaudePoolWindow) ([]claudeUsageSlice, error) {
	now = now.UTC()
	trail7d := now.Add(-7 * 24 * time.Hour)
	// The open end starts at the last midnight that leaves the whole short
	// window, and an hour for late writes, inside it.
	open := now.Add(-common.ClaudePoolShortWindow() - time.Hour).Truncate(24 * time.Hour)

	var out []claudeUsageSlice
	for from := trail7d; from.Before(open); {
		day := from.Truncate(24 * time.Hour)
		to := day.Add(24 * time.Hour)
		whole := from.Equal(day)
		sig := ""
		if whole {
			sig = claudeAnchorSignature(now, anchors, from, to)
			claudeUsageDaysMu.Lock()
			d, ok := claudeUsageDays[day]
			claudeUsageDaysMu.Unlock()
			if ok && d.anchors == sig {
				out = append(out, d.slices...)
				from = to
				continue
			}
		}
		rows, err := claudeUsageRange(now, from, &to)
		if err != nil {
			return nil, err
		}
		if whole {
			claudeUsageDaysMu.Lock()
			claudeUsageDays[day] = claudeUsageDay{anchors: sig, slices: rows}
			claudeUsageDaysMu.Unlock()
		}
		out = append(out, rows...)
		from = to
	}
	if open.Before(trail7d) {
		open = trail7d
	}
	rows, err := claudeUsageRange(now, open, nil)
	if err != nil {
		return nil, err
	}

	claudeUsageDaysMu.Lock()
	for day := range claudeUsageDays {
		if day.Before(trail7d) {
			delete(claudeUsageDays, day)
		}
	}
	claudeUsageDaysMu.Unlock()
	return append(out, rows...), nil
}

// claudeAnchorSignature says how the 7d anchors cut the range [from, to): two
// equal signatures mean the same slices. Rolling or resetting a window, or a
// new user, changes it and the day is read again.
func claudeAnchorSignature(now time.Time, anchors []models.ClaudePoolWindow, from, to time.Time) string {
	parts := make([]string, 0, len(anchors))
	for _, w := range anchors {
		live, _ := common.ClaudeWindowLive(w.SevenDayAnchor, 7*24*time.Hour, now)
		cut := "none"
		switch {
		case !live || !w.SevenDayAnchor.Before(to):
		case !w.SevenDayAnchor.After(from):
			cut = "all"
		default:
			cut = w.SevenDayAnchor.UTC().Format(time.RFC3339Nano)
		}
		parts = append(parts, w.UserSub+"="+cut)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// claudeUsageRange reads [from, to), or everything from `from` on when to is nil.
func claudeUsageRange(now, from time.Time, to *time.Time) ([]claudeUsageSlice, error) {
	far := now.AddDate(100, 0, 0) // an expired window admits nothing
	short := common.ClaudePoolShortWindow()
	upper, args := "", []any{
		now.Add(-short),
		int(short.Seconds()), now, far,
		now, far,
		from,
	}
	if to != nil {
		upper = "AND ue.ts < ?"
		args = append(args, *to)
	}
	var rows []claudeUsageSlice
	// INNER JOIN: a claude_pool_windows row exists for everyone who was ever
	// charged. FORCE INDEX: left alone, MySQL walks each user's whole history.
	err := common.DB.Raw(fmt.Sprintf(`
		SELECT /*+ MAX_EXECUTION_TIME(9500) */
		       ue.user_sub                AS user_sub,
		       COALESCE(ue.model, '')     AS model,
		       ue.ts >= w.five_eff        AS in_five,
		       ue.ts >= w.seven_eff       AS in_seven,
		       ue.ts >= ?                 AS in_trail4h,
		       COUNT(*)                   AS reqs,
		       SUM(ue.input_tokens)       AS input_tokens,
		       SUM(ue.output_tokens)      AS output_tokens,
		       SUM(ue.cache_read_tokens)  AS cache_read,
		       SUM(ue.cache_creation_tokens) AS cache_write,
		       SUM(LEAST(ue.cache_creation_1h_tokens, ue.cache_creation_tokens)) AS cache_write1h,
		       SUM(ue.cost_cents)         AS cost_cents,
		       MAX(ue.ts)                 AS last_ts
		FROM   usage_events ue FORCE INDEX (idx_usage_kind_ts_user)
		JOIN  (SELECT user_sub,
		              CASE WHEN five_hour_anchor + INTERVAL ? SECOND > ? THEN five_hour_anchor ELSE ? END AS five_eff,
		              CASE WHEN seven_day_anchor + INTERVAL 7 DAY > ? THEN seven_day_anchor ELSE ? END AS seven_eff
		       FROM   claude_pool_windows) w ON w.user_sub = ue.user_sub
		WHERE  ue.kind = 'claude_proxy' AND ue.ts >= ? %s
		GROUP  BY 1, 2, 3, 4, 5`, upper), args...).Scan(&rows).Error
	return rows, err
}
