package handler

import (
	"log"
	"os"
	"strconv"
	"time"

	"lumid_identity/internal/common"
)

// A restarted pod has an empty tenant bundle cache, and the first read of each app waits out the whole fetch (~4 s for
// Serving Lab) while every parallel read of that app queues behind it (2026-12-17: the first Serving Lab load after
// each deploy stalled; the warm loads did not). So, a few seconds after boot, fetch the bundles of the (user, app)
// pairs that ran lately, newest first, one at a time, so a user's first load meets a warm cache. A pair whose bundle
// is not reachable just costs its failed fetch. TENANT_CACHE_PREWARM=0 turns it off; =N sets how many pairs (default 40).
func StartTenantCachePrewarm() {
	limit := 40
	if v := os.Getenv("TENANT_CACHE_PREWARM"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return
		}
		limit = n
	}
	if common.DB == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }() // a warm-up must never take the process down
		time.Sleep(5 * time.Second)      // let the first requests in before the background work starts
		type pair struct {
			UserSub string
			App     string
		}
		var pairs []pair
		since := time.Now().Add(-7 * 24 * time.Hour).Unix()
		if err := common.DB.Raw("SELECT user_sub, app FROM me_app_runs WHERE run_ts > ? GROUP BY user_sub, app ORDER BY MAX(run_ts) DESC LIMIT ?",
			since, limit).Scan(&pairs).Error; err != nil {
			log.Printf("[tenant-cache] prewarm: %v", err)
			return
		}
		start, warmed := time.Now(), 0
		for _, p := range pairs {
			if p.UserSub == "" || p.App == "" {
				continue
			}
			if materialiseTenantApp(p.UserSub, p.App) != "" {
				warmed++
			}
			time.Sleep(150 * time.Millisecond) // never a burst: the pod is CPU-capped
		}
		log.Printf("[tenant-cache] prewarmed %d/%d recent (user, app) bundles in %s", warmed, len(pairs), time.Since(start).Round(time.Millisecond))
	}()
}
