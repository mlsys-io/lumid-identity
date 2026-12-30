package handler

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// MeServicesQueue: GET /me/services/queue — every waiting and running
// measurement across the app services, in one list (operator 2026-12-10:
// "measurement waiting queue is needed"). Per service: running first, then
// waiting in line order; services in catalog order. Another person's item is
// "another person" and nothing else; yours carries its app, workflow, run and
// key. The service's owner and the operator also get keys (they may cancel).
func MeServicesQueue(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	items := []gin.H{}
	for _, s := range serviceCatalog() {
		if !hasLine(s) {
			continue
		}
		rows := activeRowsFor(s)
		if len(rows) == 0 {
			continue
		}
		byKey := map[string]int{}
		for i := range rows {
			byKey[rows[i].Key] = i
		}
		lines := lineRowsOf(rows)
		sortLine(lines)
		supply := supplyOf(s)
		if isSandboxLine(s) {
			supply = sandboxSupply(s)
		}
		median := serviceMedianSeconds(s.ID)
		manage := serviceCanManage(sub, s)
		var running, waiting []gin.H
		for _, lr := range lines {
			row := rows[byKey[lr.Key]]
			e := gin.H{"service_id": s.ID, "service_title": s.Title, "offered_by_app": s.OwnerApp, "mine": lr.Sub == sub}
			since := lr.Arrived
			if lr.Admitted {
				e["state"] = "running"
				if row.AdmittedAt != nil {
					since = *row.AdmittedAt
				}
			} else {
				info := lineView(lines, supply, lr.Key, median)
				info.Service, info.Title = s.ID, s.Title
				if info.Held == "paused" {
					info.PausedReason = s.PausedReason
				}
				e["state"], e["position"] = "waiting", info.Position
				if info.Held != "" {
					e["held"] = info.Held
				}
				words := serviceLineWords(info)
				if lr.Sub != sub && info.Held == "your_quota" {
					// Not the viewer's: "your earlier" would be wrong.
					words = fmt.Sprintf("#%d in line for %s · waiting for their own earlier one", info.Position, s.Title)
				}
				if lr.Sub == sub && row.HeldReason != "" && info.Held != "paused" {
					words += " · " + row.HeldReason
				}
				e["words"] = words
			}
			e["since"] = since.UTC().Format(time.RFC3339)
			if lr.Sub == sub {
				e["app"], e["workflow"], e["run_id"] = requestLabels(sub, lr.Key)
			}
			if lr.Sub == sub || manage {
				e["key"] = lr.Key
			}
			if lr.Admitted {
				running = append(running, e)
			} else {
				waiting = append(waiting, e)
			}
		}
		items = append(append(items, running...), waiting...)
	}
	ok(c, "", gin.H{"items": items, "as_of": time.Now().UTC().Format(time.RFC3339)})
}
