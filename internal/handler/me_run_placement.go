package handler

// Where a run's measurement is running right now (2026-12-12, operator, of the
// running tile: "screen llm 0 6b c32 running... is not enough. on what GPU? on
// what machine?").
//
// A running FlowMesh measurement's tasks name the worker they were given
// (assigned_worker). The worker inventory is the federator's, read as the
// compute-summary principal (fetchFleetWorkersBody), cached briefly. What goes
// out follows /me/compute's rule that nothing per worker reaches an ordinary
// user: the site and the GPU model (already on a settled measurement as
// gpu_type) for everyone; the machine's name only for an admin.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

// fleetPlace is one worker's place: its site, machine and GPU model.
type fleetPlace struct {
	Site, Machine, GPU string
	GPUs               int
}

// fmPlaceWorker is the slice of a federator worker the placement reads.
type fmPlaceWorker struct {
	ID        string `json:"id"`
	Site      string `json:"site"`
	Alias     string `json:"alias"`
	NodeAlias string `json:"node_alias"`
	Hardware  *struct {
		GPU *struct {
			Devices []struct {
				Name string `json:"name"`
			} `json:"devices"`
		} `json:"gpu"`
	} `json:"hardware"`
}

// fleetPlacesFrom indexes workers by id.
func fleetPlacesFrom(body []byte) map[string]fleetPlace {
	var items []fmPlaceWorker
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		_ = json.Unmarshal(body, &items)
	} else {
		var full struct {
			Items []fmPlaceWorker `json:"items"`
		}
		_ = json.Unmarshal(body, &full)
		items = full.Items
	}
	out := make(map[string]fleetPlace, len(items))
	for _, w := range items {
		if w.ID == "" {
			continue
		}
		p := fleetPlace{Site: w.Site, Machine: w.NodeAlias}
		if p.Machine == "" {
			p.Machine = w.Alias
		}
		if w.Hardware != nil && w.Hardware.GPU != nil {
			for _, d := range w.Hardware.GPU.Devices {
				if p.GPU == "" {
					p.GPU = strings.TrimSpace(strings.TrimPrefix(d.Name, "NVIDIA "))
				}
				p.GPUs++
			}
		}
		out[w.ID] = p
	}
	return out
}

var (
	placeMu   sync.Mutex
	placeIdx  map[string]fleetPlace
	placeExp  time.Time
	placeTTL  = 30 * time.Second
	placeRead = func(ctx context.Context) (map[string]fleetPlace, error) {
		b, err := fetchFleetWorkersBody(ctx)
		if err != nil {
			return nil, err
		}
		return fleetPlacesFrom(b), nil
	}
)

// fleetPlaces: the worker index, read at most every 30 s (a failed read is
// retried on the next call; the caller then shows no placement).
func fleetPlaces(ctx context.Context) map[string]fleetPlace {
	placeMu.Lock()
	defer placeMu.Unlock()
	if placeIdx != nil && time.Now().Before(placeExp) {
		return placeIdx
	}
	idx, err := placeRead(ctx)
	if err != nil {
		return placeIdx // the last good one, if any
	}
	placeIdx, placeExp = idx, time.Now().Add(placeTTL)
	return idx
}

// placementView: what a caller may see of a place.
func placementView(p fleetPlace, admin bool) gin.H {
	out := gin.H{"site": p.Site}
	if p.GPU != "" {
		out["gpu"] = p.GPU
		out["gpus"] = p.GPUs
	}
	if admin && p.Machine != "" {
		out["machine"] = p.Machine
	}
	return out
}

// runningPlacement: where a running FlowMesh measurement's first busy task is,
// or nil (not running, not a FlowMesh job, no worker given yet, unreadable).
func runningPlacement(c *gin.Context, row models.MeasureResult, admin bool) gin.H {
	if row.AdmittedAt == nil || row.SettledAt != nil {
		return nil
	}
	id, valid := parseFleetJobID(row.ExecutorRef)
	if !valid || id.Kind != fleetKindFM {
		return nil
	}
	bearer, err := fleetReadBearer(row.ExecutorSub, id.Kind)
	if err != nil {
		return nil
	}
	tasks := fleetTaskListing(c, fleetSiteBase(id.Kind, id.Site), id.Native, bearer)
	worker := ""
	for _, t := range tasks {
		if t.Worker == "" {
			continue
		}
		st := strings.ToUpper(t.Status)
		if st == "DISPATCHED" || st == "RUNNING" {
			worker = t.Worker
			break
		}
		if worker == "" && st != "DONE" && st != "FAILED" && st != "CANCELLED" {
			worker = t.Worker
		}
	}
	if worker == "" {
		return nil
	}
	p, found := fleetPlaces(c.Request.Context())[worker]
	if !found {
		return gin.H{"site": id.Site}
	}
	if p.Site == "" {
		p.Site = id.Site
	}
	return placementView(p, admin)
}
