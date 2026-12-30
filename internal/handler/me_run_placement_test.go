package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const placeFleet = `{"items":[
 {"id":"wkr-60","alias":"luyaomini1-gpu0","node_alias":"luyaomini1","site":"home","status":"BUSY",
  "hardware":{"gpu":{"devices":[{"name":"NVIDIA RTX PRO 4000 Blackwell SFF"}]}}},
 {"id":"wkr-201","alias":"office-box-a","site":"office","status":"BUSY",
  "hardware":{"gpu":{"devices":[{"name":"NVIDIA H200"},{"name":"NVIDIA H200"}]}}},
 {"id":"wkr-9","site":"home","hardware":{"cpu":{"logical_cores":8}}}],
 "sites":[{"site":"home","ok":true}]}`

func TestFleetPlacesFrom(t *testing.T) {
	idx := fleetPlacesFrom([]byte(placeFleet))
	if p := idx["wkr-60"]; p.Site != "home" || p.Machine != "luyaomini1" || p.GPU != "RTX PRO 4000 Blackwell SFF" || p.GPUs != 1 {
		t.Fatalf("wkr-60 = %+v", p)
	}
	if p := idx["wkr-201"]; p.Machine != "office-box-a" || p.GPU != "H200" || p.GPUs != 2 {
		t.Fatalf("wkr-201 (alias when no node alias) = %+v", p)
	}
	if p := idx["wkr-9"]; p.GPU != "" || p.GPUs != 0 {
		t.Fatalf("a CPU worker has no GPU: %+v", p)
	}
	// A bare array (one host, no federation) reads the same.
	var full struct {
		Items json.RawMessage `json:"items"`
	}
	_ = json.Unmarshal([]byte(placeFleet), &full)
	if len(fleetPlacesFrom(full.Items)) != 3 {
		t.Fatal("bare array not read")
	}
}

func TestPlacementViewHidesTheMachineFromUsers(t *testing.T) {
	p := fleetPlace{Site: "home", Machine: "luyaomini1", GPU: "RTX 5080", GPUs: 1}
	user, _ := json.Marshal(placementView(p, false))
	if strings.Contains(string(user), "luyaomini1") || strings.Contains(string(user), "machine") {
		t.Fatalf("a user saw the machine: %s", user)
	}
	if !strings.Contains(string(user), `"gpu":"RTX 5080"`) || !strings.Contains(string(user), `"site":"home"`) {
		t.Fatalf("user view = %s", user)
	}
	admin, _ := json.Marshal(placementView(p, true))
	if !strings.Contains(string(admin), `"machine":"luyaomini1"`) {
		t.Fatalf("admin view = %s", admin)
	}
}

func TestFleetPlacesCachesAndKeepsTheLastGoodRead(t *testing.T) {
	reads := 0
	old, oldTTL := placeRead, placeTTL
	defer func() { placeRead, placeTTL, placeIdx = old, oldTTL, nil }()
	placeIdx = nil
	placeRead = func(context.Context) (map[string]fleetPlace, error) {
		reads++
		if reads > 1 {
			return nil, context.DeadlineExceeded
		}
		return fleetPlacesFrom([]byte(placeFleet)), nil
	}
	placeTTL = time.Hour
	if fleetPlaces(context.Background())["wkr-60"].Machine != "luyaomini1" || reads != 1 {
		t.Fatal("first read")
	}
	_ = fleetPlaces(context.Background())
	if reads != 1 {
		t.Fatal("cached read went upstream")
	}
	placeTTL = 0
	placeExp = time.Time{}
	if fleetPlaces(context.Background())["wkr-60"].Machine != "luyaomini1" {
		t.Fatal("a failed read dropped the last good index")
	}
}
