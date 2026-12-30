package handler

import "testing"

func TestVastSummarize(t *testing.T) {
	in := vastInstances{}
	in.Instances = append(in.Instances,
		struct {
			ActualStatus string  `json:"actual_status"`
			DphTotal     float64 `json:"dph_total"`
		}{"running", 0.25},
		struct {
			ActualStatus string  `json:"actual_status"`
			DphTotal     float64 `json:"dph_total"`
		}{"loading", 0.25},
		struct {
			ActualStatus string  `json:"actual_status"`
			DphTotal     float64 `json:"dph_total"`
		}{"exited", 9.0})
	p := vastSummarize(vastUser{Credit: 22.0, TotalSpend: -2577.5}, in)
	if !p.Available || p.Running != 2 || p.BurnUsdPerHr != 0.5 {
		t.Fatalf("running/burn wrong: %+v", p)
	}
	if p.RunwayHours == nil || *p.RunwayHours != 44 {
		t.Fatalf("runway: want 44h, got %v", p.RunwayHours)
	}
	if p.TotalSpendUsd != 2577.5 {
		t.Fatalf("lifetime spend shown positive: %v", p.TotalSpendUsd)
	}
	idle := vastSummarize(vastUser{Credit: 5}, vastInstances{})
	if idle.RunwayHours != nil || idle.BurnUsdPerHr != 0 {
		t.Fatalf("nothing burning -> no runway: %+v", idle)
	}
}
