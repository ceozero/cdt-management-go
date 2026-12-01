package engine

import (
	"math"
	"strings"

	"github.com/ceozero/cdt-management-go/internal/store"
)

type TrafficHistoryDTO struct {
	ServerID      int64                 `json:"server_id"`
	Label         string                `json:"label"`
	Range         string                `json:"range"`
	QuotaGB       float64               `json:"quota_gb"`
	ThresholdGB   float64               `json:"threshold_gb"`
	CurrentUsedGB float64               `json:"current_used_gb"`
	DeltaRangeGB  float64               `json:"delta_range_gb"`
	Delta24hGB    float64               `json:"delta_24h_gb"`
	RateGBPerHour float64               `json:"rate_gb_per_hour"`
	RemainingGB   float64               `json:"remaining_gb"`
	ETAHours      *float64              `json:"eta_hours"`
	Points        []store.TrafficSample `json:"points"`
}

func (c *Coordinator) ServerTrafficHistory(serverID int64, rawRange string) (*TrafficHistoryDTO, error) {
	srv, err := c.Store.GetServer(serverID, false)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, nil
	}

	rangeKey := strings.ToLower(strings.TrimSpace(rawRange))
	hours := 24
	switch rangeKey {
	case "7d":
		hours = 168
	case "30d":
		hours = 720
	default:
		rangeKey = "24h"
		hours = 24
	}

	points, err := c.Store.ListSamples(serverID, hours)
	if err != nil {
		return nil, err
	}
	now := c.Clk.Unix()
	curUsed := UsedGB(*srv)
	// Always append live point if newer or list empty so chart shows current reading immediately
	if srv.TrafficUsed != nil && (len(points) == 0 || now-points[len(points)-1].TS >= 30 || math.Abs(points[len(points)-1].Used-curUsed) >= 0.001) {
		points = append(points, store.TrafficSample{
			TS:     now,
			Used:   curUsed,
			Status: srv.InstanceStatus,
		})
	}
	if points == nil {
		points = []store.TrafficSample{}
	}

	curMonth := BillingMonthKey(now)
	deltaRange := positiveDeltaInMonth(points, curMonth)

	samples24h := points
	if hours != 24 {
		samples24h, _ = c.Store.ListSamples(serverID, 24)
		if srv.TrafficUsed != nil && (len(samples24h) == 0 || samples24h[len(samples24h)-1].TS < now) {
			samples24h = append(samples24h, store.TrafficSample{TS: now, Used: curUsed, Status: srv.InstanceStatus})
		}
	}
	delta24h := positiveDeltaInMonth(samples24h, curMonth)

	// Calculate hourly burn rate over most recent active window (up to last 6h, fallback 24h)
	rate := computeHourlyRate(samples24h, now, curMonth)
	remaining := math.Max(0, srv.ThresholdGB-curUsed)
	var etaPtr *float64
	if rate >= 0.005 && remaining > 0 {
		eta := math.Round((remaining/rate)*10) / 10
		etaPtr = &eta
	}

	return &TrafficHistoryDTO{
		ServerID:      srv.ID,
		Label:         srv.Label,
		Range:         rangeKey,
		QuotaGB:       srv.QuotaGB,
		ThresholdGB:   srv.ThresholdGB,
		CurrentUsedGB: math.Round(curUsed*100) / 100,
		DeltaRangeGB:  math.Round(deltaRange*100) / 100,
		Delta24hGB:    math.Round(delta24h*100) / 100,
		RateGBPerHour: math.Round(rate*1000) / 1000,
		RemainingGB:   math.Round(remaining*100) / 100,
		ETAHours:      etaPtr,
		Points:        points,
	}, nil
}

func positiveDeltaInMonth(points []store.TrafficSample, monthKey string) float64 {
	var total float64
	var prev *store.TrafficSample
	for i := range points {
		p := &points[i]
		if BillingMonthKey(p.TS) != monthKey {
			prev = nil
			continue
		}
		if prev != nil && p.Used > prev.Used {
			total += p.Used - prev.Used
		}
		prev = p
	}
	return total
}

func computeHourlyRate(points []store.TrafficSample, now int64, monthKey string) float64 {
	var sameMonth []store.TrafficSample
	cutoff := now - 6*3600
	for _, p := range points {
		if BillingMonthKey(p.TS) == monthKey && p.TS >= cutoff {
			sameMonth = append(sameMonth, p)
		}
	}
	if len(sameMonth) < 2 {
		sameMonth = sameMonth[:0]
		for _, p := range points {
			if BillingMonthKey(p.TS) == monthKey {
				sameMonth = append(sameMonth, p)
			}
		}
	}
	if len(sameMonth) < 2 {
		return 0
	}
	first := sameMonth[0]
	last := sameMonth[len(sameMonth)-1]
	dt := last.TS - first.TS
	if dt < 60 {
		return 0
	}
	diff := last.Used - first.Used
	if diff <= 0 {
		return 0
	}
	return diff * 3600.0 / float64(dt)
}
