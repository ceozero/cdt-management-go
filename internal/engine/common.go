package engine

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	ReadErrorEscalate   = 3
	HealthFailThreshold = 3
	DefaultPatrolPool   = 5
)

func parallelFor[T any](items []T, maxWorkers int, fn func(idx int, item T)) {
	if len(items) == 0 {
		return
	}
	if len(items) == 1 || maxWorkers <= 1 {
		for i, it := range items {
			fn(i, it)
		}
		return
	}
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func(idx int, val T) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fn(idx, val)
		}(i, it)
	}
	wg.Wait()
}

var (
	stoppedModes        = map[string]bool{"StopCharging": true, "KeepCharging": true, "Stop": true, "Not-applicable": true}
	transientStatuses   = map[string]bool{"Starting": true, "Pending": true, "Stopping": true}
	readErrorMilestones = map[int]bool{2: true, 3: true, 5: true, 10: true, 30: true, 60: true}
)

func IsTransientStatus(st string) bool {
	return transientStatuses[strings.TrimSpace(st)]
}

func IsStoppedAnyMode(s store.Server) bool {
	return s.InstanceStatus == "Stopped" && stoppedModes[s.StoppedMode]
}

func AllStoppedAnyMode(servers []store.Server) bool {
	for _, s := range servers {
		if !IsStoppedAnyMode(s) {
			return false
		}
	}
	return true
}

func OverThreshold(s store.Server) bool {
	if s.TrafficUsed == nil || math.IsNaN(*s.TrafficUsed) || math.IsInf(*s.TrafficUsed, 0) {
		return false
	}
	return s.ThresholdGB > 0 && *s.TrafficUsed >= s.ThresholdGB
}

func EffectiveCostLimit(s store.Server, cfg map[string]string) float64 {
	if s.MaxMonthlyCost > 0 && !math.IsNaN(s.MaxMonthlyCost) && !math.IsInf(s.MaxMonthlyCost, 0) {
		return s.MaxMonthlyCost
	}
	if cfg != nil {
		if v, err := strconv.ParseFloat(strings.TrimSpace(cfg["billing_cost_limit"]), 64); err == nil && v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v
		}
	}
	return 0
}

func (c *Coordinator) CostOverLimit(s store.Server, cfg map[string]string) bool {
	limit := EffectiveCostLimit(s, cfg)
	if limit <= 0 || s.MonthlyCost == nil || math.IsNaN(*s.MonthlyCost) {
		return false
	}
	if s.BillingCycle != "" && s.BillingCycle != c.CurrentBillingCycle(cfg) {
		return false
	}
	return *s.MonthlyCost >= limit
}

// IsDutyDegraded checks whether an active duty server should proactively hand over duty (zero-downtime):
// 1. Spot interruption notice (`spot_reclaim_at > 0`) when `preempt_advance_switch != "0"`
// 2. Business health probe consecutive failures (`>= HealthFailThreshold`) while `Running`
// 3. Monthly cost circuit-breaker reached (`monthly_cost >= limit`)
func (c *Coordinator) IsDutyDegraded(s store.Server, cfg map[string]string) (bool, string, string) {
	if c.CostOverLimit(s, cfg) {
		lim := EffectiveCostLimit(s, cfg)
		cur := s.BillingCurrency
		if cur == "" {
			cur = "CNY"
		}
		return true, "cost_limit", fmt.Sprintf("当月费用 %.2f %s 已达熔断上限 %s", *s.MonthlyCost, cur, messages.FormatFloatClean(lim))
	}
	if (cfg == nil || cfg["preempt_advance_switch"] != "0") && s.SpotReclaimAt > 0 {
		return true, "spot_reclaim", "收到阿里云抢占回收预告，提前无损切换"
	}
	if s.InstanceStatus == "Running" && store.NormalizeHealthMode(s.HealthCheckMode) != "" && s.HealthFailStreak >= HealthFailThreshold {
		det := s.HealthDetail
		if det == "" {
			det = "端口不可达"
		}
		return true, "health_probe", fmt.Sprintf("业务探针连续 %d 次失联（%s）", s.HealthFailStreak, det)
	}
	return false, "", ""
}

func (c *Coordinator) CandidateHealthy(s store.Server, cfg map[string]string) bool {
	if OverThreshold(s) || c.CostOverLimit(s, cfg) {
		return false
	}
	if (cfg == nil || cfg["preempt_advance_switch"] != "0") && s.SpotReclaimAt > 0 {
		return false
	}
	if s.InstanceStatus == "Running" && store.NormalizeHealthMode(s.HealthCheckMode) != "" && s.HealthFailStreak >= HealthFailThreshold {
		return false
	}
	return true
}

func UsedGB(s store.Server) float64 {
	if s.TrafficUsed == nil || math.IsNaN(*s.TrafficUsed) || math.IsInf(*s.TrafficUsed, 0) {
		return 0
	}
	return *s.TrafficUsed
}

func LimitUsage(s store.Server) string {
	return fmt.Sprintf("已用 %.2f GB（阈值 %s GB）", UsedGB(s), messages.FormatFloatClean(s.ThresholdGB))
}

// StopServerByPref stops an instance according to its configured StopMode preference.
// StopCharging falls back to Stop if unsupported; explicit Stop does NOT fallback.
func (c *Coordinator) StopServerByPref(s store.Server) (string, error) {
	if store.NormalizeStopMode(s.StopMode) == "Stop" {
		return c.Aliyun.StopInstance(s, "Stop", false)
	}
	return c.Aliyun.StopInstance(s, "StopCharging", true)
}

func BriefExc(err error) string {
	if err == nil {
		return ""
	}
	text := aliyun.BriefError(err)
	for _, sep := range []string{"失败：", "失败:", "异常：", "异常:"} {
		idx := strings.Index(text, sep)
		if idx >= 0 {
			runeIdx := utf8.RuneCountInString(text[:idx])
			if runeIdx <= 12 {
				trimmed := strings.TrimSpace(text[idx+len(sep):])
				if trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return text
}

func (c *Coordinator) ReconcileIntervalSec() int {
	raw := c.Store.GetSetting("reconcile_interval", strconv.Itoa(c.Cfg.ReconcileInterval))
	val, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || val < 30 {
		return max(30, c.Cfg.ReconcileInterval)
	}
	return val
}

// resolveEmptyTraffic prevents an empty ListCdtInternetTraffic response from wiping out
// a positive cumulative reading within the same UTC+8 billing month.
func (c *Coordinator) resolveEmptyTraffic(s store.Server) float64 {
	known := UsedGB(s)
	lastTS := c.Store.LastSampleTS(s.ID)
	if known > 0 && lastTS > 0 && BillingMonthKey(lastTS) == BillingMonthKey(c.Clk.Unix()) {
		flag := fmt.Sprintf("traffic_empty:%d", s.ID)
		if !c.Store.GetFlag(flag) {
			c.Store.SetFlag(flag)
			c.Store.AddEvent(store.AddEventOpts{
				Kind:     "warning",
				Title:    messages.Ev("流量读数异常", messages.ObjServer(s.Label)),
				Detail:   fmt.Sprintf("CDT 未返回流量明细，沿用上次读数 %.2f GB 判定，不按 0 处理", known),
				Level:    "warning",
				ServerID: s.ID,
			})
		}
		return known
	}
	return 0.0
}

// RefreshServerObj queries ECS instance state, CDT traffic (when withTraffic), spot interruption notices,
// and optional TCP/HTTP health probes concurrently, updates SQLite, and mutates srv in-place.
func (c *Coordinator) RefreshServerObj(srv *store.Server, withTraffic bool) error {
	var (
		realTraffic *float64
		tErr        error
		info        aliyun.InstanceInfo
		iErr        error
		spotAt      int64
		wg          sync.WaitGroup
	)

	if withTraffic {
		wg.Add(1)
		go func(s store.Server) {
			defer wg.Done()
			realTraffic, tErr = c.Aliyun.GetTrafficGB(s)
		}(*srv)
	}

	wg.Add(2)
	go func(s store.Server) {
		defer wg.Done()
		info, iErr = c.Aliyun.GetInstance(s)
	}(*srv)
	go func(s store.Server) {
		defer wg.Done()
		if at, err := c.Aliyun.GetSpotInterruption(s); err == nil {
			spotAt = at
		}
	}(*srv)
	wg.Wait()

	if withTraffic && tErr != nil {
		return tErr
	}
	if iErr != nil {
		return iErr
	}

	var trafficPtr *float64
	emptyReading := false
	if withTraffic {
		if realTraffic == nil {
			emptyReading = true
			fallback := c.resolveEmptyTraffic(*srv)
			trafficPtr = &fallback
		} else {
			v := *realTraffic
			trafficPtr = &v
		}
	}

	reclaimAt := info.SpotReclaimAt
	if spotAt > 0 && (reclaimAt == 0 || spotAt < reclaimAt) {
		reclaimAt = spotAt
	}

	st := info.Status
	sm := info.StoppedMode
	ip := info.PublicIP
	ip6 := info.IPv6Addr
	if err := c.Store.UpdateServerRuntimeV2(srv.ID, trafficPtr, &st, &sm, &ip, &ip6, info.RegionID, &reclaimAt); err != nil {
		return err
	}

	prevUsed := srv.TrafficUsed
	prevChecked := srv.TrafficCheckedAt

	if withTraffic && !emptyReading && trafficPtr != nil {
		c.checkTrafficSpike(*srv, prevUsed, prevChecked, *trafficPtr)
		c.Store.AddSample(srv.ID, *trafficPtr, info.Status)
		flag := fmt.Sprintf("traffic_empty:%d", srv.ID)
		if c.Store.GetFlag(flag) {
			c.Store.ClearFlag(flag)
		}
	}

	if trafficPtr != nil {
		v := *trafficPtr
		srv.TrafficUsed = &v
		srv.TrafficCheckedAt = c.Clk.Unix()
	}
	srv.InstanceStatus = info.Status
	srv.StoppedMode = info.StoppedMode
	srv.SpotReclaimAt = reclaimAt
	if info.PublicIP != "" {
		srv.PublicIP = info.PublicIP
	} else if strings.HasPrefix(info.Status, "Stop") || strings.Contains(info.Status, "Releas") {
		srv.PublicIP = ""
	}
	if info.IPv6Addr != "" {
		srv.IPv6Addr = info.IPv6Addr
	} else if strings.HasPrefix(info.Status, "Stop") || strings.Contains(info.Status, "Releas") {
		srv.IPv6Addr = ""
	}
	if info.RegionID != "" {
		srv.RegionID = info.RegionID
	}

	// Optional TCP/HTTP business port probe
	hcMode := store.NormalizeHealthMode(srv.HealthCheckMode)
	if hcMode != "" && c.Probe != nil {
		if srv.InstanceStatus == "Running" {
			pr := c.Probe.Check(*srv)
			if pr.OK {
				srv.HealthStatus = "ok"
				srv.HealthFailStreak = 0
				srv.HealthDetail = pr.Detail
				srv.HealthCheckedAt = c.Clk.Unix()
				_ = c.Store.UpdateServerHealth(srv.ID, "ok", 0, pr.Detail)
				c.Store.ClearFlag(fmt.Sprintf("health_err:%d", srv.ID))
			} else {
				streak := srv.HealthFailStreak + 1
				srv.HealthStatus = "fail"
				srv.HealthFailStreak = streak
				srv.HealthDetail = pr.Detail
				srv.HealthCheckedAt = c.Clk.Unix()
				_ = c.Store.UpdateServerHealth(srv.ID, "fail", streak, pr.Detail)
				hFlag := fmt.Sprintf("health_err:%d", srv.ID)
				if streak >= HealthFailThreshold && !c.Store.GetFlag(hFlag) {
					c.Store.SetFlag(hFlag)
					c.Store.AddEvent(store.AddEventOpts{
						Kind:     "warning",
						Title:    messages.Ev("业务探针连续失联", messages.ObjServer(srv.Label)),
						Detail:   fmt.Sprintf("连续 %d 次失败 / %s", streak, pr.Detail),
						Level:    "warning",
						ServerID: srv.ID,
					})
				}
			}
		} else if srv.HealthStatus != "" || srv.HealthFailStreak != 0 {
			srv.HealthStatus = ""
			srv.HealthFailStreak = 0
			srv.HealthDetail = ""
			_ = c.Store.UpdateServerHealth(srv.ID, "", 0, "")
			c.Store.ClearFlag(fmt.Sprintf("health_err:%d", srv.ID))
		}
	}

	if reclaimAt > 0 {
		spFlag := fmt.Sprintf("spot_notice:%d", srv.ID)
		if !c.Store.GetFlag(spFlag) {
			c.Store.SetFlag(spFlag)
			c.Store.AddEvent(store.AddEventOpts{
				Kind:     "warning",
				Title:    messages.Ev("检测到阿里云抢占回收预告", messages.ObjServer(srv.Label)),
				Detail:   "系统即将回收或维护该实例，编组当班将提前无损切换备机",
				Level:    "warning",
				ServerID: srv.ID,
			})
		}
	} else {
		c.Store.ClearFlag(fmt.Sprintf("spot_notice:%d", srv.ID))
	}

	return nil
}

func (c *Coordinator) checkTrafficSpike(srv store.Server, prevUsed *float64, prevTS int64, newUsed float64) {
	if prevUsed == nil || prevTS <= 0 {
		return
	}
	now := c.Clk.Unix()
	dt := now - prevTS
	if dt < 30 || BillingMonthKey(prevTS) != BillingMonthKey(now) {
		return
	}
	delta := newUsed - *prevUsed
	if delta < 0.2 {
		return
	}
	spikeRaw := c.Store.GetSetting("traffic_spike_gb_ph", "0")
	spikeLimit, err := strconv.ParseFloat(strings.TrimSpace(spikeRaw), 64)
	if err != nil || spikeLimit <= 0 {
		return
	}
	rate := delta * 3600.0 / float64(dt)
	if rate < spikeLimit {
		return
	}
	flag := fmt.Sprintf("spike_alert:%d", srv.ID)
	if age := c.Store.FlagAge(flag); age >= 0 && age < 7200 {
		return
	}
	c.Store.ResetFlag(flag)
	srv.TrafficUsed = &newUsed
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:     "warning",
		Title:    messages.Ev("流量流速突增预警", messages.ObjServer(srv.Label)),
		Detail:   fmt.Sprintf("当前流速 %.2f GB/h 超过预警线 %s GB/h（本轮新增 %.2f GB）", rate, messages.FormatFloatClean(spikeLimit), delta),
		Level:    "warning",
		ServerID: srv.ID,
	})
	if c.Store.GetSetting("notify_on_spike", "1") == "1" {
		cfg, _ := c.Store.GetSettings()
		res := c.Notify.SendAll(cfg, messages.TrafficSpike(srv, rate, spikeLimit))
		c.Notify.NoteNotify(c.Store, eid, res)
	}
}

// Continuous read-error tracking (merges consecutive patrol failures into a single running event)

func (c *Coordinator) RecordReadError(serverID int64, title string, err error, groupID int64, tzName string) {
	ev, _ := c.Store.PendingEvent(serverID, "read_error")
	key := fmt.Sprintf("read_err:%d", serverID)
	interval := c.ReconcileIntervalSec()
	brief := BriefExc(err)
	stamp := c.FormatHMS(c.Clk.Unix(), tzName)

	if ev == nil {
		c.Store.ClearFlag(key)
		_ = c.Store.BumpFlag(key)
		eid := c.Store.AddEvent(store.AddEventOpts{
			Kind:        "warning",
			Title:       title,
			Detail:      fmt.Sprintf("%s 巡检失败：%s；每 %d 秒重试，恢复后自动更新", stamp, brief, interval),
			Level:       "warning",
			GroupID:     groupID,
			ServerID:    serverID,
			Status:      "running",
			PendingKind: "read_error",
		})
		c.Store.AddEventProgress(eid, fmt.Sprintf("第 1 次失败：%s", brief), false)
		return
	}

	count := c.Store.BumpFlag(key)
	c.Store.UpdateEvent(ev.ID, title, fmt.Sprintf("%s 仍失败（连续 %d 次）：%s；每 %d 秒重试", stamp, count, brief, interval), "", "")
	if readErrorMilestones[count] {
		c.Store.AddEventProgress(ev.ID, fmt.Sprintf("第 %d 次失败：%s", count, brief), false)
	}
	if count >= ReadErrorEscalate {
		c.Store.UpdateEvent(ev.ID, "", "", "", "error")
	}
}

func (c *Coordinator) RecordReadRecovered(serverID int64, title string, tzName string) {
	key := fmt.Sprintf("read_err:%d", serverID)
	age := c.Store.FlagAge(key)
	if age < 0 {
		return
	}
	count := c.Store.FlagValue(key)
	c.Store.ClearFlag(key)

	ev, _ := c.Store.PendingEvent(serverID, "read_error")
	if ev == nil {
		return
	}
	minutes := max(1, int(math.Round(age/60.0)))
	stamp := c.FormatHMS(c.Clk.Unix(), tzName)
	c.Store.AddEventProgress(ev.ID, "已恢复", false)
	c.Store.UpdateEvent(ev.ID, title, fmt.Sprintf("%s 已恢复（此前连续失败 %d 次，持续约 %d 分钟）", stamp, count, minutes), "", "info")
	c.Store.FinishEvent(ev.ID, "done", "")
}

func (c *Coordinator) CloseOrphanReadErrors(monitored map[int64]bool) {
	events, err := c.Store.RunningPendingEvents("read_error")
	if err != nil {
		return
	}
	for _, ev := range events {
		if ev.ServerID == 0 || !monitored[ev.ServerID] {
			if ev.ServerID != 0 {
				c.Store.ClearFlag(fmt.Sprintf("read_err:%d", ev.ServerID))
			}
			c.Store.UpdateEvent(ev.ID, "", "", "", "info")
			c.Store.FinishEvent(ev.ID, "done", "对象已不在监控中，巡检告警自动收尾")
		}
	}
}
