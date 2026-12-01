package engine

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	ReadErrorEscalate = 3
)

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

// RefreshServerObj queries ECS instance state (and optionally CDT traffic), updates SQLite, and mutates srv in-place.
func (c *Coordinator) RefreshServerObj(srv *store.Server, withTraffic bool) error {
	var trafficPtr *float64
	emptyReading := false

	if withTraffic {
		realTraffic, err := c.Aliyun.GetTrafficGB(*srv)
		if err != nil {
			return err
		}
		if realTraffic == nil {
			emptyReading = true
			fallback := c.resolveEmptyTraffic(*srv)
			trafficPtr = &fallback
		} else {
			v := *realTraffic
			trafficPtr = &v
		}
	}

	info, err := c.Aliyun.GetInstance(*srv)
	if err != nil {
		return err
	}

	st := info.Status
	sm := info.StoppedMode
	ip := info.PublicIP
	if err := c.Store.UpdateServerRuntime(srv.ID, trafficPtr, &st, &sm, &ip, info.RegionID); err != nil {
		return err
	}

	if withTraffic && !emptyReading && trafficPtr != nil {
		c.Store.AddSample(srv.ID, *trafficPtr, info.Status)
		flag := fmt.Sprintf("traffic_empty:%d", srv.ID)
		if c.Store.GetFlag(flag) {
			c.Store.ClearFlag(flag)
		}
	}

	if trafficPtr != nil {
		v := *trafficPtr
		srv.TrafficUsed = &v
	}
	srv.InstanceStatus = info.Status
	srv.StoppedMode = info.StoppedMode
	if info.PublicIP != "" {
		srv.PublicIP = info.PublicIP
	} else if strings.HasPrefix(info.Status, "Stop") || strings.Contains(info.Status, "Releas") {
		srv.PublicIP = ""
	}
	if info.RegionID != "" {
		srv.RegionID = info.RegionID
	}
	return nil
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
