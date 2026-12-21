package engine

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	PhasePending   = "pending"
	PhaseSwitching = "switching"
	PhaseSettled   = "settled"
	PhaseFailover  = "failover"
	PhaseManual    = "manual"
	PhaseBreaker   = "breaker"
	PhaseLimitStop = "limit_stop"
	PhaseError     = "error"

	OriginNewGroup = "new_group"

	breakerStopCooldown = 120.0
	ddnsWaitSeconds     = 180.0
)

var (
	PhaseLabels = map[string]string{
		PhaseSwitching: "换班中",
		PhaseSettled:   "已就绪",
		PhaseFailover:  "故障转移",
		PhaseManual:    "手动换班",
		PhaseBreaker:   "熔断停机",
		PhaseLimitStop: "流量超限停机",
		PhaseError:     "异常",
		PhasePending:   "待执行",
	}

	GroupStateLabels = map[string]string{
		"scheduled":  "正常排班中",
		"switching":  "换班中",
		"failover":   "故障转移中",
		"manual":     "手动换班中",
		"recovering": "恢复中",
		"breaker":    "已熔断停机",
		"limit_stop": "已超限停机",
		"error":      "换班异常",
		"disabled":   "已停用",
		"idle":       "待排班",
		"unknown":    "状态未知",
	}

	settledLikePhases = map[string]bool{
		PhaseSettled:   true,
		PhaseFailover:  true,
		PhaseManual:    true,
		PhaseBreaker:   true,
		PhaseLimitStop: true,
	}

	settleEventKinds = map[string]bool{
		"shift_done":     true,
		"manual":         true,
		"shift_failover": true,
		"group_new":      true,
	}

	groupEventKinds = []string{
		"shift_done",
		"manual",
		"group_new",
		"failover",
		"shift_failover",
		"recovery",
	}
)

// GroupBadgeState computes the live badge state for a shift group based on real server statuses + run overrides.
func GroupBadgeState(g store.ShiftGroup, run *store.ShiftRun, dutyMember *store.ShiftMember, activeMembers []store.ShiftMember, servers map[int64]store.Server) string {
	if !g.Enabled {
		return "disabled"
	}
	if dutyMember == nil || len(activeMembers) < 2 {
		return "idle"
	}
	phase := ""
	failover := false
	manual := false
	if run != nil {
		phase = run.Phase
		failover = run.Failover != 0
		manual = run.Manual != 0
	}
	if phase == PhaseError {
		return "error"
	}
	if phase == PhaseBreaker {
		return "breaker"
	}
	if phase == PhaseLimitStop {
		return "limit_stop"
	}

	dutySrv, hasDuty := servers[dutyMember.ServerID]
	if !hasDuty || dutySrv.InstanceStatus == "" {
		return "unknown"
	}

	override := ""
	if failover {
		override = "failover"
	} else if manual {
		override = "manual"
	}

	if IsTransientStatus(dutySrv.InstanceStatus) {
		if override != "" {
			return override
		}
		return "switching"
	}
	if dutySrv.InstanceStatus != "Running" {
		return "recovering"
	}

	unknownMember := false
	for _, m := range activeMembers {
		if m.ServerID == dutyMember.ServerID {
			continue
		}
		other := servers[m.ServerID]
		if other.InstanceStatus == "Running" || IsTransientStatus(other.InstanceStatus) {
			if override != "" {
				return override
			}
			return "switching"
		}
		if other.InstanceStatus == "" {
			unknownMember = true
		}
	}
	if unknownMember {
		return "unknown"
	}
	if override != "" {
		return override
	}
	return "scheduled"
}

func (c *Coordinator) ShiftGroupsOfServer(serverID int64) []int64 {
	groups, _ := c.Store.ListShiftGroups()
	var out []int64
	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		for _, m := range g.Members {
			if m.Enabled && m.ServerID == serverID {
				out = append(out, g.ID)
				break
			}
		}
	}
	return out
}

func (c *Coordinator) closeGroupRunningEvents(groupID int64, note string) {
	evs, _ := c.Store.RunningGroupEvents(groupID, groupEventKinds)
	for _, ev := range evs {
		c.Store.AddEventProgress(ev.ID, note, false)
		c.Store.FinishEvent(ev.ID, "error", note)
	}
}

func (c *Coordinator) closeSingleRunningEvent(eventID int64, note string) bool {
	if eventID <= 0 {
		return false
	}
	ev, _ := c.Store.GetEvent(eventID)
	if ev == nil || ev.Status != "running" {
		return false
	}
	c.Store.AddEventProgress(eventID, note, false)
	c.Store.FinishEvent(eventID, "error", note)
	return true
}

func encodeServerIDs(servers []store.Server) string {
	ids := make([]int64, len(servers))
	for i, s := range servers {
		ids[i] = s.ID
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

// ReconcileAll runs a full patrol pass across keepalives, idle servers, and shift groups.
// Returns (nil, true) when skipped because another reconcile is already in progress.
func (c *Coordinator) ReconcileAll() ([]map[string]any, bool) {
	if !c.reconcileMu.TryLock() {
		return nil, true
	}
	defer c.reconcileMu.Unlock()

	cfg, err := c.Store.GetSettings()
	if err != nil {
		return []map[string]any{}, false
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	loc := c.ResolveTimezone(tzName)
	now := c.Clk.Now().In(loc)
	nowTS := c.Clk.UnixFloat()

	grouped := c.GroupedServerIDs()
	keepaliveIDs, _ := c.Store.KeepaliveServerIDs()

	var results []map[string]any
	results = append(results, c.ReconcileKeepalives(cfg, now, grouped)...)
	results = append(results, c.ReconcileIdleLimits(cfg, grouped, keepaliveIDs)...)

	groups, _ := c.Store.ListShiftGroups()
	for _, g := range groups {
		gmu := c.shiftGroupMutex(g.ID)
		if !gmu.TryLock() {
			continue
		}
		res := c.ReconcileShiftGroup(g, cfg, now, nowTS, true, false)
		gmu.Unlock()
		results = append(results, res)
	}

	allServers, _ := c.Store.ListServers(false)
	monitored := make(map[int64]bool, len(allServers))
	for _, s := range allServers {
		monitored[s.ID] = true
	}
	c.CloseOrphanReadErrors(monitored)

	if results == nil {
		results = []map[string]any{}
	}
	return results, false
}

// ReconcileShiftAwaiting advances groups that recently issued ECS commands (10s fast poll).
func (c *Coordinator) ReconcileShiftAwaiting() {
	gids := c.AwaitingShiftGroups()
	if len(gids) == 0 {
		return
	}
	cfg, err := c.Store.GetSettings()
	if err != nil {
		return
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	now := c.Clk.Now().In(c.ResolveTimezone(tzName))
	nowTS := c.Clk.UnixFloat()
	trafficStaleAfter := math.Max(120.0, float64(c.ReconcileIntervalSec())*2.0)

	for _, gid := range gids {
		g, err := c.Store.GetShiftGroup(gid)
		if err != nil || g == nil || !g.Enabled {
			c.ClearShiftAwaiting(gid)
			continue
		}
		gmu := c.shiftGroupMutex(gid)
		if !gmu.TryLock() {
			continue
		}
		c.trafficMu.Lock()
		lastTraffic := c.trafficChecked[gid]
		c.trafficMu.Unlock()
		stale := (nowTS - lastTraffic) >= trafficStaleAfter
		_ = c.ReconcileShiftGroup(*g, cfg, now, nowTS, true, !stale)
		gmu.Unlock()
	}
}

func (c *Coordinator) resetMonthDayFailover(g store.ShiftGroup, nowTS float64) {
	if !IsMonthCycle(g) {
		return
	}
	_, shiftStart, ok := c.DutyAt(g, nowTS)
	if !ok {
		return
	}
	slotKey := strconv.FormatInt(shiftStart, 10)
	run, _ := c.Store.GetShiftRun(g.ID, slotKey)
	if run == nil || run.Failover == 0 || run.FailoverReason != "stall" || run.Manual != 0 {
		return
	}
	today := c.DayKey(g, nowTS)
	if run.DutyDay == today {
		return
	}
	if run.DutyDay == "" {
		_, _ = c.Store.UpsertShiftRun(g.ID, slotKey, map[string]any{"duty_day": today})
		return
	}

	if run.EventID > 0 {
		if oldEv, _ := c.Store.GetEvent(run.EventID); oldEv != nil && oldEv.Status == "running" {
			c.Store.AddEventProgress(oldEv.ID, "跨日复位，本节重新尝试原当班", false)
			c.Store.FinishEvent(oldEv.ID, "done", "跨日复位，本节重新尝试原当班")
		}
	}
	for _, p := range []string{
		fmt.Sprintf("duty_stall:%d:%s", g.ID, slotKey),
		fmt.Sprintf("duty_tries:%d:%s", g.ID, slotKey),
		fmt.Sprintf("stall_nocand:%d:%s", g.ID, slotKey),
		fmt.Sprintf("stall_disabled:%d:%s", g.ID, slotKey),
		fmt.Sprintf("failover_tried:%d:%s:", g.ID, slotKey),
		fmt.Sprintf("recovery:%d:%s", g.ID, slotKey),
		fmt.Sprintf("start_err:%d:%s", g.ID, slotKey),
	} {
		c.Store.ClearFlagsPrefix(p)
	}
	_, _ = c.Store.UpsertShiftRun(g.ID, slotKey, map[string]any{
		"failover":        0,
		"failover_from":   0,
		"failover_reason": "",
		"duty_day":        "",
		"duty_server_id":  0,
		"phase":           PhaseSwitching,
		"stage":           "",
		"event_id":        0,
		"started_at":      int64(nowTS),
	})
}

func (c *Coordinator) ReconcileShiftGroup(
	g store.ShiftGroup,
	cfg map[string]string,
	now time.Time,
	nowTS float64,
	notifyEnabled bool,
	fast bool,
) map[string]any {
	withTraffic := !fast
	gid := g.ID
	name := g.Name
	blocked := c.Store.ListEIPPendingServerIDs(true)
	for _, m := range g.Members {
		if blocked[m.ServerID] {
			return map[string]any{"group_id": gid, "skipped": "正在更换 IP"}
		}
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	g.Timezone = tzName

	if !g.Enabled {
		c.closeGroupRunningEvents(gid, "换班组已停用，本节流程中止")
		c.ClearShiftAwaiting(gid)
		return map[string]any{"group_id": gid, "skipped": "disabled"}
	}

	c.resetMonthDayFailover(g, nowTS)

	dutyMember, shiftStart, ok := c.ActualDuty(g, nowTS)
	if !ok || dutyMember == nil {
		c.closeGroupRunningEvents(gid, "启用成员不足两台，排不出当班，流程中止")
		c.ClearShiftAwaiting(gid)
		return map[string]any{"group_id": gid, "skipped": "成员不足两台"}
	}

	slotKey := strconv.FormatInt(shiftStart, 10)
	run, _ := c.Store.GetShiftRun(gid, slotKey)
	if run == nil {
		run = &store.ShiftRun{GroupID: gid, Slot: slotKey, Phase: PhasePending}
	}

	manualSwitch := run.Manual != 0
	failedOver := run.Failover != 0
	failoverFrom := run.FailoverFrom
	failoverReason := run.FailoverReason
	eventID := run.EventID

	dutyPtr, err := c.Store.GetServer(dutyMember.ServerID, true)
	if err != nil || dutyPtr == nil {
		c.ClearShiftAwaiting(gid)
		return map[string]any{"group_id": gid, "skipped": "当班服务器已被删除"}
	}
	duty := *dutyPtr

	var others []store.Server
	for _, m := range ActiveMembers(g) {
		if m.ServerID == dutyMember.ServerID {
			continue
		}
		if sPtr, err := c.Store.GetServer(m.ServerID, true); err == nil && sPtr != nil {
			others = append(others, *sPtr)
		}
	}
	if len(others) == 0 {
		c.ClearShiftAwaiting(gid)
		return map[string]any{"group_id": gid, "skipped": "没有其他成员"}
	}

	// Step 1: Refresh duty & standby members concurrently
	var dutyErr error
	otherErrs := make([]error, len(others))
	allTargets := make([]*store.Server, 0, 1+len(others))
	allTargets = append(allTargets, &duty)
	for i := range others {
		allTargets = append(allTargets, &others[i])
	}
	parallelFor(allTargets, DefaultPatrolPool, func(idx int, ptr *store.Server) {
		err := c.RefreshServerObj(ptr, withTraffic)
		if idx == 0 {
			dutyErr = err
		} else {
			otherErrs[idx-1] = err
		}
	})

	var healthyOthers []store.Server
	unreadable := make(map[int64]bool)

	for i := range others {
		if mErr := otherErrs[i]; mErr != nil {
			unreadable[others[i].ID] = true
			if !fast {
				c.RecordReadError(others[i].ID, messages.Ev("状态巡检异常", messages.ObjMember(name, others[i].Label)), mErr, gid, tzName)
			}
		} else {
			healthyOthers = append(healthyOthers, others[i])
			if !fast {
				c.RecordReadRecovered(others[i].ID, messages.Ev("状态巡检已恢复", messages.ObjMember(name, others[i].Label)), tzName)
			}
		}
	}

	if dutyErr != nil {
		c.ClearShiftAwaiting(gid)
		if !fast {
			c.RecordReadError(duty.ID, messages.Ev("状态巡检异常", messages.ObjDuty(name, duty.Label)), dutyErr, gid, tzName)
		}
		return map[string]any{"group_id": gid, "state_unreadable": dutyErr.Error()}
	}
	if withTraffic {
		c.trafficMu.Lock()
		c.trafficChecked[gid] = nowTS
		c.trafficMu.Unlock()
	}
	if !fast {
		c.RecordReadRecovered(duty.ID, messages.Ev("状态巡检已恢复", messages.ObjDuty(name, duty.Label)), tzName)
	}

	// Step 2: Traffic Over-Limit Handling
	failover := false
	breaker := false
	breakerReason := ""

	if OverThreshold(duty) && g.FailoverEnabled {
		var candidates []store.Server
		for _, s := range healthyOthers {
			if c.CandidateHealthy(s, cfg) {
				candidates = append(candidates, s)
			}
		}
		if len(candidates) > 0 {
			replacement := candidates[0]
			for _, s := range candidates[1:] {
				if UsedGB(s) < UsedGB(replacement) {
					replacement = s
				}
			}
			decisionEvent := c.Store.AddEvent(store.AddEventOpts{
				Kind:     "failover",
				Title:    messages.Ev("当班超限，故障转移", messages.ObjDuty(name, duty.Label)),
				Detail:   fmt.Sprintf("等待接管到位（%s）", replacement.Label),
				Level:    "warning",
				GroupID:  gid,
				ServerID: replacement.ID,
				Status:   "running",
			})
			c.Store.AddEventProgress(
				decisionEvent,
				fmt.Sprintf("当班 %s 流量超限（%.2f GB / 阈值 %s GB），改由 %s 接班",
					duty.Label, UsedGB(duty), messages.FormatFloatClean(duty.ThresholdGB), replacement.Label),
				false,
			)
			var nextOthers []store.Server
			for _, s := range others {
				if s.ID != replacement.ID {
					nextOthers = append(nextOthers, s)
				}
			}
			nextOthers = append(nextOthers, duty)
			others = nextOthers
			failoverFrom = duty.ID
			failoverReason = "traffic"
			duty = replacement
			failover = true
			eventID = decisionEvent

			updatedRun, _ := c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
				"phase":           PhaseSwitching,
				"stage":           "",
				"event_id":        decisionEvent,
				"started_at":      c.Clk.Unix(),
				"duty_server_id":  duty.ID,
				"failover":        1,
				"failover_from":   failoverFrom,
				"failover_reason": "traffic",
			})
			if updatedRun != nil {
				run = updatedRun
			}
		} else {
			breaker = true
			if len(healthyOthers) == 0 {
				breakerReason = "其他成员状态巡检失败，无法确认可接班的成员"
			} else if len(healthyOthers) < len(others) {
				breakerReason = "可读取的成员流量均已超限，其余成员状态巡检失败"
			} else {
				breakerReason = "全部成员流量超限"
			}
		}
	}

	if breaker {
		c.ClearShiftAwaiting(gid)
		return c.handleShiftBreaker(g, cfg, slotKey, duty, others, notifyEnabled, breakerReason)
	}
	if OverThreshold(duty) && !failover {
		c.ClearShiftAwaiting(gid)
		return c.handleShiftLimitStop(g, cfg, slotKey, duty, others, notifyEnabled)
	}

	// Step 2a: Proactive Handover on Spot Interruption Notice / Health Probe Failure / Monthly Cost Limit
	if !failover {
		if degraded, rCode, rText := c.IsDutyDegraded(duty, cfg); degraded {
			if g.FailoverEnabled {
				var candidates []store.Server
				for _, s := range healthyOthers {
					triedKey := fmt.Sprintf("failover_tried:%d:%s:%d", gid, slotKey, s.ID)
					if !c.Store.GetFlag(triedKey) && c.CandidateHealthy(s, cfg) {
						candidates = append(candidates, s)
					}
				}
				if len(candidates) > 0 {
					replacement := candidates[0]
					for _, s := range candidates[1:] {
						if UsedGB(s) < UsedGB(replacement) {
							replacement = s
						}
					}
					c.Store.SetFlag(fmt.Sprintf("failover_tried:%d:%s:%d", gid, slotKey, duty.ID))
					evTitle := messages.Ev("当班异常，无损故障转移", messages.ObjDuty(name, duty.Label))
					if rCode == "spot_reclaim" {
						evTitle = messages.Ev("抢占回收预告，提前无损换班", messages.ObjDuty(name, duty.Label))
					} else if rCode == "cost_limit" {
						evTitle = messages.Ev("当班月费触顶，故障转移", messages.ObjDuty(name, duty.Label))
					}
					decisionEvent := c.Store.AddEvent(store.AddEventOpts{
						Kind:     "shift_failover",
						Title:    evTitle,
						Detail:   fmt.Sprintf("先拉起接替 %s，就绪后再切 DNS 停旧机", replacement.Label),
						Level:    "warning",
						GroupID:  gid,
						ServerID: replacement.ID,
						Status:   "running",
					})
					c.Store.AddEventProgress(decisionEvent, fmt.Sprintf("%s：%s，改由 %s 无损接班", duty.Label, rText, replacement.Label), false)
					var nextOthers []store.Server
					for _, s := range others {
						if s.ID != replacement.ID {
							nextOthers = append(nextOthers, s)
						}
					}
					nextOthers = append(nextOthers, duty)
					others = nextOthers
					failoverFrom = duty.ID
					failoverReason = rCode
					duty = replacement
					failover = true
					eventID = decisionEvent

					if updatedRun, _ := c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
						"phase":           PhaseSwitching,
						"stage":           "",
						"event_id":        decisionEvent,
						"started_at":      c.Clk.Unix(),
						"duty_server_id":  duty.ID,
						"failover":        1,
						"failover_from":   failoverFrom,
						"failover_reason": rCode,
					}); updatedRun != nil {
						run = updatedRun
					}
				} else if rCode == "cost_limit" {
					c.ClearShiftAwaiting(gid)
					return c.handleShiftBreaker(g, cfg, slotKey, duty, others, notifyEnabled, rText+"，且无可用接替成员")
				}
			} else if rCode == "cost_limit" {
				c.ClearShiftAwaiting(gid)
				return c.handleShiftBreaker(g, cfg, slotKey, duty, others, notifyEnabled, rText)
			}
		}
	}

	c.Store.ClearFlag(fmt.Sprintf("breaker:%d:%s", gid, slotKey))
	c.Store.ClearFlag(fmt.Sprintf("limit_stop:%d:%s", gid, slotKey))

	// Step 2b: Stall Failover Check (Duty unable to start)
	stallFlag := fmt.Sprintf("duty_stall:%d:%s", gid, slotKey)
	triesFlag := fmt.Sprintf("duty_tries:%d:%s", gid, slotKey)
	recoveryFlag := fmt.Sprintf("recovery:%d:%s", gid, slotKey)

	dutyNow := duty.InstanceStatus
	tries := c.Store.FlagValue(triesFlag)
	stallLimit := c.Cfg.DutyStallSeconds
	if IsTransientStatus(dutyNow) {
		stallLimit = c.Cfg.DutyStartGrace
	}

	stall := false
	stallReason := ""
	if !failover && !manualSwitch && dutyNow != "Running" {
		if c.Store.FlagAge(stallFlag) < 0 {
			c.Store.SetFlag(stallFlag)
		}
		if IsTransientStatus(dutyNow) {
			stall = c.Store.FlagAge(stallFlag) >= float64(stallLimit)
		} else if fast {
			stall = tries >= c.Cfg.DutyStartTries && c.Store.FlagAge(stallFlag) >= float64(c.Cfg.DutyStallSeconds)
		} else {
			stall = tries >= c.Cfg.DutyStartTries
		}
		if IsTransientStatus(dutyNow) {
			stallReason = fmt.Sprintf("已 %d 秒未就绪", stallLimit)
		} else {
			stallReason = fmt.Sprintf("已尝试 %d 次仍未能拉起", tries)
		}
	} else {
		c.Store.ClearFlag(stallFlag)
		c.Store.ClearFlag(triesFlag)
	}

	if stall {
		if !g.FailoverEnabled {
			disFlag := fmt.Sprintf("stall_disabled:%d:%s", gid, slotKey)
			if !c.Store.GetFlag(disFlag) {
				c.Store.SetFlag(disFlag)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "warning",
					Title:    messages.Ev("当班未就绪", messages.ObjDuty(name, duty.Label)),
					Detail:   "保持等待（未启用故障转移） / " + stallReason,
					Level:    "warning",
					GroupID:  gid,
					ServerID: duty.ID,
				})
			}
		} else {
			var candidates []store.Server
			for _, s := range healthyOthers {
				triedKey := fmt.Sprintf("failover_tried:%d:%s:%d", gid, slotKey, s.ID)
				if !c.Store.GetFlag(triedKey) && c.CandidateHealthy(s, cfg) {
					candidates = append(candidates, s)
				}
			}
			statusText := messages.StatusLabels[duty.InstanceStatus]
			if statusText == "" {
				if duty.InstanceStatus != "" {
					statusText = duty.InstanceStatus
				} else {
					statusText = "未知"
				}
			}
			if len(candidates) > 0 {
				replacement := candidates[0]
				for _, s := range candidates[1:] {
					if UsedGB(s) < UsedGB(replacement) {
						replacement = s
					}
				}
				c.Store.SetFlag(fmt.Sprintf("failover_tried:%d:%s:%d", gid, slotKey, duty.ID))
				title := messages.Ev("当班未就绪，故障转移", messages.ObjDuty(name, duty.Label))
				detail := fmt.Sprintf("等待接管到位（%s）", replacement.Label)
				if eventID > 0 {
					if curEv, _ := c.Store.GetEvent(eventID); curEv != nil && curEv.Status == "running" {
						c.Store.UpdateEvent(eventID, title, detail, "shift_failover", "")
						c.Store.AddEventProgress(eventID, fmt.Sprintf("%s（%s）%s，改由 %s 接班", duty.Label, statusText, stallReason, replacement.Label), false)
					} else {
						eventID = 0
					}
				}
				if eventID == 0 {
					eventID = c.Store.AddEvent(store.AddEventOpts{
						Kind:     "shift_failover",
						Title:    title,
						Detail:   detail,
						Level:    "warning",
						GroupID:  gid,
						ServerID: replacement.ID,
						Status:   "running",
					})
					c.Store.AddEventProgress(eventID, fmt.Sprintf("%s（%s）%s，改由 %s 接班", duty.Label, statusText, stallReason, replacement.Label), false)
				}

				c.Store.ClearFlag(recoveryFlag)
				var nextOthers []store.Server
				for _, s := range others {
					if s.ID != replacement.ID {
						nextOthers = append(nextOthers, s)
					}
				}
				nextOthers = append(nextOthers, duty)
				others = nextOthers
				failoverFrom = duty.ID
				failoverReason = "stall"
				duty = replacement
				failover = true

				c.Store.ClearFlag(stallFlag)
				c.Store.ClearFlag(triesFlag)

				upFields := map[string]any{
					"phase":           PhaseSwitching,
					"stage":           "",
					"event_id":        eventID,
					"started_at":      c.Clk.Unix(),
					"duty_server_id":  duty.ID,
					"failover":        1,
					"failover_from":   failoverFrom,
					"failover_reason": failoverReason,
				}
				if IsMonthCycle(g) {
					upFields["duty_day"] = c.DayKey(g, nowTS)
				}
				if updatedRun, _ := c.Store.UpsertShiftRun(gid, slotKey, upFields); updatedRun != nil {
					run = updatedRun
				}
			} else {
				ncFlag := fmt.Sprintf("stall_nocand:%d:%s", gid, slotKey)
				if !c.Store.GetFlag(ncFlag) {
					c.Store.SetFlag(ncFlag)
					c.Store.AddEvent(store.AddEventOpts{
						Kind:     "error",
						Title:    messages.Ev("当班未就绪，无成员接替", messages.ObjGroup(name)),
						Detail:   fmt.Sprintf("%s（%s）%s，其余成员要么流量也已超限，要么状态巡检失败", duty.Label, statusText, stallReason),
						Level:    "error",
						GroupID:  gid,
						ServerID: duty.ID,
					})
				}
			}
		}
	}

	failoverFlag := 0
	if failover || failedOver {
		failoverFlag = 1
	}

	// Step 3: Ensure Duty is Running
	previouslySettled := settledLikePhases[run.Phase]
	settledBefore := previouslySettled
	if !settledBefore && run.EventID > 0 {
		if prevEv, _ := c.Store.GetEvent(run.EventID); prevEv != nil && prevEv.Status == "done" && settleEventKinds[prevEv.Kind] {
			settledBefore = true
		}
	}

	dutyStatus := duty.InstanceStatus
	dutyNotRunning := dutyStatus != "Running" && !IsTransientStatus(dutyStatus)

	startSentKey := fmt.Sprintf("start_sent:%d:%s", gid, slotKey)
	if dutyNotRunning && fast {
		if age := c.Store.FlagAge(startSentKey); age >= 0 && age < float64(c.Cfg.DutyStartRetrySec) {
			dutyStatus = "Starting"
			dutyNotRunning = false
			c.MarkShiftAwaiting(gid, slotKey)
		}
	}

	if dutyNotRunning {
		if settledBefore {
			c.Store.SetFlag(recoveryFlag)
			eventID = c.Store.AddEvent(store.AddEventOpts{
				Kind:     "recovery",
				Title:    messages.Ev("当班自动拉起中", messages.ObjDuty(name, duty.Label)),
				Detail:   "等待运行到位",
				Level:    "warning",
				GroupID:  gid,
				ServerID: duty.ID,
				Status:   "running",
			})
			stDisp := dutyStatus
			if stDisp == "" {
				stDisp = "未知"
			}
			c.Store.AddEventProgress(eventID, fmt.Sprintf("检测到当班 %s 未运行（%s）", duty.Label, stDisp), false)
			_, _ = c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
				"event_id":   eventID,
				"started_at": c.Clk.Unix(),
			})
		} else {
			eventID = c.ensureShiftEvent(gid, slotKey, name, duty.Label, duty.ID)
		}

		c.Store.ResetFlag(startSentKey)
		if startErr := c.Aliyun.StartInstance(duty); startErr != nil {
			errKind := aliyun.ClassifyError(startErr)
			if errKind != "auth" && errKind != "throttle" {
				_ = c.Store.BumpFlag(triesFlag)
			}
			errFlag := fmt.Sprintf("start_err:%d:%s", gid, slotKey)
			if !c.Store.GetFlag(errFlag) {
				c.Store.SetFlag(errFlag)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "error",
					Title:    messages.Ev("当班启动失败", messages.ObjDuty(name, duty.Label)),
					Detail:   aliyun.BriefError(startErr),
					Level:    "error",
					GroupID:  gid,
					ServerID: duty.ID,
				})
			}
			brief := BriefExc(startErr)
			c.Store.UpdateEvent(eventID, "", "当班启动失败，等待重试："+brief, "", "")
			c.Store.AddEventProgress(eventID, "当班启动失败："+brief, true)
			note := startErr.Error()
			if r := []rune(note); len(r) > 200 {
				note = string(r[:200])
			}
			_, _ = c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
				"phase":              PhaseError,
				"stage":              "",
				"event_id":           eventID,
				"duty_server_id":     duty.ID,
				"standby_server_ids": encodeServerIDs(others),
				"failover":           failoverFlag,
				"note":               note,
			})
			c.maybeReportShiftTimeout(g, cfg, nowTS, slotKey, shiftStart, duty, others, notifyEnabled)
			return map[string]any{"group_id": gid, "error": startErr.Error()}
		}

		c.Store.ClearFlag(fmt.Sprintf("start_err:%d:%s", gid, slotKey))
		c.MarkShiftAwaiting(gid, slotKey)
		_ = c.Store.BumpFlag(triesFlag)
		c.Store.AddEventProgress(eventID, fmt.Sprintf("已下发开机指令（当班 %s）", duty.Label), false)
		c.Store.UpdateEvent(eventID, "", "等待开机到位", "", "")
		dutyStatus = "Starting"
	} else if !settledBefore {
		eventID = c.ensureShiftEvent(gid, slotKey, name, duty.Label, duty.ID)
	}

	if IsTransientStatus(dutyStatus) {
		up := map[string]any{
			"phase":              PhaseSwitching,
			"stage":              "starting_duty",
			"event_id":           eventID,
			"duty_server_id":     duty.ID,
			"standby_server_ids": encodeServerIDs(others),
			"failover":           failoverFlag,
			"attempts":           run.Attempts + 1,
		}
		if previouslySettled {
			up["started_at"] = int64(nowTS)
		}
		_, _ = c.Store.UpsertShiftRun(gid, slotKey, up)
		c.maybeReportShiftTimeout(g, cfg, nowTS, slotKey, shiftStart, duty, others, notifyEnabled)
		c.MarkShiftAwaiting(gid, slotKey)
		return map[string]any{"group_id": gid, "slot": slotKey, "ready": false, "stage": "starting_duty"}
	}

	// Step 4: Duty is Running -> Check Public IP when DDNS is enabled
	ddnsEnabled := cfg["ddns_enabled"] == "1"
	hasIP := strings.TrimSpace(duty.PublicIP) != ""
	if ddnsEnabled && !hasIP {
		up := map[string]any{
			"phase":              PhaseSwitching,
			"stage":              "starting_duty",
			"event_id":           eventID,
			"duty_server_id":     duty.ID,
			"standby_server_ids": encodeServerIDs(others),
			"failover":           failoverFlag,
			"attempts":           run.Attempts + 1,
		}
		if previouslySettled {
			up["started_at"] = int64(nowTS)
		}
		_, _ = c.Store.UpsertShiftRun(gid, slotKey, up)
		c.maybeReportShiftTimeout(g, cfg, nowTS, slotKey, shiftStart, duty, others, notifyEnabled)
		c.MarkShiftAwaiting(gid, slotKey)
		return map[string]any{"group_id": gid, "slot": slotKey, "ready": false, "stage": "waiting_ip"}
	}

	if !settledBefore {
		c.Store.AddEventProgress(eventID, fmt.Sprintf("当班 %s 已开机", duty.Label), true)
	}

	// Step 5: Stop Standby Members
	allStopped := true
	for _, srv := range others {
		if unreadable[srv.ID] {
			if !settledBefore {
				allStopped = false
			}
			continue
		}
		if IsStoppedAnyMode(srv) {
			continue
		}
		if IsTransientStatus(srv.InstanceStatus) {
			stalledOut := failoverReason == "stall" && srv.ID == failoverFrom
			if !stalledOut {
				allStopped = false
				continue
			}
		}
		stopSentKey := fmt.Sprintf("stop_sent:%d", srv.ID)
		if fast {
			if age := c.Store.FlagAge(stopSentKey); age >= 0 && age < float64(c.Cfg.ShiftStopRetrySec) {
				allStopped = false
				continue
			}
		}
		c.Store.ResetFlag(stopSentKey)
		mode, stopErr := c.StopServerByPref(srv)
		if stopErr != nil {
			errFlag := fmt.Sprintf("stop_err:%d", srv.ID)
			if !c.Store.GetFlag(errFlag) {
				c.Store.SetFlag(errFlag)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "error",
					Title:    messages.Ev("非当班停机失败", messages.ObjMember(name, srv.Label)),
					Detail:   aliyun.BriefError(stopErr),
					Level:    "error",
					GroupID:  gid,
					ServerID: srv.ID,
				})
			}
		} else {
			c.Store.ClearFlag(fmt.Sprintf("stop_err:%d", srv.ID))
			c.Store.AddEventProgress(eventID, fmt.Sprintf("已下发停机指令（%s，%s）", srv.Label, messages.ModeLabel(mode)), false)
			c.MarkShiftAwaiting(gid, slotKey)
		}
		allStopped = false
	}

	if allStopped && !settledBefore {
		c.Store.AddEventProgress(eventID, "非当班"+messages.StopTail(others), true)
	}

	// Step 6: Sync DDNS once all instances are in target state
	ddnsText := ""
	ddnsBrief := ""
	ddnsOK := true

	if allStopped {
		ddnsReport := c.SyncTargetAndServerDDNS(duty, cfg, DNSTargetGroup, gid, "", !settledBefore)
		ddnsText = ddnsReport.Status
		ddnsBrief = ddnsReport.Brief

		groupRecs, _ := c.Store.DNSRecordsOf(DNSTargetGroup, gid)
		srvRecs, _ := c.Store.DNSRecordsOf(DNSTargetServer, duty.ID)
		ddnsBound := len(groupRecs) > 0 || len(srvRecs) > 0
		ddnsOK = !ddnsEnabled || !ddnsBound || IsDNSSuccess(ddnsText)
		if settledBefore && !ddnsOK {
			ddnsOK = true
		}

		waitKey := fmt.Sprintf("ddns_wait:%d:%s", gid, slotKey)
		if ddnsOK {
			c.Store.ClearFlag(waitKey)
		} else {
			waited := c.Store.FlagAge(waitKey)
			if waited < 0 {
				c.Store.SetFlag(waitKey)
			} else if waited >= ddnsWaitSeconds {
				ddnsOK = true
				c.Store.ClearFlag(waitKey)
				wEid := c.Store.AddEvent(store.AddEventOpts{
					Kind:    "error",
					Title:   messages.Ev("DDNS 未同步，换班照常结算", messages.ObjGroup(name)),
					Detail:  fmt.Sprintf("已放行结算 / 等待 %d 分钟仍未同步（%s）", int(ddnsWaitSeconds)/60, ddnsText),
					Level:   "warning",
					GroupID: gid,
				})
				c.Store.AddEventProgress(wEid, "排查建议：检查记录名、Token 与 Zone", false)
			}
		}

		if !settledBefore && eventID > 0 {
			text := "DDNS：" + ddnsReport.Detail
			existingEv, _ := c.Store.GetEvent(eventID)
			logged := false
			if existingEv != nil {
				for _, step := range existingEv.Progress {
					if strings.Contains(step.Text, "DDNS：") {
						logged = true
						break
					}
				}
			}
			anyChanged := false
			for _, r := range ddnsReport.Results {
				if r.Changed {
					anyChanged = true
					break
				}
			}
			if !logged || anyChanged {
				c.Store.AddEventProgress(eventID, text, false)
			}
		}
	}

	if dutyStatus == "Running" && allStopped {
		c.ClearShiftAwaiting(gid)
	}

	ready := dutyStatus == "Running" && allStopped && (hasIP || !ddnsEnabled) && ddnsOK
	recovered := ready && c.Store.GetFlag(recoveryFlag) && failoverFlag == 0 && !manualSwitch
	firstSettle := ready && !settledBefore && !recovered

	phase := PhaseSwitching
	if ready {
		if failoverFlag != 0 {
			phase = PhaseFailover
		} else {
			phase = PhaseSettled
		}
	}
	stage := "stopping_standby"
	if ready {
		stage = ""
	}

	upFinal := map[string]any{
		"phase":              phase,
		"stage":              stage,
		"event_id":           eventID,
		"duty_server_id":     duty.ID,
		"standby_server_ids": encodeServerIDs(others),
		"failover":           failoverFlag,
		"attempts":           run.Attempts + 1,
	}
	if !ready && previouslySettled {
		upFinal["started_at"] = int64(nowTS)
	}
	_, _ = c.Store.UpsertShiftRun(gid, slotKey, upFinal)

	modeStr := "normal"
	if manualSwitch {
		modeStr = "manual"
	} else if failoverFlag != 0 {
		modeStr = "failover"
	}
	summary := map[string]any{
		"group_id": gid,
		"slot":     slotKey,
		"duty":     duty.Label,
		"mode":     modeStr,
		"ready":    ready,
		"ddns":     ddnsText,
	}

	if !ready {
		c.maybeReportShiftTimeout(g, cfg, nowTS, slotKey, shiftStart, duty, others, notifyEnabled)
		return summary
	}

	// Step 7: Finalize Settlement / Recovery & Send Notifications
	settleKind := "shift_done"
	if firstSettle && eventID > 0 {
		c.Store.AddEventProgress(eventID, "全部状态确认完毕", true)
		var label string
		switch {
		case failoverFlag != 0:
			switch failoverReason {
			case "stall":
				label = "当班未就绪，故障转移"
			case "traffic":
				label = "当班超限，故障转移"
			default:
				label = "故障转移"
			}
			settleKind = "shift_failover"
		case manualSwitch:
			label = "手动换班完成"
			settleKind = "manual"
		case run.Origin == OriginNewGroup:
			label = "新建换班组"
			settleKind = "group_new"
		default:
			label = "换班完成"
			settleKind = "shift_done"
		}
		c.Store.UpdateEvent(eventID, messages.Ev(label, messages.ObjGroup(name)), "", settleKind, "")
		c.Store.FinishEvent(eventID, "done", "")

		for _, p := range []string{
			fmt.Sprintf("duty_stall:%d:%s", gid, slotKey),
			fmt.Sprintf("duty_tries:%d:%s", gid, slotKey),
			fmt.Sprintf("stall_nocand:%d:%s", gid, slotKey),
			fmt.Sprintf("stall_disabled:%d:%s", gid, slotKey),
			fmt.Sprintf("failover_tried:%d:%s:", gid, slotKey),
		} {
			c.Store.ClearFlagsPrefix(p)
		}
	}

	if recovered {
		c.Store.ClearFlag(recoveryFlag)
		if eventID > 0 {
			c.Store.AddEventProgress(eventID, "当班已恢复运行", true)
			det := "运行中"
			if ddnsBrief != "" {
				det = "运行中 / " + ddnsBrief
			}
			c.Store.UpdateEvent(eventID, messages.Ev("当班已恢复运行", messages.ObjDuty(name, duty.Label)), det, "recovery", "")
			c.Store.FinishEvent(eventID, "done", "")
		}
	}

	if !notifyEnabled {
		if firstSettle && eventID > 0 {
			c.recordShiftSettled(gid, slotKey, settleKind, name, duty, others, ddnsBrief, failoverFlag != 0, manualSwitch, nil)
		}
		return summary
	}

	if firstSettle || failover {
		c.notifyShiftSettled(g, cfg, duty, others, ddnsText, failoverFlag != 0, slotKey, manualSwitch, eventID, nowTS, ddnsBrief)
	} else if recovered && cfg["notify_on_recovery"] == "1" {
		res := c.Notify.SendAll(cfg, messages.Recovery(duty, ddnsText, "", "recovery", name, messages.ScopeGroup))
		c.Notify.NoteNotify(c.Store, eventID, res)
	}

	return summary
}

func (c *Coordinator) ensureShiftEvent(groupID int64, slotKey, name, dutyLabel string, dutyID int64) int64 {
	if run, _ := c.Store.GetShiftRun(groupID, slotKey); run != nil && run.EventID > 0 {
		if cur, _ := c.Store.GetEvent(run.EventID); cur != nil && cur.Status == "running" {
			return run.EventID
		}
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:    "shift_done",
		Title:   messages.Ev("换班进行中", messages.ObjGroup(name)),
		Detail:  fmt.Sprintf("等待当班 %s 到位", dutyLabel),
		Level:   "info",
		GroupID: groupID,
		Status:  "running",
	})
	_, _ = c.Store.UpsertShiftRun(groupID, slotKey, map[string]any{
		"event_id":   eid,
		"dns_before": c.DNSSnapshotBefore(groupID, dutyID),
	})
	c.Store.AddEventProgress(eid, fmt.Sprintf("换班开始：当班 %s", dutyLabel), false)
	return eid
}

func (c *Coordinator) handleShiftBreaker(
	g store.ShiftGroup,
	cfg map[string]string,
	slotKey string,
	duty store.Server,
	others []store.Server,
	notifyEnabled bool,
	reason string,
) map[string]any {
	gid := g.ID
	name := g.Name
	everyone := append([]store.Server{duty}, others...)
	why := reason
	if why == "" {
		why = "全部成员流量超限"
	}

	if run, _ := c.Store.GetShiftRun(gid, slotKey); run != nil {
		c.closeSingleRunningEvent(run.EventID, why+"，触发全局熔断")
	}

	for _, srv := range everyone {
		if IsStoppedAnyMode(srv) {
			continue
		}
		stamp := fmt.Sprintf("breaker_stop:%d:%s:%d", gid, slotKey, srv.ID)
		if age := c.Store.FlagAge(stamp); age >= 0 && age < breakerStopCooldown {
			continue
		}
		_, err := c.StopServerByPref(srv)
		errFlag := fmt.Sprintf("breaker_stop_err:%d:%s:%d", gid, slotKey, srv.ID)
		if err != nil {
			if !c.Store.GetFlag(errFlag) {
				c.Store.SetFlag(errFlag)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "error",
					Title:    messages.Ev("熔断停机失败", messages.ObjMember(name, srv.Label)),
					Detail:   aliyun.BriefError(err),
					Level:    "error",
					GroupID:  gid,
					ServerID: srv.ID,
				})
			}
		} else {
			c.Store.ClearFlag(errFlag)
		}
		c.Store.ResetFlag(stamp)
	}

	_, _ = c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
		"phase":              PhaseBreaker,
		"event_id":           0,
		"duty_server_id":     duty.ID,
		"standby_server_ids": encodeServerIDs(others),
		"note":               why,
	})

	flag := fmt.Sprintf("breaker:%d:%s", gid, slotKey)
	if notifyEnabled && cfg["notify_on_breaker"] == "1" && !c.Store.GetFlag(flag) && AllStoppedAnyMode(everyone) {
		res := c.Notify.SendAll(cfg, messages.Breaker(everyone, name, reason))
		c.Store.SetFlag(flag)
		eid := c.Store.AddEvent(store.AddEventOpts{
			Kind:    "breaker",
			Title:   messages.Ev("全局熔断", messages.ObjGroup(name)),
			Detail:  fmt.Sprintf("%s：%s", messages.StopTail(everyone), why),
			Level:   "error",
			GroupID: gid,
		})
		for _, m := range everyone {
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s", m.Label, messages.StopPhrase(m.StoppedMode)), false)
		}
		c.Store.AddEventProgress(eid, "已确认全部停机，本轮未再下发指令", false)
		c.Notify.NoteNotify(c.Store, eid, res)
	}

	return map[string]any{"group_id": gid, "breaker": true}
}

func (c *Coordinator) handleShiftLimitStop(
	g store.ShiftGroup,
	cfg map[string]string,
	slotKey string,
	duty store.Server,
	others []store.Server,
	notifyEnabled bool,
) map[string]any {
	gid := g.ID
	name := g.Name
	if run, _ := c.Store.GetShiftRun(gid, slotKey); run != nil {
		c.closeSingleRunningEvent(run.EventID, "当班流量超限，触发超限停机")
	}

	if !IsStoppedAnyMode(duty) {
		if !IsTransientStatus(duty.InstanceStatus) {
			stamp := fmt.Sprintf("limit_stop_cmd:%d:%s", gid, slotKey)
			if age := c.Store.FlagAge(stamp); !(age >= 0 && age < breakerStopCooldown) {
				mode, err := c.StopServerByPref(duty)
				errFlag := fmt.Sprintf("limit_stop_err:%d:%s", gid, slotKey)
				evtFlag := fmt.Sprintf("limit_stop_evt:%d:%s", gid, slotKey)
				if err != nil {
					if !c.Store.GetFlag(errFlag) {
						c.Store.SetFlag(errFlag)
						c.Store.AddEvent(store.AddEventOpts{
							Kind:     "error",
							Title:    messages.Ev("当班流量超限停机失败", messages.ObjDuty(name, duty.Label)),
							Detail:   aliyun.BriefError(err),
							Level:    "error",
							GroupID:  gid,
							ServerID: duty.ID,
						})
					}
				} else {
					c.Store.ClearFlag(errFlag)
					if !c.Store.GetFlag(evtFlag) {
						c.Store.SetFlag(evtFlag)
						usage := LimitUsage(duty)
						eid := c.Store.AddEvent(store.AddEventOpts{
							Kind:          "limit_stop",
							Title:         messages.Ev("当班流量超限，"+messages.StopPhrase(mode), messages.ObjDuty(name, duty.Label)),
							Detail:        "等待停机到位 / " + usage,
							Level:         "warning",
							GroupID:       gid,
							ServerID:      duty.ID,
							Status:        "running",
							PendingStatus: "Stopped",
							PendingKind:   "limit_stop",
						})
						c.Store.AddEventProgress(eid, usage, false)
						c.Store.AddEventProgress(eid, fmt.Sprintf("已下发停机指令（%s）", messages.ModeLabel(mode)), false)
					}
				}
				c.Store.ResetFlag(stamp)
			}
		}
	} else {
		for _, p := range []string{"limit_stop_evt", "limit_stop_err", "limit_stop_cmd"} {
			c.Store.ClearFlag(fmt.Sprintf("%s:%d:%s", p, gid, slotKey))
		}
		flag := fmt.Sprintf("limit_stop:%d:%s", gid, slotKey)
		if notifyEnabled && cfg["notify_on_limit_stop"] == "1" && !c.Store.GetFlag(flag) {
			res := c.Notify.SendAll(cfg, messages.LimitStop(duty, name, "", messages.ScopeGroup))
			c.Store.SetFlag(flag)
			c.Notify.NoteNotify(c.Store, c.Store.LatestEventID("limit_stop", gid, 3600), res)
		}
	}

	_, _ = c.Store.UpsertShiftRun(gid, slotKey, map[string]any{
		"phase":              PhaseLimitStop,
		"event_id":           0,
		"duty_server_id":     duty.ID,
		"standby_server_ids": encodeServerIDs(others),
		"note":               "当班流量超限且无法换班",
	})
	return map[string]any{"group_id": gid, "limit_stop": true}
}

func (c *Coordinator) maybeReportShiftTimeout(
	g store.ShiftGroup,
	cfg map[string]string,
	nowTS float64,
	slotKey string,
	shiftStart int64,
	duty store.Server,
	others []store.Server,
	notifyEnabled bool,
) {
	if !notifyEnabled || cfg["notify_on_error"] != "1" {
		return
	}
	run, _ := c.Store.GetShiftRun(g.ID, slotKey)
	startedAt := shiftStart
	if run != nil && run.StartedAt > 0 {
		startedAt = run.StartedAt
	}
	elapsedMin := (nowTS - float64(startedAt)) / 60.0
	if elapsedMin < float64(c.Cfg.ShiftTimeoutMinutes) {
		return
	}
	flag := fmt.Sprintf("timeout:%d:%s", g.ID, slotKey)
	if c.Store.GetFlag(flag) {
		return
	}

	ddnsStatus := c.ddnsStateOfGroupOrServer(g.ID, duty.ID)
	res := c.Notify.SendAll(cfg, messages.ShiftError(duty, others, c.Cfg.ShiftTimeoutMinutes, g.Name, ddnsStatus))
	c.Store.SetFlag(flag)
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:    "error",
		Title:   messages.Ev("换班超时", messages.ObjGroup(g.Name)),
		Detail:  fmt.Sprintf("已等待 %.0f 分钟仍未就绪", math.Round(elapsedMin)),
		Level:   "error",
		GroupID: g.ID,
	})
	c.Notify.NoteNotify(c.Store, eid, res)
}

func (c *Coordinator) ddnsStateOfGroupOrServer(groupID, serverID int64) string {
	var statuses []string
	rows, _ := c.Store.ListDNSRecords()
	for _, r := range rows {
		if (r.TargetKind == DNSTargetGroup && r.TargetID == groupID) ||
			(serverID > 0 && r.TargetKind == DNSTargetServer && r.TargetID == serverID) {
			if r.LastStatus != "" {
				statuses = append(statuses, r.LastStatus)
			} else {
				statuses = append(statuses, "⏸ 待同步")
			}
		}
	}
	if len(statuses) == 0 {
		return DNSStatusUnbound
	}
	return CombineDNSStatus(statuses)
}

func (c *Coordinator) notifyShiftSettled(
	g store.ShiftGroup,
	cfg map[string]string,
	duty store.Server,
	others []store.Server,
	ddnsStatus string,
	isFailover bool,
	slotKey string,
	manual bool,
	shiftEventID int64,
	nowTS float64,
	ddnsBrief string,
) {
	if ddnsBrief == "" {
		ddnsBrief = ddnsStatus
	}
	gid := g.ID
	name := g.Name
	isManual := manual && !isFailover
	kind := "shift_done"
	if isFailover {
		kind = "shift_failover"
	}

	scope := "settled"
	if isFailover {
		scope = "failover"
	} else if isManual {
		scope = "manual"
	}

	var flag string
	if isManual && shiftEventID > 0 {
		flag = fmt.Sprintf("notify:%d:manual:%d", gid, shiftEventID)
	} else if isFailover && IsMonthCycle(g) {
		day := c.DayKey(g, nowTS)
		flag = fmt.Sprintf("notify:%d:%s:failover:%s", gid, slotKey, day)
	} else {
		flag = fmt.Sprintf("notify:%d:%s:%s", gid, slotKey, scope)
	}

	if c.Store.GetFlag(flag) {
		c.recordShiftSettled(gid, slotKey, kind, name, duty, others, ddnsBrief, isFailover, isManual, nil)
		return
	}

	enabledKey := "notify_on_shift"
	if isFailover {
		enabledKey = "notify_on_failover"
	}
	if cfg[enabledKey] != "1" {
		c.Store.SetFlag(flag)
		c.Store.ClearFlag(fmt.Sprintf("timeout:%d:%s", gid, slotKey))
		c.recordShiftSettled(gid, slotKey, kind, name, duty, others, ddnsBrief, isFailover, isManual, nil)
		return
	}

	var msg messages.Message
	if isFailover {
		run, _ := c.Store.GetShiftRun(gid, slotKey)
		var fromID int64
		var reason string
		if run != nil {
			fromID = run.FailoverFrom
			reason = run.FailoverReason
		}
		var over []store.Server
		if fromID > 0 {
			for _, s := range others {
				if s.ID == fromID {
					over = append(over, s)
				}
			}
		}
		if len(over) == 0 {
			for _, s := range others {
				if OverThreshold(s) {
					over = append(over, s)
				}
			}
		}
		if len(over) == 0 && len(others) > 0 {
			over = []store.Server{others[0]}
		}
		overMap := make(map[int64]bool, len(over))
		for _, s := range over {
			overMap[s.ID] = true
		}
		var standby []store.Server
		for _, s := range others {
			if !overMap[s.ID] {
				standby = append(standby, s)
			}
		}
		msg = messages.ShiftFailover(duty, over, standby, ddnsStatus, name, reason)
	} else {
		delayed := c.Store.GetFlag(fmt.Sprintf("timeout:%d:%s", gid, slotKey))
		period := c.ShiftSpan(g, duty, nowTS)
		msg = messages.ShiftDone(duty, others, period, ddnsStatus, name, delayed, isManual)
	}

	res := c.Notify.SendAll(cfg, msg)
	c.Store.SetFlag(flag)
	c.Store.ClearFlag(fmt.Sprintf("timeout:%d:%s", gid, slotKey))
	c.recordShiftSettled(gid, slotKey, kind, name, duty, others, ddnsBrief, isFailover, isManual, res)
}

func (c *Coordinator) recordShiftSettled(
	groupID int64,
	slotKey, kind, name string,
	duty store.Server,
	others []store.Server,
	ddnsBrief string,
	isFailover, isManual bool,
	results map[string]string,
) {
	detail := fmt.Sprintf("当班 %s，待机 %d 台，%s", duty.Label, len(others), ddnsBrief)
	run, _ := c.Store.GetShiftRun(groupID, slotKey)
	if run != nil && run.EventID > 0 {
		c.Store.UpdateEvent(run.EventID, "", detail, "", "")
		if results != nil {
			c.Notify.NoteNotify(c.Store, run.EventID, results)
		}
		return
	}

	label := "换班完成"
	if isFailover {
		label = "故障转移"
	} else if isManual {
		label = "手动换班完成"
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:     kind,
		Title:    messages.Ev(label, messages.ObjGroup(name)),
		Detail:   detail,
		GroupID:  groupID,
		ServerID: duty.ID,
	})
	if results != nil {
		c.Notify.NoteNotify(c.Store, eid, results)
	}
}

// ---------------------------------------------------------------------------
// Group Lifecycle & Manual Operations
// ---------------------------------------------------------------------------

func (c *Coordinator) BootstrapShiftGroup(groupID int64) (map[string]any, error) {
	if !c.reconcileMu.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("后台正在同步，请稍后再试")
	}
	defer c.reconcileMu.Unlock()

	g, err := c.Store.GetShiftGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("换班组不存在")
	}
	name := g.Name
	if name == "" {
		name = fmt.Sprintf("#%d", groupID)
	}
	cfg, _ := c.Store.GetSettings()
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	g.Timezone = tzName
	now := c.Clk.Now().In(c.ResolveTimezone(tzName))
	nowTS := c.Clk.UnixFloat()

	if !g.Enabled {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "group_new",
			Title:   messages.Ev("新建换班组", messages.ObjGroup(name)),
			Detail:  "换班组未启用，没有对组员下发任何启停指令",
			GroupID: groupID,
		})
		return map[string]any{"group_id": groupID, "skipped": "disabled"}, nil
	}

	var memberIDs []int64
	for _, m := range g.Members {
		memberIDs = append(memberIDs, m.ServerID)
	}
	if c.EIPGroupPending(memberIDs, nil) {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "group_new",
			Title:   messages.Ev("新建换班组", messages.ObjGroup(name)),
			Detail:  "组内成员正在更换 IP，已暂缓初始对账，稍后自动巡检将接管",
			Level:   "warning",
			GroupID: groupID,
		})
		return map[string]any{"group_id": groupID, "skipped": "eip_pending"}, nil
	}

	dutyMember, shiftStart, ok := c.ActualDuty(*g, nowTS)
	if !ok || dutyMember == nil {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "group_new",
			Title:   messages.Ev("新建换班组", messages.ObjGroup(name)),
			Detail:  "启用成员不足两台，排不出当班，未下发任何启停指令",
			GroupID: groupID,
		})
		return map[string]any{"group_id": groupID, "skipped": "成员不足两台"}, nil
	}

	slotKey := strconv.FormatInt(shiftStart, 10)
	dutyPtr, _ := c.Store.GetServer(dutyMember.ServerID, true)
	if dutyPtr == nil {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "group_new",
			Title:   messages.Ev("新建换班组", messages.ObjGroup(name)),
			Detail:  "排班表指定的当班服务器已被删除，未下发任何启停指令",
			GroupID: groupID,
		})
		return map[string]any{"group_id": groupID, "skipped": "当班服务器已被删除"}, nil
	}
	duty := *dutyPtr

	var others []store.Server
	for _, m := range ActiveMembers(*g) {
		if m.ServerID == dutyMember.ServerID {
			continue
		}
		if sPtr, _ := c.Store.GetServer(m.ServerID, true); sPtr != nil {
			others = append(others, *sPtr)
		}
	}

	when := strings.TrimSpace(dutyMember.SlotName)
	if when == "" {
		when = "当前时刻"
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:     "group_new",
		Title:    messages.Ev("新建换班组", messages.ObjGroup(name)),
		Detail:   fmt.Sprintf("等待当班 %s 到位 / 其余 %d 台待停机", duty.Label, len(others)),
		GroupID:  groupID,
		ServerID: duty.ID,
		Status:   "running",
	})
	c.Store.AddEventProgress(eid, fmt.Sprintf("按排班表核对组员状态：%s / 当班 %s", when, duty.Label), false)

	_, _ = c.Store.UpsertShiftRun(groupID, slotKey, map[string]any{
		"event_id":           eid,
		"origin":             OriginNewGroup,
		"phase":              PhaseSwitching,
		"duty_server_id":     duty.ID,
		"standby_server_ids": encodeServerIDs(others),
	})
	c.Store.SetFlag(fmt.Sprintf("notify:%d:%s:settled", groupID, slotKey))

	mismatched := 0
	type checkItem struct {
		srv       store.Server
		shouldRun bool
	}
	targets := []checkItem{{duty, true}}
	for _, o := range others {
		targets = append(targets, checkItem{o, false})
	}
	for _, t := range targets {
		srv := t.srv
		lbl := srv.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", srv.ID)
		}
		if rErr := c.RefreshServerObj(&srv, true); rErr != nil {
			mismatched++
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：状态巡检失败（%s），交给下一轮同步重试", lbl, BriefExc(rErr)), false)
			continue
		}
		suffix := messages.StatusSuffix(srv.InstanceStatus, srv.StoppedMode)
		if t.shouldRun {
			if srv.InstanceStatus == "Running" {
				c.Store.AddEventProgress(eid, fmt.Sprintf("当班 %s：%s%s，符合排班表", lbl, srv.InstanceStatus, suffix), true)
			} else {
				mismatched++
				c.Store.AddEventProgress(eid, fmt.Sprintf("当班 %s：%s%s，需要开机", lbl, srv.InstanceStatus, suffix), true)
			}
		} else if IsStoppedAnyMode(srv) {
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s%s，符合排班表", lbl, srv.InstanceStatus, suffix), true)
		} else {
			mismatched++
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s%s，需要节省停机", lbl, srv.InstanceStatus, suffix), true)
		}
	}
	if mismatched == 0 {
		c.Store.AddEventProgress(eid, "组员状态已符合排班表，无需下发启停指令", true)
	}

	c.ClearShiftAwaiting(groupID)
	gmu := c.shiftGroupMutex(groupID)
	if !gmu.LockTimeout(GroupLockTimeout) {
		return map[string]any{"group_id": groupID, "event_id": eid, "deferred": true}, nil
	}
	defer gmu.Unlock()

	res := c.ReconcileShiftGroup(*g, cfg, now, nowTS, false, false)
	res["event_id"] = eid
	return res, nil
}

func (c *Coordinator) DissolveShiftGroup(groupID int64) (map[string]any, error) {
	if !c.reconcileMu.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("后台正在同步，请稍后再试")
	}
	defer c.reconcileMu.Unlock()

	g, err := c.Store.GetShiftGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("换班组不存在")
	}

	c.ClearShiftAwaiting(groupID)
	gmu := c.shiftGroupMutex(groupID)
	if !gmu.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("该换班组正在后台同步，请稍后重试")
	}
	defer gmu.Unlock()

	name := g.Name
	if name == "" {
		name = fmt.Sprintf("#%d", groupID)
	}
	bound, _ := c.Store.DNSRecordsOf(DNSTargetGroup, groupID)
	keepList, _ := c.Store.ListKeepalives()
	keepByServer := make(map[int64]store.Keepalive, len(keepList))
	for _, k := range keepList {
		keepByServer[k.ServerID] = k
	}

	detail := fmt.Sprintf("已解散 / %d 台保持原状，未下发指令", len(g.Members))
	if len(bound) > 0 {
		detail += " / DDNS 绑定已解除"
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:    "group_dissolve",
		Title:   messages.Ev("解散换班组", messages.ObjGroup(name)),
		Detail:  detail,
		GroupID: 0,
		Status:  "running",
	})

	for _, m := range g.Members {
		srv, _ := c.Store.GetServer(m.ServerID, true)
		if srv == nil {
			c.Store.AddEventProgress(eid, fmt.Sprintf("#%d：服务器已被删除，跳过", m.ServerID), false)
			continue
		}
		lbl := srv.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", m.ServerID)
		}
		if rErr := c.RefreshServerObj(srv, true); rErr != nil {
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：状态巡检失败（%s），保持不动", lbl, BriefExc(rErr)), false)
		} else {
			suffix := messages.StatusSuffix(srv.InstanceStatus, srv.StoppedMode)
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s%s，保持不动", lbl, srv.InstanceStatus, suffix), false)
		}
		if kp, ok := keepByServer[m.ServerID]; ok && kp.Enabled {
			_ = c.Store.SetKeepaliveEnabled(kp.ID, false)
			c.Store.AddEventProgress(eid, fmt.Sprintf("%s：单机保活已暂停，不会被自动拉起", lbl), false)
		}
	}

	runningEvs, _ := c.Store.AllRunningEventsOfGroup(groupID)
	for _, rev := range runningEvs {
		c.Store.AddEventProgress(rev.ID, "换班组已解散，本次换班流程中止", false)
		c.Store.FinishEvent(rev.ID, "done", "换班组已解散，流程未走完")
	}

	if err := c.Store.DeleteShiftGroup(groupID); err != nil {
		return nil, err
	}
	if len(bound) > 0 {
		c.Store.AddEventProgress(eid, "DDNS 绑定已解除："+strings.Join(bound, "、"), false)
	}
	c.Store.AddEventProgress(eid, "组员均已回到闲散手动，可随时手动开关机", false)
	c.Store.FinishEvent(eid, "done", "")

	return map[string]any{"ok": true, "event_id": eid, "servers": len(g.Members)}, nil
}

func (c *Coordinator) ManualSwitchShiftGroup(groupID int64) (map[string]any, error) {
	if !c.reconcileMu.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("后台正在同步，请稍后再试")
	}
	defer c.reconcileMu.Unlock()

	g, err := c.Store.GetShiftGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("换班组不存在")
	}

	c.ClearShiftAwaiting(groupID)
	gmu := c.shiftGroupMutex(groupID)
	if !gmu.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("该换班组正在后台同步，请稍后重试")
	}
	defer gmu.Unlock()

	cfg, _ := c.Store.GetSettings()
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	g.Timezone = tzName
	now := c.Clk.Now().In(c.ResolveTimezone(tzName))
	nowTS := c.Clk.UnixFloat()

	members := ActiveMembers(*g)
	if len(members) < 2 {
		return nil, store.Validationf("组内启用的成员不足两台")
	}

	if IsMonthCycle(*g) || IsTimetableGroup(*g) {
		curMember, shiftStart, ok := c.ActualDuty(*g, nowTS)
		if !ok || curMember == nil {
			return nil, store.Validationf("组内启用的成员不足两台")
		}
		slotKey := strconv.FormatInt(shiftStart, 10)
		curIdx := -1
		for i, m := range members {
			if m.ServerID == curMember.ServerID {
				curIdx = i
				break
			}
		}
		nextMember := members[0]
		if curIdx >= 0 {
			nextMember = members[(curIdx+1)%len(members)]
		}
		_, _ = c.Store.UpsertShiftRun(groupID, slotKey, map[string]any{
			"phase":          PhaseSwitching,
			"stage":          "",
			"duty_server_id": nextMember.ServerID,
			"failover":       0,
			"manual":         1,
			"started_at":     int64(nowTS),
		})
		c.openManualShiftEvent(groupID, slotKey, g.Name, *curMember, nextMember)
		fresh, _ := c.Store.GetShiftGroup(groupID)
		if fresh == nil {
			fresh = g
		}
		return c.ReconcileShiftGroup(*fresh, cfg, now, nowTS, true, false), nil
	}

	// Hours rotation mode: translate anchor_at to start of next member's shift
	curMemberPtr, _, _ := c.ActualDuty(*g, nowTS)
	curMember := members[0]
	if curMemberPtr != nil {
		curMember = *curMemberPtr
	}
	curIdx := -1
	for i, m := range members {
		if m.ServerID == curMember.ServerID {
			curIdx = i
			break
		}
	}
	nextIdx := (curIdx + 1) % len(members)
	cumBeforeNext := 0.0
	for _, m := range members[:nextIdx] {
		cumBeforeNext += m.Hours * 3600.0
	}
	newAnchor := int64(nowTS - cumBeforeNext)
	_ = c.Store.SetShiftGroupAnchor(groupID, newAnchor)

	fresh, _ := c.Store.GetShiftGroup(groupID)
	if fresh == nil {
		fresh = g
		fresh.AnchorAt = newAnchor
	}
	fresh.Timezone = tzName

	if picked, shiftStart, ok := c.DutyAt(*fresh, nowTS); ok && picked != nil {
		slotKey := strconv.FormatInt(shiftStart, 10)
		_, _ = c.Store.UpsertShiftRun(groupID, slotKey, map[string]any{
			"manual":         1,
			"failover":       0,
			"duty_server_id": picked.ServerID,
			"started_at":     int64(nowTS),
		})
		c.openManualShiftEvent(groupID, slotKey, g.Name, curMember, *picked)
	}
	return c.ReconcileShiftGroup(*fresh, cfg, now, nowTS, true, false), nil
}

func (c *Coordinator) openManualShiftEvent(groupID int64, slotKey, name string, current, target store.ShiftMember) int64 {
	fromLbl := current.Label
	if fromLbl == "" {
		fromLbl = fmt.Sprintf("#%d", current.ServerID)
	}
	toLbl := target.Label
	if toLbl == "" {
		toLbl = fmt.Sprintf("#%d", target.ServerID)
	}

	stales, _ := c.Store.RunningGroupEvents(groupID, groupEventKinds)
	for _, st := range stales {
		c.Store.AddEventProgress(st.ID, fmt.Sprintf("已被新的手动换班取代（改为 %s）", toLbl), false)
		if st.Kind == "manual" || st.Kind == "shift_done" {
			c.Store.UpdateEvent(st.ID, messages.Ev("手动换班已取消", messages.ObjGroup(name)), fmt.Sprintf("已取消 / 改为 %s", toLbl), "", "")
		}
		c.Store.FinishEvent(st.ID, "done", "")
	}

	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:    "manual",
		Title:   messages.Ev("手动换班进行中", messages.ObjGroup(name)),
		Detail:  fmt.Sprintf("等待接管到位（%s，原当班 %s）", toLbl, fromLbl),
		Level:   "info",
		GroupID: groupID,
		Status:  "running",
	})
	c.Store.AddEventProgress(eid, fmt.Sprintf("手动换班：%s → %s", fromLbl, toLbl), false)
	_, _ = c.Store.UpsertShiftRun(groupID, slotKey, map[string]any{
		"event_id":   eid,
		"dns_before": c.DNSSnapshotBefore(groupID, target.ServerID),
	})
	return eid
}

func (c *Coordinator) managedHintOfServer(serverID int64) (note, mode string, groupID int64) {
	shiftGroups, _ := c.Store.ListShiftGroups()
	for _, g := range shiftGroups {
		if !g.Enabled {
			continue
		}
		for _, m := range g.Members {
			if m.Enabled && m.ServerID == serverID {
				return fmt.Sprintf("换班组「%s」", g.Name), "shift", g.ID
			}
		}
	}

	keepalives, _ := c.Store.ListKeepalives()
	for _, k := range keepalives {
		if k.ServerID == serverID && k.Enabled {
			return "单机保活", "keepalive", 0
		}
	}

	balGroups, _ := c.Store.ListBalanceGroups()
	for _, g := range balGroups {
		if !g.Enabled {
			continue
		}
		hit := false
		for _, m := range g.Members {
			if m.Enabled && m.ServerID == serverID {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		st, _ := c.Store.GetBalanceState(g.ID)
		if st != nil && st.DutyServerID == serverID {
			return fmt.Sprintf("均衡组「%s」（当班）", g.Name), "balance_duty", g.ID
		}
		return fmt.Sprintf("均衡组「%s」（非当班）", g.Name), "balance_off", g.ID
	}
	return "", "", 0
}

func formatManagedDetail(note, mode string) string {
	if note == "" {
		return ""
	}
	switch mode {
	case "balance_off":
		return fmt.Sprintf("由%s托管，汇总评估只比流量差值，不做启停纠正", note)
	case "balance_duty":
		return fmt.Sprintf("由%s托管，掉线会触发故障转移", note)
	default:
		return fmt.Sprintf("由%s托管，下一轮同步会按流程纠正", note)
	}
}

func (c *Coordinator) ManualServerAction(serverID int64, action string) (map[string]any, error) {
	if action != "start" && action != "stop" {
		return nil, store.Validationf("只支持 start / stop")
	}
	srvPtr, err := c.Store.GetServer(serverID, true)
	if err != nil {
		return nil, err
	}
	if srvPtr == nil {
		return nil, store.Validationf("服务器不存在")
	}
	srv := *srvPtr
	if strings.TrimSpace(srv.InstanceID) == "" {
		return nil, store.Validationf("这台服务器还没填实例 ID，无法启停")
	}

	label := "开机"
	targetStatus := "Running"
	if action == "stop" {
		label = "停机"
		targetStatus = "Stopped"
	}

	note, managedMode, managedGroupID := c.managedHintOfServer(serverID)
	hint := formatManagedDetail(note, managedMode)

	if strings.HasPrefix(managedMode, "balance") && managedGroupID > 0 {
		if st, _ := c.Store.GetBalanceState(managedGroupID); st != nil {
			if st.Phase == "starting" || st.Phase == "switching" {
				return nil, store.Validationf("该机器所在的均衡组正在切换，请稍后重试")
			}
		}
	}

	if c.Store.PendingManualExists(serverID, targetStatus) {
		instSt := srv.InstanceStatus
		if instSt == "" {
			instSt = "Unknown"
		}
		return map[string]any{
			"status":          "pending",
			"duplicate":       true,
			"target_status":   targetStatus,
			"managed_note":    hint,
			"instance_status": instSt,
			"stopped_mode":    srv.StoppedMode,
		}, nil
	}

	var shiftGid int64
	if managedMode == "shift" && managedGroupID > 0 {
		shiftGid = managedGroupID
	}
	if shiftGid > 0 {
		gmu := c.shiftGroupMutex(shiftGid)
		if !gmu.LockTimeout(GroupLockTimeout) {
			return nil, store.Validationf("该机器所在的换班组正在后台同步，请稍后重试")
		}
		defer gmu.Unlock()
	}

	stopMode := ""
	if action == "start" {
		_ = c.RefreshServerObj(&srv, true)
		if OverThreshold(srv) {
			return nil, store.Validationf(
				"已用 %.2f GB，已达阈值 %s GB，不能开机；请先调高阈值，或等流量包重置后再试",
				UsedGB(srv), messages.FormatFloatClean(srv.ThresholdGB),
			)
		}
		if err := c.Aliyun.StartInstance(srv); err != nil {
			return nil, err
		}
	} else {
		m, err := c.StopServerByPref(srv)
		if err != nil {
			return nil, err
		}
		stopMode = m
	}

	detail := "等待" + label + "到位"
	if action == "stop" && stopMode != "" {
		detail += fmt.Sprintf("（%s）", messages.ModeLabel(stopMode))
	}
	if hint != "" {
		detail += " / " + hint
	}

	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:          "manual",
		Title:         messages.Ev("手动"+label, messages.ObjServer(srv.Label)),
		Detail:        detail,
		Level:         "info",
		ServerID:      serverID,
		Status:        "running",
		PendingStatus: targetStatus,
		PendingKind:   "manual",
	})
	c.Store.AddEventProgress(eid, "已下发"+label+"指令", false)

	instSt := srv.InstanceStatus
	if instSt == "" {
		instSt = "Unknown"
	}
	return map[string]any{
		"status":          "pending",
		"event_id":        eid,
		"target_status":   targetStatus,
		"managed_note":    hint,
		"instance_status": instSt,
		"stopped_mode":    srv.StoppedMode,
	}, nil
}

func (c *Coordinator) RefreshSingleServer(serverID int64) (map[string]any, error) {
	srv, err := c.Store.GetServer(serverID, true)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, store.Validationf("服务器不存在")
	}
	if err := c.RefreshServerObj(srv, true); err != nil {
		return nil, err
	}
	fresh, _ := c.Store.GetServer(serverID, false)
	if fresh == nil {
		fresh = srv
	}
	return map[string]any{
		"traffic_used":    fresh.TrafficUsed,
		"instance_status": fresh.InstanceStatus,
		"stopped_mode":    fresh.StoppedMode,
		"public_ip":       fresh.PublicIP,
	}, nil
}

func (c *Coordinator) DailyReport() bool {
	cfg, err := c.Store.GetSettings()
	if err != nil {
		return false
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	loc := c.ResolveTimezone(tzName)
	now := c.Clk.Now().In(loc)
	today := now.Format("2006-01-02")
	flag := "daily_report:" + today
	if c.Store.GetFlag(flag) {
		return false
	}

	rawServers, _ := c.Store.ListServers(true)
	if len(rawServers) == 0 {
		return false
	}
	blocked := c.Store.ListEIPPendingServerIDs(true)
	servers := make([]store.Server, 0, len(rawServers))
	for i := range rawServers {
		s := rawServers[i]
		if !blocked[s.ID] {
			_ = c.RefreshServerObj(&s, true)
		}
		if fresh, _ := c.Store.GetServer(s.ID, false); fresh != nil {
			servers = append(servers, *fresh)
		} else {
			servers = append(servers, s)
		}
	}

	msg := messages.DailyReport(servers, c.Clk.Now().In(loc).Format("2006-01-02 15:04"), c.Cfg.Brand)
	res := c.Notify.SendAll(cfg, msg)
	c.Store.SetFlag(flag)
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:   "daily_report",
		Title:  messages.Ev("每日报告已推送"),
		Detail: fmt.Sprintf("已推送 / %d 台实例", len(servers)),
	})
	c.Notify.NoteNotify(c.Store, eid, res)
	return true
}
