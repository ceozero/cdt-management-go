package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	balanceStartTries        = 3
	balanceStartTimeout      = 600.0
	balanceSettleTimeout     = 600
	balanceSettleRetryMax    = 3
	balanceExhaustedRecheck  = 3600
	balanceErrorNotifySec    = 3600.0
	balanceHeldStopRetrySec  = 300.0
	BalanceStopDutyNote      = "当班流量超限且未启用故障转移"
)

type balanceRow struct {
	store.Server
	OffAction string
	Position  int
}

type settleItem struct {
	ID     int64  `json:"id"`
	Label  string `json:"label"`
	Target string `json:"target"`
	Retry  int    `json:"retry,omitempty"`
}

type settlePayload struct {
	Event     int64        `json:"event"`
	Reason    string       `json:"reason"`
	Duty      int64        `json:"duty"`
	Prev      int64        `json:"prev"`
	DNSBrief  string       `json:"dns_brief"`
	DNSStatus string       `json:"dns_status"`
	Items     []settleItem `json:"items"`
	Deadline  int64        `json:"deadline"`
}

type BalanceMemberDTO struct {
	ID             int64    `json:"id"`
	ServerID       int64    `json:"server_id"`
	Position       int      `json:"position"`
	OffAction      string   `json:"off_action"`
	Enabled        bool     `json:"enabled"`
	IsDuty         bool     `json:"is_duty"`
	Label          string   `json:"label"`
	InstanceID     string   `json:"instance_id"`
	RegionID       string   `json:"region_id"`
	Site           string   `json:"site"`
	InstanceStatus string   `json:"instance_status"`
	PublicIP       string   `json:"public_ip"`
	TrafficUsed    *float64 `json:"traffic_used"`
	QuotaGB        float64  `json:"quota_gb"`
	ThresholdGB    float64  `json:"threshold_gb"`
	OverLimit      bool     `json:"over_limit"`
}

type BalanceGroupDTO struct {
	ID              int64              `json:"id"`
	Name            string             `json:"name"`
	Enabled         bool               `json:"enabled"`
	FailoverEnabled bool               `json:"failover_enabled"`
	IntervalMinutes int                `json:"interval_minutes"`
	DiffGB          float64            `json:"diff_gb"`
	MinDutyMinutes  int                `json:"min_duty_minutes"`
	DDNSRecord      string             `json:"ddns_record"`
	Members         []BalanceMemberDTO `json:"members"`
	DutyServerID    int64              `json:"duty_server_id"`
	Phase           string             `json:"phase"`
	Note            string             `json:"note"`
	LastSwitchAt    int64              `json:"last_switch_at"`
	NextEvalAt      int64              `json:"next_eval_at"`
	UpdatedAt       int64              `json:"updated_at"`
}

func balanceReasonText(reason string) string {
	switch reason {
	case "first", "new":
		return "首次指派"
	case "traffic":
		return "当班流量到阈值"
	case "spot_reclaim":
		return "收到抢占回收预告提前切换"
	case "health_probe":
		return "当班业务探针连续失联"
	case "cost_limit":
		return "当班当月账单触达熔断上限"
	case "stall":
		return "当班多次拉起未成功"
	case "manual":
		return "手动均衡"
	case "flow":
		return "当班用量领先"
	case "restart":
		return "当班掉线后重新拉起"
	default:
		return reason
	}
}

func nextBalanceSlot(now float64, intervalSec int, loc *time.Location) int64 {
	t := unixFloatToTime(now, loc)
	base := float64(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc).Unix())
	step := float64(max(60, intervalSec))
	slot := math.Floor((now-base)/step) + 1
	return int64(base + slot*step)
}

func onBalanceGrid(ts int64, intervalSec int, loc *time.Location) bool {
	t := time.Unix(ts, 0).In(loc)
	base := float64(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc).Unix())
	step := float64(max(60, intervalSec))
	rem := math.Mod(float64(ts)-base, step)
	if rem < 0 {
		rem += step
	}
	return math.Abs(rem) < 1.0
}

func loadSettle(st *store.BalanceState) *settlePayload {
	if st == nil || strings.TrimSpace(st.SettleJSON) == "" {
		return nil
	}
	var p settlePayload
	if err := json.Unmarshal([]byte(st.SettleJSON), &p); err != nil {
		return nil
	}
	return &p
}

func dumpSettle(p settlePayload) string {
	b, _ := json.Marshal(p)
	return string(b)
}

func findBalanceRow(rows []balanceRow, serverID int64) *balanceRow {
	for i := range rows {
		if rows[i].ID == serverID {
			return &rows[i]
		}
	}
	return nil
}

func leastBalanceCandidate(rows []balanceRow, exclude map[int64]bool) *balanceRow {
	var pool []balanceRow
	for _, r := range rows {
		if exclude[r.ID] || OverThreshold(r.Server) || r.TrafficUsed == nil {
			continue
		}
		if r.SpotReclaimAt > 0 {
			continue
		}
		if r.InstanceStatus == "Running" && store.NormalizeHealthMode(r.HealthCheckMode) != "" && r.HealthFailStreak >= HealthFailThreshold {
			continue
		}
		if r.MaxMonthlyCost > 0 && r.MonthlyCost != nil && *r.MonthlyCost >= r.MaxMonthlyCost {
			continue
		}
		pool = append(pool, r)
	}
	if len(pool) == 0 {
		return nil
	}
	sort.SliceStable(pool, func(i, j int) bool {
		ui := UsedGB(pool[i].Server)
		uj := UsedGB(pool[j].Server)
		if ui != uj {
			return ui < uj
		}
		return pool[i].Position < pool[j].Position
	})
	pick := pool[0]
	return &pick
}

func balanceCandidateStatus(rows []balanceRow, exclude map[int64]bool) string {
	var pool []balanceRow
	for _, r := range rows {
		if !exclude[r.ID] {
			pool = append(pool, r)
		}
	}
	if len(pool) == 0 {
		return "over"
	}
	known := false
	for _, r := range pool {
		if r.TrafficUsed == nil {
			continue
		}
		known = true
		if !OverThreshold(r.Server) {
			return "ok"
		}
	}
	if known {
		return "over"
	}
	return "unknown"
}

func toServerSlice(rows []balanceRow) []store.Server {
	out := make([]store.Server, len(rows))
	for i, r := range rows {
		out[i] = r.Server
	}
	return out
}

func (c *Coordinator) BalanceGroupsOfServer(serverID int64) []int64 {
	groups, _ := c.Store.ListBalanceGroups()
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

func (c *Coordinator) BalanceSnapshot() []BalanceGroupDTO {
	servers := c.serverMap()
	groups, _ := c.Store.ListBalanceGroups()
	out := make([]BalanceGroupDTO, 0, len(groups))

	for _, g := range groups {
		st, _ := c.Store.GetBalanceState(g.ID)
		var dutyID, lastSwitch, nextEval, updatedAt int64
		phase := "idle"
		note := ""
		if st != nil {
			dutyID = st.DutyServerID
			if st.Phase != "" {
				phase = st.Phase
			}
			note = balanceReasonText(st.Note)
			lastSwitch = st.LastSwitchAt
			nextEval = st.NextEvalAt
			updatedAt = st.UpdatedAt
		}
		if updatedAt == 0 {
			updatedAt = g.CreatedAt
		}

		members := make([]BalanceMemberDTO, 0, len(g.Members))
		for _, m := range g.Members {
			srv, hasSrv := servers[m.ServerID]
			var usedPtr *float64
			var quota, threshold float64
			over := false
			if hasSrv {
				usedPtr = srv.TrafficUsed
				quota = srv.QuotaGB
				threshold = srv.ThresholdGB
				over = OverThreshold(srv)
			}
			offAct := m.OffAction
			if offAct == "" {
				offAct = "keep"
			}
			members = append(members, BalanceMemberDTO{
				ID:             m.ID,
				ServerID:       m.ServerID,
				Position:       m.Position,
				OffAction:      offAct,
				Enabled:        m.Enabled,
				IsDuty:         m.ServerID == dutyID && dutyID > 0,
				Label:          srv.Label,
				InstanceID:     srv.InstanceID,
				RegionID:       srv.RegionID,
				Site:           srv.Site,
				InstanceStatus: srv.InstanceStatus,
				PublicIP:       srv.PublicIP,
				TrafficUsed:    usedPtr,
				QuotaGB:        quota,
				ThresholdGB:    threshold,
				OverLimit:      over,
			})
		}

		recs, _ := c.Store.DNSRecordsOf(DNSTargetBalance, g.ID)
		out = append(out, BalanceGroupDTO{
			ID:              g.ID,
			Name:            g.Name,
			Enabled:         g.Enabled,
			FailoverEnabled: g.FailoverEnabled,
			IntervalMinutes: g.IntervalMinutes,
			DiffGB:          g.DiffGB,
			MinDutyMinutes:  g.MinDutyMinutes,
			DDNSRecord:      strings.Join(recs, "、"),
			Members:         members,
			DutyServerID:    dutyID,
			Phase:           phase,
			Note:            note,
			LastSwitchAt:    lastSwitch,
			NextEvalAt:      nextEval,
			UpdatedAt:       updatedAt,
		})
	}
	return out
}

func (c *Coordinator) ReconcileBalanceAll(cfg map[string]string) {
	if cfg == nil {
		cfg, _ = c.Store.GetSettings()
	}
	now := c.Clk.UnixFloat()
	groups, _ := c.Store.ListBalanceGroups()
	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		bm := c.balanceGroupMutex(g.ID)
		if !bm.TryLock() {
			continue
		}
		c.reconcileOneBalance(g, cfg, now, false)
		bm.Unlock()
	}
}

func (c *Coordinator) ReconcileBalanceAwaiting() {
	ids, err := c.Store.BalanceAwaitingIDs()
	if err != nil || len(ids) == 0 {
		return
	}
	cfg, _ := c.Store.GetSettings()
	now := c.Clk.UnixFloat()

	for _, gid := range ids {
		bm := c.balanceGroupMutex(gid)
		if !bm.TryLock() {
			continue
		}
		g, _ := c.Store.GetBalanceGroup(gid)
		if g == nil {
			bm.Unlock()
			continue
		}
		if !g.Enabled {
			c.balanceSettleAbandon(gid, "均衡组已停用，停止等待成员到位")
			bm.Unlock()
			continue
		}
		st, _ := c.Store.GetBalanceState(gid)
		if st != nil && (st.Phase == "starting" || st.Phase == "switching" || st.Phase == "settling") {
			c.reconcileOneBalance(*g, cfg, now, true)
		}
		bm.Unlock()
	}
}

func (c *Coordinator) loadEnabledBalanceRows(g store.BalanceGroup) []balanceRow {
	srvList, _ := c.Store.ListServers(true)
	byID := make(map[int64]store.Server, len(srvList))
	for _, s := range srvList {
		byID[s.ID] = s
	}
	var rows []balanceRow
	for _, m := range g.Members {
		if !m.Enabled {
			continue
		}
		srv, ok := byID[m.ServerID]
		if !ok {
			continue
		}
		act := m.OffAction
		if act == "" {
			act = "keep"
		}
		rows = append(rows, balanceRow{
			Server:    srv,
			OffAction: act,
			Position:  m.Position,
		})
	}
	return rows
}

func (c *Coordinator) reconcileOneBalance(g store.BalanceGroup, cfg map[string]string, now float64, fast bool) map[string]any {
	gid := g.ID
	blocked := c.Store.ListEIPPendingServerIDs(true)
	for _, m := range g.Members {
		if blocked[m.ServerID] {
			return map[string]any{"group": gid, "skipped": "正在更换 IP"}
		}
	}
	rows := c.loadEnabledBalanceRows(g)
	if len(rows) < 2 {
		return map[string]any{"group": gid, "state": "idle"}
	}

	st, _ := c.Store.GetBalanceState(gid)
	if st == nil {
		st = &store.BalanceState{GroupID: gid, Phase: "idle"}
	}

	intervalSec := max(60, g.IntervalMinutes) * 60
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	loc := c.ResolveTimezone(tzName)
	cycle := unixFloatToTime(now, loc).Format("2006-01")

	if st.CycleKey != cycle {
		updated, _ := c.Store.UpsertBalanceState(gid, map[string]any{
			"cycle_key":    cycle,
			"slot_base_gb": 0.0,
			"next_eval_at": nextBalanceSlot(now, intervalSec, loc),
		})
		if updated != nil {
			st = updated
		}
	}

	if loadSettle(st) != nil {
		return c.balanceAdvanceSettle(g, rows, cfg, now, *st)
	}
	if st.Phase == "settling" {
		if updated, _ := c.Store.UpsertBalanceState(gid, map[string]any{"phase": "idle", "settle": ""}); updated != nil {
			st = updated
		}
	}
	if st.Phase == "starting" || st.Phase == "switching" {
		return c.balanceAdvance(g, *st, rows, cfg, now, fast)
	}

	if st.Phase == "exhausted" {
		ready := false
		if st.Note == BalanceStopDutyNote {
			held := findBalanceRow(rows, st.DutyServerID)
			if held == nil {
				ready = true
			} else {
				ready = held.TrafficUsed != nil && !OverThreshold(held.Server)
				if !ready {
					c.balanceRetryStopHeld(gid, held)
				}
			}
		} else {
			for _, r := range rows {
				if r.TrafficUsed != nil && !OverThreshold(r.Server) {
					ready = true
					break
				}
			}
		}
		if !ready {
			return map[string]any{"group": gid, "state": "exhausted"}
		}
		if updated, _ := c.Store.UpsertBalanceState(gid, map[string]any{
			"phase":          "idle",
			"duty_server_id": 0,
			"next_eval_at":   0,
		}); updated != nil {
			st = updated
		}
	}

	if st.NextEvalAt > int64(now) && !onBalanceGrid(st.NextEvalAt, intervalSec, loc) {
		if updated, _ := c.Store.UpsertBalanceState(gid, map[string]any{"next_eval_at": nextBalanceSlot(now, intervalSec, loc)}); updated != nil {
			st = updated
		}
	}

	duty := findBalanceRow(rows, st.DutyServerID)
	if duty == nil {
		pick := leastBalanceCandidate(rows, map[int64]bool{})
		if pick == nil {
			return c.balanceNoCandidate(g, rows, cfg, now, map[int64]bool{}, "")
		}
		return c.balanceBegin(g, *st, rows, cfg, now, *pick, "first", !fast)
	}

	if err := c.RefreshServerObj(&duty.Server, !fast); err != nil {
		note := "对账失败：" + BriefExc(err)
		if r := []rune(note); len(r) > 200 {
			note = string(r[:200])
		}
		_, _ = c.Store.UpsertBalanceState(gid, map[string]any{"note": note})
		return map[string]any{"group": gid, "error": err.Error()}
	}
	for i := range rows {
		if rows[i].ID == duty.ID {
			continue
		}
		stopKey := fmt.Sprintf("balance_stop:%d:%d", gid, rows[i].ID)
		if c.Store.GetFlag(stopKey) {
			if c.RefreshServerObj(&rows[i].Server, false) == nil && !IsTransientStatus(rows[i].InstanceStatus) {
				c.Store.ClearFlag(stopKey)
			}
		}
	}

	// Check 1: Duty over limit
	if OverThreshold(duty.Server) {
		if !g.FailoverEnabled {
			return c.balanceStopDuty(g, *st, rows, cfg, now, *duty)
		}
		excl := map[int64]bool{duty.ID: true}
		pick := leastBalanceCandidate(rows, excl)
		if pick == nil {
			return c.balanceNoCandidate(g, rows, cfg, now, excl, "其余成员也已到阈值")
		}
		return c.balanceBegin(g, *st, rows, cfg, now, *pick, "traffic", !fast)
	}

	// Check 1b: Proactive handover on Spot Interruption Notice / Health Probe Failure / Monthly Cost Limit
	if degraded, rCode, rText := c.IsDutyDegraded(duty.Server, cfg); degraded {
		if !g.FailoverEnabled {
			if rCode == "cost_limit" {
				return c.balanceStopDuty(g, *st, rows, cfg, now, *duty)
			}
		} else {
			excl := map[int64]bool{duty.ID: true}
			pick := leastBalanceCandidate(rows, excl)
			if pick != nil && c.CandidateHealthy(pick.Server, cfg) {
				return c.balanceBegin(g, *st, rows, cfg, now, *pick, rCode, !fast)
			}
			if rCode == "cost_limit" {
				return c.balanceNoCandidate(g, rows, cfg, now, excl, rText)
			}
		}
	}

	// Check 2: Duty offline
	if duty.InstanceStatus == "Running" {
		c.clearBalanceWait(gid, duty.ID)
	} else {
		return c.balanceBegin(g, *st, rows, cfg, now, *duty, "restart", true)
	}

	// Check 3: Scheduled evaluation
	if now >= float64(st.NextEvalAt) {
		for i := range rows {
			if rows[i].ID == duty.ID {
				continue
			}
			_ = c.RefreshServerObj(&rows[i].Server, !fast)
			if rows[i].InstanceStatus == "Running" && OverThreshold(rows[i].Server) {
				c.balanceStopStandbyMember(g, &rows[i], cfg)
			}
		}

		excl := map[int64]bool{duty.ID: true}
		pick := leastBalanceCandidate(rows, excl)
		if pick == nil {
			candSt := balanceCandidateStatus(rows, excl)
			_, _ = c.Store.UpsertBalanceState(gid, map[string]any{"next_eval_at": nextBalanceSlot(now, intervalSec, loc)})
			if candSt == "unknown" {
				return map[string]any{"group": gid, "state": "idle", "duty": duty.ID}
			}
			return map[string]any{"group": gid, "state": "idle", "duty": duty.ID, "note": "其余成员均已到阈值"}
		}

		minDutySec := float64(max(5, g.MinDutyMinutes) * 60)
		cooled := (now - float64(st.LastSwitchAt)) >= minDutySec
		if cooled && (UsedGB(duty.Server)-UsedGB(pick.Server) >= g.DiffGB) {
			return c.balanceBegin(g, *st, rows, cfg, now, *pick, "flow", !fast)
		}
		_, _ = c.Store.UpsertBalanceState(gid, map[string]any{"next_eval_at": nextBalanceSlot(now, intervalSec, loc)})
	}

	return map[string]any{"group": gid, "state": "idle", "duty": duty.ID}
}

func (c *Coordinator) clearBalanceWait(groupID, serverID int64) {
	c.Store.ClearFlag(fmt.Sprintf("balance_stall:%d:%d", groupID, serverID))
	c.Store.ClearFlag(fmt.Sprintf("balance_cmd:%d:%d", groupID, serverID))
}

func (c *Coordinator) balanceDownFor(groupID, serverID int64) float64 {
	key := fmt.Sprintf("balance_stall:%d:%d", groupID, serverID)
	age := c.Store.FlagAge(key)
	if age < 0 {
		c.Store.SetFlag(key)
		return 0
	}
	return age
}

func (c *Coordinator) balanceStartCmd(groupID int64, srv store.Server) bool {
	key := fmt.Sprintf("balance_cmd:%d:%d", groupID, srv.ID)
	if age := c.Store.FlagAge(key); age >= 0 && age < float64(c.Cfg.DutyStartRetrySec) {
		return false
	}
	if err := c.Aliyun.StartInstance(srv); err != nil {
		log.Printf("WARN [balance] 下发开机失败 group=%d server=%d: %v", groupID, srv.ID, err)
		return false
	}
	c.Store.ResetFlag(key)
	return true
}

func (c *Coordinator) balanceOpenEvent(g store.BalanceGroup, pick balanceRow, reason string) int64 {
	label := pick.Label
	if label == "" {
		label = "—"
	}
	recoverMode := reason == "restart"
	newGroup := reason == "new"

	var title, detail, kind string
	switch {
	case newGroup:
		title = messages.Ev("新建均衡组", messages.ObjBalance(g.Name))
		detail = fmt.Sprintf("等待当班 %s 到位", label)
		kind = "balance_new"
	case recoverMode:
		title = messages.Ev("当班自动拉起中", messages.ObjBalanceDuty(g.Name, label))
		detail = "等待运行到位"
		kind = "balance_recover"
	default:
		title = messages.Ev("均衡进行中", messages.ObjBalance(g.Name))
		detail = fmt.Sprintf("等待当班 %s 到位", label)
		kind = "balance_switch"
	}

	lvl := "info"
	if recoverMode {
		lvl = "warning"
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:     kind,
		Title:    title,
		Detail:   detail,
		Level:    lvl,
		Status:   "running",
		GroupID:  g.ID,
		ServerID: pick.ID,
	})
	if recoverMode {
		stDisp := pick.InstanceStatus
		if stDisp == "" {
			stDisp = "未知"
		}
		c.Store.AddEventProgress(eid, fmt.Sprintf("检测到当班 %s 未运行（%s）", label, stDisp), false)
		return eid
	}
	head := "均衡开始"
	if newGroup {
		head = "新建均衡组"
	}
	c.Store.AddEventProgress(eid, fmt.Sprintf("%s：当班 %s；原因：%s", head, label, balanceReasonText(reason)), false)
	return eid
}

func (c *Coordinator) balanceAuditMembers(g store.BalanceGroup, rows []balanceRow, eventID, dutyID int64) []settleItem {
	var pending []settleItem
	c.Store.AddEventProgress(eventID, "按组员设置核对状态：当班运行，待机按「下班后」摆正", false)

	sorted := make([]balanceRow, len(rows))
	copy(sorted, rows)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Position < sorted[j].Position })

	for i := range sorted {
		row := &sorted[i]
		lbl := row.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", row.ID)
		}
		isDuty := row.ID == dutyID
		shouldRun := isDuty || row.OffAction == "keep"
		if !isDuty {
			if err := c.RefreshServerObj(&row.Server, false); err != nil {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：状态读取失败（%s），交给下一轮同步", lbl, BriefExc(err)), false)
				continue
			}
		}
		suffix := messages.StatusSuffix(row.InstanceStatus, row.StoppedMode)
		running := row.InstanceStatus == "Running"

		switch {
		case running && shouldRun:
			c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，符合设置", lbl, row.InstanceStatus, suffix), false)
		case running && !shouldRun:
			mode, err := c.StopServerByPref(row.Server)
			if err != nil {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：停机指令下发失败（%s），继续等待到位", lbl, BriefExc(err)), false)
				pending = append(pending, settleItem{ID: row.ID, Label: lbl, Target: "Stopped", Retry: balanceSettleRetryMax})
				continue
			}
			c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, row.ID))
			ml := messages.ModeLabel(mode)
			if ml == "" {
				ml = "停机"
			}
			c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，已下发停机指令（%s）", lbl, row.InstanceStatus, suffix, ml), false)
			pending = append(pending, settleItem{ID: row.ID, Label: lbl, Target: "Stopped"})
		case !shouldRun:
			if row.InstanceStatus == "Stopped" {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，符合设置", lbl, row.InstanceStatus, suffix), false)
			} else {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，等待停机到位", lbl, row.InstanceStatus, suffix), false)
				pending = append(pending, settleItem{ID: row.ID, Label: lbl, Target: "Stopped", Retry: balanceSettleRetryMax})
			}
		case isDuty:
			c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，需要开机", lbl, row.InstanceStatus, suffix), false)
		default:
			if c.balanceStartCmd(g.ID, row.Server) {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，已下发开机指令", lbl, row.InstanceStatus, suffix), false)
				pending = append(pending, settleItem{ID: row.ID, Label: lbl, Target: "Running"})
			} else {
				c.Store.AddEventProgress(eventID, fmt.Sprintf("%s：%s%s，开机已下发或仍在节流窗口内，等待到位", lbl, row.InstanceStatus, suffix), false)
				pending = append(pending, settleItem{ID: row.ID, Label: lbl, Target: "Running", Retry: balanceSettleRetryMax})
			}
		}
	}
	return pending
}

func (c *Coordinator) balanceBegin(
	g store.BalanceGroup,
	st store.BalanceState,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	pick balanceRow,
	reason string,
	verify bool,
) map[string]any {
	oldID := st.DutyServerID
	_ = c.RefreshServerObj(&pick.Server, verify)
	if r := findBalanceRow(rows, pick.ID); r != nil {
		*r = pick
	}
	if verify && OverThreshold(pick.Server) {
		return map[string]any{"group": g.ID, "state": st.Phase, "note": "接替成员流量已到阈值，下一轮重挑"}
	}

	eid := c.balanceOpenEvent(g, pick, reason)
	var pending []settleItem
	if reason == "new" {
		pending = c.balanceAuditMembers(g, rows, eid, pick.ID)
	}
	c.clearBalanceWait(g.ID, pick.ID)

	attempts := 0
	if pick.InstanceStatus != "Running" {
		if c.balanceStartCmd(g.ID, pick.Server) {
			attempts = 1
		} else {
			c.Store.AddEventProgress(eid, "下发开机失败或仍在节流窗口内，下一轮重试", false)
		}
	}

	updated, _ := c.Store.UpsertBalanceState(g.ID, map[string]any{
		"duty_server_id": pick.ID,
		"prev_duty_id":   oldID,
		"phase":          "starting",
		"stage":          "start",
		"attempts":       attempts,
		"last_switch_at": int64(now),
		"event_id":       eid,
		"note":           reason,
		"settle":         "",
	})
	if updated != nil {
		st = *updated
	}

	// Re-check status in case DryRun mock (delay=0) transitioned immediately to Running
	if pick.InstanceStatus != "Running" {
		_ = c.RefreshServerObj(&pick.Server, false)
		if r := findBalanceRow(rows, pick.ID); r != nil {
			*r = pick
		}
	}
	if pick.InstanceStatus == "Running" {
		return c.balanceSettle(g, st, rows, cfg, now, reason, pending)
	}
	return map[string]any{"group": g.ID, "state": "starting"}
}

func (c *Coordinator) balanceAdvance(
	g store.BalanceGroup,
	st store.BalanceState,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	fast bool,
) map[string]any {
	target := findBalanceRow(rows, st.DutyServerID)
	if target == nil {
		c.balanceAbortEvent(st, "接替成员已不在组内，切换中止")
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{
			"phase":          "idle",
			"duty_server_id": 0,
			"prev_duty_id":   0,
			"event_id":       0,
			"note":           "",
		})
		return map[string]any{"group": g.ID, "state": "idle"}
	}

	_ = c.RefreshServerObj(&target.Server, !fast)

	if OverThreshold(target.Server) {
		excl := map[int64]bool{target.ID: true, st.PrevDutyID: true}
		pick := leastBalanceCandidate(rows, excl)
		if pick == nil {
			res := c.balanceNoCandidate(g, rows, cfg, now, excl, "接替成员也已到阈值")
			if res["state"] == "exhausted" {
				return res
			}
			return c.balanceGiveUpSwitch(g.ID, st, "接替成员超限且没有其他可用成员，切换中止")
		}
		c.balanceAbortEvent(st, fmt.Sprintf("%s 流量已到阈值，改由 %s 接替", target.Label, pick.Label))
		c.clearBalanceWait(g.ID, target.ID)
		fresh, _ := c.Store.UpsertBalanceState(g.ID, map[string]any{"phase": "idle", "event_id": 0})
		if fresh == nil {
			fresh = &st
		}
		return c.balanceBegin(g, *fresh, rows, cfg, now, *pick, "traffic", !fast)
	}

	if target.InstanceStatus == "Running" {
		c.clearBalanceWait(g.ID, target.ID)
		return c.balanceSettle(g, st, rows, cfg, now, st.Note, nil)
	}

	waited := now - float64(st.LastSwitchAt)
	downFor := c.balanceDownFor(g.ID, target.ID)
	if waited > balanceStartTimeout {
		c.balanceNotifyError(g, &target.Server, cfg, int(waited/60), fmt.Sprintf("%s 一直未就绪", target.Label))
	}

	if (st.Attempts >= balanceStartTries && downFor >= float64(c.Cfg.DutyStallSeconds)) || waited > balanceStartTimeout {
		excl := map[int64]bool{target.ID: true, st.PrevDutyID: true}
		pick := leastBalanceCandidate(rows, excl)
		if pick == nil {
			res := c.balanceNoCandidate(g, rows, cfg, now, excl, "接替成员多次拉起未成功")
			if res["state"] == "exhausted" {
				return res
			}
			return c.balanceGiveUpSwitch(g.ID, st, "接替成员未就绪且没有其他可用成员，切换中止")
		}
		c.balanceAbortEvent(st, fmt.Sprintf("%s 未就绪，改由 %s 接替", target.Label, pick.Label))
		c.clearBalanceWait(g.ID, target.ID)
		fresh, _ := c.Store.UpsertBalanceState(g.ID, map[string]any{"phase": "idle", "event_id": 0})
		if fresh == nil {
			fresh = &st
		}
		return c.balanceBegin(g, *fresh, rows, cfg, now, *pick, "stall", !fast)
	}

	if c.balanceStartCmd(g.ID, target.Server) {
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"attempts": st.Attempts + 1})
	}
	return map[string]any{"group": g.ID, "state": "starting"}
}

func balanceSettleNote(g store.BalanceGroup, target balanceRow, prev *balanceRow, reason string) string {
	usedTarget := UsedGB(target.Server)
	lbl := target.Label
	if lbl == "" {
		lbl = "—"
	}
	switch reason {
	case "first", "new":
		return fmt.Sprintf("首次指派：交给可用成员里累计用量最少的 %s（%.2f GB）", lbl, usedTarget)
	case "manual":
		return fmt.Sprintf("手动触发：跳过差值与冷却，直接交给 %s（%.2f GB）", lbl, usedTarget)
	case "traffic":
		return fmt.Sprintf("当班已到阈值，改由 %s 接班（%.2f GB）", lbl, usedTarget)
	case "spot_reclaim":
		return fmt.Sprintf("当班收到抢占回收预告，已提前无损切给 %s（%.2f GB）", lbl, usedTarget)
	case "health_probe":
		return fmt.Sprintf("当班业务探针连续失联，已自动切给 %s（%.2f GB）", lbl, usedTarget)
	case "cost_limit":
		return fmt.Sprintf("当班当月账单触达熔断上限，改由 %s 接班（%.2f GB）", lbl, usedTarget)
	case "stall":
		return fmt.Sprintf("当班多次拉起未成功，改由 %s 接班（%.2f GB）", lbl, usedTarget)
	case "restart":
		return fmt.Sprintf("当班掉线，已重新拉起 %s（%.2f GB）", lbl, usedTarget)
	default:
		usedPrev := 0.0
		if prev != nil {
			usedPrev = UsedGB(prev.Server)
		}
		return fmt.Sprintf("当班累计 %.2f GB，比 %s 多出 %.2f GB（阈值 %s GB）",
			usedPrev, lbl, usedPrev-usedTarget, messages.FormatFloatClean(g.DiffGB))
	}
}

func (c *Coordinator) balanceSettle(
	g store.BalanceGroup,
	st store.BalanceState,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	reason string,
	pending []settleItem,
) map[string]any {
	target := findBalanceRow(rows, st.DutyServerID)
	if target == nil {
		c.balanceAbortEvent(st, "当班成员已不在组内，本轮切换中止")
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{
			"phase":          "idle",
			"duty_server_id": 0,
			"prev_duty_id":   0,
			"event_id":       0,
			"note":           "",
		})
		return map[string]any{"group": g.ID, "state": "idle"}
	}
	prev := findBalanceRow(rows, st.PrevDutyID)
	eid := st.EventID

	report := c.SyncTargetAndServerDDNS(target.Server, cfg, DNSTargetBalance, g.ID, target.PublicIP, true)
	c.Store.AddEventProgress(eid, "DDNS："+report.Detail, false)
	c.Store.AddEventProgress(eid, balanceSettleNote(g, *target, prev, reason), false)

	items := make([]settleItem, 0, len(pending))
	handled := make(map[int64]bool)
	for _, it := range pending {
		items = append(items, it)
		handled[it.ID] = true
	}

	if reason != "restart" {
		for i := range rows {
			row := &rows[i]
			if row.ID == target.ID || handled[row.ID] {
				continue
			}
			if row.OffAction != "stop" || row.InstanceStatus == "Stopped" {
				continue
			}
			lbl := row.Label
			if lbl == "" {
				lbl = fmt.Sprintf("#%d", row.ID)
			}
			if row.InstanceStatus != "Running" {
				stTxt := row.InstanceStatus
				if stTxt == "" {
					stTxt = "未知"
				}
				c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s，等待停机到位", lbl, stTxt), false)
				items = append(items, settleItem{ID: row.ID, Label: lbl, Target: "Stopped", Retry: balanceSettleRetryMax})
				continue
			}
			mode, err := c.StopServerByPref(row.Server)
			if err != nil {
				c.Store.AddEventProgress(eid, fmt.Sprintf("%s 停机指令下发失败（%s），继续等待到位", lbl, BriefExc(err)), false)
				items = append(items, settleItem{ID: row.ID, Label: lbl, Target: "Stopped", Retry: balanceSettleRetryMax})
			} else {
				c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, row.ID))
				ml := messages.ModeLabel(mode)
				if ml == "" {
					ml = "停机"
				}
				c.Store.AddEventProgress(eid, fmt.Sprintf("已下发停机指令（%s，%s）", lbl, ml), false)
				// When DryRun delay=0, refresh immediately so fast completion doesn't wait unnecessarily
				_ = c.RefreshServerObj(&row.Server, false)
				if row.InstanceStatus == "Stopped" {
					suffix := messages.StatusSuffix(row.InstanceStatus, row.StoppedMode)
					c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s%s，已到位", lbl, row.InstanceStatus, suffix), false)
					c.Store.ClearFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, row.ID))
				} else {
					items = append(items, settleItem{ID: row.ID, Label: lbl, Target: "Stopped"})
				}
			}
		}
	}

	c.clearBalanceWait(g.ID, target.ID)
	if prev != nil {
		c.clearBalanceWait(g.ID, prev.ID)
	}

	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	loc := c.ResolveTimezone(tzName)
	intervalSec := max(60, g.IntervalMinutes) * 60

	phase := "idle"
	settleStr := ""
	if len(items) > 0 {
		phase = "settling"
		settleStr = dumpSettle(settlePayload{
			Event:     eid,
			Reason:    reason,
			Duty:      target.ID,
			Prev:      st.PrevDutyID,
			DNSBrief:  report.Brief,
			DNSStatus: report.Status,
			Items:     items,
			Deadline:  int64(now) + balanceSettleTimeout,
		})
	}

	_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{
		"phase":          phase,
		"stage":          "",
		"attempts":       0,
		"prev_duty_id":   0,
		"event_id":       0,
		"cycle_key":      unixFloatToTime(now, loc).Format("2006-01"),
		"slot_base_gb":   UsedGB(target.Server),
		"last_switch_at": int64(now),
		"next_eval_at":   nextBalanceSlot(now, intervalSec, loc),
		"note":           "",
		"settle":         settleStr,
	})

	if len(items) > 0 {
		c.Store.UpdateEvent(eid, "", fmt.Sprintf("DDNS 已同步 / 等待 %d 台到位", len(items)), "", "")
		return map[string]any{"group": g.ID, "state": "settling", "duty": target.ID}
	}
	return c.balanceFinishSwitch(g, rows, cfg, reason, eid, target.ID, st.PrevDutyID, report.Brief, report.Status, false)
}

func (c *Coordinator) balanceAdvanceSettle(
	g store.BalanceGroup,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	st store.BalanceState,
) map[string]any {
	data := loadSettle(&st)
	if data == nil {
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"settle": "", "phase": "idle"})
		return map[string]any{"group": g.ID, "state": "idle"}
	}
	if data.Event <= 0 || findBalanceRow(rows, data.Duty) == nil {
		if data.Event > 0 {
			if ev, _ := c.Store.GetEvent(data.Event); ev != nil && ev.Status == "running" {
				c.Store.AddEventProgress(data.Event, "当班成员已不在组内，切换中止", false)
				c.Store.FinishEvent(data.Event, "error", "当班成员已不在组内")
			}
		}
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"settle": "", "phase": "idle"})
		return map[string]any{"group": g.ID, "state": "idle"}
	}

	var remaining []settleItem
	changed := false
	for _, it := range data.Items {
		row := findBalanceRow(rows, it.ID)
		if row == nil {
			changed = true
			continue
		}
		lbl := it.Label
		if lbl == "" {
			lbl = row.Label
		}
		if err := c.RefreshServerObj(&row.Server, false); err != nil {
			remaining = append(remaining, it)
			continue
		}
		ok := false
		if it.Target == "Running" {
			ok = row.InstanceStatus == "Running"
		} else {
			ok = row.InstanceStatus == "Stopped"
		}
		if !ok {
			if it.Retry > 0 && it.Target == "Stopped" && row.InstanceStatus == "Running" {
				mode, err := c.StopServerByPref(row.Server)
				if err != nil {
					c.Store.AddEventProgress(data.Event, fmt.Sprintf("%s 重试停机失败（%s），还剩 %d 次", lbl, BriefExc(err), it.Retry-1), false)
				} else {
					c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, row.ID))
					ml := messages.ModeLabel(mode)
					if ml == "" {
						ml = "停机"
					}
					c.Store.AddEventProgress(data.Event, fmt.Sprintf("%s 重试停机：已下发指令（%s），继续等待到位", lbl, ml), false)
				}
				it.Retry--
				changed = true
			} else if it.Retry > 0 && it.Target == "Running" && row.InstanceStatus == "Stopped" {
				if c.balanceStartCmd(g.ID, row.Server) {
					c.Store.AddEventProgress(data.Event, fmt.Sprintf("%s 重试开机：已下发指令，继续等待到位", lbl), false)
				}
				it.Retry--
				changed = true
			}
			remaining = append(remaining, it)
			continue
		}

		suffix := messages.StatusSuffix(row.InstanceStatus, row.StoppedMode)
		c.Store.AddEventProgress(data.Event, fmt.Sprintf("%s：%s%s，已到位", lbl, row.InstanceStatus, suffix), false)
		c.Store.ClearFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, row.ID))
		changed = true
	}

	if len(remaining) > 0 && (data.Deadline == 0 || int64(now) < data.Deadline) {
		if changed {
			data.Items = remaining
			_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"settle": dumpSettle(*data)})
		}
		return map[string]any{"group": g.ID, "state": "settling", "duty": data.Duty}
	}

	if len(remaining) > 0 {
		names := make([]string, len(remaining))
		for i, it := range remaining {
			names[i] = it.Label
		}
		c.Store.AddEventProgress(data.Event, "等待超时，未确认到位："+strings.Join(names, "、"), false)
	}

	_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"settle": ""})
	return c.balanceFinishSwitch(g, rows, cfg, data.Reason, data.Event, data.Duty, data.Prev, data.DNSBrief, data.DNSStatus, len(remaining) > 0)
}

func (c *Coordinator) balanceFinishSwitch(
	g store.BalanceGroup,
	rows []balanceRow,
	cfg map[string]string,
	reason string,
	eventID, dutyID, prevID int64,
	dnsBrief, dnsStatus string,
	timeout bool,
) map[string]any {
	target := findBalanceRow(rows, dutyID)
	if target == nil {
		if eventID > 0 {
			if ev, _ := c.Store.GetEvent(eventID); ev != nil && ev.Status == "running" {
				c.Store.AddEventProgress(eventID, "当班成员已不在组内，切换中止", false)
				c.Store.FinishEvent(eventID, "error", "当班成员已不在组内")
			}
		}
		_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"settle": "", "phase": "idle"})
		return map[string]any{"group": g.ID, "state": "idle"}
	}

	freshOK := make(map[int64]bool, len(rows))
	for i := range rows {
		if c.RefreshServerObj(&rows[i].Server, false) == nil {
			freshOK[rows[i].ID] = true
		} else {
			rows[i].InstanceStatus = ""
		}
	}
	target = findBalanceRow(rows, dutyID)

	sorted := make([]balanceRow, len(rows))
	copy(sorted, rows)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Position < sorted[j].Position })

	var states []string
	var issues []string
	for _, r := range sorted {
		lbl := r.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", r.ID)
		}
		if !freshOK[r.ID] {
			states = append(states, lbl+"：状态读取失败")
			continue
		}
		stTxt := r.InstanceStatus
		if stTxt == "" {
			stTxt = "Unknown"
		}
		suffix := messages.StatusSuffix(stTxt, r.StoppedMode)
		states = append(states, fmt.Sprintf("%s：%s%s", lbl, stTxt, suffix))
		if r.ID == dutyID && r.InstanceStatus != "Running" {
			issues = append(issues, lbl+" 未运行")
		} else if reason != "restart" && r.OffAction == "stop" && r.InstanceStatus != "Stopped" {
			issues = append(issues, lbl+" 未停机")
		}
	}

	c.Store.AddEventProgress(eventID, "成员状态："+strings.Join(states, " / "), false)
	if len(issues) > 0 {
		c.Store.AddEventProgress(eventID, "未按设置落位："+strings.Join(issues, "、"), false)
	}

	failover := reason == "traffic" || reason == "stall"
	manual := reason == "manual"
	recoverMode := reason == "restart"
	newGroup := reason == "new"

	var title, kind string
	switch {
	case failover:
		if reason == "stall" {
			title = messages.Ev("当班未就绪，故障转移", messages.ObjBalance(g.Name))
		} else {
			title = messages.Ev("当班超限，故障转移", messages.ObjBalance(g.Name))
		}
		kind = "balance_failover"
	case manual:
		title = messages.Ev("手动均衡完成", messages.ObjBalance(g.Name))
		kind = "balance_manual"
	case recoverMode:
		title = messages.Ev("当班已恢复运行", messages.ObjBalanceDuty(g.Name, target.Label))
		kind = "balance_recover"
	case newGroup:
		title = messages.Ev("新建均衡组", messages.ObjBalance(g.Name))
		kind = "balance_new"
	default:
		title = messages.Ev("均衡完成", messages.ObjBalance(g.Name))
		kind = "balance_done"
	}

	standby := max(0, len(rows)-1)
	var detail string
	if recoverMode {
		detail = "运行中"
		if dnsBrief != "" {
			detail = "运行中 / " + dnsBrief
		}
	} else {
		tLbl := target.Label
		if tLbl == "" {
			tLbl = "—"
		}
		detail = fmt.Sprintf("当班 %s，待机 %d 台，%s", tLbl, standby, dnsBrief)
	}
	if timeout {
		detail += "（部分成员未确认到位）"
	} else if len(issues) > 0 {
		detail += fmt.Sprintf("（%d 台未按设置落位）", len(issues))
	}

	endStatus := "done"
	if timeout {
		endStatus = "error"
	}
	c.Store.UpdateEvent(eventID, title, detail, kind, "")
	c.Store.FinishEvent(eventID, endStatus, detail)
	_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{"phase": "idle", "settle": ""})

	if recoverMode || newGroup {
		if recoverMode && cfg["notify_on_recovery"] == "1" {
			res := c.Notify.SendAll(cfg, messages.Recovery(target.Server, dnsStatus, "", "recovery", g.Name, messages.ScopeBalance))
			c.Notify.NoteNotify(c.Store, eventID, res)
		}
		return map[string]any{"group": g.ID, "state": "idle", "duty": dutyID}
	}

	enabledKey := "notify_on_balance"
	if failover {
		enabledKey = "notify_on_failover"
	}
	if cfg[enabledKey] == "1" {
		srvRows := toServerSlice(sorted)
		var prevSrv *store.Server
		if p := findBalanceRow(rows, prevID); p != nil {
			cp := p.Server
			prevSrv = &cp
		}
		var msg messages.Message
		if failover {
			var over []store.Server
			if prevSrv != nil {
				over = []store.Server{*prevSrv}
			}
			msg = messages.BalanceFailover(target.Server, over, srvRows, dnsStatus, g.Name, reason)
		} else {
			msg = messages.BalanceSwitch(target.Server, srvRows, dnsStatus, g.Name, prevSrv, manual, reason)
		}
		res := c.Notify.SendAll(cfg, msg)
		c.Notify.NoteNotify(c.Store, eventID, res)
	}
	return map[string]any{"group": g.ID, "state": "idle", "duty": dutyID}
}

func (c *Coordinator) balanceNoCandidate(
	g store.BalanceGroup,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	exclude map[int64]bool,
	note string,
) map[string]any {
	if balanceCandidateStatus(rows, exclude) == "unknown" {
		return map[string]any{"group": g.ID, "state": "idle", "note": "成员流量未读到"}
	}
	return c.balanceBreaker(g, rows, cfg, now, note)
}

func (c *Coordinator) balanceBreaker(
	g store.BalanceGroup,
	rows []balanceRow,
	cfg map[string]string,
	now float64,
	note string,
) map[string]any {
	if st, _ := c.Store.GetBalanceState(g.ID); st != nil {
		c.balanceAbortEvent(*st, "全员流量到阈值，切换中止")
	}

	stoppedByID := make(map[int64]store.Server)
	failedIDs := make(map[int64]bool)
	var failedRows []balanceRow

	for _, r := range rows {
		if r.InstanceStatus != "Running" {
			continue
		}
		cp := r.Server
		mode, err := c.StopServerByPref(cp)
		if err != nil {
			failedIDs[r.ID] = true
			failedRows = append(failedRows, r)
			continue
		}
		if mode != "" {
			cp.StoppedMode = mode
		}
		if c.RefreshServerObj(&cp, false) != nil {
			c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, cp.ID))
			cp.InstanceStatus = ""
		} else if cp.InstanceStatus != "Stopped" {
			c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", g.ID, cp.ID))
		}
		stoppedByID[cp.ID] = cp
	}

	why := note
	if why == "" {
		why = "全员流量到阈值"
	}
	_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{
		"phase":          "exhausted",
		"duty_server_id": 0,
		"prev_duty_id":   0,
		"stage":          "",
		"attempts":       0,
		"event_id":       0,
		"next_eval_at":   int64(now) + balanceExhaustedRecheck,
		"note":           why,
	})

	final := make([]store.Server, len(rows))
	for i, r := range rows {
		if s, ok := stoppedByID[r.ID]; ok {
			final[i] = s
		} else {
			final[i] = r.Server
		}
	}

	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:    "balance_breaker",
		Title:   messages.Ev("全局熔断", messages.ObjBalance(g.Name)),
		Detail:  fmt.Sprintf("%s：%s", messages.StopSummary(final), why),
		Level:   "error",
		GroupID: g.ID,
	})
	for _, s := range final {
		if failedIDs[s.ID] {
			continue
		}
		lbl := s.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", s.ID)
		}
		var txt string
		if s.InstanceStatus == "Stopped" {
			txt = messages.StopPhrase(s.StoppedMode)
		} else {
			prefix := ""
			if s.InstanceStatus != "" {
				prefix = s.InstanceStatus + "，"
			}
			txt = prefix + messages.StopClaim(s, "")
		}
		c.Store.AddEventProgress(eid, fmt.Sprintf("%s：%s", lbl, txt), false)
	}
	for _, fr := range failedRows {
		lbl := fr.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", fr.ID)
		}
		c.Store.AddEventProgress(eid, fmt.Sprintf("%s：停机失败，需手动处理", lbl), false)
	}
	c.Store.AddEventProgress(eid, "本轮停机指令已下发完毕", false)

	if cfg["notify_on_breaker"] == "1" {
		_ = c.Notify.SendAll(cfg, messages.BalanceExhausted(final, g.Name, note))
	}
	return map[string]any{"group": g.ID, "state": "exhausted"}
}

func (c *Coordinator) balanceRetryStopHeld(groupID int64, row *balanceRow) {
	flag := fmt.Sprintf("balance_stop_retry:%d", groupID)
	if age := c.Store.FlagAge(flag); age >= 0 && age < balanceHeldStopRetrySec {
		return
	}
	if c.RefreshServerObj(&row.Server, false) != nil {
		return
	}
	c.Store.ResetFlag(flag)
	if row.InstanceStatus != "Running" {
		return
	}
	if _, err := c.StopServerByPref(row.Server); err == nil {
		c.Store.SetFlag(fmt.Sprintf("balance_stop:%d:%d", groupID, row.ID))
	}
}

func (c *Coordinator) balanceStopDuty(
	g store.BalanceGroup,
	st store.BalanceState,
	_ []balanceRow,
	cfg map[string]string,
	now float64,
	duty balanceRow,
) map[string]any {
	c.balanceAbortEvent(st, "当班流量超限且未启用故障转移，切换中止")
	mode := ""
	if !IsStoppedAnyMode(duty.Server) {
		if m, err := c.StopServerByPref(duty.Server); err == nil {
			mode = m
			_ = c.RefreshServerObj(&duty.Server, false)
		}
	}
	stopped := duty.Server
	if stopped.StoppedMode == "" {
		stopped.StoppedMode = mode
	}

	usage := LimitUsage(duty.Server)
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:          "balance_limit",
		Title:         messages.Ev("当班流量超限，等待停机", messages.ObjBalanceDuty(g.Name, duty.Label)),
		Detail:        "等待停机到位 / " + usage,
		Level:         "warning",
		GroupID:       g.ID,
		ServerID:      duty.ID,
		Status:        "running",
		PendingStatus: "Stopped",
		PendingKind:   "limit_stop",
	})
	c.Store.AddEventProgress(eid, usage, false)
	c.Store.AddEventProgress(eid, messages.StopClaim(stopped, mode)+"，等待到位", false)

	if cfg["notify_on_limit_stop"] == "1" {
		res := c.Notify.SendAll(cfg, messages.LimitStop(duty.Server, g.Name, mode, messages.ScopeBalance))
		c.Notify.NoteNotify(c.Store, eid, res)
	}

	_, _ = c.Store.UpsertBalanceState(g.ID, map[string]any{
		"phase":        "exhausted",
		"prev_duty_id": 0,
		"stage":        "",
		"attempts":     0,
		"event_id":     0,
		"next_eval_at": int64(now) + balanceExhaustedRecheck,
		"note":         BalanceStopDutyNote,
	})
	return map[string]any{"group": g.ID, "state": "exhausted"}
}

func (c *Coordinator) balanceStopStandbyMember(g store.BalanceGroup, row *balanceRow, cfg map[string]string) {
	mode, err := c.StopServerByPref(row.Server)
	if err != nil {
		return
	}
	_ = c.RefreshServerObj(&row.Server, false)
	usage := LimitUsage(row.Server)
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:          "balance_limit",
		Title:         messages.Ev("流量超限，等待停机", messages.ObjBalanceMember(g.Name, row.Label)),
		Detail:        "等待停机到位 / " + usage,
		Level:         "warning",
		GroupID:       g.ID,
		ServerID:      row.ID,
		Status:        "running",
		PendingStatus: "Stopped",
		PendingKind:   "limit_stop",
	})
	c.Store.AddEventProgress(eid, usage, false)
	c.Store.AddEventProgress(eid, messages.StopClaim(row.Server, mode)+"，等待到位", false)
	if cfg["notify_on_limit_stop"] == "1" {
		res := c.Notify.SendAll(cfg, messages.OverLimit(row.Server, messages.ScopeBalance, mode))
		c.Notify.NoteNotify(c.Store, eid, res)
	}
}

func (c *Coordinator) balanceAbortEvent(st store.BalanceState, note string) {
	if st.EventID <= 0 {
		return
	}
	if ev, _ := c.Store.GetEvent(st.EventID); ev != nil && ev.Status == "running" {
		c.Store.AddEventProgress(ev.ID, note, false)
		c.Store.FinishEvent(ev.ID, "error", note)
	}
}

func (c *Coordinator) balanceSettleAbandon(groupID int64, note string) {
	st, _ := c.Store.GetBalanceState(groupID)
	if st == nil {
		return
	}
	var eid int64
	if p := loadSettle(st); p != nil && p.Event > 0 {
		eid = p.Event
	} else {
		eid = st.EventID
	}
	if eid > 0 {
		if ev, _ := c.Store.GetEvent(eid); ev != nil && ev.Status == "running" {
			c.Store.AddEventProgress(eid, note, false)
			c.Store.FinishEvent(eid, "error", note)
		}
	}
	_, _ = c.Store.UpsertBalanceState(groupID, map[string]any{"settle": "", "phase": "idle"})
}

func (c *Coordinator) balanceGiveUpSwitch(groupID int64, st store.BalanceState, note string) map[string]any {
	c.balanceAbortEvent(st, note)
	_, _ = c.Store.UpsertBalanceState(groupID, map[string]any{
		"phase":          "idle",
		"duty_server_id": st.PrevDutyID,
		"prev_duty_id":   0,
		"stage":          "",
		"attempts":       0,
		"event_id":       0,
		"note":           "",
	})
	return map[string]any{"group": groupID, "state": "idle", "note": note}
}

func (c *Coordinator) balanceNotifyError(g store.BalanceGroup, duty *store.Server, cfg map[string]string, minutes int, reason string) {
	flag := fmt.Sprintf("balance_err_sent:%d", g.ID)
	if c.Store.GetFlag(flag) && c.Store.FlagAge(flag) < balanceErrorNotifySec {
		return
	}
	c.Store.ResetFlag(flag)

	dutyLbl := ""
	if duty != nil {
		dutyLbl = duty.Label
	}
	title := messages.Ev("当班未就绪", messages.ObjBalanceDuty(g.Name, dutyLbl))
	detail := fmt.Sprintf("切换 %d 分钟未就绪", minutes)
	if reason != "" {
		detail += fmt.Sprintf("（%s）", reason)
	}
	c.Store.AddEvent(store.AddEventOpts{
		Kind:    "balance_error",
		Title:   title,
		Detail:  detail,
		Level:   "warning",
		GroupID: g.ID,
	})
	if cfg["notify_on_balance_error"] == "1" {
		_ = c.Notify.SendAll(cfg, messages.BalanceError(duty, minutes, g.Name, reason))
	}
}

// ---------------------------------------------------------------------------
// Manual / Bootstrap / Dissolve Balance Group
// ---------------------------------------------------------------------------

func (c *Coordinator) ManualSwitchBalance(groupID int64, cfg map[string]string, reason string) (map[string]any, error) {
	if cfg == nil {
		cfg, _ = c.Store.GetSettings()
	}
	if reason == "" {
		reason = "manual"
	}
	g, err := c.Store.GetBalanceGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("均衡组不存在")
	}

	var memberIDs []int64
	for _, m := range g.Members {
		memberIDs = append(memberIDs, m.ServerID)
	}
	if c.EIPGroupPending(memberIDs, nil) {
		return nil, store.Validationf("组内成员正在更换 IP，请等待完成后再操作")
	}

	now := c.Clk.UnixFloat()
	bm := c.balanceGroupMutex(groupID)
	if !bm.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("均衡组正在处理中，请稍后再试")
	}
	defer bm.Unlock()

	st, _ := c.Store.GetBalanceState(groupID)
	if st == nil {
		st = &store.BalanceState{GroupID: groupID, Phase: "idle"}
	}
	if st.Phase == "starting" || st.Phase == "switching" || st.Phase == "settling" {
		return nil, store.Validationf("正在均衡中，请稍后再试")
	}
	if loadSettle(st) != nil {
		return nil, store.Validationf("上一轮还在等成员状态到位，请稍后再试")
	}

	rows := c.loadEnabledBalanceRows(*g)
	if len(rows) < 2 {
		return nil, store.Validationf("均衡组至少要有 2 台可用实例")
	}

	for i := range rows {
		if err := c.RefreshServerObj(&rows[i].Server, true); err != nil {
			rows[i].TrafficUsed = nil
		}
	}

	pick := leastBalanceCandidate(rows, map[int64]bool{})
	if pick == nil {
		return nil, store.Validationf("没有可接班的成员（全部到阈值或流量未读到）")
	}
	if st.DutyServerID > 0 && pick.ID == st.DutyServerID {
		return map[string]any{
			"group": groupID,
			"state": "best",
			"note":  "当班已是用量最少的成员，无需切换",
		}, nil
	}

	updated, _ := c.Store.UpsertBalanceState(groupID, map[string]any{"last_switch_at": 0})
	if updated != nil {
		st = updated
	}
	return c.balanceBegin(*g, *st, rows, cfg, now, *pick, reason, true), nil
}

func (c *Coordinator) BootstrapBalanceGroup(groupID int64, cfg map[string]string) (map[string]any, error) {
	if cfg == nil {
		cfg, _ = c.Store.GetSettings()
	}
	g, err := c.Store.GetBalanceGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("均衡组不存在")
	}
	title := messages.Ev("新建均衡组", messages.ObjBalance(g.Name))
	if !g.Enabled {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "balance_new",
			Title:   title,
			Detail:  "均衡组未启用，没有指派当班，也未改动域名",
			GroupID: groupID,
		})
		return map[string]any{"state": "idle", "skipped": "disabled"}, nil
	}
	enabledCount := 0
	for _, m := range g.Members {
		if m.Enabled {
			enabledCount++
		}
	}
	if enabledCount < 2 {
		c.Store.AddEvent(store.AddEventOpts{
			Kind:    "balance_new",
			Title:   title,
			Detail:  fmt.Sprintf("启用成员只有 %d 台，不足以轮流，未指派当班", enabledCount),
			GroupID: groupID,
		})
		return map[string]any{"state": "idle", "skipped": "成员不足两台"}, nil
	}

	res, swErr := c.ManualSwitchBalance(groupID, cfg, "new")
	if swErr != nil {
		var ve *store.ValidationError
		if errors.As(swErr, &ve) {
			c.Store.AddEvent(store.AddEventOpts{
				Kind:    "balance_new",
				Title:   title,
				Detail:  "未指派当班：" + ve.Message,
				Level:   "warning",
				GroupID: groupID,
			})
			return map[string]any{"state": "idle", "skipped": ve.Message}, nil
		}
		return nil, swErr
	}
	return res, nil
}

func (c *Coordinator) DissolveBalanceGroup(groupID int64) (map[string]any, error) {
	bm := c.balanceGroupMutex(groupID)
	if !bm.LockTimeout(GroupLockTimeout) {
		return nil, store.Validationf("均衡组正在处理中，请稍后再试")
	}
	defer bm.Unlock()

	g, err := c.Store.GetBalanceGroup(groupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, store.Validationf("均衡组不存在")
	}
	c.balanceSettleAbandon(groupID, "均衡组已解散，停止等待成员到位")
	if err := c.Store.DeleteBalanceGroup(groupID); err != nil {
		return nil, err
	}
	c.Store.AddEvent(store.AddEventOpts{
		Kind:    "balance_dissolve",
		Title:   messages.Ev("已解散", messages.ObjBalance(g.Name)),
		Detail:  "组员恢复为闲散手动，未下发启停指令",
		GroupID: groupID,
	})
	return map[string]any{"ok": true}, nil
}
