package engine

import (
	"fmt"
	"time"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

var keepaliveMilestones = map[int]bool{
	3: true, 10: true, 30: true, 100: true, 300: true, 1000: true, 3000: true,
}

func (c *Coordinator) GroupedServerIDs() map[int64]bool {
	grouped := make(map[int64]bool)

	shiftGroups, _ := c.Store.ListShiftGroups()
	for _, g := range shiftGroups {
		if !g.Enabled {
			continue
		}
		active := ActiveMembers(g)
		if len(active) < 2 {
			continue
		}
		for _, m := range active {
			grouped[m.ServerID] = true
		}
	}

	balGroups, _ := c.Store.ListBalanceGroups()
	for _, g := range balGroups {
		if !g.Enabled {
			continue
		}
		var enabled []int64
		for _, m := range g.Members {
			if m.Enabled {
				enabled = append(enabled, m.ServerID)
			}
		}
		if len(enabled) < 2 {
			continue
		}
		for _, sid := range enabled {
			grouped[sid] = true
		}
	}

	return grouped
}

func (c *Coordinator) ReconcileKeepalives(cfg map[string]string, now time.Time, grouped map[int64]bool) []map[string]any {
	items, err := c.Store.ListKeepalives()
	if err != nil {
		return nil
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}

	blocked := c.Store.ListEIPPendingServerIDs(true)
	var results []map[string]any
	for _, item := range items {
		if !item.Enabled || blocked[item.ServerID] {
			continue
		}
		sid := item.ServerID
		label := item.Label
		if label == "" {
			label = fmt.Sprintf("#%d", sid)
		}

		if grouped[sid] {
			c.closeKeepaliveEvent(sid, label, "已由换班组接管，停止保活拉起")
			c.Store.ClearFlag(fmt.Sprintf("keepalive_resume_pending:%d", sid))
			cfKey := fmt.Sprintf("keepalive_conflict:%d", sid)
			if !c.Store.GetFlag(cfKey) {
				c.Store.SetFlag(cfKey)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "warning",
					Title:    messages.Ev("单机保活已停用", messages.ObjServer(label)),
					Detail:   "已停用：由换班组接管，避免两边互相拉扯",
					Level:    "warning",
					ServerID: sid,
				})
			}
			continue
		}

		c.Store.ClearFlag(fmt.Sprintf("keepalive_conflict:%d", sid))
		srv, err := c.Store.GetServer(sid, true)
		if err != nil || srv == nil {
			continue
		}

		if err := c.RefreshServerObj(srv, true); err != nil {
			c.RecordReadError(sid, messages.Ev("状态巡检异常", messages.ObjServer(srv.Label)), err, 0, tzName)
			results = append(results, map[string]any{"keepalive": sid, "error": err.Error()})
			continue
		}
		c.RecordReadRecovered(sid, messages.Ev("状态巡检已恢复", messages.ObjServer(srv.Label)), tzName)

		inWindow, windowText := KeepaliveWindow(item, now)
		restFlag := fmt.Sprintf("keepalive_rest:%d", sid)
		if !inWindow {
			c.keepaliveRest(*srv, windowText)
			results = append(results, map[string]any{
				"keepalive": sid,
				"label":     srv.Label,
				"status":    srv.InstanceStatus,
				"resting":   true,
			})
			continue
		}

		if c.CostOverLimit(*srv, cfg) {
			_, _ = c.StopServerByPref(*srv)
			_ = c.Store.SetKeepaliveEnabled(item.ID, false)
			c.closeKeepaliveEvent(sid, srv.Label, "月度账单已达熔断上限，已停机并暂停保活")
			results = append(results, map[string]any{"keepalive": sid, "cost_limit": true})
			continue
		}

		limitFlag := fmt.Sprintf("limit_stop:%s:%d", messages.ScopeKeepalive, sid)
		if OverThreshold(*srv) {
			if c.limitStopServer(sid, *srv, cfg, messages.ScopeKeepalive) {
				results = append(results, map[string]any{"keepalive": sid, "over_limit": true})
			}
			c.closeKeepaliveEvent(sid, srv.Label, "流量超限，已停机并暂停保活")
			continue
		} else if c.Store.GetFlag(limitFlag) {
			c.Store.ClearFlag(limitFlag)
		}

		planned := false
		if c.Store.GetFlag(restFlag) {
			c.Store.ClearFlag(restFlag)
			c.Store.ClearFlag(fmt.Sprintf("keepalive_rest_fail:%d", sid))
			c.keepaliveResumeNote(*srv, windowText, srv.InstanceStatus)
			planned = true
		}

		if srv.InstanceStatus == "Stopped" && !planned {
			resumePendingKey := fmt.Sprintf("keepalive_resume_pending:%d", sid)
			quiet := c.Store.GetFlag(resumePendingKey)
			c.Store.ClearFlag(resumePendingKey)

			stateLabel := messages.StatusLabels[srv.InstanceStatus]
			if stateLabel == "" {
				stateLabel = "已停机"
			}
			pending, _ := c.Store.PendingEvent(sid, "keepalive")
			if startErr := c.Aliyun.StartInstance(*srv); startErr != nil {
				c.keepaliveRetryNote(sid, srv.Label, stateLabel, pending, BriefExc(startErr), quiet)
			} else {
				c.Store.ClearFlag(fmt.Sprintf("keepalive_fail:%d", sid))
				c.keepaliveRetryNote(sid, srv.Label, stateLabel, pending, "", quiet)
			}
		} else if srv.InstanceStatus == "Running" {
			c.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", sid))
			c.Store.ClearFlag(fmt.Sprintf("keepalive_resume_pending:%d", sid))
		}

		results = append(results, map[string]any{
			"keepalive": sid,
			"label":     srv.Label,
			"status":    srv.InstanceStatus,
		})
	}
	return results
}

func (c *Coordinator) ReconcileIdleLimits(cfg map[string]string, grouped map[int64]bool, keepaliveIDs map[int64]bool) []map[string]any {
	servers, err := c.Store.ListServers(true)
	if err != nil {
		return nil
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}

	blocked := c.Store.ListEIPPendingServerIDs(true)
	var targets []store.Server
	for i := range servers {
		srv := servers[i]
		if grouped[srv.ID] || keepaliveIDs[srv.ID] || blocked[srv.ID] {
			continue
		}
		targets = append(targets, srv)
	}
	errs := make([]error, len(targets))
	parallelFor(targets, DefaultPatrolPool, func(idx int, _ store.Server) {
		errs[idx] = c.RefreshServerObj(&targets[idx], true)
	})

	var results []map[string]any
	for i := range targets {
		srv := targets[i]
		if errs[i] != nil {
			c.RecordReadError(srv.ID, messages.Ev("状态巡检异常", messages.ObjServer(srv.Label)), errs[i], 0, tzName)
			continue
		}
		c.RecordReadRecovered(srv.ID, messages.Ev("状态巡检已恢复", messages.ObjServer(srv.Label)), tzName)

		limitFlag := fmt.Sprintf("limit_stop:%s:%d", messages.ScopeIdle, srv.ID)
		if OverThreshold(srv) {
			if c.limitStopServer(srv.ID, srv, cfg, messages.ScopeIdle) {
				results = append(results, map[string]any{"idle": srv.ID, "over_limit": true})
			}
		} else if c.Store.GetFlag(limitFlag) {
			c.Store.ClearFlag(limitFlag)
		}
	}
	return results
}

func (c *Coordinator) limitStopServer(serverID int64, srv store.Server, cfg map[string]string, scope string) bool {
	flag := fmt.Sprintf("limit_stop:%s:%d", scope, serverID)
	if c.Store.GetFlag(flag) {
		return false
	}
	errFlag := fmt.Sprintf("limit_stop_err:%s:%d", scope, serverID)

	stoppedAlready := IsStoppedAnyMode(srv)
	mode := srv.StoppedMode
	if !stoppedAlready {
		m, err := c.StopServerByPref(srv)
		if err != nil {
			if !c.Store.GetFlag(errFlag) {
				c.Store.SetFlag(errFlag)
				c.Store.AddEvent(store.AddEventOpts{
					Kind:     "error",
					Title:    messages.Ev("流量超限停机失败", messages.ObjServer(srv.Label)),
					Detail:   aliyun.BriefError(err),
					Level:    "error",
					ServerID: serverID,
				})
			}
			return false
		}
		mode = m
		c.Store.ClearFlag(errFlag)
	}

	c.Store.SetFlag(flag)
	tail := messages.StopPhrase(mode)
	if scope == messages.ScopeKeepalive {
		tail = "保活已暂停"
	}
	reason := LimitUsage(srv)
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:          "limit_stop",
		Title:         messages.Ev("流量超限，"+tail, messages.ObjServer(srv.Label)),
		Detail:        "等待停机到位 / " + reason,
		Level:         "warning",
		ServerID:      serverID,
		Status:        "running",
		PendingStatus: "Stopped",
		PendingKind:   "limit_stop",
	})
	c.Store.AddEventProgress(eid, reason, false)
	mLabel := messages.ModeLabel(mode)
	if stoppedAlready {
		if mLabel == "" {
			mLabel = "已停机"
		}
		c.Store.AddEventProgress(eid, fmt.Sprintf("实例已是停机状态（%s），未重复下发指令", mLabel), false)
	} else {
		if mLabel == "" {
			mLabel = "停机"
		}
		c.Store.AddEventProgress(eid, fmt.Sprintf("已下发停机指令（%s）", mLabel), false)
	}

	if cfg["notify_on_limit_stop"] == "1" {
		res := c.Notify.SendAll(cfg, messages.OverLimit(srv, scope, mode))
		c.Notify.NoteNotify(c.Store, eid, res)
	}
	return true
}

func (c *Coordinator) keepaliveOneShot(serverID int64, kind, title, summary string, steps []string, level string) int64 {
	if level == "" {
		level = "info"
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:     kind,
		Title:    title,
		Level:    level,
		ServerID: serverID,
		Status:   "running",
	})
	for _, st := range steps {
		c.Store.AddEventProgress(eid, st, false)
	}
	c.Store.FinishEvent(eid, "done", summary)
	return eid
}

func (c *Coordinator) keepaliveRest(srv store.Server, windowText string) {
	sid := srv.ID
	label := srv.Label
	if label == "" {
		label = fmt.Sprintf("#%d", sid)
	}
	restFlag := fmt.Sprintf("keepalive_rest:%d", sid)
	failFlag := fmt.Sprintf("keepalive_rest_fail:%d", sid)
	logged := c.Store.GetFlag(restFlag)
	wasFailed := c.Store.GetFlag(failFlag)

	if IsStoppedAnyMode(srv) {
		if logged {
			c.keepalivePauseProgress(sid, srv.StoppedMode, false)
			return
		}
		c.Store.SetFlag(restFlag)
		c.Store.ClearFlag(failFlag)
		if wasFailed {
			c.keepaliveRestRecovered(sid, srv.StoppedMode)
		}
		ml := messages.ModeLabel(srv.StoppedMode)
		summaryMode := ml
		if summaryMode == "" {
			summaryMode = "停机"
		}
		stepMode := ml
		if stepMode == "" {
			stepMode = "已停机"
		}
		c.keepalivePauseNote(
			sid,
			label,
			windowText,
			fmt.Sprintf("已暂停（%s）", summaryMode),
			[]string{fmt.Sprintf("实例已是停机状态（%s），未重复下发指令", stepMode)},
			false,
		)
		return
	}

	if srv.InstanceStatus == "Stopping" {
		return
	}

	mode, err := c.StopServerByPref(srv)
	if err != nil {
		if !logged && !c.Store.GetFlag(failFlag) {
			c.Store.SetFlag(failFlag)
			c.Store.AddEvent(store.AddEventOpts{
				Kind:     "keepalive_rest_error",
				Title:    messages.Ev("单机保活停机失败", messages.ObjServer(label)),
				Detail:   "停机指令失败：" + BriefExc(err),
				Level:    "warning",
				ServerID: sid,
			})
		}
		return
	}

	c.Store.ClearFlag(failFlag)
	if wasFailed {
		c.keepaliveRestRecovered(sid, mode)
	}
	if logged {
		c.keepalivePauseProgress(sid, mode, true)
		return
	}
	c.Store.SetFlag(restFlag)
	ml := messages.ModeLabel(mode)
	if ml == "" {
		ml = "停机"
	}
	c.keepalivePauseNote(
		sid,
		label,
		windowText,
		"等待停机到位",
		[]string{fmt.Sprintf("已下发停机指令（%s）", ml)},
		true,
	)
}

func (c *Coordinator) keepalivePauseNote(serverID int64, label, windowText, summary string, steps []string, awaitStop bool) {
	c.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", serverID))
	if paused, _ := c.Store.PendingEvent(serverID, "keepalive_stop"); paused != nil {
		for _, st := range steps {
			c.Store.AddEventProgress(paused.ID, st, false)
		}
		return
	}
	head := fmt.Sprintf("已离开运行窗口%s，窗口外不再自动拉起", windowBracket(windowText))
	title := messages.Ev("单机保活窗口暂停", messages.ObjServer(label))

	if ev, _ := c.Store.PendingEvent(serverID, "keepalive"); ev != nil {
		c.Store.UpdateEvent(ev.ID, title, "", "", "info")
		if awaitStop {
			c.Store.UpdateEvent(ev.ID, "", "等待停机到位", "keepalive_pause", "")
		}
		c.Store.AddEventProgress(ev.ID, head, false)
		for _, st := range steps {
			c.Store.AddEventProgress(ev.ID, st, false)
		}
		if awaitStop {
			c.Store.RetargetEvent(ev.ID, "Stopped", "keepalive_stop")
			return
		}
		c.Store.FinishEvent(ev.ID, "done", summary)
		return
	}

	if awaitStop {
		eid := c.Store.AddEvent(store.AddEventOpts{
			Kind:          "keepalive_pause",
			Title:         title,
			Detail:        "等待停机到位",
			ServerID:      serverID,
			Status:        "running",
			PendingStatus: "Stopped",
			PendingKind:   "keepalive_stop",
		})
		c.Store.AddEventProgress(eid, head, false)
		for _, st := range steps {
			c.Store.AddEventProgress(eid, st, false)
		}
		return
	}

	allSteps := append([]string{head}, steps...)
	c.keepaliveOneShot(serverID, "keepalive_pause", title, summary, allSteps, "info")
}

func (c *Coordinator) keepalivePauseProgress(serverID int64, mode string, issued bool) {
	ev, _ := c.Store.LatestServerEvent(serverID, []string{"keepalive_pause"}, 600)
	if ev == nil {
		return
	}
	ml := messages.ModeLabel(mode)
	if ml == "" {
		ml = "停机"
	}
	doneText := fmt.Sprintf("已暂停（%s）", ml)
	if ev.Status == "done" && ev.Detail == doneText {
		return
	}
	stepText := fmt.Sprintf("实例已是停机状态（%s），未重复下发指令", ml)
	if issued {
		stepText = fmt.Sprintf("已下发停机指令（%s）", ml)
	}
	c.Store.AddEventProgress(ev.ID, stepText, false)
	if ev.Status == "running" {
		c.Store.UpdateEvent(ev.ID, "", fmt.Sprintf("等待停机到位（%s）", ml), "", "")
		return
	}
	c.Store.FinishEvent(ev.ID, "done", doneText)
}

func (c *Coordinator) keepaliveRestRecovered(serverID int64, mode string) {
	ev, _ := c.Store.LatestServerEvent(serverID, []string{"keepalive_rest_error"}, 3600)
	if ev == nil {
		return
	}
	ml := messages.ModeLabel(mode)
	if ml == "" {
		ml = "停机"
	}
	doneText := fmt.Sprintf("重试成功，已停机（%s）", ml)
	if ev.Detail == doneText {
		return
	}
	c.Store.AddEventProgress(ev.ID, doneText, false)
	c.Store.UpdateEvent(ev.ID, "", doneText, "", "")
}

func (c *Coordinator) keepaliveResumeNote(srv store.Server, windowText, status string) int64 {
	sid := srv.ID
	label := srv.Label
	if label == "" {
		label = fmt.Sprintf("#%d", sid)
	}
	title := messages.Ev("单机保活窗口恢复中", messages.ObjServer(label))
	doneTitle := messages.Ev("单机保活窗口恢复", messages.ObjServer(label))
	head := fmt.Sprintf("已进入运行窗口%s，恢复自动拉起", windowBracket(windowText))
	resumeFlag := fmt.Sprintf("keepalive_resume_pending:%d", sid)

	if status == "Stopped" {
		if err := c.Aliyun.StartInstance(srv); err != nil {
			c.Store.SetFlag(resumeFlag)
			return c.keepaliveOneShot(
				sid,
				"keepalive_resume",
				messages.Ev("单机保活窗口恢复失败", messages.ObjServer(label)),
				"启动指令失败，下一轮重试",
				[]string{head, "启动指令失败：" + BriefExc(err)},
				"warning",
			)
		}
		c.Store.ClearFlag(resumeFlag)
		eid := c.Store.AddEvent(store.AddEventOpts{
			Kind:          "keepalive_quiet",
			Title:         title,
			Detail:        "等待开机到位",
			ServerID:      sid,
			Status:        "running",
			PendingStatus: "Running",
			PendingKind:   "keepalive",
		})
		c.Store.AddEventProgress(eid, head, false)
		c.Store.AddEventProgress(eid, "已下发开机指令（原状态 已停机）", false)
		triesKey := fmt.Sprintf("keepalive_tries:%d", sid)
		c.Store.ClearFlag(triesKey)
		_ = c.Store.BumpFlag(triesKey)
		return eid
	}

	if status == "Running" {
		c.Store.ClearFlag(resumeFlag)
		return c.keepaliveOneShot(sid, "keepalive_resume", doneTitle, "运行中", []string{head, "实例已在运行，无需指令"}, "info")
	}

	c.Store.SetFlag(resumeFlag)
	return 0
}

func (c *Coordinator) keepaliveRetryNote(serverID int64, label, stateLabel string, pending *store.Event, errStr string, quiet bool) int64 {
	triesKey := fmt.Sprintf("keepalive_tries:%d", serverID)
	var eid int64
	var tries int

	if pending != nil {
		eid = pending.ID
		tries = c.Store.BumpFlag(triesKey)
		detail := fmt.Sprintf("等待开机到位（已尝试 %d 次）", tries)
		if errStr != "" {
			detail += "；启动指令失败：" + errStr
		}
		c.Store.UpdateEvent(eid, "", detail, "", "")
	} else {
		c.Store.ClearFlag(triesKey)
		tries = c.Store.BumpFlag(triesKey)
		detail := fmt.Sprintf("等待开机到位（已尝试 %d 次）", tries)
		if errStr != "" {
			detail += "；启动指令失败：" + errStr
		}
		kind := "start"
		titleText := "单机保活抢占恢复中"
		if quiet {
			kind = "keepalive_quiet"
			titleText = "单机保活窗口恢复中"
		}
		eid = c.Store.AddEvent(store.AddEventOpts{
			Kind:          kind,
			Title:         messages.Ev(titleText, messages.ObjServer(label)),
			Detail:        detail,
			Level:         "warning",
			ServerID:      serverID,
			Status:        "running",
			PendingStatus: "Running",
			PendingKind:   "keepalive",
		})
		if errStr != "" {
			c.Store.AddEventProgress(eid, "启动指令失败："+errStr, false)
		} else {
			c.Store.AddEventProgress(eid, fmt.Sprintf("已下发开机指令（原状态 %s）", stateLabel), false)
		}
	}

	if keepaliveMilestones[tries] {
		c.Store.AddEventProgress(eid, fmt.Sprintf("仍未运行（%s），已尝试拉起 %d 次", stateLabel, tries), false)
	}
	return eid
}

func (c *Coordinator) closeKeepaliveEvent(serverID int64, label, note string) {
	c.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", serverID))
	ev, _ := c.Store.PendingEvent(serverID, "keepalive")
	if ev == nil {
		return
	}
	c.Store.AddEventProgress(ev.ID, note, false)
	c.Store.UpdateEvent(ev.ID, messages.Ev("单机保活暂停", messages.ObjServer(label)), "", "keepalive_pause", "info")
	c.Store.FinishEvent(ev.ID, "done", note)
}
