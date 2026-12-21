package scheduler

import (
	"context"
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

// NextTick computes the exact next unix timestamp aligned to `(slot * interval) + (offset % interval)`,
// strictly greater than `now`, preventing execution-duration drift across patrol cycles.
func NextTick(now float64, interval int, offset int) float64 {
	span := max(1, interval)
	mark := offset % span
	if mark < 0 {
		mark += span
	}
	slot := math.Floor(now/float64(span))*float64(span) + float64(mark)
	if slot <= now {
		slot += float64(span)
	}
	return slot
}

type Scheduler struct {
	Coord *engine.Coordinator

	mu            sync.Mutex
	started       bool
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	wakeCh        chan struct{}
	lastReportDay string
}

func New(coord *engine.Coordinator) *Scheduler {
	return &Scheduler{
		Coord:  coord,
		wakeCh: make(chan struct{}, 1),
	}
}

func (s *Scheduler) Start(parent context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	if s.Coord.Cfg.GraceOrderBroken {
		log.Printf("WARN [scheduler] 换班超时 %d 分钟 ≤ 起不来判定 %d 秒：故障转移不会早于换班超时触发",
			s.Coord.Cfg.ShiftTimeoutMinutes, s.Coord.Cfg.DutyStallSeconds)
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.started = true

	s.wg.Add(5)
	go s.eipLoop(ctx)
	go s.reconcileLoop(ctx)
	go s.shiftAwaitLoop(ctx)
	go s.balanceAwaitLoop(ctx)
	go s.confirmLoop(ctx)
	log.Printf("INFO [scheduler] 后台调度器已启动（默认对账间隔 %d 秒）", s.Coord.Cfg.ReconcileInterval)
}

func (s *Scheduler) automate(fn func()) {
	allowed, release := s.Coord.EnterEIPShared()
	if !allowed {
		return
	}
	defer release()
	fn()
}

func (s *Scheduler) eipLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}
		progressed := false
		safeRun("eip", func() {
			for ctx.Err() == nil && s.Coord.ProcessOneEIP() {
				progressed = true
			}
		})
		if progressed {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.Coord.EIPWakeChan():
		case <-ticker.C:
		}
	}
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.cancel()
	s.started = false
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Scheduler) TriggerWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) reconcileOffset() int {
	raw := s.Coord.Store.GetSetting("reconcile_offset", "0")
	val, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return max(0, min(59, val))
}

func (s *Scheduler) waitUntil(ctx context.Context, deadline float64) {
	if _, isReal := s.Coord.Clk.(clock.RealClock); isReal {
		rem := deadline - s.Coord.Clk.UnixFloat()
		if rem <= 0 {
			return
		}
		timer := time.NewTimer(time.Duration(rem * float64(time.Second)))
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-s.wakeCh:
		case <-timer.C:
		}
		return
	}
	for {
		rem := deadline - s.Coord.Clk.UnixFloat()
		if rem <= 0 {
			return
		}
		step := time.Duration(math.Min(rem, 1.0) * float64(time.Second))
		if step < 10*time.Millisecond {
			step = 10 * time.Millisecond
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wakeCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func safeRun(loopName string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("ERROR [scheduler:%s] panic recovered: %v", loopName, rec)
		}
	}()
	fn()
}

func (s *Scheduler) reconcileLoop(ctx context.Context) {
	defer s.wg.Done()
	var lastPrune float64

	for {
		if ctx.Err() != nil {
			return
		}

		safeRun("reconcile", func() {
			s.automate(func() { _, _ = s.Coord.ReconcileAll() })

			if cfg, err := s.Coord.Store.GetSettings(); err == nil {
				s.automate(func() { s.Coord.ReconcileBalanceAll(cfg) })
				s.automate(func() { s.MaybeDailyReport(cfg) })
				s.automate(func() { _ = s.Coord.ReconcileDNS(cfg, false) })
			}

			s.automate(func() { _ = s.Coord.RefreshBillingDue() })

			now := s.Coord.Clk.UnixFloat()
			if now-lastPrune > 3600 {
				lastPrune = now
				s.Coord.Store.PruneEvents(s.Coord.Cfg.EventRetainDays)
			}
		})

		interval := s.Coord.ReconcileIntervalSec()
		deadline := NextTick(s.Coord.Clk.UnixFloat(), interval, s.reconcileOffset())
		s.waitUntil(ctx, deadline)
	}
}

func (s *Scheduler) shiftAwaitLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Duration(s.Coord.Cfg.ShiftAwaitInterval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			safeRun("shift_await", func() {
				s.automate(s.Coord.ReconcileShiftAwaiting)
			})
		}
	}
}

func (s *Scheduler) balanceAwaitLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Duration(s.Coord.Cfg.BalanceAwaitSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			safeRun("balance_await", func() {
				s.automate(s.Coord.ReconcileBalanceAwaiting)
			})
		}
	}
}

func (s *Scheduler) confirmLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(config.EventPollSec * time.Second)
	defer ticker.Stop()

	for {
		safeRun("confirm", func() {
			s.automate(func() { s.ConfirmPendingEvents(nil) })
		})
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ConfirmPendingEvents polls running events with non-empty pending_status, finalizing them once target state is reached.
func (s *Scheduler) ConfirmPendingEvents(nowOverride *int64) {
	now := s.Coord.Clk.Unix()
	if nowOverride != nil {
		now = *nowOverride
	}
	cfg, err := s.Coord.Store.GetSettings()
	if err != nil {
		return
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	localNow := time.Unix(now, 0).In(s.Coord.ResolveTimezone(tzName))

	pendingEvents, err := s.Coord.Store.ListPendingEvents()
	if err != nil || len(pendingEvents) == 0 {
		return
	}

	var keepaliveIDs map[int64]bool
	var kSchedMap map[int64]store.Keepalive
	kSchedLoaded := false

	blocked := s.Coord.Store.ListEIPPendingServerIDs(true)
	for _, ev := range pendingEvents {
		eid := ev.ID
		sid := ev.ServerID
		if blocked[sid] {
			continue
		}
		pending := strings.TrimSpace(ev.PendingStatus)
		pKind := strings.TrimSpace(ev.PendingKind)
		if sid <= 0 || pending == "" {
			s.Coord.Store.FinishEvent(eid, "error", "缺少待确认目标，已终止")
			continue
		}

		if pKind == "keepalive" {
			if keepaliveIDs == nil {
				keepaliveIDs, _ = s.Coord.Store.KeepaliveServerIDs()
			}
			if !kSchedLoaded {
				kSchedMap, _ = s.Coord.Store.KeepaliveSchedules()
				kSchedLoaded = true
			}
			if !keepaliveIDs[sid] {
				s.Coord.Store.FinishEvent(eid, "error", "已移出单机保活，停止拉起")
				s.Coord.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", sid))
				continue
			}
			if sched, ok := kSchedMap[sid]; ok && sched.Enabled {
				inWin, winText := engine.KeepaliveWindow(sched, localNow)
				if !inWin {
					srv, _ := s.Coord.Store.GetServer(sid, false)
					lbl := fmt.Sprintf("#%d", sid)
					if srv != nil && srv.Label != "" {
						lbl = srv.Label
					}
					winNote := ""
					if winText != "" {
						winNote = "（" + winText + "）"
					}
					s.Coord.Store.AddEventProgress(eid, fmt.Sprintf("已离开运行窗口%s，窗口外不再自动拉起", winNote), false)
					s.Coord.Store.UpdateEvent(eid, messages.Ev("单机保活窗口暂停", messages.ObjServer(lbl)), "", "keepalive_pause", "info")
					s.Coord.Store.RetargetEvent(eid, "Stopped", "keepalive_stop")
					s.Coord.Store.UpdateEvent(eid, "", "等待停机到位", "", "")
					s.Coord.Store.SetFlag(fmt.Sprintf("keepalive_rest:%d", sid))
					s.Coord.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", sid))
					continue
				}
			}
		}

		baseTS := ev.PendingTS
		if baseTS <= 0 {
			baseTS = ev.TS
		}
		if baseTS <= 0 {
			baseTS = now
		}
		if now-baseTS > config.EventConfirmSec && pKind != "keepalive" {
			s.Coord.Store.AddEventProgress(eid, "等待状态超时，未确认到位", false)
			s.Coord.Store.FinishEvent(eid, "error", "超时未确认")
			continue
		}

		srv, err := s.Coord.Store.GetServer(sid, true)
		if err != nil {
			s.Coord.Store.AddEventProgress(eid, "状态查询失败："+aliyun.BriefError(err), false)
			continue
		}
		if srv == nil {
			s.Coord.Store.FinishEvent(eid, "error", "服务器已被删除")
			continue
		}

		info, err := s.Coord.Aliyun.GetInstance(*srv)
		if err != nil {
			s.Coord.Store.AddEventProgress(eid, "状态查询失败："+aliyun.BriefError(err), false)
			continue
		}

		st := info.Status
		sm := info.StoppedMode
		ip := info.PublicIP
		_ = s.Coord.Store.UpdateServerRuntime(sid, nil, &st, &sm, &ip, info.RegionID)

		if statusReached(info, pending) {
			suffix := messages.StatusSuffix(info.Status, info.StoppedMode)
			srvLive := *srv
			if info.PublicIP != "" {
				srvLive.PublicIP = info.PublicIP
			}
			srvLive.InstanceStatus = info.Status
			srvLive.StoppedMode = info.StoppedMode
			if info.RegionID != "" {
				srvLive.RegionID = info.RegionID
			}

			var summarySteps []string
			recordStep := func(text string, summaryOverride string) {
				s.Coord.Store.AddEventProgress(eid, text, false)
				if summaryOverride != "" {
					summarySteps = append(summarySteps, summaryOverride)
				} else {
					summarySteps = append(summarySteps, text)
				}
			}

			recordStep(
				fmt.Sprintf("已确认 %s%s", info.Status, suffix),
				messages.ResultLabel(info.Status, info.StoppedMode),
			)

			if pKind == "keepalive" {
				tries := s.Coord.Store.FlagValue(fmt.Sprintf("keepalive_tries:%d", sid))
				if tries > 1 {
					recordStep(fmt.Sprintf("共尝试拉起 %d 次", tries), fmt.Sprintf("共尝试 %d 次", tries))
				}

				var ddnsRep engine.DDNSReport
				if cfg["ddns_enabled"] == "1" {
					ddnsRep = s.Coord.SyncTargetAndServerDDNS(srvLive, cfg, engine.DNSTargetServer, sid, info.PublicIP, true)
				} else {
					ddnsRep = engine.NoSyncReport(cfg)
				}
				recordStep("DDNS："+ddnsRep.Detail, ddnsRep.Brief)

				quiet := ev.Kind == "keepalive_quiet"
				doneTitle := "单机保活抢占恢复"
				if quiet {
					doneTitle = "单机保活窗口恢复"
				}
				s.Coord.Store.UpdateEvent(eid, messages.Ev(doneTitle, messages.ObjServer(srvLive.Label)), "", "", "")
				s.Coord.Store.ClearFlag(fmt.Sprintf("keepalive_tries:%d", sid))

				if cfg["notify_on_keepalive"] == "1" && !quiet {
					res := s.Coord.Notify.SendAll(
						cfg,
						messages.Recovery(srvLive, ddnsRep.Status, "实例疑被抢占，已自动恢复运行。", "keepalive", "", messages.ScopeKeepalive),
					)
					s.Coord.Notify.NoteNotify(s.Coord.Store, eid, res)
				}
			} else if pending == "Running" {
				var ddnsRep engine.DDNSReport
				if cfg["ddns_enabled"] != "1" {
					ddnsRep = engine.NoSyncReport(cfg)
				} else if strings.TrimSpace(info.PublicIP) == "" {
					ddnsRep = engine.DDNSReport{
						Detail: engine.DNSStatusNoIP,
						Brief:  engine.DNSStatusNoIP,
						Status: engine.DNSStatusNoIP,
					}
				} else {
					pubIP := info.PublicIP
					names, results := s.Coord.SyncDNSTargetFull(engine.DNSTargetServer, sid, cfg, &pubIP, false, true)
					ddnsRep = engine.BuildDDNSReport(names, results)
				}
				recordStep("DDNS："+ddnsRep.Detail, ddnsRep.Brief)
			}

			summary := strings.Join(summarySteps, " / ")
			switch pKind {
			case "keepalive_stop":
				ml := messages.ModeLabel(info.StoppedMode)
				if ml == "" {
					ml = "停机"
				}
				summary = fmt.Sprintf("已暂停（%s）", ml)
			case "limit_stop":
				reason := strings.TrimSpace(ev.Detail)
				if strings.HasPrefix(reason, "等待停机到位") {
					if idx := strings.Index(reason, " / "); idx >= 0 {
						reason = strings.TrimSpace(reason[idx+len(" / "):])
					} else {
						reason = ""
					}
				}
				resLbl := messages.ResultLabel(info.Status, info.StoppedMode)
				if reason != "" {
					summary = resLbl + " / " + reason
				} else {
					summary = resLbl
				}
				if strings.Contains(ev.Title, "等待停机") {
					newTitle := strings.Replace(ev.Title, "等待停机", messages.StopPhrase(info.StoppedMode), 1)
					s.Coord.Store.UpdateEvent(eid, newTitle, "", "", "")
				}
			}

			s.Coord.Store.FinishEvent(eid, "done", summary)
		} else {
			if pKind == "keepalive" {
				continue
			}
			suffix := messages.StatusSuffix(info.Status, info.StoppedMode)
			s.Coord.Store.AddEventProgress(eid, fmt.Sprintf("当前 %s%s，等待到位", info.Status, suffix), false)
		}
	}
}

func statusReached(info aliyun.InstanceInfo, pending string) bool {
	switch pending {
	case "Running":
		return info.Status == "Running"
	case "Stopped":
		return info.Status == "Stopped"
	default:
		return info.Status == pending
	}
}

func (s *Scheduler) MaybeDailyReport(cfg map[string]string) {
	if cfg["daily_report_enabled"] != "1" {
		return
	}
	if s.Coord.Store.GetSetting("initialized", "0") != "1" {
		return
	}
	tzName := cfg["timezone"]
	if tzName == "" {
		tzName = "Asia/Shanghai"
	}
	loc := s.Coord.ResolveTimezone(tzName)
	now := s.Coord.Clk.Now().In(loc)
	target := strings.TrimSpace(cfg["daily_report_time"])
	if target == "" {
		target = "23:58"
	}
	hour, minute := 23, 58
	if parts := strings.Split(target, ":"); len(parts) == 2 {
		if h, err1 := strconv.Atoi(parts[0]); err1 == nil && h >= 0 && h <= 23 {
			if m, err2 := strconv.Atoi(parts[1]); err2 == nil && m >= 0 && m <= 59 {
				hour, minute = h, m
			}
		}
	}

	today := now.Format("2006-01-02")
	s.mu.Lock()
	already := s.lastReportDay == today
	s.mu.Unlock()
	if already {
		return
	}

	targetAt := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, loc)
	if now.Before(targetAt) {
		return
	}
	if s.Coord.DailyReport() {
		s.mu.Lock()
		s.lastReportDay = today
		s.mu.Unlock()
	}
}
