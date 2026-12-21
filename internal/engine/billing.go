package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	DefaultBillTTL = 600
	billingErrTip  = "提示：缺 BSS 权限时可在设置里关闭费用查询"
)

var (
	billingErrMilestones = map[int]bool{2: true, 5: true, 10: true, 30: true, 60: true}
	billingPrefixRe      = regexp.MustCompile(`^[^；]{0,14}?(?:查询)?(?:失败|异常)[：:]`)
)

type BillingSummary struct {
	MonthlyCost *float64 `json:"monthly_cost"`
	Balance     *float64 `json:"balance"`
	Currency    string   `json:"currency"`
	Cycle       string   `json:"cycle"`
	Stale       bool     `json:"stale"`
	UpdatedAt   int64    `json:"updated_at"`
	Error       string   `json:"error"`
}

func BillingEnabled(cfg map[string]string) bool {
	val, ok := cfg["billing_enabled"]
	if !ok {
		return true
	}
	return val == "1"
}

func billTTL(cfg map[string]string) int {
	val, err := strconv.Atoi(strings.TrimSpace(cfg["billing_interval"]))
	if err != nil || val < 60 {
		return DefaultBillTTL
	}
	return val
}

func (c *Coordinator) CurrentBillingCycle(cfg map[string]string) string {
	tz := "Asia/Shanghai"
	if cfg != nil && strings.TrimSpace(cfg["timezone"]) != "" {
		tz = cfg["timezone"]
	}
	loc := c.ResolveTimezone(tz)
	return c.Clk.Now().In(loc).Format("2006-01")
}

func (c *Coordinator) BillingSummaryOf(s store.Server, cfg map[string]string) BillingSummary {
	cur := strings.TrimSpace(s.BillingCurrency)
	if cur == "" {
		cur = "CNY"
	}
	cyc := strings.TrimSpace(s.BillingCycle)
	stale := cyc != "" && cyc != c.CurrentBillingCycle(cfg)
	return BillingSummary{
		MonthlyCost: s.MonthlyCost,
		Balance:     s.BalanceAmount,
		Currency:    cur,
		Cycle:       cyc,
		Stale:       stale,
		UpdatedAt:   s.BillingUpdatedAt,
		Error:       s.BillingError,
	}
}

func briefBillingError(text string) string {
	parts := strings.Split(text, "；")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(billingPrefixRe.ReplaceAllString(strings.TrimSpace(p), ""))
	}
	return strings.Join(parts, "；")
}

func retryText(ttl int) string {
	if ttl >= 60 && ttl%60 == 0 {
		return fmt.Sprintf("每 %d 分钟重试", ttl/60)
	}
	return fmt.Sprintf("每 %d 秒重试", ttl)
}

func (c *Coordinator) RefreshServerBilling(serverID int64, force bool) (*BillingSummary, error) {
	cfg, err := c.Store.GetSettings()
	if err != nil {
		return nil, err
	}
	if !BillingEnabled(cfg) {
		return nil, nil
	}
	srv, err := c.Store.GetServer(serverID, true)
	if err != nil || srv == nil {
		return nil, err
	}

	cycle := c.CurrentBillingCycle(cfg)
	var (
		billRes aliyun.BillSnapshot
		bErr    error
		balRes  aliyun.BalanceSnapshot
		aErr    error
		wg      sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		billRes, bErr = c.Aliyun.GetInstanceBill(*srv, cycle)
	}()
	go func() {
		defer wg.Done()
		balRes, aErr = c.Aliyun.GetAccountBalance(*srv, force)
	}()
	wg.Wait()

	var costPtr, balPtr *float64
	var currency, detectedSite string
	var errs []string

	if bErr != nil {
		errs = append(errs, bErr.Error())
	} else {
		v := billRes.Total
		costPtr = &v
		detectedSite = billRes.Site
	}

	if aErr != nil {
		errs = append(errs, aErr.Error())
	} else {
		v := balRes.Amount
		balPtr = &v
		currency = balRes.Currency
		if detectedSite == "" {
			detectedSite = balRes.Site
		}
	}

	configuredSite := store.NormalizeSite(srv.Site)
	if detectedSite != "" && detectedSite != configuredSite {
		_ = c.Store.UpdateServerSite(serverID, detectedSite)
		c.Store.AddEvent(store.AddEventOpts{
			Kind:     "billing",
			Title:    messages.Ev("站点已自动纠正", messages.ObjServer(srv.Label)),
			Detail:   fmt.Sprintf("已纠正 / %s → %s（阿里云返回的站点与配置不一致，费用接口按实际站点走）", configuredSite, detectedSite),
			ServerID: serverID,
		})
	}

	errText := strings.Join(errs, "；")
	writeCycle := ""
	if costPtr != nil {
		writeCycle = cycle
	}
	_ = c.Store.UpdateServerBilling(serverID, costPtr, balPtr, currency, writeCycle, errText, true)
	c.markBillingTransition(*srv, errText, billTTL(cfg), cfg["timezone"])

	if cur := strings.TrimSpace(currency); cur == "" {
		currency = srv.BillingCurrency
		if currency == "" {
			currency = "CNY"
		}
	}
	srv.MonthlyCost = costPtr
	srv.BalanceAmount = balPtr
	srv.BillingCurrency = currency
	if writeCycle != "" {
		srv.BillingCycle = writeCycle
	}
	c.evaluateBillingSafeguards(*srv, cfg, costPtr, balPtr, currency, cycle)

	return &BillingSummary{
		MonthlyCost: costPtr,
		Balance:     balPtr,
		Currency:    currency,
		Cycle:       cycle,
		Stale:       false,
		UpdatedAt:   c.Clk.Unix(),
		Error:       errText,
	}, nil
}

func (c *Coordinator) evaluateBillingSafeguards(srv store.Server, cfg map[string]string, costPtr, balPtr *float64, currency, cycle string) {
	notifyAllowed := cfg["notify_on_billing_alert"] != "0"

	// 1. Low Account Balance Alert (deduplicated per AccessKeyID + BillingCycle)
	if balPtr != nil && !math.IsNaN(*balPtr) {
		rawThresh := cfg["billing_low_balance_cny"]
		if strings.EqualFold(currency, "USD") {
			rawThresh = cfg["billing_low_balance_usd"]
		}
		thresh, err := strconv.ParseFloat(strings.TrimSpace(rawThresh), 64)
		akSum := sha256.Sum256([]byte(strings.TrimSpace(srv.AccessKeyID) + ":" + strings.ToUpper(currency)))
		balFlag := fmt.Sprintf("low_bal:%s:%s", hex.EncodeToString(akSum[:])[:12], cycle)

		if err == nil && thresh > 0 && *balPtr < thresh {
			if !c.Store.GetFlag(balFlag) {
				c.Store.SetFlag(balFlag)
				eid := c.Store.AddEvent(store.AddEventOpts{
					Kind:     "billing",
					Title:    messages.Ev("账户余额不足预警", messages.ObjServer(srv.Label)),
					Detail:   fmt.Sprintf("可用余额 %.2f %s 低于预警线 %s %s", *balPtr, currency, messages.FormatFloatClean(thresh), currency),
					Level:    "warning",
					ServerID: srv.ID,
				})
				if notifyAllowed {
					res := c.Notify.SendAll(cfg, messages.LowBalance(srv, *balPtr, thresh, currency))
					c.Notify.NoteNotify(c.Store, eid, res)
				}
			}
		} else if c.Store.GetFlag(balFlag) {
			c.Store.ClearFlag(balFlag)
		}
	}

	// 2. Per-Server Monthly Cost Circuit Breaker
	limit := EffectiveCostLimit(srv, cfg)
	costFlag := fmt.Sprintf("cost_breaker:%d:%s", srv.ID, cycle)
	if costPtr != nil && limit > 0 && *costPtr >= limit {
		grouped := c.GroupedServerIDs()
		eipPending := c.Store.ListEIPPendingServerIDs(true)
		if !grouped[srv.ID] && !eipPending[srv.ID] && !c.Store.GetFlag(costFlag) {
			c.Store.SetFlag(costFlag)
			// Refresh latest status & stop if needed
			fullSrv, _ := c.Store.GetServer(srv.ID, true)
			if fullSrv != nil {
				_ = c.RefreshServerObj(fullSrv, false)
				mode := fullSrv.StoppedMode
				if !IsStoppedAnyMode(*fullSrv) {
					if m, sErr := c.StopServerByPref(*fullSrv); sErr == nil {
						mode = m
					}
				}
				// Pause keepalive if active
				if kas, kErr := c.Store.KeepaliveSchedules(); kErr == nil {
					if ka, ok := kas[srv.ID]; ok && ka.Enabled {
						_ = c.Store.SetKeepaliveEnabled(ka.ID, false)
						c.closeKeepaliveEvent(srv.ID, fullSrv.Label, "当月账单触达熔断上限，已停机并暂停保活")
					}
				}
				eid := c.Store.AddEvent(store.AddEventOpts{
					Kind:          "limit_stop",
					Title:         messages.Ev("月度费用触顶，熔断停机", messages.ObjServer(fullSrv.Label)),
					Detail:        fmt.Sprintf("当月账单 %.2f %s 已达熔断上限 %s %s", *costPtr, currency, messages.FormatFloatClean(limit), currency),
					Level:         "error",
					ServerID:      srv.ID,
					Status:        "running",
					PendingStatus: "Stopped",
					PendingKind:   "limit_stop",
				})
				c.Store.AddEventProgress(eid, fmt.Sprintf("已触发月度账单熔断（%.2f / %s %s）", *costPtr, messages.FormatFloatClean(limit), currency), false)
				if notifyAllowed {
					res := c.Notify.SendAll(cfg, messages.CostBreaker(*fullSrv, *costPtr, limit, currency, mode))
					c.Notify.NoteNotify(c.Store, eid, res)
				}
			}
		}
	} else if c.Store.GetFlag(costFlag) {
		c.Store.ClearFlag(costFlag)
	}
}

func (c *Coordinator) RefreshBillingDue() int {
	cfg, err := c.Store.GetSettings()
	if err != nil {
		return 0
	}
	if !BillingEnabled(cfg) {
		c.CloseOrphanBillingErrors(map[int64]bool{})
		return 0
	}

	servers, err := c.Store.ListServers(false)
	if err != nil {
		return 0
	}
	ttl := int64(billTTL(cfg))
	curCycle := c.CurrentBillingCycle(cfg)
	now := c.Clk.Unix()
	monitored := make(map[int64]bool, len(servers))
	var due []int64

	for _, s := range servers {
		monitored[s.ID] = true
		if !s.SecretConfigured {
			continue
		}
		if s.BillingUpdatedAt > 0 && now-s.BillingUpdatedAt < ttl && (s.BillingCycle == "" || s.BillingCycle == curCycle) {
			continue
		}
		due = append(due, s.ID)
	}

	var refreshed atomic.Int32
	parallelFor(due, DefaultPatrolPool, func(_ int, sid int64) {
		if snap, err := c.RefreshServerBilling(sid, false); err == nil && snap != nil {
			refreshed.Add(1)
		}
	})

	c.CloseOrphanBillingErrors(monitored)
	return int(refreshed.Load())
}

func (c *Coordinator) markBillingTransition(srv store.Server, errText string, ttl int, tzName string) {
	key := fmt.Sprintf("billing_err:%d", srv.ID)
	stamp := c.FormatHMS(c.Clk.Unix(), tzName)

	if errText != "" {
		brief := briefBillingError(errText)
		retry := retryText(ttl)
		ev, _ := c.Store.PendingEvent(srv.ID, "billing_error")
		if ev == nil {
			c.Store.ClearFlag(key)
			_ = c.Store.BumpFlag(key)
			eid := c.Store.AddEvent(store.AddEventOpts{
				Kind:        "warning",
				Title:       messages.Ev("费用查询异常", messages.ObjServer(srv.Label)),
				Detail:      fmt.Sprintf("%s 查询失败：%s；%s，恢复后自动更新", stamp, brief, retry),
				Level:       "warning",
				ServerID:    srv.ID,
				Status:      "running",
				PendingKind: "billing_error",
			})
			c.Store.AddEventProgress(eid, fmt.Sprintf("第 1 次失败：%s", brief), false)
			c.Store.AddEventProgress(eid, billingErrTip, true)
			return
		}
		count := c.Store.BumpFlag(key)
		c.Store.UpdateEvent(ev.ID, "", fmt.Sprintf("%s 仍失败（连续 %d 次）：%s；%s", stamp, count, brief, retry), "", "")
		if billingErrMilestones[count] {
			c.Store.AddEventProgress(ev.ID, fmt.Sprintf("第 %d 次失败：%s", count, brief), false)
		}
		return
	}

	age := c.Store.FlagAge(key)
	if age < 0 {
		return
	}
	count := c.Store.FlagValue(key)
	c.Store.ClearFlag(key)

	ev, _ := c.Store.PendingEvent(srv.ID, "billing_error")
	if ev == nil {
		return
	}
	minutes := max(1, int(math.Round(age/60.0)))
	c.Store.AddEventProgress(ev.ID, "已恢复", false)
	c.Store.UpdateEvent(
		ev.ID,
		messages.Ev("费用查询已恢复", messages.ObjServer(srv.Label)),
		fmt.Sprintf("%s 已恢复（此前连续失败 %d 次，持续约 %d 分钟）", stamp, count, minutes),
		"",
		"info",
	)
	c.Store.FinishEvent(ev.ID, "done", "")
}

func (c *Coordinator) CloseOrphanBillingErrors(monitored map[int64]bool) {
	events, err := c.Store.RunningPendingEvents("billing_error")
	if err != nil {
		return
	}
	for _, ev := range events {
		if ev.ServerID == 0 || !monitored[ev.ServerID] {
			if ev.ServerID != 0 {
				c.Store.ClearFlag(fmt.Sprintf("billing_err:%d", ev.ServerID))
			}
			c.Store.UpdateEvent(ev.ID, "", "", "", "info")
			c.Store.FinishEvent(ev.ID, "done", "对象已不在监控中，费用告警自动收尾")
		}
	}
}
