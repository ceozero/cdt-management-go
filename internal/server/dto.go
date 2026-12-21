package server

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/store"
)

var settingLabels = map[string]string{
	"theme":                   "外观主题",
	"skin":                    "界面皮肤",
	"timezone":                "时区",
	"traffic_threshold_pct":   "流量阈值",
	"reconcile_interval":      "同步间隔",
	"reconcile_offset":        "巡检起始秒",
	"public_url":              "对外访问地址",
	"daily_report_enabled":    "每日汇总",
	"daily_report_time":       "汇总时间",
	"notify_on_shift":         "联合换班通知",
	"notify_on_balance":       "流量均衡通知",
	"notify_on_balance_error": "流量均衡异常通知",
	"notify_on_failover":      "故障转移通知",
	"notify_on_recovery":      "抢占恢复通知",
	"notify_on_breaker":       "全局熔断通知（全部成员）",
	"notify_on_limit_stop":    "超限停机通知（单台）",
	"notify_on_error":              "异常通知",
	"notify_on_keepalive":          "保活通知",
	"notify_on_login":              "异常登录通知",
	"notify_on_spike":              "流量突增通知",
	"notify_on_billing_alert": "账单与余额预警通知",
	"traffic_spike_gb_ph":     "流速突增预警线",
	"preempt_advance_switch":  "抢占预告提前换班",
	"billing_low_balance_cny": "国内站余额预警线",
	"billing_low_balance_usd": "国际站余额预警线",
	"billing_cost_limit":      "全局单机月账单上限",
	"ddns_enabled":            "DDNS 开关",
	"ddns_provider":           "DDNS 服务商",
	"ddns_cf_auth_mode":       "DDNS 认证方式",
	"ddns_cf_email":           "DDNS 账号",
	"ddns_cf_token":           "DDNS Token",
	"ddns_cf_key":             "DDNS Global Key",
	"ddns_zone_id":            "Zone ID",
	"ddns_record":             "默认域名",
	"ddns_records":            "DDNS 记录名",
	"ddns_ttl":                "TTL",
	"ddns_proxied":            "CDN 代理",
	"billing_enabled":         "费用查询",
	"billing_interval":        "费用查询间隔",
	"notify_tg_enabled":       "Telegram 开关",
	"notify_tg_token":         "Telegram Token",
	"notify_tg_chat_id":       "Telegram Chat",
	"notify_tg_proxy":         "Telegram 代理",
	"notify_mail_enabled":     "邮件开关",
	"notify_mail_host":        "SMTP 主机",
	"notify_mail_port":        "SMTP 端口",
	"notify_mail_security":    "SMTP 加密",
	"notify_mail_username":    "SMTP 账号",
	"notify_mail_password":    "SMTP 密码",
	"notify_mail_to":          "收件人",
	"notify_wh_enabled":       "Webhook 开关",
	"notify_wh_url":           "Webhook 地址",
	"notify_wh_method":        "Webhook 方法",
	"notify_wh_body":             "Webhook 请求体",
	"notify_wh_headers":          "Webhook 请求头",
	"notify_bark_enabled":        "Bark 开关",
	"notify_bark_url":            "Bark 地址",
	"notify_bark_device_key":     "Bark 设备密钥",
	"notify_bark_group":          "Bark 分组",
	"notify_bark_sound":          "Bark 铃声",
	"notify_bark_basic_username": "Bark 认证账号",
	"notify_bark_basic_password": "Bark 认证密码",
	"admin_username":             "用户名",
	"admin_password":             "登录密码",
}

// Internal state & personal appearance toggles do not spam "配置已更新" events.
var settingLabelsSkip = map[string]bool{
	"session_epoch":       true,
	"initialized":         true,
	"privacy_mask":        true,
	"theme":               true,
	"skin":                true,
	"totp_enabled":        true,
	"totp_secret":         true,
	"totp_recovery_codes": true,
	"last_login_ip":       true,
}

func formatSettingLabels(keys []string) string {
	var filtered []string
	for _, k := range keys {
		if !settingLabelsSkip[k] {
			filtered = append(filtered, k)
		}
	}
	sort.Strings(filtered)
	names := make([]string, len(filtered))
	for i, k := range filtered {
		if lbl, ok := settingLabels[k]; ok {
			names[i] = lbl
		} else {
			names[i] = k
		}
	}
	if len(names) > 8 {
		return strings.Join(names[:8], "、") + fmt.Sprintf(" 等 %d 项", len(names))
	}
	return strings.Join(names, "、")
}

func (s *Server) serializeServerSummary(
	srv store.Server,
	managed map[int64]*engine.ManagedInfo,
	dnsMap map[int64][]string,
	cfg map[string]string,
	eipStates map[string]store.EIPSummary,
) map[string]any {
	quota := store.FiniteGB(srv.QuotaGB, 0)
	denom := quota
	if denom <= 0 {
		denom = 1
	}
	var trafficPct any
	var trafficUsed any
	if srv.TrafficUsed != nil {
		u := store.FiniteGB(*srv.TrafficUsed, 0)
		trafficUsed = u
		trafficPct = math.Round((u/denom*100)*100) / 100
	}
	instSt := srv.InstanceStatus
	if instSt == "" {
		instSt = "Unknown"
	}
	var owner any
	if managed != nil {
		if m, ok := managed[srv.ID]; ok && m != nil {
			owner = m
		}
	}
	var recs []string
	if dnsMap != nil {
		recs = dnsMap[srv.ID]
	}
	var eipVal any
	if eipStates != nil {
		key := strings.TrimSpace(srv.RegionID) + ":" + strings.TrimSpace(srv.InstanceID)
		if st, ok := eipStates[key]; ok {
			eipVal = st
		}
	}
	return map[string]any{
		"id":                   srv.ID,
		"label":                srv.Label,
		"access_key_masked":    srv.AccessKeyMasked,
		"access_key_id_masked": srv.AccessKeyIDMasked,
		"region_id":            srv.RegionID,
		"site":               store.NormalizeSite(srv.Site),
		"instance_id":        srv.InstanceID,
		"quota_gb":           quota,
		"threshold_gb":       store.FiniteGB(srv.ThresholdGB, 0),
		"remark":             srv.Remark,
		"traffic_used":       trafficUsed,
		"traffic_percent":    trafficPct,
		"instance_status":    instSt,
		"stop_mode":           store.NormalizeStopMode(srv.StopMode),
		"stopped_mode":        srv.StoppedMode,
		"public_ip":           srv.PublicIP,
		"ipv6_addr":           srv.IPv6Addr,
		"traffic_checked_at":  srv.TrafficCheckedAt,
		"status_checked_at":   srv.StatusCheckedAt,
		"secret_configured":   srv.SecretConfigured,
		"managed":             owner,
		"billing":             s.Coord.BillingSummaryOf(srv, cfg),
		"max_monthly_cost":    store.FiniteGB(srv.MaxMonthlyCost, 0),
		"health_check_mode":   store.NormalizeHealthMode(srv.HealthCheckMode),
		"health_check_target": srv.HealthCheckTarget,
		"health_status":       srv.HealthStatus,
		"health_fail_streak":  srv.HealthFailStreak,
		"health_checked_at":   srv.HealthCheckedAt,
		"health_detail":       srv.HealthDetail,
		"spot_reclaim_at":     srv.SpotReclaimAt,
		"dns_record":          strings.Join(recs, "、"),
		"eip":                 eipVal,
	}
}

func serializeKeepalive(k store.Keepalive, now time.Time, serverDNSMap map[int64][]string) map[string]any {
	inWin, _ := engine.KeepaliveWindow(k, now)
	var used any
	if k.TrafficUsed != nil {
		used = store.FiniteGB(*k.TrafficUsed, 0)
	}
	var recs []string
	if serverDNSMap != nil {
		recs = serverDNSMap[k.ServerID]
	}
	return map[string]any{
		"id":                k.ID,
		"server_id":         k.ServerID,
		"enabled":           k.Enabled,
		"created_at":        k.CreatedAt,
		"start_time":        k.StartTime,
		"end_time":          k.EndTime,
		"start_day":         k.StartDay,
		"end_day":           k.EndDay,
		"in_window":         inWin,
		"label":             k.Label,
		"instance_status":   k.InstanceStatus,
		"stop_mode":         k.StopMode,
		"stopped_mode":      k.StoppedMode,
		"public_ip":         k.PublicIP,
		"traffic_used":      used,
		"quota_gb":          store.FiniteGB(k.QuotaGB, 0),
		"threshold_gb":      store.FiniteGB(k.ThresholdGB, 0),
		"instance_id":       k.InstanceID,
		"region_id":         k.RegionID,
		"site":              k.Site,
		"status_checked_at": k.StatusCheckedAt,
		"dns_record":        strings.Join(recs, "、"),
	}
}

func (s *Server) serializeShiftGroup(
	g store.ShiftGroup,
	cfg map[string]string,
	nowTS float64,
	managed map[int64]*engine.ManagedInfo,
	books *engine.RecordBooks,
	serversByID map[int64]store.Server,
	eipStates map[string]store.EIPSummary,
) map[string]any {
	g.Timezone = cfg["timezone"]
	active := engine.ActiveMembers(g)
	dutyMember, shiftStart, ok := s.Coord.ActualDuty(g, nowTS)
	var dutyID int64
	if ok && dutyMember != nil {
		dutyID = dutyMember.ServerID
	}
	var run *store.ShiftRun
	if ok {
		run, _ = s.Store.GetShiftRun(g.ID, strconv.FormatInt(shiftStart, 10))
	}
	nextSw, _ := s.Coord.NextSwitchAt(g, nowTS)

	var srvDNSMap map[int64][]string
	var grpDNS []string
	if books != nil {
		srvDNSMap = books.Servers
		grpDNS = books.Groups[g.ID]
	}

	memberPayload := make([]map[string]any, 0, len(g.Members))
	for _, m := range g.Members {
		var srvObj any
		if srv, exists := serversByID[m.ServerID]; exists {
			srvObj = s.serializeServerSummary(srv, managed, srvDNSMap, cfg, eipStates)
		}
		memberPayload = append(memberPayload, map[string]any{
			"id":          m.ID,
			"server_id":   m.ServerID,
			"position":    m.Position,
			"hours":       store.FiniteGB(m.Hours, 0),
			"days":        m.Days,
			"span_label":  s.Coord.MemberSpanLabel(g, m, nowTS),
			"slot_name":   m.SlotName,
			"start_time":  m.StartTime,
			"end_time":    m.EndTime,
			"enabled":     m.Enabled,
			"is_duty":     m.ServerID == dutyID && dutyID > 0,
			"server":      srvObj,
		})
	}

	cycleHours := 0.0
	for _, m := range active {
		cycleHours += m.Hours
	}
	cycleHours = math.Round(cycleHours*100) / 100

	phase := engine.PhasePending
	note := ""
	var updatedAt int64
	if run != nil {
		if run.Phase != "" {
			phase = run.Phase
		}
		note = run.Note
		updatedAt = run.UpdatedAt
	}
	phaseLabel := engine.PhaseLabels[phase]
	if phaseLabel == "" {
		phaseLabel = "待执行"
	}

	state := engine.GroupBadgeState(g, run, dutyMember, active, serversByID)
	stateLabel := engine.GroupStateLabels[state]
	if stateLabel == "" {
		stateLabel = "状态未知"
	}

	cycle := g.Cycle
	if cycle == "" {
		cycle = "day"
	}

	return map[string]any{
		"id":               g.ID,
		"name":             g.Name,
		"enabled":          g.Enabled,
		"failover_enabled": g.FailoverEnabled,
		"cycle":            cycle,
		"ddns_record":      strings.Join(grpDNS, "、"),
		"anchor_at":        g.AnchorAt,
		"cycle_hours":      cycleHours,
		"members":          memberPayload,
		"duty_server_id":   dutyID,
		"shift_started_at": shiftStart,
		"next_switch_at":   nextSw,
		"phase":            phase,
		"phase_label":      phaseLabel,
		"state":            state,
		"state_label":      stateLabel,
		"note":             note,
		"updated_at":       updatedAt,
		"current_index":    s.Coord.CurrentMemberIndex(g, nowTS),
	}
}

func configFromDraft(saved map[string]string, payload map[string]any) map[string]string {
	cfg := make(map[string]string, len(saved)+8)
	for k, v := range saved {
		cfg[k] = v
	}
	putStr := func(key string, val any) {
		if val != nil {
			cfg[key] = fmt.Sprint(val)
		}
	}
	putBool := func(key string, val any) {
		if val == nil {
			return
		}
		if asBool(val, false) {
			cfg[key] = "1"
		} else {
			cfg[key] = "0"
		}
	}

	putStr("timezone", payload["timezone"])
	putStr("public_url", payload["public_url"])
	putStr("traffic_threshold_pct", payload["traffic_threshold_pct"])
	putStr("reconcile_interval", payload["reconcile_interval"])
	putBool("billing_enabled", payload["billing_enabled"])
	putBool("daily_report_enabled", payload["daily_report_enabled"])
	putStr("daily_report_time", payload["daily_report_time"])
	for _, k := range []string{
		"notify_on_shift",
		"notify_on_failover",
		"notify_on_balance",
		"notify_on_balance_error",
		"notify_on_recovery",
		"notify_on_breaker",
		"notify_on_limit_stop",
		"notify_on_error",
		"notify_on_keepalive",
		"notify_on_login",
	} {
		putBool(k, payload[k])
	}

	if ddnsMap, ok := payload["ddns"].(map[string]any); ok {
		putBool("ddns_enabled", ddnsMap["enabled"])
		putStr("ddns_cf_auth_mode", ddnsMap["cf_auth_mode"])
		putStr("ddns_cf_email", ddnsMap["cf_email"])
		putStr("ddns_zone_id", ddnsMap["zone_id"])
		putStr("ddns_ttl", ddnsMap["ttl"])
		putBool("ddns_proxied", ddnsMap["proxied"])
		if recs, ok := ddnsMap["records"].([]any); ok {
			var strs []string
			for _, item := range recs {
				if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
					strs = append(strs, s)
				}
			}
			b, _ := json.Marshal(strs)
			cfg["ddns_records"] = string(b)
		}
		if tok := strings.TrimSpace(asString(ddnsMap["cf_token"])); tok != "" {
			cfg["ddns_cf_token"] = tok
		}
		if key := strings.TrimSpace(asString(ddnsMap["cf_key"])); key != "" {
			cfg["ddns_cf_key"] = key
		}
	}

	if tgMap, ok := payload["telegram"].(map[string]any); ok {
		putBool("notify_tg_enabled", tgMap["enabled"])
		putStr("notify_tg_chat_id", tgMap["chat_id"])
		putStr("notify_tg_proxy", tgMap["proxy"])
		if tok := strings.TrimSpace(asString(tgMap["token"])); tok != "" {
			cfg["notify_tg_token"] = tok
		}
	}

	if mailMap, ok := payload["email"].(map[string]any); ok {
		putBool("notify_mail_enabled", mailMap["enabled"])
		putStr("notify_mail_host", mailMap["host"])
		putStr("notify_mail_port", mailMap["port"])
		putStr("notify_mail_security", mailMap["security"])
		putStr("notify_mail_username", mailMap["username"])
		putStr("notify_mail_to", mailMap["to"])
		if pw := asString(mailMap["password"]); pw != "" {
			cfg["notify_mail_password"] = pw
		}
	}

	if whMap, ok := payload["webhook"].(map[string]any); ok {
		putBool("notify_wh_enabled", whMap["enabled"])
		putStr("notify_wh_url", whMap["url"])
		putStr("notify_wh_method", whMap["method"])
		putStr("notify_wh_body", whMap["body"])
		if hdr := strings.TrimSpace(asString(whMap["headers"])); hdr != "" {
			cfg["notify_wh_headers"] = hdr
		}
	}

	if barkMap, ok := payload["bark"].(map[string]any); ok {
		putBool("notify_bark_enabled", barkMap["enabled"])
		putStr("notify_bark_url", barkMap["url"])
		putStr("notify_bark_group", barkMap["group"])
		putStr("notify_bark_sound", barkMap["sound"])
		putStr("notify_bark_basic_username", barkMap["basic_username"])
		if dk := strings.TrimSpace(asString(barkMap["device_key"])); dk != "" {
			cfg["notify_bark_device_key"] = dk
		}
		if bp := asString(barkMap["basic_password"]); bp != "" {
			cfg["notify_bark_basic_password"] = bp
		}
	}

	return cfg
}

// JSON payload parsing helpers

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func asBool(v any, def bool) bool {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		low := strings.ToLower(strings.TrimSpace(x))
		return low == "1" || low == "true" || low == "yes"
	default:
		return def
	}
}

func asIntStrict(v any, label string) (int, error) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x {
			return 0, store.Validationf("%s应为整数", label)
		}
		return int(x), nil
	case int:
		return x, nil
	case int64:
		return int(x), nil
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			return 0, store.Validationf("%s应为整数", label)
		}
		return int(i), nil
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0, store.Validationf("%s应为整数", label)
		}
		return i, nil
	default:
		return 0, store.Validationf("%s应为整数", label)
	}
}

func asFloatStrict(v any, label string) (float64, error) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, store.Validationf("%s必须是有限数字", label)
		}
		return x, nil
	case int:
		return float64(x), nil
	case int64:
		return float64(x), nil
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, store.Validationf("%s必须是数字", label)
		}
		return f, nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, store.Validationf("%s必须是数字", label)
		}
		return f, nil
	default:
		return 0, store.Validationf("%s必须是数字", label)
	}
}
