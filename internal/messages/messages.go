package messages

import (
	"fmt"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	Sep = "━━━━━━━━━━━━━━━" // 15 heavy horizontal bars (U+2501)

	ScopeGroup     = "换班组"
	ScopeBalance   = "均衡组"
	ScopeKeepalive = "单机保活"
	ScopeIdle      = "闲散手动"
)

type Message struct {
	Kind  string
	Title string
	HTML  string
	Text  string
}

var (
	htmlTagRe = regexp.MustCompile(`<[^>]+>`)

	ModeLabels = map[string]string{
		"StopCharging":   "节省停机",
		"KeepCharging":   "普通停机",
		"Stop":           "普通停机",
		"Not-applicable": "普通停机",
	}

	StatusLabels = map[string]string{
		"Running":  "运行中",
		"Stopped":  "已停机",
		"Starting": "启动中",
		"Stopping": "停止中",
		"Pending":  "等待中",
	}

	CurrencySigns = map[string]string{
		"CNY": "¥",
		"USD": "$",
		"HKD": "HK$",
		"JPY": "JP¥",
		"EUR": "€",
		"GBP": "£",
	}

	RegionLabels = map[string]string{
		"cn-qingdao":     "华北 1（青岛）",
		"cn-beijing":     "华北 2（北京）",
		"cn-zhangjiakou": "华北 3（张家口）",
		"cn-huhehaote":   "华北 5（呼和浩特）",
		"cn-wulanchabu":  "华北 6（乌兰察布）",
		"cn-hangzhou":    "华东 1（杭州）",
		"cn-shanghai":    "华东 2（上海）",
		"cn-nanjing":     "华东 5（南京-本地地域）",
		"cn-fuzhou":      "华东 6（福州-本地地域）",
		"cn-shenzhen":    "华南 1（深圳）",
		"cn-heyuan":      "华南 2（河源）",
		"cn-guangzhou":   "华南 3（广州）",
		"cn-chengdu":     "西南 1（成都）",
		"cn-wuhan-lr":    "华中 1（武汉-本地地域）",
		"cn-hongkong":    "中国香港",
		"cn-macau":       "中国澳门",
		"ap-southeast-1": "新加坡",
		"ap-southeast-2": "澳大利亚（悉尼）",
		"ap-southeast-3": "马来西亚（吉隆坡）",
		"ap-southeast-5": "印度尼西亚（雅加达）",
		"ap-southeast-6": "菲律宾（马尼拉）",
		"ap-southeast-7": "泰国（曼谷）",
		"ap-southeast-8": "马来西亚（柔佛）",
		"ap-northeast-1": "日本（东京）",
		"ap-northeast-2": "韩国（首尔）",
		"ap-south-1":     "印度（孟买）",
		"eu-central-1":   "德国（法兰克福）",
		"eu-west-1":      "英国（伦敦）",
		"us-west-1":      "美国（硅谷）",
		"us-east-1":      "美国（弗吉尼亚）",
		"na-south-1":     "墨西哥",
		"sa-east-1":      "巴西（圣保罗）",
		"me-east-1":      "阿联酋（迪拜）",
		"me-central-1":   "沙特阿拉伯（利雅得）",
	}
)

func StripHTML(s string) string {
	return htmlTagRe.ReplaceAllString(s, "")
}

func makeMessage(kind, titleHTML, title, body string) Message {
	raw := titleHTML + "\n\n" + body
	return Message{
		Kind:  kind,
		Title: title,
		HTML:  raw,
		Text:  StripHTML(raw),
	}
}

func titledMessage(kind, emoji, title, body string) Message {
	return makeMessage(kind, fmt.Sprintf("%s <b>%s</b>", emoji, html.EscapeString(title)), title, body)
}

func ModeLabel(mode string) string {
	m := strings.TrimSpace(mode)
	if m == "" {
		return ""
	}
	if lbl, ok := ModeLabels[m]; ok {
		return lbl
	}
	return m
}

func StopPhrase(mode string, prefix ...string) string {
	p := "已"
	if len(prefix) > 0 {
		p = prefix[0]
	}
	if lbl := ModeLabel(mode); lbl != "" {
		return p + lbl
	}
	return p + "停机"
}

func StatusSuffix(status, stoppedMode string) string {
	st := strings.TrimSpace(status)
	if st == "" {
		return ""
	}
	if st == "Running" {
		return "（运行中）"
	}
	if st == "Stopped" {
		if lbl := ModeLabel(stoppedMode); lbl != "" {
			return "（" + lbl + "）"
		}
		return "（已停机）"
	}
	if lbl, ok := StatusLabels[st]; ok {
		return "（" + lbl + "）"
	}
	return ""
}

func ResultLabel(status, stoppedMode string) string {
	st := strings.TrimSpace(status)
	if st == "" {
		return "已完成"
	}
	if st == "Running" {
		return "运行中"
	}
	if st == "Stopped" {
		if lbl := ModeLabel(stoppedMode); lbl != "" {
			return "已停止（" + lbl + "）"
		}
		return "已停止"
	}
	if lbl, ok := StatusLabels[st]; ok {
		return lbl
	}
	return st
}

func normMode(s store.Server) string {
	m := strings.TrimSpace(s.StoppedMode)
	if m == "" {
		return "-"
	}
	if m == "Not-applicable" {
		return "KeepCharging"
	}
	return m
}

func statusTextOf(s store.Server) string {
	st := strings.TrimSpace(s.InstanceStatus)
	if st == "" {
		st = "Unknown"
	}
	if st == "Running" {
		return "Running"
	}
	m := normMode(s)
	if m != "" && m != "-" {
		return fmt.Sprintf("%s (%s)", st, m)
	}
	return st
}

func stateIcon(s store.Server) string {
	if s.InstanceStatus == "Running" {
		return "🟢"
	}
	return "⚪"
}

func StandbyIcon(s store.Server) string {
	if s.InstanceStatus == "Running" {
		return "🔵"
	}
	return "⚪"
}

func StopTail(servers []store.Server) string {
	modes := make(map[string]bool)
	var only string
	for _, s := range servers {
		m := normMode(s)
		modes[m] = true
		only = m
	}
	if modes["-"] || modes[""] || len(modes) == 0 {
		return "均已停机"
	}
	if len(modes) == 1 {
		if modes["StopCharging"] {
			return "均已节省停机"
		}
		return "均已" + ModeLabel(only)
	}
	return "均已停机"
}

func StopClaim(s store.Server, modeOverride string, prefix ...string) string {
	p := "已"
	if len(prefix) > 0 {
		p = prefix[0]
	}
	m := modeOverride
	if m == "" {
		m = s.StoppedMode
	}
	if s.InstanceStatus == "Stopped" {
		actual := s.StoppedMode
		if actual == "" {
			actual = m
		}
		return StopPhrase(actual, p)
	}
	if lbl := ModeLabel(m); lbl != "" {
		return "已下发" + lbl + "指令"
	}
	return "已下发停机指令"
}

func StopSummary(servers []store.Server) string {
	if len(servers) == 0 {
		return "已下发停机指令"
	}
	var done, rest []store.Server
	for _, s := range servers {
		if s.InstanceStatus == "Stopped" {
			done = append(done, s)
		} else {
			rest = append(rest, s)
		}
	}
	if len(done) == len(servers) {
		return StopTail(servers)
	}
	moving := true
	for _, r := range rest {
		if r.InstanceStatus != "Stopping" && r.InstanceStatus != "Pending" && r.InstanceStatus != "Starting" {
			moving = false
			break
		}
	}
	if len(done) == 0 {
		if moving {
			return "已下发停机指令，等待停机到位"
		}
		return "停机未完成"
	}
	stateWord := "未停机"
	if moving {
		stateWord = "停机中"
	}
	return fmt.Sprintf("%d 台已停机，%d 台%s", len(done), len(rest), stateWord)
}

func ScopeTag(groupName, scope, note string) string {
	label := scope
	if scope == "" || scope == ScopeKeepalive || scope == ScopeIdle {
		label = ScopeGroup
	}
	inner := scope
	if inner == "" {
		inner = ScopeGroup
	}
	if groupName != "" {
		inner = label + "：" + groupName
	}
	if note != "" {
		inner = inner + "，" + note
	}
	return "（" + inner + "）"
}

func TitleOf(event, groupName, scope, note string) string {
	return "CDT " + event + "报告" + ScopeTag(groupName, scope, note)
}

func Ev(conclusion string, obj ...string) string {
	target := ""
	if len(obj) > 0 {
		target = obj[0]
	}
	if target == "" {
		target = "系统"
	}
	return fmt.Sprintf("%s（%s）", conclusion, target)
}

func ObjServer(label string) string {
	if label == "" {
		return "—"
	}
	return label
}

func ObjGroup(name string) string {
	if name == "" {
		name = "—"
	}
	return "换班组：" + name
}

func ObjBalance(name string) string {
	if name == "" {
		name = "—"
	}
	return "均衡组：" + name
}

func ObjDuty(name, label string) string {
	if name == "" {
		name = "—"
	}
	if label == "" {
		label = "—"
	}
	return fmt.Sprintf("换班组：%s，当班 %s", name, label)
}

func ObjMember(name, label string) string {
	if name == "" {
		name = "—"
	}
	if label == "" {
		label = "—"
	}
	return fmt.Sprintf("换班组：%s，成员 %s", name, label)
}

func ObjBalanceDuty(name, label string) string {
	if name == "" {
		name = "—"
	}
	if label == "" {
		label = "—"
	}
	return fmt.Sprintf("均衡组：%s，当班 %s", name, label)
}

func ObjBalanceMember(name, label string) string {
	if name == "" {
		name = "—"
	}
	if label == "" {
		label = "—"
	}
	return fmt.Sprintf("均衡组：%s，成员 %s", name, label)
}

func ShiftPeriod(slotName, start, end string) string {
	slotName = strings.TrimSpace(slotName)
	start = strings.TrimSpace(start)
	end = strings.TrimSpace(end)
	if start == "" && end == "" {
		if slotName != "" {
			return slotName
		}
		return "—"
	}
	if end == "" {
		if slotName != "" {
			return fmt.Sprintf("%s（%s）", slotName, start)
		}
		return start
	}
	if end == "00:00" && start != "00:00" {
		end = "24:00"
	}
	span := start + "–" + end
	if slotName != "" {
		return fmt.Sprintf("%s（%s）", slotName, span)
	}
	return span
}

func escLabel(s store.Server) string {
	if s.Label == "" {
		return "—"
	}
	return html.EscapeString(s.Label)
}

func escInst(s store.Server) string {
	if s.InstanceID == "" {
		return "—"
	}
	return html.EscapeString(s.InstanceID)
}

func fmtIP(s store.Server) string {
	ip := strings.TrimSpace(s.PublicIP)
	if ip == "" {
		return "N/A"
	}
	return html.EscapeString(ip)
}

func fmtRegion(s store.Server) string {
	r := strings.TrimSpace(s.RegionID)
	if r == "" {
		return "-"
	}
	if lbl, ok := RegionLabels[r]; ok {
		return lbl
	}
	return r
}

func usedVal(s store.Server) float64 {
	if s.TrafficUsed == nil || math.IsNaN(*s.TrafficUsed) || math.IsInf(*s.TrafficUsed, 0) {
		return 0
	}
	return *s.TrafficUsed
}

func thresholdText(s store.Server) string {
	if s.ThresholdGB <= 0 || math.IsNaN(s.ThresholdGB) || math.IsInf(s.ThresholdGB, 0) {
		return ""
	}
	txt := fmt.Sprintf("%.2f", s.ThresholdGB)
	txt = strings.TrimRight(txt, "0")
	txt = strings.TrimRight(txt, ".")
	return txt
}

func usedLine(s store.Server) string {
	line := fmt.Sprintf("┃ 📈 已用：%.2f GB", usedVal(s))
	if th := thresholdText(s); th != "" {
		line += fmt.Sprintf("（阈值 %s GB）", th)
	}
	return line
}

func TrafficLine(s store.Server) string {
	if s.TrafficUsed == nil || math.IsNaN(*s.TrafficUsed) || math.IsInf(*s.TrafficUsed, 0) {
		return "┃ 📈 流量：—"
	}
	return fmt.Sprintf("┃ 📈 流量：%.2f GB", *s.TrafficUsed)
}

func fmtMoney(amount *float64, currency string) string {
	if amount == nil || math.IsNaN(*amount) || math.IsInf(*amount, 0) {
		return "—"
	}
	cur := strings.ToUpper(strings.TrimSpace(currency))
	sign := ""
	if cur != "" {
		if s, ok := CurrencySigns[cur]; ok {
			sign = s
		} else {
			sign = cur + " "
		}
	}
	return fmt.Sprintf("%s%.2f", sign, *amount)
}

func joinBlocks(parts []string) string {
	return strings.Join(parts, "\n"+Sep+"\n") + "\n" + Sep
}

func RunningBlock(heading string, s store.Server, ddnsStatus, statusText, icon string) string {
	if statusText == "" {
		statusText = "Running"
	}
	if icon == "" {
		icon = "🟢"
	}
	return strings.Join([]string{
		fmt.Sprintf("%s <b>%s </b>", icon, heading),
		fmt.Sprintf("┃ 🏷 别名：%s", escLabel(s)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
		fmt.Sprintf("┃ ☁️ DDNS：%s", html.EscapeString(ddnsStatus)),
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
		TrafficLine(s),
		fmt.Sprintf("┃ %s 状态：%s", icon, statusText),
	}, "\n")
}

func StoppedBlock(heading string, s store.Server, statusText, icon string) string {
	if icon == "" {
		icon = "⚪"
	}
	return strings.Join([]string{
		fmt.Sprintf("%s <b>%s </b>", icon, heading),
		fmt.Sprintf("┃ 🏷 别名：%s", escLabel(s)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
		TrafficLine(s),
		fmt.Sprintf("┃ %s 状态：%s", icon, statusText),
	}, "\n")
}

func breakerBlock(s store.Server) string {
	return strings.Join([]string{
		fmt.Sprintf("🖥 %s", escLabel(s)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
		usedLine(s),
		fmt.Sprintf("┃ %s 状态：%s", stateIcon(s), statusTextOf(s)),
	}, "\n")
}

// ---------------------------------------------------------------------------
// 13 Notification Message Builders
// ---------------------------------------------------------------------------

func ShiftDone(duty store.Server, stopped []store.Server, period, ddnsStatus, groupName string, delayed, manual bool) Message {
	var title string
	if delayed {
		title = TitleOf("换班成功", groupName, ScopeGroup, "延迟恢复")
	} else if manual {
		title = TitleOf("手动换班完成", groupName, ScopeGroup, "")
	} else {
		title = TitleOf("换班完成", groupName, ScopeGroup, "")
	}
	parts := make([]string, 0, 1+len(stopped))
	parts = append(parts, RunningBlock("运行账号", duty, ddnsStatus, "Running", "🟢"))
	for _, s := range stopped {
		parts = append(parts, StoppedBlock("停止账号", s, statusTextOf(s), "⚪"))
	}
	body := fmt.Sprintf("🕒 <b>当前班次</b>：%s\n%s\n%s", html.EscapeString(period), Sep, joinBlocks(parts))
	return titledMessage("shift_done", "✅", title, body)
}

func ShiftFailover(duty store.Server, over, standby []store.Server, ddnsStatus, groupName, reason string) Message {
	stall := reason == "stall"
	cause := "当班实例流量超限"
	takenLabel := "超限账号"
	if stall {
		cause = "当班实例疑被抢占，保活超时"
		takenLabel = "离线账号"
	}
	parts := make([]string, 0, 1+len(over)+len(standby))
	parts = append(parts, RunningBlock("接替账号", duty, ddnsStatus, "Running", "🟢"))
	for _, s := range over {
		parts = append(parts, StoppedBlock(takenLabel, s, statusTextOf(s), "⚪"))
	}
	for _, s := range standby {
		parts = append(parts, StoppedBlock("停止账号", s, statusTextOf(s), "⚪"))
	}
	body := fmt.Sprintf("📢 <b>故障转移</b>：%s，已启用备用实例。\n%s\n%s", cause, Sep, joinBlocks(parts))
	return titledMessage("shift_failover", "⚠️", TitleOf("故障转移", groupName, ScopeGroup, ""), body)
}

func BalanceSwitch(duty store.Server, members []store.Server, ddnsStatus, groupName string, prev *store.Server, manual bool, reason string) Message {
	evName := "均衡完成"
	if manual {
		evName = "手动均衡完成"
	}
	title := TitleOf(evName, groupName, ScopeBalance, "")

	seen := map[int64]bool{duty.ID: true}
	parts := []string{RunningBlock("当班账号", duty, ddnsStatus, statusTextOf(duty), stateIcon(duty))}
	for _, m := range members {
		if seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		row := m
		if prev != nil && prev.ID == m.ID {
			row = *prev
		}
		parts = append(parts, StoppedBlock("待机账号", row, statusTextOf(row), StandbyIcon(row)))
	}

	var cause string
	switch {
	case manual:
		cause = "手动触发，已切到当前累计流量最少的成员"
	case reason == "first" || reason == "new":
		cause = "首次指派，已指向累计用量最少的成员"
	default:
		cause = "当班成员累计用量领先，已切到流量最少的成员"
	}
	body := fmt.Sprintf("📊 <b>流量均衡</b>：%s。\n%s\n%s", cause, Sep, joinBlocks(parts))
	return titledMessage("balance_switch", "✅", title, body)
}

func BalanceFailover(duty store.Server, over, members []store.Server, ddnsStatus, groupName, reason string) Message {
	stall := reason == "stall"
	cause := "当班实例流量超限"
	takenLabel := "超限账号"
	if stall {
		cause = "当班实例疑被抢占，多次拉起未成功"
		takenLabel = "离线账号"
	}
	seen := map[int64]bool{duty.ID: true}
	parts := []string{RunningBlock("当班账号", duty, ddnsStatus, statusTextOf(duty), stateIcon(duty))}
	for _, s := range over {
		if seen[s.ID] {
			continue
		}
		seen[s.ID] = true
		parts = append(parts, StoppedBlock(takenLabel, s, statusTextOf(s), StandbyIcon(s)))
	}
	for _, m := range members {
		if seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		parts = append(parts, StoppedBlock("待机账号", m, statusTextOf(m), StandbyIcon(m)))
	}
	body := fmt.Sprintf("📢 <b>故障转移</b>：%s，已交给当前用量最少的成员。\n%s\n%s", cause, Sep, joinBlocks(parts))
	return titledMessage("balance_failover", "⚠️", TitleOf("故障转移", groupName, ScopeBalance, ""), body)
}

func BalanceError(duty *store.Server, minutes int, groupName, reason string) Message {
	header := fmt.Sprintf("⏳ <b>均衡超时：切换指令已执行 %d 分钟，但状态未就绪。</b>", minutes)
	if reason != "" {
		header += "\n原因：" + html.EscapeString(reason)
	}
	body := header
	if duty != nil {
		s := *duty
		block := strings.Join([]string{
			"🚩 <b>应当运行账号 </b>",
			fmt.Sprintf("┃ 🏷 别名：%s", escLabel(s)),
			fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
			fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
			fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
			TrafficLine(s),
			fmt.Sprintf("┃ %s 状态：%s", stateIcon(s), statusTextOf(s)),
		}, "\n")
		body = header + "\n\n" + joinBlocks([]string{block})
	}
	return titledMessage("balance_error", "⚠️", TitleOf("均衡异常", groupName, ScopeBalance, ""), body)
}

func BalanceExhausted(servers []store.Server, groupName, note string) Message {
	count := fmt.Sprintf("%d 台实例", len(servers))
	if len(servers) == 2 {
		count = "双实例"
	}
	tail := StopSummary(servers)
	var warn string
	if note != "" {
		warn = fmt.Sprintf("当班流量已到阈值，%s，按“全局熔断”处理，%s。", note, tail)
	} else {
		warn = fmt.Sprintf("%s流量均已到达到阈值，“全局熔断”，%s。", count, tail)
	}
	blocks := make([]string, len(servers))
	for i, s := range servers {
		blocks[i] = breakerBlock(s)
	}
	body := fmt.Sprintf("📢 <b>全局熔断</b>：%s\n%s\n%s", warn, Sep, joinBlocks(blocks))
	return titledMessage("balance_breaker", "🚨", TitleOf("全局熔断", groupName, ScopeBalance, ""), body)
}

func Breaker(servers []store.Server, groupName, note string) Message {
	count := fmt.Sprintf("%d 台实例", len(servers))
	if len(servers) == 2 {
		count = "双实例"
	}
	tail := StopSummary(servers)
	var warn string
	if note != "" {
		warn = fmt.Sprintf("当班流量已到达到阈值，%s，按“全局熔断”处理，%s。", note, tail)
	} else {
		warn = fmt.Sprintf("%s流量均已到达到阈值，“全局熔断”，%s。", count, tail)
	}
	blocks := make([]string, len(servers))
	for i, s := range servers {
		blocks[i] = breakerBlock(s)
	}
	body := fmt.Sprintf("⚠ <b>警告：%s</b>\n\n%s", warn, joinBlocks(blocks))
	return titledMessage("breaker", "🚨", TitleOf("全局熔断", groupName, ScopeGroup, ""), body)
}

func LimitStop(server store.Server, groupName, mode, scope string) Message {
	if scope == "" {
		scope = ScopeGroup
	}
	stopped := StopClaim(server, mode, "已强制")
	who := "该换班组"
	action := "立即换班"
	if scope == ScopeBalance {
		who = "该均衡组"
		action = "立即均衡"
	}
	body := fmt.Sprintf(
		"当班实例流量超限，%s没有启用故障转移，%s。\n如有需要，请开启故障转移或者去管理后台手动点击“%s”。\n\n%s\n%s",
		who, stopped, action, breakerBlock(server), Sep,
	)
	return titledMessage("limit_stop", "🚨", TitleOf("全局熔断", groupName, scope, ""), body)
}

func OverLimit(server store.Server, scope, mode string) Message {
	stopped := StopClaim(server, mode)
	paused := stopped
	if scope == ScopeKeepalive {
		paused = stopped + "，并暂停保活"
	}
	body := fmt.Sprintf(
		"流量已到阈值，%s，不再自动开机。\n流量回落到阈值以下（流量包重置或调高阈值）后自动恢复。\n\n%s\n%s",
		paused, breakerBlock(server), Sep,
	)
	return titledMessage("limit_stop", "🚨", TitleOf("超限停机", "", scope, ""), body)
}

func Recovery(server store.Server, ddnsStatus, headline, kind, groupName, scope string) Message {
	if headline == "" {
		headline = "当班实例疑被抢占，已自动恢复运行。"
	}
	if kind == "" {
		kind = "recovery"
	}
	if scope == "" {
		scope = ScopeGroup
	}
	var title string
	if kind == "keepalive" {
		title = TitleOf("抢占恢复", "", ScopeKeepalive, "")
	} else {
		title = TitleOf("抢占恢复", groupName, scope, "")
	}
	body := strings.Join([]string{
		headline,
		"",
		fmt.Sprintf("🖥 %s", escLabel(server)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(server)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(server)),
		fmt.Sprintf("┃ ☁️ DDNS：%s", html.EscapeString(ddnsStatus)),
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(server)),
		TrafficLine(server),
		"┃ 🟢 状态：Running",
		Sep,
	}, "\n")
	return titledMessage(kind, "🟢", title, body)
}

func ShiftError(duty store.Server, stopped []store.Server, minutes int, groupName, ddnsStatus string) Message {
	dutyLines := []string{
		"🚩 <b>应当运行账号 </b>",
		fmt.Sprintf("┃ 🏷 别名：%s", escLabel(duty)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(duty)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(duty)),
	}
	if ddnsStatus != "" {
		dutyLines = append(dutyLines, fmt.Sprintf("┃ ☁️ DDNS：%s", html.EscapeString(ddnsStatus)))
	}
	dutyLines = append(dutyLines,
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(duty)),
		TrafficLine(duty),
		fmt.Sprintf("┃ %s 状态：%s", stateIcon(duty), statusTextOf(duty)),
	)

	parts := make([]string, 0, 1+len(stopped))
	parts = append(parts, strings.Join(dutyLines, "\n"))
	for _, s := range stopped {
		block := strings.Join([]string{
			"🚩 <b>应当停止账号 </b>",
			fmt.Sprintf("┃ 🏷 别名：%s", escLabel(s)),
			fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
			fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
			fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
			TrafficLine(s),
			fmt.Sprintf("┃ %s 状态：%s", stateIcon(s), statusTextOf(s)),
		}, "\n")
		parts = append(parts, block)
	}
	body := fmt.Sprintf("⏳ <b>换班超时：换班指令已执行 %d 分钟，但状态未就绪。</b>\n\n%s", minutes, joinBlocks(parts))
	return titledMessage("shift_error", "⚠️", TitleOf("换班异常", groupName, ScopeGroup, ""), body)
}

func ReportBlock(s store.Server) string {
	used := usedVal(s)
	quota := s.QuotaGB
	if quota <= 0 {
		quota = store.PoolQuotaGB(s.RegionID)
	}
	remain := quota - used
	percent := 0.0
	if quota > 0 {
		percent = used / quota * 100
	}
	color := "🟢 正常"
	if percent >= 90 {
		color = "🔴 危险"
	} else if percent >= 60 {
		color = "🟡 注意"
	}
	return strings.Join([]string{
		fmt.Sprintf("🖥 %s", escLabel(s)),
		fmt.Sprintf("┃ 📦 实例：<code>%s</code>", escInst(s)),
		fmt.Sprintf("┃ 🌐 ＩＰ：%s", fmtIP(s)),
		fmt.Sprintf("┃ 📍 地域：%s", fmtRegion(s)),
		fmt.Sprintf("┃ 💰 费用：%s", fmtMoney(s.MonthlyCost, s.BillingCurrency)),
		fmt.Sprintf("┃ 💳 余额：%s", fmtMoney(s.BalanceAmount, s.BillingCurrency)),
		fmt.Sprintf("┃ 📈 流量：%.2f GB", used),
		fmt.Sprintf("┃ 💾 剩余：%.2f GB", remain),
		fmt.Sprintf("┃ 🔥 使用率：%.2f%%  %s", percent, color),
	}, "\n")
}

func DailyReport(servers []store.Server, timestamp string, brand ...string) Message {
	brandName := "CDT-Management"
	if len(brand) > 0 && strings.TrimSpace(brand[0]) != "" {
		brandName = strings.TrimSpace(brand[0])
	}
	blocks := make([]string, len(servers))
	for i, s := range servers {
		blocks[i] = ReportBlock(s)
	}
	title := brandName + " 每日报告"
	body := strings.Join(blocks, "\n\n") + "\n\n⏰ 更新时间：" + html.EscapeString(timestamp)
	return makeMessage("daily_report", "📊 <b>"+html.EscapeString(title)+"</b>", title, body)
}

func FormatFloatClean(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func TrafficSpike(s store.Server, rateGBPH, limitGBPH float64) Message {
	title := TitleOf("流量突增预警", s.Label, "实例", "")
	body := strings.Join([]string{
		fmt.Sprintf("⚡ 实例：<b>%s</b>（<code>%s</code>）", escLabel(s), escInst(s)),
		fmt.Sprintf("📈 实时流速：<b>%.2f GB/h</b>（告警线 %s GB/h）", rateGBPH, FormatFloatClean(limitGBPH)),
		fmt.Sprintf("💾 当前累计：%.2f GB / 阈值 %s GB", usedVal(s), FormatFloatClean(s.ThresholdGB)),
		"请检查是否存在异常流量消耗或代理泄露。",
	}, "\n")
	return makeMessage("traffic_spike", "⚡ <b>"+html.EscapeString(title)+"</b>", title, body)
}

func LowBalance(s store.Server, balance, threshold float64, currency string) Message {
	title := TitleOf("账户余额不足", s.Label, "实例", "")
	balPtr := &balance
	thPtr := &threshold
	body := strings.Join([]string{
		fmt.Sprintf("💳 关联实例：<b>%s</b>（<code>%s</code>）", escLabel(s), escInst(s)),
		fmt.Sprintf("⚠️ 可用余额：<b>%s</b>（低于预警线 %s）", fmtMoney(balPtr, currency), fmtMoney(thPtr, currency)),
		"请及时充值以免按量/抢占实例欠费停机。",
	}, "\n")
	return makeMessage("billing_alert", "💳 <b>"+html.EscapeString(title)+"</b>", title, body)
}

func CostBreaker(s store.Server, cost, limit float64, currency, mode string) Message {
	title := TitleOf("月账单熔断停机", s.Label, "实例", "")
	costPtr := &cost
	limPtr := &limit
	body := strings.Join([]string{
		fmt.Sprintf("🛑 实例：<b>%s</b>（<code>%s</code>）", escLabel(s), escInst(s)),
		fmt.Sprintf("💰 当月费用：<b>%s</b>（触达熔断上限 %s）", fmtMoney(costPtr, currency), fmtMoney(limPtr, currency)),
		fmt.Sprintf("🔒 动作：已执行%s", html.EscapeString(StopPhrase(mode))),
	}, "\n")
	return makeMessage("cost_breaker", "🛑 <b>"+html.EscapeString(title)+"</b>", title, body)
}

type EIPReplaceOpts struct {
	Event      string
	Label      string
	Success    bool
	InstanceID string
	RegionID   string
	FromIP     string
	ToIP       string
	IP         string
	DDNS       string
	Bandwidth  string
	PeerLabel  string
	PeerIP     string
	PeerState  string
	Reason     string
	Warning    string
}

// EIPReplace builds the unified notification card for IP replacement, rollback, and old-IP release.
func EIPReplace(opts EIPReplaceOpts) Message {
	icon := "✅"
	if !opts.Success {
		icon = "⚠️"
	}
	lbl := strings.TrimSpace(opts.Label)
	if lbl == "" {
		lbl = "—"
	}
	title := fmt.Sprintf("CDT %s报告（实例：%s）", opts.Event, lbl)

	var lines []string
	if !opts.Success {
		reason := strings.TrimSpace(opts.Reason)
		if reason == "" {
			reason = "未知原因"
		}
		lines = append(lines, fmt.Sprintf("❌ <b>%s</b>", html.EscapeString(reason)), "")
	} else if opts.FromIP != "" && opts.ToIP != "" {
		lines = append(lines, fmt.Sprintf("🌐 <b>%s → %s</b>", html.EscapeString(opts.FromIP), html.EscapeString(opts.ToIP)), "")
	}
	lines = append(lines, fmt.Sprintf("🖥 %s", html.EscapeString(lbl)))
	if opts.InstanceID != "" {
		lines = append(lines, fmt.Sprintf("┃ 📦 实例：<code>%s</code>", html.EscapeString(opts.InstanceID)))
	}
	if opts.RegionID != "" {
		regLabel := opts.RegionID
		if mapped, ok := RegionLabels[opts.RegionID]; ok {
			regLabel = mapped
		}
		lines = append(lines, fmt.Sprintf("┃ 📍 地域：%s", html.EscapeString(regLabel)))
	}
	if !opts.Success && opts.FromIP != "" {
		lines = append(lines, fmt.Sprintf("┃ 🌐 当前 IP：%s", html.EscapeString(opts.FromIP)))
	} else if opts.Success && opts.IP != "" {
		lines = append(lines, fmt.Sprintf("┃ 🌐 IP：%s", html.EscapeString(opts.IP)))
	}
	if opts.DDNS != "" {
		lines = append(lines, fmt.Sprintf("┃ ☁️ DDNS：%s", html.EscapeString(opts.DDNS)))
	}
	if opts.Bandwidth != "" {
		lines = append(lines, fmt.Sprintf("┃ 📶 带宽：%s", html.EscapeString(opts.Bandwidth)))
	}
	if opts.PeerLabel != "" && (opts.PeerIP != "" || opts.PeerState != "") {
		peerIcon := "🗑"
		if strings.Contains(opts.PeerState, "保留") {
			peerIcon = "🔙"
		}
		detail := opts.PeerState
		if opts.PeerIP != "" {
			detail = strings.TrimSpace(opts.PeerIP + " " + opts.PeerState)
		}
		lines = append(lines, fmt.Sprintf("┃ %s %s：%s", peerIcon, html.EscapeString(opts.PeerLabel), html.EscapeString(detail)))
	}
	if opts.Warning != "" {
		lines = append(lines, fmt.Sprintf("┃ ⚠️ 注意：%s", html.EscapeString(opts.Warning)))
	}
	lines = append(lines, Sep)
	return titledMessage("eip_replace", icon, title, strings.Join(lines, "\n"))
}
