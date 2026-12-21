package engine

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"unicode"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	DNSTargetServer  = "server"
	DNSTargetGroup   = "group"
	DNSTargetBalance = "balance"
	DNSTargetNone    = ""

	DNSStatusUnbound       = "⏸ 未绑定"
	DNSStatusUnboundBrief  = "⏸ DDNS未绑定"
	DNSStatusDisabledBrief = "⏸ DDNS未启用"
	DNSStatusIdle          = "⏸ 目标未运行"
	DNSStatusNoIP          = "⚠️ 目标没有公网 IP"

	DNSStateUnbound = "unbound"
	DNSStateIdle    = "idle"
	DNSStatePending = "pending"
	DNSStateSynced  = "synced"
	DNSStateError   = "error"

	dnsRetryCooldown = 120.0
	shiftDNSHoldSec  = 900.0
)

var (
	shiftHoldEventKinds   = []string{"shift_done", "manual", "group_new", "failover", "shift_failover"}
	balanceHoldEventKinds = []string{"balance_switch", "balance_new", "balance_recover"}
)

type DDNSReport struct {
	Detail  string
	Brief   string
	Status  string
	Results []cloudflare.Result
}

type DNSTargetDTO struct {
	Kind    string `json:"kind"`
	ID      int64  `json:"id"`
	Label   string `json:"label"`
	Status  string `json:"status"`
	Running bool   `json:"running"`
	IP      string `json:"ip"`
	IPv6    string `json:"ipv6,omitempty"`
	Duty    string `json:"duty,omitempty"`
}

type DNSRecordDTO struct {
	Record      string        `json:"record"`
	RecordType  string        `json:"record_type"`
	Target      *DNSTargetDTO `json:"target"`
	LastIP      string        `json:"last_ip"`
	LastIPv6    string        `json:"last_ipv6"`
	LastStatus  string        `json:"last_status"`
	LastAt      int64         `json:"last_at"`
	DesiredIP   string        `json:"desired_ip"`
	DesiredIPv6 string        `json:"desired_ipv6"`
	State       string        `json:"state"`
}

type DNSSnapshotDTO struct {
	Enabled    bool           `json:"enabled"`
	Provider   string         `json:"provider"`
	Configured bool           `json:"configured"`
	TTL        string         `json:"ttl"`
	Proxied    bool           `json:"proxied"`
	Records    []DNSRecordDTO `json:"records"`
}

type RecordBooks struct {
	Servers  map[int64][]string
	Groups   map[int64][]string
	Balances map[int64][]string
}

func IsDNSFailure(status string) bool {
	return strings.HasPrefix(status, "❌") || strings.HasPrefix(status, "⚠️")
}

func IsDNSSuccess(status string) bool {
	return strings.HasPrefix(status, "✅") && !strings.Contains(status, "❌") && !strings.Contains(status, "⚠️")
}

func DesiredIP(target *DNSTargetDTO) string {
	if target == nil || !target.Running {
		return ""
	}
	ip := strings.TrimSpace(target.IP)
	if cloudflare.IsPublicIPv4(ip) {
		return ip
	}
	return ""
}

func DesiredIPv6(target *DNSTargetDTO) string {
	if target == nil || !target.Running {
		return ""
	}
	ip6 := strings.TrimSpace(target.IPv6)
	if cloudflare.IsPublicIPv6(ip6) {
		return ip6
	}
	return ""
}

func DNSStateOf(row store.DNSRecord, target *DNSTargetDTO) string {
	if target == nil {
		return DNSStateUnbound
	}
	rt := store.NormalizeDNSRecordType(row.RecordType)
	live4 := DesiredIP(target)
	live6 := DesiredIPv6(target)

	var needed bool
	var matched bool
	switch rt {
	case "AAAA":
		needed = live6 != ""
		matched = needed && row.LastIPv6 == live6
	case "DUAL":
		needed = live4 != "" || live6 != ""
		m4 := live4 == "" || row.LastIP == live4
		m6 := live6 == "" || row.LastIPv6 == live6
		matched = needed && m4 && m6
	default:
		needed = live4 != ""
		matched = needed && row.LastIP == live4
	}

	if !needed {
		if target.Running || IsTransientStatus(target.Status) {
			return DNSStatePending
		}
		return DNSStateIdle
	}
	if IsDNSFailure(row.LastStatus) {
		return DNSStateError
	}
	if matched && strings.HasPrefix(row.LastStatus, "✅") {
		return DNSStateSynced
	}
	return DNSStatePending
}

func CombineDNSStatus(statuses []string) string {
	if len(statuses) == 0 {
		return DNSStatusUnbound
	}
	var unique []string
	seen := make(map[string]bool)
	for _, st := range statuses {
		if !seen[st] {
			seen[st] = true
			unique = append(unique, st)
		}
	}
	if len(unique) == 1 {
		if len(statuses) == 1 {
			return unique[0]
		}
		return fmt.Sprintf("%s（%d 条）", unique[0], len(statuses))
	}
	return strings.Join(unique, " / ")
}

func BuildDDNSReport(names []string, results []cloudflare.Result) DDNSReport {
	if len(results) == 0 {
		return DDNSReport{
			Detail: DNSStatusUnbound,
			Brief:  DNSStatusUnboundBrief,
			Status: DNSStatusUnbound,
		}
	}
	statuses := make([]string, len(results))
	for i, r := range results {
		statuses[i] = r.Status
	}
	status := CombineDNSStatus(statuses)
	if !IsDNSSuccess(status) {
		return DDNSReport{Detail: status, Brief: status, Status: status, Results: results}
	}

	changedCount := 0
	for _, r := range results {
		if r.Changed {
			changedCount++
		}
	}
	var brief string
	switch {
	case changedCount == len(results):
		brief = "✅ DDNS已同步（已更新）"
	case changedCount == 0:
		brief = "✅ DDNS已同步（IP 未变化）"
	default:
		brief = fmt.Sprintf("✅ DDNS已同步（已更新 %d 条 / 未变化 %d 条）", changedCount, len(results)-changedCount)
	}

	multi := len(names) > 1
	parts := make([]string, 0, len(results))
	for i, r := range results {
		prefix := ""
		if multi && i < len(names) && names[i] != "" {
			prefix = names[i] + " "
		}
		if r.Changed {
			if r.Previous != "" {
				parts = append(parts, fmt.Sprintf("%s%s → %s", prefix, r.Previous, r.IP))
			} else {
				parts = append(parts, fmt.Sprintf("%s%s（首次指向）", prefix, r.IP))
			}
		} else {
			parts = append(parts, fmt.Sprintf("%s%s（IP 未变化）", prefix, r.IP))
		}
	}
	detail := cloudflare.StatusSynced + " " + strings.Join(parts, "、")
	return DDNSReport{Detail: detail, Brief: brief, Status: status, Results: results}
}

func NoSyncReport(cfg map[string]string) DDNSReport {
	if cfg["ddns_enabled"] != "1" {
		return DDNSReport{
			Detail: cloudflare.StatusDisabled,
			Brief:  DNSStatusDisabledBrief,
			Status: cloudflare.StatusDisabled,
		}
	}
	return DDNSReport{
		Detail: DNSStatusUnbound,
		Brief:  DNSStatusUnboundBrief,
		Status: DNSStatusUnbound,
	}
}

func (c *Coordinator) SyncDNSRegistry(cfg map[string]string) {
	if _, ok := cloudflare.ParseRecords(cfg); !ok {
		log.Printf("WARN [dns] DDNS 记录名配置无法解析，保留现有绑定不动")
		return
	}
	names := cloudflare.Records(cfg)
	keep := make(map[string]bool, len(names))
	for _, n := range names {
		keep[n] = true
		_ = c.Store.EnsureDNSRecord(n)
	}
	rows, err := c.Store.ListDNSRecords()
	if err != nil {
		return
	}
	for _, r := range rows {
		if !keep[r.Record] {
			_ = c.Store.DeleteDNSRecord(r.Record)
		}
	}
}

func (c *Coordinator) AddDNSRecord(rawName string, cfg map[string]string) (string, error) {
	return c.AddDNSRecordWithType(rawName, "A", cfg)
}

func (c *Coordinator) AddDNSRecordWithType(rawName, recordType string, cfg map[string]string) (string, error) {
	name := strings.TrimSpace(rawName)
	if name == "" {
		return "", store.Validationf("域名不能为空")
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return "", store.Validationf("域名不能带空格")
		}
	}
	if !strings.Contains(name, ".") {
		return "", store.Validationf("域名至少要有一层，形如 cdt.example.com")
	}
	if _, ok := cloudflare.ParseRecords(cfg); !ok {
		return "", store.Validationf("记录名配置读不懂（ddns_records 不是合法列表），请先修好再改")
	}
	names := cloudflare.Records(cfg)
	exists := false
	for _, item := range names {
		if strings.EqualFold(item, name) {
			exists = true
			break
		}
	}
	if !exists {
		names = append(names, name)
	}
	rawJSON, _ := json.Marshal(names)
	first := ""
	if len(names) > 0 {
		first = names[0]
	}
	if err := c.Store.SetSettings(map[string]string{
		"ddns_records": string(rawJSON),
		"ddns_record":  first,
	}); err != nil {
		return "", err
	}
	rt := store.NormalizeDNSRecordType(recordType)
	if err := c.Store.EnsureDNSRecordWithType(name, rt); err != nil {
		return "", err
	}
	_ = c.Store.SetDNSRecordType(name, rt)
	return name, nil
}

func (c *Coordinator) RemoveDNSRecord(rawName string, cfg map[string]string) error {
	name := strings.TrimSpace(rawName)
	if _, ok := cloudflare.ParseRecords(cfg); !ok {
		return store.Validationf("记录名配置读不懂（ddns_records 不是合法列表），请先修好再改")
	}
	var kept []string
	for _, item := range cloudflare.Records(cfg) {
		if !strings.EqualFold(item, name) {
			kept = append(kept, item)
		}
	}
	rawJSON, _ := json.Marshal(kept)
	first := ""
	if len(kept) > 0 {
		first = kept[0]
	}
	if err := c.Store.SetSettings(map[string]string{
		"ddns_records": string(rawJSON),
		"ddns_record":  first,
	}); err != nil {
		return err
	}
	return c.Store.DeleteDNSRecord(name)
}

func (c *Coordinator) serverMap() map[int64]store.Server {
	list, _ := c.Store.ListServers(false)
	m := make(map[int64]store.Server, len(list))
	for _, s := range list {
		m[s.ID] = s
	}
	return m
}

func (c *Coordinator) groupRunner(groupID int64, nowTS float64, servers map[int64]store.Server) *store.Server {
	g, err := c.Store.GetShiftGroup(groupID)
	if err != nil || g == nil {
		return nil
	}
	picked, _, ok := c.ActualDuty(*g, nowTS)
	if !ok || picked == nil {
		return nil
	}
	if srv, exists := servers[picked.ServerID]; exists {
		return &srv
	}
	return nil
}

func (c *Coordinator) DNSTargetInfo(kind string, targetID int64, servers map[int64]store.Server, nowTS float64) *DNSTargetDTO {
	if kind == "" || targetID <= 0 {
		return nil
	}
	if servers == nil {
		servers = c.serverMap()
	}
	if nowTS <= 0 {
		nowTS = c.Clk.UnixFloat()
	}

	switch kind {
	case DNSTargetServer:
		srv, ok := servers[targetID]
		if !ok {
			return nil
		}
		lbl := srv.Label
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", targetID)
		}
		st := srv.InstanceStatus
		if st == "" {
			st = "Unknown"
		}
		return &DNSTargetDTO{
			Kind:    DNSTargetServer,
			ID:      targetID,
			Label:   lbl,
			Status:  st,
			Running: srv.InstanceStatus == "Running",
			IP:      strings.TrimSpace(srv.PublicIP),
			IPv6:    strings.TrimSpace(srv.IPv6Addr),
		}

	case DNSTargetGroup:
		g, err := c.Store.GetShiftGroup(targetID)
		if err != nil || g == nil {
			return nil
		}
		lbl := g.Name
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", targetID)
		}
		runner := c.groupRunner(targetID, nowTS, servers)
		st := "Unknown"
		ip := ""
		ip6 := ""
		duty := ""
		running := false
		if runner != nil {
			if runner.InstanceStatus != "" {
				st = runner.InstanceStatus
			}
			running = runner.InstanceStatus == "Running"
			ip = strings.TrimSpace(runner.PublicIP)
			ip6 = strings.TrimSpace(runner.IPv6Addr)
			duty = runner.Label
		}
		return &DNSTargetDTO{
			Kind:    DNSTargetGroup,
			ID:      targetID,
			Label:   lbl,
			Status:  st,
			Running: running,
			IP:      ip,
			IPv6:    ip6,
			Duty:    duty,
		}

	case DNSTargetBalance:
		g, err := c.Store.GetBalanceGroup(targetID)
		if err != nil || g == nil {
			return nil
		}
		lbl := g.Name
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", targetID)
		}
		state, _ := c.Store.GetBalanceState(targetID)
		var runner *store.Server
		if state != nil && state.DutyServerID > 0 {
			if s, ok := servers[state.DutyServerID]; ok {
				runner = &s
			}
		}
		st := "Unknown"
		ip := ""
		ip6 := ""
		duty := ""
		running := false
		if runner != nil {
			if runner.InstanceStatus != "" {
				st = runner.InstanceStatus
			}
			running = runner.InstanceStatus == "Running"
			ip = strings.TrimSpace(runner.PublicIP)
			ip6 = strings.TrimSpace(runner.IPv6Addr)
			duty = runner.Label
		}
		return &DNSTargetDTO{
			Kind:    DNSTargetBalance,
			ID:      targetID,
			Label:   lbl,
			Status:  st,
			Running: running,
			IP:      ip,
			IPv6:    ip6,
			Duty:    duty,
		}
	}
	return nil
}

func (c *Coordinator) SyncDNSRecord(record string, cfg map[string]string, ipOverride *string, force bool, verify bool) cloudflare.Result {
	record = strings.TrimSpace(record)
	if record == "" {
		return cloudflare.Result{Status: DNSStatusUnbound}
	}
	row, err := c.Store.GetDNSRecord(record)
	if err != nil || row == nil {
		return cloudflare.Result{Status: DNSStatusUnbound, Detail: record + " 不在记录名列表里"}
	}

	rt := store.NormalizeDNSRecordType(row.RecordType)
	var ip4, ip6 string
	var target *DNSTargetDTO

	if ipOverride != nil {
		ov := strings.TrimSpace(*ipOverride)
		if ov == "" {
			return cloudflare.Result{Status: DNSStatusNoIP, Detail: "实例还没有可用的公网 IP"}
		}
		if cloudflare.IsPublicIPv6(ov) {
			ip6 = ov
		} else {
			ip4 = ov
		}
		if rt == "DUAL" && ip6 == "" {
			target = c.DNSTargetInfo(row.TargetKind, row.TargetID, nil, c.Clk.UnixFloat())
			ip6 = DesiredIPv6(target)
		}
	} else {
		target = c.DNSTargetInfo(row.TargetKind, row.TargetID, nil, c.Clk.UnixFloat())
		if target == nil {
			_ = c.Store.SetDNSStateFull(record, row.LastIP, row.LastIPv6, DNSStatusUnbound, nil)
			return cloudflare.Result{Status: DNSStatusUnbound, Detail: record + " 还没绑定"}
		}
		ip4 = DesiredIP(target)
		ip6 = DesiredIPv6(target)
	}

	scoped := make(map[string]string, len(cfg)+3)
	for k, v := range cfg {
		scoped[k] = v
	}
	scoped["ddns_last_ip"] = row.LastIP
	scoped["ddns_last_ipv6"] = row.LastIPv6
	scoped["ddns_last_status"] = row.LastStatus

	var res cloudflare.Result
	nextIP4 := row.LastIP
	nextIP6 := row.LastIPv6

	switch rt {
	case "AAAA":
		if ip6 == "" {
			st := DNSStatusIdle
			if target != nil && target.Running {
				st = "⚠️ 目标没有公网 IPv6"
			}
			_ = c.Store.SetDNSStateFull(record, row.LastIP, row.LastIPv6, st, nil)
			return cloudflare.Result{Status: st, Detail: "实例没有可用的公网 IPv6"}
		}
		res = c.DDNS.SyncRecordType(ip6, scoped, record, "AAAA", force, verify)
		if res.Status == cloudflare.StatusSynced || res.Status == cloudflare.StatusUnchanged {
			nextIP6 = ip6
		}
	case "DUAL":
		if ip4 == "" && ip6 == "" {
			st := DNSStatusIdle
			if target != nil && target.Running {
				st = DNSStatusNoIP
			}
			_ = c.Store.SetDNSStateFull(record, row.LastIP, row.LastIPv6, st, nil)
			return cloudflare.Result{Status: st, Detail: "没有可用的公网 IPv4/IPv6"}
		}
		if ip4 != "" {
			res4 := c.DDNS.SyncRecordType(ip4, scoped, record, "A", force, verify)
			res = res4
			if res4.Status == cloudflare.StatusSynced || res4.Status == cloudflare.StatusUnchanged {
				nextIP4 = ip4
			}
		}
		if ip6 != "" {
			res6 := c.DDNS.SyncRecordType(ip6, scoped, record, "AAAA", force, verify)
			if res6.Status == cloudflare.StatusSynced || res6.Status == cloudflare.StatusUnchanged {
				nextIP6 = ip6
			}
			if ip4 == "" {
				res = res6
			} else if res.Status == cloudflare.StatusSynced || res.Status == cloudflare.StatusUnchanged {
				if res6.Status != cloudflare.StatusSynced && res6.Status != cloudflare.StatusUnchanged {
					res = res6
				} else if res6.Changed {
					res.Changed = true
					res.Detail = fmt.Sprintf("A=%s / AAAA=%s", nextIP4, nextIP6)
				}
			}
		}
	default:
		if ip4 == "" {
			st := DNSStatusIdle
			if target != nil && target.Running {
				st = DNSStatusNoIP
			}
			_ = c.Store.SetDNSStateFull(record, row.LastIP, row.LastIPv6, st, nil)
			return cloudflare.Result{Status: st, Detail: "没有可用的公网 IP"}
		}
		res = c.DDNS.SyncRecordType(ip4, scoped, record, "A", force, verify)
		if res.Status == cloudflare.StatusSynced || res.Status == cloudflare.StatusUnchanged {
			nextIP4 = ip4
		}
	}

	if res.Status == cloudflare.StatusSynced || res.Status == cloudflare.StatusUnchanged {
		unchanged := row.LastIP == nextIP4 && row.LastIPv6 == nextIP6 && row.LastStatus == res.Status
		if force || !unchanged {
			var keepAt *int64
			if verify && !force && !res.Changed && row.LastAt > 0 {
				v := row.LastAt
				keepAt = &v
			}
			_ = c.Store.SetDNSStateFull(record, nextIP4, nextIP6, res.Status, keepAt)
		}
		c.Store.ClearFlagsPrefix(fmt.Sprintf("dns_fail:%s:", record))
	} else {
		prevAt := row.LastAt
		_ = c.Store.SetDNSStateFull(record, row.LastIP, row.LastIPv6, res.Status, &prevAt)
	}
	return res
}

func (c *Coordinator) SyncDNSTargetFull(kind string, targetID int64, cfg map[string]string, ipOverride *string, force bool, verify bool) ([]string, []cloudflare.Result) {
	names, err := c.Store.DNSRecordsOf(kind, targetID)
	if err != nil || len(names) == 0 {
		return nil, nil
	}
	results := make([]cloudflare.Result, len(names))
	for i, name := range names {
		results[i] = c.SyncDNSRecord(name, cfg, ipOverride, force, verify)
	}
	return names, results
}

func (c *Coordinator) SyncTargetAndServerDDNS(srv store.Server, cfg map[string]string, kind string, targetID int64, ipOverride string, verify bool) DDNSReport {
	if cfg["ddns_enabled"] != "1" {
		return NoSyncReport(cfg)
	}
	ip := strings.TrimSpace(ipOverride)
	if ip == "" {
		ip = strings.TrimSpace(srv.PublicIP)
	}
	names, results := c.SyncDNSTargetFull(kind, targetID, cfg, &ip, false, verify)
	if kind == DNSTargetGroup || kind == DNSTargetBalance {
		ownNames, ownResults := c.SyncDNSTargetFull(DNSTargetServer, srv.ID, cfg, &ip, false, verify)
		names = append(names, ownNames...)
		results = append(results, ownResults...)
	}
	return BuildDDNSReport(names, results)
}

func (c *Coordinator) shiftOrBalanceEventsOf(kind string, targetID int64) []store.Event {
	if targetID <= 0 {
		return nil
	}
	if kind == DNSTargetBalance {
		evs, _ := c.Store.RunningGroupEvents(targetID, balanceHoldEventKinds)
		return evs
	}
	var shiftIDs, balIDs []int64
	switch kind {
	case DNSTargetGroup:
		shiftIDs = []int64{targetID}
	case DNSTargetServer:
		shiftIDs = c.ShiftGroupsOfServer(targetID)
		balIDs = c.BalanceGroupsOfServer(targetID)
	default:
		return nil
	}
	var out []store.Event
	for _, gid := range shiftIDs {
		evs, _ := c.Store.RunningGroupEvents(gid, shiftHoldEventKinds)
		out = append(out, evs...)
	}
	for _, gid := range balIDs {
		evs, _ := c.Store.RunningGroupEvents(gid, balanceHoldEventKinds)
		out = append(out, evs...)
	}
	return out
}

func (c *Coordinator) isShiftHold(kind string, targetID int64, nowTS float64) bool {
	evs := c.shiftOrBalanceEventsOf(kind, targetID)
	for _, ev := range evs {
		if nowTS-float64(ev.TS) < shiftDNSHoldSec {
			return true
		}
	}
	return false
}

func (c *Coordinator) ReconcileDNS(cfg map[string]string, force bool) []map[string]any {
	if cfg["ddns_enabled"] != "1" {
		return []map[string]any{}
	}
	c.SyncDNSRegistry(cfg)
	servers := c.serverMap()
	blocked := c.Store.ListEIPPendingServerIDs(true)
	nowTS := c.Clk.UnixFloat()
	rows, err := c.Store.ListDNSRecords()
	if err != nil {
		return []map[string]any{}
	}

	results := make([]map[string]any, 0)
	for _, row := range rows {
		if row.TargetKind == "" || c.EIPTargetPending(row.TargetKind, row.TargetID, blocked) {
			continue
		}
		target := c.DNSTargetInfo(row.TargetKind, row.TargetID, servers, nowTS)
		if target == nil {
			continue
		}
		if DNSStateOf(row, target) == DNSStateSynced && !force {
			continue
		}
		live := DesiredIP(target)
		if store.NormalizeDNSRecordType(row.RecordType) == "AAAA" {
			live = DesiredIPv6(target)
		} else if store.NormalizeDNSRecordType(row.RecordType) == "DUAL" && live == "" {
			live = DesiredIPv6(target)
		}
		if live == "" {
			continue
		}
		retryKey := fmt.Sprintf("dns_retry:%s", row.Record)
		if !force {
			if age := c.Store.FlagAge(retryKey); age >= 0 && age < dnsRetryCooldown {
				continue
			}
			if c.isShiftHold(row.TargetKind, row.TargetID, nowTS) {
				continue
			}
		}

		previous := row.LastIP
		if store.NormalizeDNSRecordType(row.RecordType) == "AAAA" {
			previous = row.LastIPv6
		}
		res := c.SyncDNSRecord(row.Record, cfg, nil, force, false)
		results = append(results, map[string]any{
			"record": row.Record,
			"target": target.Label,
			"ip":     live,
			"status": res.Status,
		})

		if res.Status == cloudflare.StatusSynced || res.Status == cloudflare.StatusUnchanged {
			c.Store.ClearFlag(retryKey)
			c.Store.ClearFlagsPrefix(fmt.Sprintf("dns_fail:%s:", row.Record))
			busy := len(c.shiftOrBalanceEventsOf(row.TargetKind, row.TargetID)) > 0
			if previous != live && !busy {
				prevLabel := previous
				if prevLabel == "" {
					prevLabel = "—"
				}
				c.Store.AddEvent(store.AddEventOpts{
					Kind:   "dns",
					Title:  messages.Ev("DNS 记录已更新", messages.ObjServer(row.Record)),
					Detail: fmt.Sprintf("已更新 / %s → %s（%s）", prevLabel, live, target.Label),
				})
			}
		} else {
			failFlag := fmt.Sprintf("dns_fail:%s:%s", row.Record, res.Status)
			if !c.Store.GetFlag(failFlag) {
				c.Store.SetFlag(failFlag)
				det := res.Detail
				if det == "" {
					det = target.Label
				}
				c.Store.AddEvent(store.AddEventOpts{
					Kind:   "error",
					Title:  messages.Ev(res.Status, messages.ObjServer(row.Record)),
					Detail: det,
					Level:  "warning",
				})
			}
			c.Store.ResetFlag(retryKey)
		}
	}
	return results
}

func (c *Coordinator) BindDNS(record, kind string, targetID int64, cfg map[string]string) (map[string]any, error) {
	record = strings.TrimSpace(record)
	if record == "" {
		return nil, store.Validationf("域名不能为空")
	}
	existing, err := c.Store.GetDNSRecord(record)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, store.Validationf("%s 不在记录名列表里，请先在设置里添加", record)
	}
	if kind == "" {
		if err := c.Store.BindDNSRecord(record, DNSTargetNone, 0); err != nil {
			return nil, err
		}
		_ = c.Store.SetDNSState(record, "", "", nil)
		return map[string]any{"record": record, "target": nil}, nil
	}
	if kind != DNSTargetServer && kind != DNSTargetGroup && kind != DNSTargetBalance {
		return nil, store.Validationf("只能绑定到服务器、换班组或均衡组")
	}
	switch kind {
	case DNSTargetServer:
		if srv, _ := c.Store.GetServer(targetID, false); srv == nil {
			return nil, store.Validationf("服务器不存在")
		}
	case DNSTargetGroup:
		if g, _ := c.Store.GetShiftGroup(targetID); g == nil {
			return nil, store.Validationf("换班组不存在")
		}
	case DNSTargetBalance:
		if g, _ := c.Store.GetBalanceGroup(targetID); g == nil {
			return nil, store.Validationf("均衡组不存在")
		}
	}

	if err := c.Store.BindDNSRecord(record, kind, targetID); err != nil {
		return nil, err
	}
	target := c.DNSTargetInfo(kind, targetID, nil, c.Clk.UnixFloat())
	label := fmt.Sprintf("#%d", targetID)
	if target != nil && target.Label != "" {
		label = target.Label
	}
	records, _ := c.Store.DNSRecordsOf(kind, targetID)
	out := map[string]any{
		"record":  record,
		"target":  target,
		"records": records,
	}

	var syncedReport *DDNSReport
	if cfg != nil && cfg["ddns_enabled"] == "1" {
		synced := c.SyncDNSRecord(record, cfg, nil, false, false)
		out["sync"] = map[string]any{
			"status": synced.Status,
			"detail": synced.Detail,
			"ip":     synced.IP,
		}
		rep := BuildDDNSReport([]string{record}, []cloudflare.Result{synced})
		syncedReport = &rep
	}

	summary := "已指向 " + label
	if len(records) > 1 {
		summary += fmt.Sprintf("（该目标现有 %d 条记录）", len(records))
	}
	if syncedReport != nil {
		summary += " / " + syncedReport.Brief
	}
	eid := c.Store.AddEvent(store.AddEventOpts{
		Kind:   "dns",
		Title:  messages.Ev("DNS 绑定已更新", record),
		Detail: "",
	})
	c.Store.AddEventProgress(eid, "已指向 "+label, false)
	if syncedReport != nil {
		c.Store.AddEventProgress(eid, "DDNS："+syncedReport.Detail, false)
	}
	c.Store.UpdateEvent(eid, "", summary, "", "")
	return out, nil
}

func (c *Coordinator) DNSSnapshot(cfg map[string]string, nowTS float64) DNSSnapshotDTO {
	if nowTS <= 0 {
		nowTS = c.Clk.UnixFloat()
	}
	servers := c.serverMap()
	rows, _ := c.Store.ListDNSRecords()
	records := make([]DNSRecordDTO, 0, len(rows))
	for _, r := range rows {
		target := c.DNSTargetInfo(r.TargetKind, r.TargetID, servers, nowTS)
		records = append(records, DNSRecordDTO{
			Record:      r.Record,
			RecordType:  store.NormalizeDNSRecordType(r.RecordType),
			Target:      target,
			LastIP:      r.LastIP,
			LastIPv6:    r.LastIPv6,
			LastStatus:  r.LastStatus,
			LastAt:      r.LastAt,
			DesiredIP:   DesiredIP(target),
			DesiredIPv6: DesiredIPv6(target),
			State:       DNSStateOf(r, target),
		})
	}
	prov := cfg["ddns_provider"]
	if prov == "" {
		prov = "cloudflare"
	}
	ttl := cfg["ddns_ttl"]
	if ttl == "" {
		ttl = "60"
	}
	configured := strings.TrimSpace(cfg["ddns_cf_token"]) != "" ||
		(strings.TrimSpace(cfg["ddns_cf_email"]) != "" && strings.TrimSpace(cfg["ddns_cf_key"]) != "")
	return DNSSnapshotDTO{
		Enabled:    cfg["ddns_enabled"] == "1",
		Provider:   prov,
		Configured: configured,
		TTL:        ttl,
		Proxied:    cfg["ddns_proxied"] == "1",
		Records:    records,
	}
}

func (c *Coordinator) DNSRecordBooks() RecordBooks {
	books := RecordBooks{
		Servers:  make(map[int64][]string),
		Groups:   make(map[int64][]string),
		Balances: make(map[int64][]string),
	}
	rows, _ := c.Store.ListDNSRecords()
	for _, r := range rows {
		switch r.TargetKind {
		case DNSTargetServer:
			books.Servers[r.TargetID] = append(books.Servers[r.TargetID], r.Record)
		case DNSTargetGroup:
			books.Groups[r.TargetID] = append(books.Groups[r.TargetID], r.Record)
		case DNSTargetBalance:
			books.Balances[r.TargetID] = append(books.Balances[r.TargetID], r.Record)
		}
	}
	return books
}

func (c *Coordinator) DNSBooksForCards(nowTS float64, books *RecordBooks) map[int64][]string {
	var b RecordBooks
	if books != nil {
		b = *books
	} else {
		b = c.DNSRecordBooks()
	}
	merged := make(map[int64][]string, len(b.Servers))
	for sid, names := range b.Servers {
		cp := make([]string, len(names))
		copy(cp, names)
		merged[sid] = cp
	}
	if len(b.Groups) == 0 && len(b.Balances) == 0 {
		return merged
	}
	if nowTS <= 0 {
		nowTS = c.Clk.UnixFloat()
	}
	servers := c.serverMap()

	appendUnique := func(sid int64, names []string) {
		bucket := merged[sid]
		for _, n := range names {
			exists := false
			for _, cur := range bucket {
				if cur == n {
					exists = true
					break
				}
			}
			if !exists {
				bucket = append(bucket, n)
			}
		}
		merged[sid] = bucket
	}

	for gid, names := range b.Groups {
		if runner := c.groupRunner(gid, nowTS, servers); runner != nil {
			appendUnique(runner.ID, names)
		}
	}
	for gid, names := range b.Balances {
		if st, _ := c.Store.GetBalanceState(gid); st != nil && st.DutyServerID > 0 {
			if runner, ok := servers[st.DutyServerID]; ok {
				appendUnique(runner.ID, names)
			}
		}
	}
	return merged
}

func (c *Coordinator) DNSSnapshotBefore(groupID, serverID int64) string {
	snap := make(map[string]string)
	rows, _ := c.Store.ListDNSRecords()
	for _, r := range rows {
		if (r.TargetKind == DNSTargetGroup && r.TargetID == groupID) ||
			(serverID > 0 && r.TargetKind == DNSTargetServer && r.TargetID == serverID) {
			snap[r.Record] = r.LastIP
		}
	}
	b, _ := json.Marshal(snap)
	return string(b)
}
