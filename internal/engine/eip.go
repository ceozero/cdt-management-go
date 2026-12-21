package engine

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	EIPKind                   = "eip_replace"
	eipPollInterval           = 2 * time.Second
	eipPollTimeout            = 60 * time.Second
	eipAmbiguousTimeoutSec    = 120
	eipAllocationLookupWinSec = 600
	eipMaxConsecutiveFailures = 5
	eipPreviewTimeout         = 6 * time.Second
	eipPreviewBudget          = 8 * time.Second
	eipPreviewCacheSec        = 60.0
)

// EIPPreviewFields preserves the exact 12-item declaration order for the 6x2 two-column grid in EipDialog.tsx.
type EIPPreviewFields struct {
	AllocationID     string `json:"IP 资源 ID"`
	ResourceGroup    string `json:"资源组"`
	Region           string `json:"地域"`
	ISP              string `json:"线路"`
	Netmode          string `json:"网络类型"`
	Mode             string `json:"绑定模式"`
	ChargeType       string `json:"付费方式"`
	InternetCharge   string `json:"公网计费"`
	PeakBandwidth    string `json:"峰值带宽"`
	OwnBandwidth     string `json:"EIP 独立带宽"`
	BandwidthPackage string `json:"共享带宽包"`
	PackageBandwidth string `json:"共享带宽包带宽"`
}

type cachedEIPPreview struct {
	at   float64
	body map[string]any
}

// eipWaitError represents an intentional observation/stabilization delay (such as waiting for
// an ambiguous Aliyun request or delayed EIP allocation window) that must NOT count toward
// the 5-failure circuit breaker.
type eipWaitError struct {
	msg string
}

func (e *eipWaitError) Error() string { return e.msg }

func newEIPWait(format string, args ...any) error {
	return &eipWaitError{msg: fmt.Sprintf(format, args...)}
}

// EnterEIPShared acquires a shared reader slot if no EIP job is currently running exclusively.
func (c *Coordinator) EnterEIPShared() (bool, func()) {
	c.eipGateMu.Lock()
	if c.eipExclusive {
		c.eipGateMu.Unlock()
		return false, func() {}
	}
	c.eipReaders++
	c.eipGateMu.Unlock()

	return true, func() {
		c.eipGateMu.Lock()
		c.eipReaders--
		empty := c.eipReaders == 0
		c.eipGateMu.Unlock()
		if empty {
			c.WakeEIPWorker()
		}
	}
}

func (c *Coordinator) WakeEIPWorker() {
	select {
	case c.eipWakeCh <- struct{}{}:
	default:
	}
}

func (c *Coordinator) EIPWakeChan() <-chan struct{} {
	return c.eipWakeCh
}

func (c *Coordinator) EIPGroupPending(members []int64, blocked map[int64]bool) bool {
	if blocked == nil {
		blocked = c.Store.ListEIPPendingServerIDs(true)
	}
	for _, sid := range members {
		if blocked[sid] {
			return true
		}
	}
	return false
}

func (c *Coordinator) EIPTargetPending(kind string, targetID int64, blocked map[int64]bool) bool {
	if len(blocked) == 0 || targetID <= 0 {
		return false
	}
	switch kind {
	case DNSTargetServer:
		return blocked[targetID]
	case DNSTargetGroup:
		g, _ := c.Store.GetShiftGroup(targetID)
		if g == nil {
			return false
		}
		for _, m := range g.Members {
			if blocked[m.ServerID] {
				return true
			}
		}
	case DNSTargetBalance:
		g, _ := c.Store.GetBalanceGroup(targetID)
		if g == nil {
			return false
		}
		for _, m := range g.Members {
			if blocked[m.ServerID] {
				return true
			}
		}
	}
	return false
}

func (c *Coordinator) serializeEIPPublic(job *store.EIPJob) map[string]any {
	if job == nil {
		return nil
	}
	ev, _ := c.Store.GetEvent(job.EventID)
	var evAny any
	if ev != nil {
		evAny = ev
	}
	finished := job.Stage == "finished"
	kept := job.Data.OldKept && finished
	return map[string]any{
		"event":           evAny,
		"old_ip":          job.Data.OldIP,
		"new_ip":          job.Data.NewIP,
		"reason":          job.Data.Reason,
		"warning":         eipWarnings(job.Data),
		"pending":         !finished,
		"dry_run":         job.Data.DryRun,
		"keep_old":        job.Data.KeepOld,
		"old_kept":        kept,
		"can_rollback":    kept && job.Data.NewID != "",
		"can_release_old": kept && job.Data.OldID != "",
		"stage":           job.Stage,
	}
}

func (c *Coordinator) EIPStatus(serverID, eventID int64) map[string]any {
	job, err := c.Store.GetEIPJobForServer(serverID, eventID)
	if err != nil || job == nil {
		return nil
	}
	return c.serializeEIPPublic(job)
}

func normalizeHexUUID(raw string) (string, error) {
	cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "-", ""))
	if len(cleaned) != 32 {
		return "", store.Validationf("更换 IP 请求标识无效")
	}
	for _, ch := range cleaned {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return "", store.Validationf("更换 IP 请求标识无效")
		}
	}
	return cleaned, nil
}

func newRandomHexUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Coordinator) EnqueueEIP(serverID int64, requestID, expectedIP, confirmation string, keepOld bool) (map[string]any, error) {
	normReqID, err := normalizeHexUUID(requestID)
	if err != nil {
		return nil, err
	}
	expectedIP = strings.TrimSpace(expectedIP)
	if expectedIP != "" && !cloudflare.IsPublicIPv4(expectedIP) {
		return nil, store.Validationf("待更换的公网 IP 无效")
	}
	srv, err := c.Store.GetServer(serverID, false)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, store.Validationf("服务器不存在")
	}
	title := messages.Ev("更换 IP 进行中", messages.ObjServer(srv.Label))
	job, err := c.Store.EnqueueEIPReplacement(
		serverID, normReqID, expectedIP, strings.ToLower(strings.TrimSpace(confirmation)),
		keepOld, c.Cfg.DryRun, title,
	)
	if err != nil {
		return nil, err
	}
	c.ClearEIPPreviewCache(serverID)
	c.WakeEIPWorker()
	return c.serializeEIPPublic(job), nil
}

func (c *Coordinator) RequestEIPRollback(serverID int64) (map[string]any, error) {
	srv, err := c.Store.GetServer(serverID, false)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, store.Validationf("服务器不存在")
	}
	title := messages.Ev("回退 IP 进行中", messages.ObjServer(srv.Label))
	job, err := c.Store.EnqueueEIPFollowupAction(
		serverID, newRandomHexUUID(), "rollback_old", "rollback", c.Cfg.DryRun, title,
	)
	if err != nil {
		return nil, err
	}
	c.ClearEIPPreviewCache(serverID)
	c.WakeEIPWorker()
	return c.serializeEIPPublic(job), nil
}

func (c *Coordinator) RequestEIPReleaseOld(serverID int64) (map[string]any, error) {
	srv, err := c.Store.GetServer(serverID, false)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, store.Validationf("服务器不存在")
	}
	title := messages.Ev("释放 IP 进行中", messages.ObjServer(srv.Label))
	job, err := c.Store.EnqueueEIPFollowupAction(
		serverID, newRandomHexUUID(), "release_old", "release", c.Cfg.DryRun, title,
	)
	if err != nil {
		return nil, err
	}
	c.ClearEIPPreviewCache(serverID)
	c.WakeEIPWorker()
	return c.serializeEIPPublic(job), nil
}

func (c *Coordinator) ClearEIPPreviewCache(serverID int64) {
	c.eipPreviewMu.Lock()
	delete(c.eipPreviewCache, serverID)
	c.eipPreviewMu.Unlock()
}

// ---------------------------------------------------------------------------
// EIP Profile Validation, 12-Field Preview & Confirmation HMAC
// ---------------------------------------------------------------------------

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func eipBound(row map[string]any, srv store.Server) bool {
	return row != nil &&
		mapStr(row, "Status") == "InUse" &&
		mapStr(row, "InstanceId") == strings.TrimSpace(srv.InstanceID) &&
		mapStr(row, "InstanceType") == "EcsInstance"
}

func eipFree(row map[string]any) bool {
	return row != nil && mapStr(row, "Status") == "Available" && mapStr(row, "InstanceId") == ""
}

func extractEIPProfile(row map[string]any) (map[string]string, error) {
	boolEnabled := func(field string) bool {
		s := strings.ToLower(mapStr(row, field))
		return s == "true" || s == "1"
	}
	hasNestedList := func(outer, inner string) bool {
		sub, ok := row[outer].(map[string]any)
		if !ok || sub == nil {
			return false
		}
		v, exists := sub[inner]
		if !exists || v == nil {
			return false
		}
		if arr, isArr := v.([]any); isArr {
			return len(arr) > 0
		}
		return strings.TrimSpace(fmt.Sprint(v)) != ""
	}

	if mapStr(row, "PublicIpAddressPoolId") != "" ||
		mapStr(row, "SegmentInstanceId") != "" ||
		mapStr(row, "CommonBandwidthPackageIpBandwidth") != "" {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}
	if bpt := mapStr(row, "BandwidthPackageType"); bpt != "" && bpt != "CommonBandwidthPackage" {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}
	if mode := mapStr(row, "Mode"); mode != "" && mode != "NAT" {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}
	if biz := mapStr(row, "BizType"); biz != "" && biz != "Default" {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}
	if netm := mapStr(row, "Netmode"); netm != "" && netm != "public" {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}
	if hasNestedList("OperationLocks", "LockReason") ||
		hasNestedList("SecurityProtectionTypes", "SecurityProtectionType") ||
		boolEnabled("DeletionProtection") ||
		boolEnabled("ServiceManaged") ||
		boolEnabled("HasReservationData") ||
		boolEnabled("SecondLimited") ||
		boolEnabled("HDMonitorStatus") {
		return nil, store.Validationf("当前 IP 含有二级限速、保护或其他高级配置，暂不支持更换")
	}

	if mapStr(row, "ChargeType") != "PostPaid" || mapStr(row, "InternetChargeType") != "PayByTraffic" {
		return nil, store.Validationf("仅支持后付费、按流量计费的 IP")
	}

	var bw string
	if mapStr(row, "BandwidthPackageId") != "" {
		bw = mapStr(row, "EipBandwidth")
		if bw == "" {
			bw = mapStr(row, "Bandwidth")
		}
	} else {
		bw = mapStr(row, "Bandwidth")
	}
	isp := mapStr(row, "ISP")
	bwInt, bwErr := strconv.Atoi(bw)
	if bwErr != nil || bwInt <= 0 || isp == "" {
		return nil, store.Validationf("无法确认 IP 的独立带宽或线路类型")
	}

	profile := map[string]string{
		"Bandwidth":          bw,
		"ISP":                isp,
		"Netmode":            "public",
		"InstanceChargeType": "PostPaid",
		"InternetChargeType": "PayByTraffic",
	}
	if rg := mapStr(row, "ResourceGroupId"); rg != "" {
		profile["ResourceGroupId"] = rg
	}
	return profile, nil
}

func buildPreviewFields(srv store.Server, old map[string]any) EIPPreviewFields {
	display := func(val string, labels map[string]string, fallback string) string {
		if lbl, ok := labels[val]; ok {
			return lbl
		}
		if val != "" {
			return val
		}
		return fallback
	}
	bw := mapStr(old, "Bandwidth")
	pkgID := mapStr(old, "BandwidthPackageId")
	pkgBW := mapStr(old, "BandwidthPackageBandwidth")
	var peak, ownBW string
	if pkgID != "" {
		if pkgBW != "" {
			peak = pkgBW + " Mbps"
		} else {
			peak = "未返回"
		}
		ownBW = mapStr(old, "EipBandwidth")
		if ownBW == "" {
			ownBW = bw
		}
	} else {
		if bw != "" {
			peak = bw + " Mbps"
		} else {
			peak = "未返回"
		}
		ownBW = bw
	}
	chargeLabels := map[string]string{"PostPaid": "后付费", "PrePaid": "预付费"}
	internetLabels := map[string]string{
		"PayByTraffic":         "按流量",
		"PayByBandwidth":       "按带宽",
		"PayBy95":              "增强型 95 计费",
		"PayByDominantTraffic": "按主流量",
	}
	ownBWLabel := "未返回"
	if ownBW != "" {
		ownBWLabel = ownBW + " Mbps"
	}
	pkgLabel := "未加入"
	if pkgID != "" {
		pkgLabel = pkgID
	}
	pkgBWLabel := "—"
	if pkgID != "" && pkgBW != "" {
		pkgBWLabel = pkgBW + " Mbps"
	}
	rg := mapStr(old, "ResourceGroupId")
	if rg == "" {
		rg = "未返回"
	}
	isp := mapStr(old, "ISP")
	if isp == "" {
		isp = "未返回"
	}
	return EIPPreviewFields{
		AllocationID:     mapStr(old, "AllocationId"),
		ResourceGroup:    rg,
		Region:           strings.TrimSpace(srv.RegionID),
		ISP:              isp,
		Netmode:          display(mapStr(old, "Netmode"), map[string]string{"public": "公网"}, "公网"),
		Mode:             display(mapStr(old, "Mode"), map[string]string{"NAT": "普通（NAT）"}, "普通（NAT）"),
		ChargeType:       display(mapStr(old, "ChargeType"), chargeLabels, "未返回"),
		InternetCharge:   display(mapStr(old, "InternetChargeType"), internetLabels, "未返回"),
		PeakBandwidth:    peak,
		OwnBandwidth:     ownBWLabel,
		BandwidthPackage: pkgLabel,
		PackageBandwidth: pkgBWLabel,
	}
}

func (c *Coordinator) computeEIPConfirmation(srv store.Server, old map[string]any, profile map[string]string) (string, error) {
	fields := buildPreviewFields(srv, old)
	canonical := map[string]any{
		"access_key_hash": store.AccessKeyHash(srv.AccessKeyID),
		"dry_run":         c.Cfg.DryRun,
		"fields":          fields,
		"instance_id":     strings.TrimSpace(srv.InstanceID),
		"ip":              mapStr(old, "IpAddress"),
		"profile":         profile,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	return c.Store.HMACMasterHex(raw)
}

func (c *Coordinator) ensureEIPReady(srv store.Server, info aliyun.InstanceInfo) error {
	nowTS := c.Clk.UnixFloat()
	sharedIDs := c.Store.ServerIDsSharingInstance(srv.InstanceID, srv.RegionID)
	for _, sid := range sharedIDs {
		if c.isShiftHold(DNSTargetServer, sid, nowTS) {
			return store.Validationf("实例正在启停、换班或均衡，请待状态稳定后再更换 IP")
		}
		for _, kind := range []string{"manual", "keepalive", "keepalive_stop", "limit_stop"} {
			if ev, _ := c.Store.PendingEvent(sid, kind); ev != nil {
				return store.Validationf("实例正在启停、换班或均衡，请待状态稳定后再更换 IP")
			}
		}
	}
	if info.Status != "Running" && info.Status != "Stopped" {
		return store.Validationf("实例状态尚未稳定，请稍后再试")
	}
	return nil
}

// PreviewEIP queries current EIP attributes via a single VPC call (6s timeout, 8s budget, 60s cache)
// and always returns a 200-compatible payload with `problem` on failure (preventing 502s behind reverse proxies).
func (c *Coordinator) PreviewEIP(serverID int64, force bool) map[string]any {
	now := c.Clk.UnixFloat()
	if force {
		c.ClearEIPPreviewCache(serverID)
	}
	c.eipPreviewMu.Lock()
	for k, item := range c.eipPreviewCache {
		if now-item.at >= eipPreviewCacheSec {
			delete(c.eipPreviewCache, k)
		}
	}
	if cached, ok := c.eipPreviewCache[serverID]; ok && now-cached.at < eipPreviewCacheSec {
		cp := make(map[string]any, len(cached.body)+1)
		for k, v := range cached.body {
			cp[k] = v
		}
		cp["cached"] = true
		c.eipPreviewMu.Unlock()
		return cp
	}
	c.eipPreviewMu.Unlock()

	res := map[string]any{
		"old_ip":               "",
		"fields":               map[string]string{},
		"confirmation":         "",
		"problem":              "",
		"bandwidth_package_id": "",
		"cached":               false,
	}

	srv, err := c.Store.GetServer(serverID, true)
	if err != nil {
		res["problem"] = "读取服务器信息失败"
		return res
	}
	if srv == nil || strings.TrimSpace(srv.InstanceID) == "" {
		res["problem"] = "请先填写 ECS 实例 ID"
		return res
	}
	ip := strings.TrimSpace(srv.PublicIP)
	res["old_ip"] = ip
	if !cloudflare.IsPublicIPv4(ip) {
		res["problem"] = "面板还没有这台实例的公网 IP，请先点「刷新」再试"
		return res
	}

	started := c.Clk.Now()
	old, err := c.Aliyun.DescribeEIPAddress(*srv, ip, eipPreviewTimeout)
	if err != nil {
		if c.Clk.Now().Sub(started) > eipPreviewBudget {
			res["problem"] = "阿里云响应超时，请点「重新查询」"
		} else {
			res["problem"] = "查询 IP 配置失败：" + aliyun.BriefError(err)
		}
		return res
	}
	if old == nil {
		res["problem"] = "阿里云上没有查到这条 IP，固定公网 IP 或已解绑的实例暂不支持"
		return res
	}
	if !eipBound(old, *srv) || mapStr(old, "IpAddress") != ip {
		res["problem"] = "ECS 与 IP 的绑定状态不一致，请先点「刷新」再试"
		return res
	}

	info := aliyun.InstanceInfo{
		Status:        srv.InstanceStatus,
		PublicIP:      ip,
		RegionID:      srv.RegionID,
		EIPID:         mapStr(old, "AllocationId"),
		EIPDetachable: true,
	}
	if readyErr := c.ensureEIPReady(*srv, info); readyErr != nil {
		res["problem"] = readyErr.Error()
		return res
	}
	if c.Store.ListEIPPendingServerIDs(false)[serverID] {
		res["problem"] = "此实例正在更换 IP 或清理 IP"
		return res
	}

	profile, pErr := extractEIPProfile(old)
	if pErr != nil {
		res["problem"] = pErr.Error()
		return res
	}
	conf, cErr := c.computeEIPConfirmation(*srv, old, profile)
	if cErr != nil {
		res["problem"] = "生成确认签名失败"
		return res
	}

	res["fields"] = buildPreviewFields(*srv, old)
	res["bandwidth_package_id"] = mapStr(old, "BandwidthPackageId")
	res["confirmation"] = conf

	c.eipPreviewMu.Lock()
	storedCopy := make(map[string]any, len(res))
	for k, v := range res {
		storedCopy[k] = v
	}
	c.eipPreviewCache[serverID] = cachedEIPPreview{at: now, body: storedCopy}
	c.eipPreviewMu.Unlock()
	return res
}

// ---------------------------------------------------------------------------
// Background EIP State Machine Execution
// ---------------------------------------------------------------------------

func eipWarnings(d store.EIPJobData) string {
	var parts []string
	if d.DNSWarning != "" {
		parts = append(parts, d.DNSWarning)
	}
	if d.Warning != "" {
		parts = append(parts, d.Warning)
	}
	return strings.Join(parts, " / ")
}

func eipSummaryText(d store.EIPJobData) string {
	if d.Summary != "" {
		return d.Summary
	}
	oldIP, newIP := d.OldIP, d.NewIP
	switch d.Action {
	case "rollback":
		if newIP != "" && oldIP != "" {
			return newIP + " → " + oldIP
		}
		if oldIP != "" {
			return oldIP
		}
		return newIP
	case "release":
		if oldIP != "" {
			return "已释放旧 IP " + oldIP
		}
		return ""
	default:
		if newIP != "" {
			return oldIP + " → " + newIP
		}
		return oldIP
	}
}

func eipDDNSText(d store.EIPJobData) string {
	if len(d.DNSOutcomes) == 0 {
		return ""
	}
	for _, errMsg := range d.DNSOutcomes {
		if errMsg != "" {
			return "❌ 更新失败"
		}
	}
	return "✅ 已同步"
}

func eipDDNSBrief(d store.EIPJobData) string {
	if len(d.DNSOutcomes) == 0 {
		return ""
	}
	for _, errMsg := range d.DNSOutcomes {
		if errMsg != "" {
			return "❌ DDNS更新失败"
		}
	}
	changedSet := make(map[string]bool, len(d.DNSChanged))
	for _, n := range d.DNSChanged {
		changedSet[n] = true
	}
	moved := 0
	for name := range d.DNSOutcomes {
		if changedSet[name] {
			moved++
		}
	}
	total := len(d.DNSOutcomes)
	switch {
	case moved == total:
		return "✅ DDNS已同步（已更新）"
	case moved == 0:
		return "✅ DDNS已同步（IP 未变化）"
	default:
		return fmt.Sprintf("✅ DDNS已同步（已更新 %d 条 / 未变化 %d 条）", moved, total-moved)
	}
}

func eipDetailText(d store.EIPJobData, success bool) string {
	var parts []string
	if success {
		if s := eipSummaryText(d); s != "" {
			parts = append(parts, s)
		}
	}
	if d.Reason != "" {
		parts = append(parts, d.Reason)
	}
	if b := eipDDNSBrief(d); b != "" {
		parts = append(parts, b)
	}
	if w := eipWarnings(d); w != "" {
		parts = append(parts, w)
	}
	return strings.Join(parts, " / ")
}

func eipEventTitle(action string, success bool) string {
	switch action {
	case "rollback":
		if success {
			return "回退 IP 成功"
		}
		return "回退 IP 失败"
	case "release":
		if success {
			return "释放 IP 成功"
		}
		return "释放 IP 失败"
	default:
		if success {
			return "更换 IP 成功"
		}
		return "更换 IP 失败"
	}
}

func eipBandwidthText(d store.EIPJobData) string {
	if d.BandwidthPackageID != "" {
		if d.PackageBandwidth != "" {
			return "共享带宽包 " + d.PackageBandwidth + " Mbps"
		}
		return "共享带宽包"
	}
	if d.Bandwidth != "" {
		return "EIP 独立带宽 " + d.Bandwidth + " Mbps"
	}
	return ""
}

func eipPeerInfo(d store.EIPJobData, success bool) (string, string, string) {
	if !success {
		return "", "", ""
	}
	if d.Action == "rollback" {
		state := "释放未确认"
		if d.Released != "" && d.Released == d.NewID {
			state = "已释放"
		}
		return "新 IP", d.NewIP, state
	}
	if d.OldKept {
		return "旧 IP", d.OldIP, "已保留"
	}
	state := "释放未确认"
	if d.Released != "" && d.Released == d.OldID {
		state = "已释放"
	}
	return "旧 IP", d.OldIP, state
}

func (c *Coordinator) eipSafeErr(err error, cfg map[string]string) string {
	if err == nil {
		return ""
	}
	var ve *store.ValidationError
	if errors.As(err, &ve) {
		return notify.SafeError(ve.Message, cfg)
	}
	return notify.SafeError(aliyun.BriefError(err), cfg)
}

func (c *Coordinator) saveEIPJob(job *store.EIPJob, nextStage string, retryAt int64) {
	if nextStage != "" && nextStage != job.Stage {
		job.Data.ConsecutiveFailures = 0
		job.Stage = nextStage
	} else if nextStage != "" {
		job.Stage = nextStage
	}
	job.RetryAt = retryAt
	_ = c.Store.SaveEIPJob(job)
}

func (c *Coordinator) eipStep(job *store.EIPJob, detail string) {
	c.Store.AddEventProgress(job.EventID, detail, false)
	if ev, _ := c.Store.GetEvent(job.EventID); ev != nil && ev.Status == "running" {
		c.Store.UpdateEvent(job.EventID, "", detail, "", "")
	}
}

func (c *Coordinator) eipNotify(job *store.EIPJob, title, detail string, cfg map[string]string, success bool) {
	d := job.Data
	if d.DryRun {
		return
	}
	var fromIP, toIP, shownIP string
	switch d.Action {
	case "rollback":
		fromIP, toIP = d.NewIP, d.OldIP
		shownIP = d.OldIP
	case "release":
		shownIP = d.NewIP
	default:
		fromIP, toIP = d.OldIP, d.NewIP
		shownIP = d.NewIP
	}
	if !success {
		shownIP = ""
	}
	peerLbl, peerIP, peerState := eipPeerInfo(d, success)
	reason := ""
	if !success {
		reason = d.Reason
		if reason == "" {
			reason = detail
		}
	}
	msg := messages.EIPReplace(messages.EIPReplaceOpts{
		Event:      title,
		Label:      d.Label,
		Success:    success,
		InstanceID: d.InstanceID,
		RegionID:   d.RegionID,
		FromIP:     fromIP,
		ToIP:       toIP,
		IP:         shownIP,
		DDNS:       eipDDNSText(d),
		Bandwidth:  eipBandwidthText(d),
		PeerLabel:  peerLbl,
		PeerIP:     peerIP,
		PeerState:  peerState,
		Reason:     reason,
		Warning:    eipWarnings(d),
	})
	results := c.Notify.SendAll(cfg, msg)
	c.Notify.NoteNotify(c.Store, job.EventID, results)
}

func (c *Coordinator) finishEIPJob(job *store.EIPJob, cfg map[string]string, success bool, stage string) {
	if stage == "" {
		stage = "finished"
	}
	ev, _ := c.Store.GetEvent(job.EventID)
	if ev == nil || ev.Status != "running" {
		c.saveEIPJob(job, stage, 0)
		return
	}
	title := eipEventTitle(job.Data.Action, success)
	warn := eipWarnings(job.Data)
	detail := eipDetailText(job.Data, success)
	level := "error"
	evStatus := "error"
	if success {
		evStatus = "done"
		level = "info"
	}
	if warn != "" {
		level = "warning"
	}
	_ = c.Store.FinishEIPEvent(
		job.EventID,
		messages.Ev(title, messages.ObjServer(job.Data.Label)),
		level,
		evStatus,
		detail,
	)
	c.ClearEIPPreviewCache(job.ServerID)
	// Send notification before marking job stage finished so frontend log polling sees "通知已发送".
	c.eipNotify(job, title, detail, cfg, success)
	retryAt := int64(0)
	if stage != "finished" {
		retryAt = c.Clk.Unix() + 300
	}
	c.saveEIPJob(job, stage, retryAt)
}

func (c *Coordinator) tooManyEIPFailures(job *store.EIPJob, cfg map[string]string, warning string) {
	ev, _ := c.Store.GetEvent(job.EventID)
	if ev != nil && ev.Status == "running" {
		job.Data.Reason = warning
		c.saveEIPJob(job, "", 0)
		c.eipStep(job, warning)
		c.finishEIPJob(job, cfg, false, "finished")
	} else {
		finalMsg := "自动重试已达上限，请手动处理：" + warning
		c.eipStep(job, finalMsg)
		job.Data.Warning = finalMsg
		c.saveEIPJob(job, "finished", 0)
		c.eipNotify(job, "释放 IP 失败，请手动处理", finalMsg, cfg, false)
	}
}

func (c *Coordinator) deferEIPWait(job *store.EIPJob, warning string, delaySec int64) {
	changed := job.Data.Warning != warning
	job.Data.Warning = warning
	c.saveEIPJob(job, "", c.Clk.Unix()+delaySec)
	if changed {
		c.eipStep(job, warning)
	}
}

func (c *Coordinator) deferEIPJob(job *store.EIPJob, cfg map[string]string, warning string, delaySec int64) {
	job.Data.ConsecutiveFailures++
	if job.Data.ConsecutiveFailures >= eipMaxConsecutiveFailures {
		c.tooManyEIPFailures(job, cfg, warning)
		return
	}
	first := job.Data.Warning == ""
	job.Data.Warning = warning
	c.saveEIPJob(job, "", c.Clk.Unix()+delaySec)
	c.eipStep(job, warning)
	c.Store.UpdateEvent(job.EventID, "", "", "", "warning")
	if first {
		verb := "更换"
		switch job.Data.Action {
		case "rollback":
			verb = "回退"
		case "release":
			verb = "释放"
		}
		c.eipNotify(job, verb+" IP 等待恢复", warning, cfg, false)
	}
}

func waitEIPCondition[T any](c *Coordinator, label string, check func() (T, bool, error)) (T, error) {
	deadline := c.Clk.Now().Add(eipPollTimeout)
	detail := ""
	var zero T
	for {
		val, ok, err := check()
		if err != nil {
			var eipErr *aliyun.EIPRequestError
			var aliErr *aliyun.Error
			if errors.As(err, &eipErr) || errors.As(err, &aliErr) {
				detail = "（" + aliyun.BriefError(err) + "）"
			} else {
				return zero, err
			}
		} else if ok {
			return val, nil
		}
		rem := deadline.Sub(c.Clk.Now())
		if rem <= 0 {
			return zero, store.Validationf("%s超时%s", label, detail)
		}
		sleepDur := eipPollInterval
		if rem < sleepDur {
			sleepDur = rem
		}
		c.Clk.Sleep(sleepDur)
	}
}

func (c *Coordinator) writeAndWaitEIP(job *store.EIPJob, action func() error, check func() (bool, error), label string) error {
	if err := action(); err != nil {
		var eipErr *aliyun.EIPRequestError
		if errors.As(err, &eipErr) && !eipErr.Uncertain {
			if ok, _ := check(); ok {
				return nil
			}
			job.Data.Pending = ""
			c.saveEIPJob(job, "", 0)
			return store.Validationf("%s失败：%s", label, aliyun.BriefError(err))
		}
		c.eipStep(job, label+"请求结果未知，查询实际状态")
	}
	_, err := waitEIPCondition(c, "确认"+label, func() (bool, bool, error) {
		ok, err := check()
		return ok, ok, err
	})
	return err
}

func packageMemberOf(pkg map[string]any, allocationID string) map[string]any {
	if pkg == nil {
		return nil
	}
	wrap, _ := pkg["PublicIpAddresses"].(map[string]any)
	arr, _ := wrap["PublicIpAddresse"].([]any)
	for _, r := range arr {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		ipType := mapStr(m, "IpType")
		if ipType != "" && ipType != "EIP" {
			continue
		}
		id := mapStr(m, "IpInstanceId")
		if id == "" {
			id = mapStr(m, "AllocationId")
		}
		if id == allocationID {
			return m
		}
	}
	return nil
}

func (c *Coordinator) checkBandwidthPackage(srv store.Server, eipRow map[string]any) (map[string]any, error) {
	pkgID := mapStr(eipRow, "BandwidthPackageId")
	if pkgID == "" {
		return nil, nil
	}
	pkg, err := c.Aliyun.DescribeBandwidthPackage(srv, pkgID)
	if err != nil {
		return nil, err
	}
	member := packageMemberOf(pkg, mapStr(eipRow, "AllocationId"))
	if pkg == nil || mapStr(pkg, "Status") != "Available" || member == nil || mapStr(member, "BandwidthPackageIpRelationStatus") != "BINDED" {
		return nil, store.Validationf("共享带宽包或 IP 的入包状态尚未就绪")
	}
	if biz := mapStr(pkg, "BizType"); biz != "" && biz != "Default" {
		return nil, store.Validationf("无法确认共享带宽包的地域、线路或计费配置")
	}
	if bs := mapStr(pkg, "BusinessStatus"); bs != "" && bs != "Normal" {
		return nil, store.Validationf("无法确认共享带宽包的地域、线路或计费配置")
	}
	if reg := mapStr(pkg, "RegionId"); reg != "" && reg != strings.TrimSpace(srv.RegionID) {
		return nil, store.Validationf("无法确认共享带宽包的地域、线路或计费配置")
	}
	if mapStr(pkg, "ISP") != mapStr(eipRow, "ISP") ||
		mapStr(pkg, "Bandwidth") == "" ||
		mapStr(pkg, "InstanceChargeType") == "" ||
		mapStr(pkg, "InternetChargeType") == "" {
		return nil, store.Validationf("无法确认共享带宽包的地域、线路或计费配置")
	}
	if mapStr(member, "CommonBandwidthPackageIpBandwidth") != "" {
		return nil, store.Validationf("当前 IP 启用了共享带宽包二级限速，暂不支持更换")
	}
	return pkg, nil
}

func (c *Coordinator) waitInstanceDetached(srv store.Server, detachingIDs ...string) error {
	_, err := waitEIPCondition(c, "等待 ECS 确认 IP 解绑", func() (bool, bool, error) {
		info, err := c.Aliyun.GetInstance(srv)
		if err != nil {
			return false, false, err
		}
		if info.EIPID != "" && !slices.Contains(detachingIDs, info.EIPID) {
			return false, false, store.Validationf("实例当前绑定其他 IP")
		}
		return info.EIPID == "", info.EIPID == "", nil
	})
	return err
}

func (c *Coordinator) confirmInstanceRuntimeEIP(srv store.Server, allocationID, ip, label string) (aliyun.InstanceInfo, error) {
	info, err := waitEIPCondition(c, label, func() (aliyun.InstanceInfo, bool, error) {
		cur, err := c.Aliyun.GetInstance(srv)
		if err != nil {
			return aliyun.InstanceInfo{}, false, err
		}
		if cur.EIPID == allocationID && cur.PublicIP == ip {
			return cur, true, nil
		}
		return aliyun.InstanceInfo{}, false, nil
	})
	if err != nil {
		return aliyun.InstanceInfo{}, err
	}
	for _, sid := range c.Store.ServerIDsSharingInstance(srv.InstanceID, srv.RegionID) {
		st := info.Status
		sm := info.StoppedMode
		pub := info.PublicIP
		_ = c.Store.UpdateServerRuntime(sid, nil, &st, &sm, &pub, "")
	}
	return info, nil
}

func (c *Coordinator) executeEIPSwitch(job *store.EIPJob, srv store.Server) error {
	c.eipStep(job, "正在检查 ECS 当前绑定的 IP")
	info, err := c.Aliyun.GetInstance(srv)
	if err != nil {
		return err
	}
	if err := c.ensureEIPReady(srv, info); err != nil {
		return err
	}
	if info.EIPID == "" || !info.EIPDetachable || !cloudflare.IsPublicIPv4(info.PublicIP) {
		return store.Validationf("当前 ECS 未绑定可解绑的普通 IP，固定公网 IP 暂不支持")
	}
	old, err := c.Aliyun.DescribeEIP(srv, info.EIPID, "")
	if err != nil {
		return err
	}
	if old == nil || !eipBound(old, srv) || mapStr(old, "IpAddress") != info.PublicIP {
		return store.Validationf("ECS 与 VPC 的 IP 绑定状态不一致")
	}

	oldID, oldIP := info.EIPID, info.PublicIP
	job.Data.OldID = oldID
	job.Data.OldIP = oldIP
	c.saveEIPJob(job, "", 0)

	if job.Data.ExpectedIP != "" && job.Data.ExpectedIP != oldIP {
		return store.Validationf("实例的公网 IP 已变化，请刷新并重新确认")
	}
	profile, err := extractEIPProfile(old)
	if err != nil {
		return err
	}
	pkg, err := c.checkBandwidthPackage(srv, old)
	if err != nil {
		return err
	}
	pkgID := mapStr(old, "BandwidthPackageId")

	curConf, err := c.computeEIPConfirmation(srv, old, profile)
	if err != nil || subtle.ConstantTimeCompare([]byte(job.Data.Confirmation), []byte(curConf)) != 1 {
		return store.Validationf("IP 配置已变化或缺少确认，请重新查询并确认")
	}

	name := "cdt-eip-" + job.RequestID
	job.Data.Name = name
	job.Data.AllocationStarted = c.Clk.Unix()
	job.Data.BandwidthPackageID = pkgID
	job.Data.Bandwidth = profile["Bandwidth"]
	job.Data.PackageBandwidth = mapStr(pkg, "Bandwidth")
	c.saveEIPJob(job, "allocating", 0)

	spec := fmt.Sprintf("%s Mbps / %s / 按流量计费", profile["Bandwidth"], profile["ISP"])
	if pkgID != "" {
		spec = fmt.Sprintf("%s Mbps，申请完加入共享带宽包 %s / %s / 按流量计费", profile["Bandwidth"], pkgID, profile["ISP"])
	}
	c.eipStep(job, fmt.Sprintf("正在申请新 IP（%s）", spec))

	newID, allocErr := c.Aliyun.AllocateEIP(srv, profile, name, job.RequestID)
	if allocErr != nil {
		var eipErr *aliyun.EIPRequestError
		if errors.As(allocErr, &eipErr) && !eipErr.Uncertain {
			job.Data.AllocationRejected = true
			c.saveEIPJob(job, "", 0)
			return store.Validationf("申请新 IP 被拒绝：%s", aliyun.BriefError(allocErr))
		}
		c.eipStep(job, "申请请求结果未知，按本次资源名称查询")
		found, fErr := waitEIPCondition(c, "查询新申请的 IP", func() (map[string]any, bool, error) {
			r, err := c.Aliyun.DescribeEIP(srv, "", name)
			return r, r != nil, err
		})
		if fErr != nil {
			return fErr
		}
		newID = mapStr(found, "AllocationId")
	}
	if newID == "" || newID == oldID {
		return store.Validationf("申请接口返回的 IP ID 无法确认")
	}
	job.Data.NewID = newID
	c.saveEIPJob(job, "switching", 0)

	newRow, err := waitEIPCondition(c, "确认新 IP 可用", func() (map[string]any, bool, error) {
		r, err := c.Aliyun.DescribeEIP(srv, newID, "")
		return r, eipFree(r), err
	})
	if err != nil {
		return err
	}
	newIP := mapStr(newRow, "IpAddress")
	job.Data.NewIP = newIP
	c.saveEIPJob(job, "", 0)

	newProfile, err := extractEIPProfile(newRow)
	if err != nil || !cloudflare.IsPublicIPv4(newIP) || newIP == oldIP ||
		mapStr(newRow, "Name") != name || mapStr(newRow, "BandwidthPackageId") != "" {
		return store.Validationf("新 IP 的地址或配置与申请条件不一致")
	}
	for k, v := range profile {
		if newProfile[k] != v {
			return store.Validationf("新 IP 的地址或配置与申请条件不一致")
		}
	}
	c.eipStep(job, fmt.Sprintf("已核对新 IP %s（%s）的配置", newIP, newID))

	if pkgID != "" {
		job.Data.Pending = "package_join"
		job.Data.PendingSince = c.Clk.Unix()
		c.saveEIPJob(job, "", 0)
		c.eipStep(job, "正在将新 IP 加入原共享带宽包 "+pkgID)
		err := c.writeAndWaitEIP(
			job,
			func() error {
				return c.Aliyun.AddBandwidthPackageIP(srv, pkgID, newID, job.RequestID+"-join-package")
			},
			func() (bool, error) {
				r, err1 := c.Aliyun.DescribeEIP(srv, newID, "")
				if err1 != nil {
					return false, err1
				}
				curPkg, err2 := c.Aliyun.DescribeBandwidthPackage(srv, pkgID)
				if err2 != nil {
					return false, err2
				}
				mem := packageMemberOf(curPkg, newID)
				ok := eipFree(r) && mapStr(r, "BandwidthPackageId") == pkgID &&
					curPkg != nil && mapStr(curPkg, "Status") == "Available" &&
					mem != nil && mapStr(mem, "BandwidthPackageIpRelationStatus") == "BINDED"
				return ok, nil
			},
			"将新 IP 加入共享带宽包",
		)
		if err != nil {
			return err
		}
		job.Data.Pending = ""
		c.saveEIPJob(job, "", 0)

		joinedEIP, err := c.Aliyun.DescribeEIP(srv, newID, "")
		if err != nil {
			return err
		}
		if !eipFree(joinedEIP) || mapStr(joinedEIP, "BandwidthPackageId") != pkgID {
			return store.Validationf("无法确认新 IP 的入包状态")
		}
		joinedProf, err := extractEIPProfile(joinedEIP)
		if err != nil {
			return err
		}
		for k, v := range profile {
			if joinedProf[k] != v {
				return store.Validationf("新 IP 入包后的配置与申请条件不一致")
			}
		}
		c.eipStep(job, "已确认新 IP 加入原共享带宽包 "+pkgID)
	}

	curOld, err := c.Aliyun.DescribeEIP(srv, oldID, "")
	if err != nil {
		return err
	}
	if curOld == nil || !eipBound(curOld, srv) {
		return store.Validationf("旧 IP 的绑定状态已发生变化")
	}
	curOldProf, err := extractEIPProfile(curOld)
	if err != nil {
		return err
	}
	recheckConf, err := c.computeEIPConfirmation(srv, curOld, curOldProf)
	if err != nil || recheckConf != curConf {
		return store.Validationf("旧 IP 配置已变化，请重新查询并确认")
	}

	job.Data.CutStarted = true
	job.Data.Pending = "detach"
	job.Data.PendingSince = c.Clk.Unix()
	c.saveEIPJob(job, "", 0)
	c.eipStep(job, fmt.Sprintf("等待旧 IP %s 解绑", oldIP))
	if err := c.writeAndWaitEIP(
		job,
		func() error { return c.Aliyun.UnassociateEIP(srv, oldID, job.RequestID+"-detach") },
		func() (bool, error) {
			r, err := c.Aliyun.DescribeEIP(srv, oldID, "")
			return eipFree(r), err
		},
		"解绑旧 IP",
	); err != nil {
		return err
	}
	job.Data.Pending = ""
	c.saveEIPJob(job, "", 0)

	if err := c.waitInstanceDetached(srv, oldID); err != nil {
		return err
	}

	job.Data.Pending = "attach"
	job.Data.PendingSince = c.Clk.Unix()
	c.saveEIPJob(job, "", 0)
	c.eipStep(job, fmt.Sprintf("旧 IP 已解绑，等待新 IP %s 绑定", newIP))
	if err := c.writeAndWaitEIP(
		job,
		func() error { return c.Aliyun.AssociateEIP(srv, newID, job.RequestID+"-attach") },
		func() (bool, error) {
			r, err := c.Aliyun.DescribeEIP(srv, newID, "")
			return eipBound(r, srv), err
		},
		"绑定新 IP",
	); err != nil {
		return err
	}
	job.Data.Pending = ""
	c.saveEIPJob(job, "", 0)

	if _, err := c.confirmInstanceRuntimeEIP(srv, newID, newIP, "等待 ECS 公网 IP 刷新"); err != nil {
		return err
	}
	c.eipStep(job, "已确认 ECS 公网 IP 为 "+newIP)

	if pkgID != "" {
		curNew, err := c.Aliyun.DescribeEIP(srv, newID, "")
		if err != nil {
			return err
		}
		if !eipBound(curNew, srv) || mapStr(curNew, "BandwidthPackageId") != pkgID {
			return store.Validationf("新 IP 已不在原共享带宽包，停止切换")
		}
		if _, err := c.checkBandwidthPackage(srv, curNew); err != nil {
			return err
		}
	}

	job.Data.Warning = ""
	c.saveEIPJob(job, "sync_dns", 0)
	return nil
}

func (c *Coordinator) moveEIPDNSRecord(job *store.EIPJob, snap store.EIPDNSRecordSnap, cfg map[string]string, rollback bool) error {
	oldIP, newIP := job.Data.OldIP, job.Data.NewIP
	prev, targetIP := oldIP, newIP
	if rollback {
		prev, targetIP = newIP, oldIP
	}
	row, _ := c.Store.GetDNSRecord(snap.Name)
	mockIP := oldIP
	if row != nil && row.LastIP != "" {
		mockIP = row.LastIP
	}
	current, err := c.DDNS.MoveIP(cfg, cloudflare.RecordSnapshot{
		Name:     snap.Name,
		IP:       snap.IP,
		RecordID: snap.RecordID,
		ZoneID:   snap.ZoneID,
	}, prev, targetIP, mockIP)
	if err != nil {
		return err
	}
	if current != targetIP {
		if !rollback {
			return store.Validationf("%s 当前解析指向 %s，已停止切换", snap.Name, current)
		}
		c.eipStep(job, fmt.Sprintf("跳过恢复 %s，当前解析已指向 %s", snap.Name, current))
		return nil
	}
	if row != nil {
		_ = c.Store.SetDNSStateFull(snap.Name, targetIP, row.LastIPv6, cloudflare.StatusSynced, nil)
		c.Store.ClearFlag("dns_retry:" + snap.Name)
		c.Store.ClearFlagsPrefix("dns_fail:" + snap.Name + ":")
	}
	if !slices.Contains(job.Data.DNSChanged, snap.Name) {
		job.Data.DNSChanged = append(job.Data.DNSChanged, snap.Name)
		c.saveEIPJob(job, "", 0)
	}
	verb := "已更新"
	if rollback {
		verb = "已恢复"
	}
	c.eipStep(job, fmt.Sprintf("%s DNS %s → %s", verb, snap.Name, targetIP))
	return nil
}

func (c *Coordinator) syncEIPDNS(job *store.EIPJob, srv store.Server, cfg map[string]string) {
	if cfg["ddns_enabled"] != "1" {
		c.eipStep(job, "DDNS 未启用")
		return
	}
	cards := c.DNSBooksForCards(c.Clk.UnixFloat(), nil)
	seen := make(map[string]bool)
	var names []string
	for _, sid := range c.Store.ServerIDsSharingInstance(srv.InstanceID, srv.RegionID) {
		for _, n := range cards[sid] {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		c.eipStep(job, "没有由当前实例提供服务的托管域名")
		return
	}

	oldIP, newIP := job.Data.OldIP, job.Data.NewIP
	if job.Data.DNSOutcomes == nil {
		job.Data.DNSOutcomes = make(map[string]string)
	}
	recMap := make(map[string]store.EIPDNSRecordSnap, len(job.Data.Records))
	for _, r := range job.Data.Records {
		recMap[r.Name] = r
	}
	attemptedSet := make(map[string]bool, len(job.Data.Attempted))
	for _, a := range job.Data.Attempted {
		attemptedSet[a] = true
	}

	for _, name := range names {
		if _, done := job.Data.DNSOutcomes[name]; done {
			continue
		}
		row, _ := c.Store.GetDNSRecord(name)
		if row != nil && store.NormalizeDNSRecordType(row.RecordType) == "AAAA" {
			c.eipStep(job, fmt.Sprintf("跳过 %s（纯 AAAA 记录不受 IPv4 更换影响）", name))
			continue
		}
		c.eipStep(job, fmt.Sprintf("正在核对 %s 的 A 记录", name))
		errMsg := ""
		mockIP := oldIP
		if row != nil && row.LastIP != "" {
			mockIP = row.LastIP
		}
		snap, snapErr := c.DDNS.SnapshotIP(cfg, name, mockIP)
		if snapErr != nil {
			errMsg = c.eipSafeErr(snapErr, cfg)
		} else if snap.IP == oldIP || snap.IP == newIP {
			recSnap := store.EIPDNSRecordSnap{
				Name:     snap.Name,
				IP:       snap.IP,
				RecordID: snap.RecordID,
				ZoneID:   snap.ZoneID,
			}
			if _, exists := recMap[name]; !exists {
				recMap[name] = recSnap
				job.Data.Records = append(job.Data.Records, recSnap)
			}
			// Record attempted BEFORE calling MoveIP so an uncertain PATCH timeout still rolls back safely via CAS.
			if !attemptedSet[name] {
				attemptedSet[name] = true
				job.Data.Attempted = append(job.Data.Attempted, name)
				sort.Strings(job.Data.Attempted)
			}
			c.saveEIPJob(job, "", 0)
			c.eipStep(job, fmt.Sprintf("正在确认 DDNS %s → %s", name, newIP))
			if mErr := c.moveEIPDNSRecord(job, recSnap, cfg, false); mErr != nil {
				errMsg = c.eipSafeErr(mErr, cfg)
			}
		} else {
			c.eipStep(job, fmt.Sprintf("跳过 %s，当前解析指向 %s", name, snap.IP))
		}

		if errMsg != "" {
			warn := fmt.Sprintf("DDNS 更新失败 %s：%s", name, errMsg)
			c.eipStep(job, warn)
			log.Printf("WARN [eip] %s", warn)
			if row != nil {
				prevAt := row.LastAt
				_ = c.Store.SetDNSStateFull(name, row.LastIP, row.LastIPv6, cloudflare.StatusUpdateFailed, &prevAt)
			}
		}
		job.Data.DNSOutcomes[name] = errMsg

		var failed []string
		for _, n := range names {
			if job.Data.DNSOutcomes[n] != "" {
				failed = append(failed, n)
			}
		}
		dnsWarn := ""
		if len(failed) > 0 {
			first := failed[0]
			dnsWarn = fmt.Sprintf("DDNS 更新失败 %s：%s", first, job.Data.DNSOutcomes[first])
			if len(failed) > 1 {
				dnsWarn += fmt.Sprintf("。共 %d 条域名失败，详见事件进度", len(failed))
			}
		}
		job.Data.DNSWarning = dnsWarn
		c.saveEIPJob(job, "", 0)
	}
}

func (c *Coordinator) releaseEIPResource(srv store.Server, allocationID string) error {
	row, err := c.Aliyun.DescribeEIP(srv, allocationID, "")
	if err != nil {
		return err
	}
	if row == nil {
		return nil
	}
	if mapStr(row, "BandwidthPackageId") != "" {
		return store.Validationf("安全检查未通过，IP 仍属于共享带宽包")
	}
	if eipFree(row) {
		if rErr := c.Aliyun.ReleaseEIP(srv, allocationID); rErr != nil {
			var eipErr *aliyun.EIPRequestError
			if errors.As(rErr, &eipErr) && !eipErr.Uncertain {
				still, _ := c.Aliyun.DescribeEIP(srv, allocationID, "")
				if still != nil {
					return rErr
				}
			}
		}
	} else if mapStr(row, "Status") != "Releasing" || mapStr(row, "InstanceId") != "" {
		return store.Validationf("安全检查未通过，IP 尚未处于未绑定状态")
	}
	_, err = waitEIPCondition(c, "确认 IP 已释放", func() (bool, bool, error) {
		cur, qErr := c.Aliyun.DescribeEIP(srv, allocationID, "")
		return cur == nil, cur == nil, qErr
	})
	return err
}

func (c *Coordinator) leaveBandwidthPackage(job *store.EIPJob, srv store.Server, allocationID, kind string) error {
	label := "新 IP"
	if kind == "old" {
		label = "旧 IP"
	}
	pkgID := job.Data.BandwidthPackageID
	if pkgID == "" {
		return nil
	}
	row, err := c.Aliyun.DescribeEIP(srv, allocationID, "")
	if err != nil {
		return err
	}
	if row == nil {
		return nil
	}
	if !eipFree(row) {
		return store.Validationf("安全检查未通过，IP 尚未处于未绑定状态")
	}
	curPkgID := mapStr(row, "BandwidthPackageId")
	if curPkgID != "" && curPkgID != pkgID {
		return store.Validationf("%s已加入其他共享带宽包，无法自动清理", label)
	}
	pkg, err := c.Aliyun.DescribeBandwidthPackage(srv, pkgID)
	if err != nil {
		return err
	}
	member := packageMemberOf(pkg, allocationID)
	if curPkgID == "" && member == nil {
		if job.Data.Pending == "package_join" && c.Clk.Unix()-job.Data.PendingSince < eipAmbiguousTimeoutSec {
			return newEIPWait("等待新 IP 的入包请求状态稳定")
		}
		return nil
	}
	if curPkgID == "" || member == nil ||
		mapStr(member, "BandwidthPackageIpRelationStatus") != "BINDED" ||
		mapStr(pkg, "Status") != "Available" {
		return store.Validationf("等待%s的共享带宽包状态稳定", label)
	}

	c.eipStep(job, fmt.Sprintf("正在将%s移出共享带宽包 %s", label, pkgID))
	if err := c.writeAndWaitEIP(
		job,
		func() error {
			return c.Aliyun.RemoveBandwidthPackageIP(srv, pkgID, allocationID, fmt.Sprintf("%s-leave-%s-package", job.RequestID, kind))
		},
		func() (bool, error) {
			st, err1 := c.Aliyun.DescribeEIP(srv, allocationID, "")
			if err1 != nil {
				return false, err1
			}
			curP, err2 := c.Aliyun.DescribeBandwidthPackage(srv, pkgID)
			if err2 != nil {
				return false, err2
			}
			removed := mapStr(st, "BandwidthPackageId") == "" && packageMemberOf(curP, allocationID) == nil
			return removed, nil
		},
		fmt.Sprintf("将%s移出共享带宽包", label),
	); err != nil {
		return err
	}
	c.eipStep(job, fmt.Sprintf("已确认%s移出共享带宽包 %s", label, pkgID))
	return nil
}

func (c *Coordinator) revertEIPFailedSwitch(job *store.EIPJob, srv store.Server, cfg map[string]string) error {
	oldID, newID := job.Data.OldID, job.Data.NewID
	if newID == "" && job.Data.Name != "" && !job.Data.AllocationRejected {
		found, err := c.Aliyun.DescribeEIP(srv, "", job.Data.Name)
		if err != nil {
			return err
		}
		if found == nil {
			if c.Clk.Unix()-job.Data.AllocationStarted < eipAllocationLookupWinSec {
				return newEIPWait("正在查找可能延迟创建的 IP（%s）", job.Data.Name)
			}
			c.eipStep(job, fmt.Sprintf("在观察窗口内未查到新 IP（%s）", job.Data.Name))
		} else {
			newID = mapStr(found, "AllocationId")
			if newID == "" || newID == oldID {
				return store.Validationf("按操作名称查到的 IP ID 无法确认")
			}
			job.Data.NewID = newID
			job.Data.NewIP = mapStr(found, "IpAddress")
			c.saveEIPJob(job, "", 0)
		}
	}

	if job.Data.CutStarted {
		oldRow, err := c.Aliyun.DescribeEIP(srv, oldID, "")
		if err != nil {
			return err
		}
		var newRow map[string]any
		if newID != "" {
			newRow, err = c.Aliyun.DescribeEIP(srv, newID, "")
			if err != nil {
				return err
			}
		}
		if job.Data.BandwidthPackageID != "" && (oldRow == nil || mapStr(oldRow, "BandwidthPackageId") != job.Data.BandwidthPackageID) {
			return store.Validationf("旧 IP 的共享带宽包已变化，暂无法安全回滚")
		}
		if c.Clk.Unix()-job.Data.PendingSince < eipAmbiguousTimeoutSec {
			if (job.Data.Pending == "detach" && eipBound(oldRow, srv)) ||
				(job.Data.Pending == "attach" && eipFree(newRow)) {
				return newEIPWait("等待上一个云端请求的状态稳定")
			}
		}
		if newRow != nil && !eipFree(newRow) {
			if !eipBound(newRow, srv) {
				return store.Validationf("新 IP 正在转换状态或已绑定其他资源")
			}
			c.eipStep(job, "正在解绑新 IP，准备恢复旧 IP")
			if err := c.writeAndWaitEIP(
				job,
				func() error { return c.Aliyun.UnassociateEIP(srv, newID, job.RequestID+"-undo-new") },
				func() (bool, error) {
					r, err := c.Aliyun.DescribeEIP(srv, newID, "")
					return eipFree(r), err
				},
				"回滚解绑新 IP",
			); err != nil {
				return err
			}
		}
		if eipFree(oldRow) {
			if err := c.waitInstanceDetached(srv, oldID, newID); err != nil {
				return err
			}
			c.eipStep(job, "正在重新绑定旧 IP")
			if err := c.writeAndWaitEIP(
				job,
				func() error { return c.Aliyun.AssociateEIP(srv, oldID, job.RequestID+"-undo-old") },
				func() (bool, error) {
					r, err := c.Aliyun.DescribeEIP(srv, oldID, "")
					return eipBound(r, srv), err
				},
				"回滚绑定旧 IP",
			); err != nil {
				return err
			}
		} else if !eipBound(oldRow, srv) {
			return store.Validationf("旧 IP 正在转换状态、已不存在或已绑定其他资源")
		}
		if _, err := c.confirmInstanceRuntimeEIP(srv, oldID, job.Data.OldIP, "等待 ECS 恢复旧 IP"); err != nil {
			return err
		}
		c.eipStep(job, "已确认 ECS 恢复旧 IP "+job.Data.OldIP)

		for _, rec := range job.Data.Records {
			if slices.Contains(job.Data.Attempted, rec.Name) {
				if err := c.moveEIPDNSRecord(job, rec, cfg, true); err != nil {
					return err
				}
			}
		}
		restored := "已恢复旧 IP"
		if len(job.Data.Attempted) > 0 {
			restored += "及本次改动的解析"
		}
		if job.Data.Reason != "" {
			job.Data.Reason = job.Data.Reason + " / " + restored
		} else {
			job.Data.Reason = restored
		}
		c.saveEIPJob(job, "", 0)
	}

	job.Data.Warning = ""
	if newID != "" {
		c.saveEIPJob(job, "cleanup_new", 0)
	} else {
		c.saveEIPJob(job, "", 0)
		c.finishEIPJob(job, cfg, false, "finished")
	}
	return nil
}

func (c *Coordinator) cleanupEIPJob(job *store.EIPJob, srv store.Server, cfg map[string]string) {
	success := job.Stage == "cleanup_old"
	if success && job.Data.KeepOld {
		c.eipStep(job, fmt.Sprintf("旧 IP %s 已保留（未释放），可在实例上回退或手动释放", job.Data.OldIP))
		job.Data.OldKept = true
		job.Data.Warning = ""
		job.Data.Summary = fmt.Sprintf("%s → %s（旧 IP 保留未释放）", job.Data.OldIP, job.Data.NewIP)
		c.saveEIPJob(job, "", 0)
		ev, _ := c.Store.GetEvent(job.EventID)
		if ev != nil && ev.Status == "running" {
			c.finishEIPJob(job, cfg, true, "finished")
		} else {
			c.saveEIPJob(job, "finished", 0)
		}
		return
	}

	allocID := job.Data.NewID
	kind := "new"
	label := "新 IP"
	if success {
		allocID = job.Data.OldID
		kind = "old"
		label = "旧 IP"
	}
	ev, _ := c.Store.GetEvent(job.EventID)

	err := c.leaveBandwidthPackage(job, srv, allocID, kind)
	if err == nil {
		c.eipStep(job, fmt.Sprintf("正在释放%s（%s）", label, allocID))
		err = c.releaseEIPResource(srv, allocID)
		if err == nil {
			c.eipStep(job, fmt.Sprintf("%s 已释放（%s）", label, allocID))
		}
	}
	if err != nil {
		var waitErr *eipWaitError
		if errors.As(err, &waitErr) {
			c.deferEIPWait(job, waitErr.Error(), 30)
			return
		}
		warning := fmt.Sprintf("%s（%s）释放未确认，将自动重试：%s", label, allocID, c.eipSafeErr(err, cfg))
		job.Data.ConsecutiveFailures++
		if job.Data.ConsecutiveFailures >= eipMaxConsecutiveFailures {
			c.tooManyEIPFailures(job, cfg, warning)
			return
		}
		job.Data.Warning = warning
		c.saveEIPJob(job, "", c.Clk.Unix()+300)
		c.eipStep(job, warning)
		if ev != nil && ev.Status == "running" {
			c.finishEIPJob(job, cfg, success, job.Stage)
		}
		return
	}

	job.Data.Warning = ""
	job.Data.Released = allocID
	c.saveEIPJob(job, "", 0)
	if ev != nil && ev.Status == "running" {
		c.finishEIPJob(job, cfg, success, "finished")
	} else {
		det := eipDetailText(job.Data, success)
		if det != "" {
			det += " / " + label + "已自动释放"
		} else {
			det = label + "已自动释放"
		}
		lvl := "error"
		if success {
			lvl = "info"
		}
		if eipWarnings(job.Data) != "" {
			lvl = "warning"
		}
		c.Store.UpdateEvent(job.EventID, "", det, "", lvl)
		c.saveEIPJob(job, "finished", 0)
	}
}

func (c *Coordinator) rollbackKeptEIP(job *store.EIPJob, srv store.Server, cfg map[string]string) error {
	oldID, oldIP := job.Data.OldID, job.Data.OldIP
	newID, newIP := job.Data.NewID, job.Data.NewIP
	if oldID == "" || newID == "" {
		return store.Validationf("缺少旧 IP 或新 IP 的记录，无法回退")
	}
	oldRow, err := c.Aliyun.DescribeEIP(srv, oldID, "")
	if err != nil {
		return err
	}
	if oldRow == nil {
		return store.Validationf("旧 IP 已不存在，无法回退")
	}
	if job.Data.BandwidthPackageID != "" && mapStr(oldRow, "BandwidthPackageId") != job.Data.BandwidthPackageID {
		return store.Validationf("旧 IP 的共享带宽包已变化，暂无法安全回退")
	}
	if !eipBound(oldRow, srv) {
		// If a previous attach attempt timed out while oldRow is still Associating, poll until bound.
		if mapStr(oldRow, "Status") == "Associating" && job.Data.Pending == "attach" {
			if _, err := waitEIPCondition(c, "确认旧 IP 绑定完成", func() (bool, bool, error) {
				r, qErr := c.Aliyun.DescribeEIP(srv, oldID, "")
				return eipBound(r, srv), eipBound(r, srv), qErr
			}); err != nil {
				return err
			}
			job.Data.Pending = ""
			c.saveEIPJob(job, "", 0)
		} else {
			if !eipFree(oldRow) {
				return store.Validationf("旧 IP 已被其他资源占用，无法回退")
			}
			newRow, err := c.Aliyun.DescribeEIP(srv, newID, "")
			if err != nil {
				return err
			}
			if newRow != nil && !eipFree(newRow) {
				if mapStr(newRow, "Status") == "Unassociating" && job.Data.CutStarted {
					if _, err := waitEIPCondition(c, "等待新 IP 解绑完成", func() (bool, bool, error) {
						r, qErr := c.Aliyun.DescribeEIP(srv, newID, "")
						return eipFree(r), eipFree(r), qErr
					}); err != nil {
						return err
					}
				} else if !eipBound(newRow, srv) {
					return store.Validationf("新 IP 当前未绑定到这台实例，回退操作已中止")
				} else {
					job.Data.CutStarted = true
					job.Data.Pending = "detach"
					job.Data.PendingSince = c.Clk.Unix()
					c.saveEIPJob(job, "", 0)
					c.eipStep(job, "正在解绑新 IP "+newIP)
					if err := c.writeAndWaitEIP(
						job,
						func() error { return c.Aliyun.UnassociateEIP(srv, newID, job.RequestID+"-undo-new") },
						func() (bool, error) {
							r, err := c.Aliyun.DescribeEIP(srv, newID, "")
							return eipFree(r), err
						},
						"解绑新 IP",
					); err != nil {
						return err
					}
				}
			} else if !job.Data.CutStarted {
				return store.Validationf("新 IP 当前未绑定到这台实例，回退操作已中止")
			}

			job.Data.CutStarted = true
			job.Data.Pending = "attach"
			job.Data.PendingSince = c.Clk.Unix()
			c.saveEIPJob(job, "", 0)
			if err := c.waitInstanceDetached(srv, newID, oldID); err != nil {
				return err
			}
			c.eipStep(job, "正在重新绑定旧 IP "+oldIP)
			if err := c.writeAndWaitEIP(
				job,
				func() error { return c.Aliyun.AssociateEIP(srv, oldID, job.RequestID+"-undo-old") },
				func() (bool, error) {
					r, err := c.Aliyun.DescribeEIP(srv, oldID, "")
					return eipBound(r, srv), err
				},
				"重新绑定旧 IP",
			); err != nil {
				return err
			}
			job.Data.Pending = ""
			c.saveEIPJob(job, "", 0)
		}
	}

	if _, err := c.confirmInstanceRuntimeEIP(srv, oldID, oldIP, "等待 ECS 恢复旧 IP"); err != nil {
		return err
	}
	c.eipStep(job, "已确认 ECS 公网 IP 恢复为 "+oldIP)

	outcomes := make(map[string]string)
	job.Data.DNSChanged = nil
	c.saveEIPJob(job, "", 0)
	for _, rec := range job.Data.Records {
		if !slices.Contains(job.Data.Attempted, rec.Name) {
			continue
		}
		if err := c.moveEIPDNSRecord(job, rec, cfg, true); err != nil {
			errMsg := c.eipSafeErr(err, cfg)
			outcomes[rec.Name] = errMsg
			warn := fmt.Sprintf("解析恢复失败 %s：%s", rec.Name, errMsg)
			c.eipStep(job, warn)
			job.Data.DNSWarning = warn
			c.saveEIPJob(job, "", 0)
		} else {
			outcomes[rec.Name] = ""
		}
	}
	if len(outcomes) > 0 {
		job.Data.DNSOutcomes = outcomes
	}
	job.Data.Summary = fmt.Sprintf("%s → %s", newIP, oldIP)
	job.Data.Warning = ""
	c.saveEIPJob(job, "rollback_cleanup", 0)
	c.eipStep(job, "正在收尾：释放本次换上的新 IP")
	return nil
}

func (c *Coordinator) rollbackCleanupEIP(job *store.EIPJob, srv store.Server, cfg map[string]string) {
	newID := job.Data.NewID
	if newID != "" {
		err := c.leaveBandwidthPackage(job, srv, newID, "new")
		if err == nil {
			c.eipStep(job, fmt.Sprintf("正在释放新 IP（%s）", newID))
			err = c.releaseEIPResource(srv, newID)
			if err == nil {
				c.eipStep(job, fmt.Sprintf("新 IP 已释放（%s），回退完成", newID))
			}
		}
		if err != nil {
			var waitErr *eipWaitError
			if errors.As(err, &waitErr) {
				c.deferEIPWait(job, waitErr.Error(), 30)
				return
			}
			warning := fmt.Sprintf("新 IP（%s）释放未确认，将自动重试：%s", newID, c.eipSafeErr(err, cfg))
			job.Data.ConsecutiveFailures++
			if job.Data.ConsecutiveFailures >= eipMaxConsecutiveFailures {
				c.tooManyEIPFailures(job, cfg, warning)
				return
			}
			job.Data.Warning = warning
			job.Data.OldKept = false
			c.saveEIPJob(job, "", c.Clk.Unix()+300)
			c.eipStep(job, warning)
			if ev, _ := c.Store.GetEvent(job.EventID); ev != nil && ev.Status == "running" {
				c.finishEIPJob(job, cfg, true, job.Stage)
			}
			return
		}
	}
	job.Data.Warning = ""
	job.Data.OldKept = false
	job.Data.Released = newID
	c.saveEIPJob(job, "", 0)
	if ev, _ := c.Store.GetEvent(job.EventID); ev != nil && ev.Status == "running" {
		c.finishEIPJob(job, cfg, true, "finished")
	} else {
		c.saveEIPJob(job, "finished", 0)
	}
}

func (c *Coordinator) releaseKeptEIP(job *store.EIPJob, srv store.Server, cfg map[string]string) error {
	oldID, oldIP := job.Data.OldID, job.Data.OldIP
	if oldID == "" {
		return store.Validationf("缺少旧 IP 记录，无法释放")
	}
	row, err := c.Aliyun.DescribeEIP(srv, oldID, "")
	if err != nil {
		return err
	}
	if row != nil {
		if !eipFree(row) {
			return store.Validationf("旧 IP 已不是未绑定状态，暂不释放")
		}
		if err := c.leaveBandwidthPackage(job, srv, oldID, "old"); err != nil {
			return err
		}
		c.eipStep(job, fmt.Sprintf("正在释放旧 IP（%s）", oldID))
		if err := c.releaseEIPResource(srv, oldID); err != nil {
			return err
		}
		c.eipStep(job, fmt.Sprintf("旧 IP 已释放（%s），本次更换已结束", oldID))
	}
	job.Data.Warning = ""
	job.Data.OldKept = false
	job.Data.Released = oldID
	job.Data.Summary = "已释放旧 IP " + oldIP
	c.saveEIPJob(job, "", 0)
	if ev, _ := c.Store.GetEvent(job.EventID); ev != nil && ev.Status == "running" {
		c.finishEIPJob(job, cfg, true, "finished")
	} else {
		c.saveEIPJob(job, "finished", 0)
	}
	return nil
}

func (c *Coordinator) runEIPJob(job *store.EIPJob) {
	cfg, _ := c.Store.GetSettings()
	if cfg == nil {
		cfg = map[string]string{}
	}
	if job.Data.DryRun != c.Cfg.DryRun {
		c.deferEIPJob(job, cfg, "运行模式已变更，恢复原来的 DRY_RUN 设置后可继续处理", 300)
		return
	}

	srv, srvErr := c.Store.GetServer(job.ServerID, true)
	var verifyErr error
	if srvErr != nil {
		verifyErr = srvErr
	} else if srv == nil || srv.InstanceID != job.Data.InstanceID || srv.RegionID != job.Data.RegionID {
		verifyErr = store.Validationf("实例登记已变更，请恢复原地域和实例 ID")
	} else if store.AccessKeyHash(srv.AccessKeyID) != job.Data.AccessKeyHash {
		verifyErr = store.Validationf("实例的 AccessKey ID 已变更，请恢复提交任务时的 AccessKey ID")
	}
	if verifyErr != nil {
		msg := c.eipSafeErr(verifyErr, cfg)
		if job.Stage == "queued" || job.Stage == "preparing" {
			job.Data.Reason = msg
			c.saveEIPJob(job, "", 0)
			c.eipStep(job, msg)
			c.finishEIPJob(job, cfg, false, "finished")
		} else {
			c.deferEIPJob(job, cfg, msg, 300)
		}
		return
	}

	if job.Stage == "queued" || job.Stage == "preparing" {
		c.saveEIPJob(job, "preparing", 0)
		if err := c.executeEIPSwitch(job, *srv); err != nil {
			reason := c.eipSafeErr(err, cfg)
			c.eipStep(job, "更换失败："+reason)
			job.Data.Reason = reason
			c.saveEIPJob(job, "reverting", 0)
		}
	} else if job.Stage == "allocating" || job.Stage == "switching" {
		reason := "运行中断，正在恢复旧 IP 并清理本次申请的资源"
		c.eipStep(job, reason)
		job.Data.Reason = reason
		c.saveEIPJob(job, "reverting", 0)
	}

	if job.Stage == "reverting" {
		if err := c.revertEIPFailedSwitch(job, *srv, cfg); err != nil {
			var waitErr *eipWaitError
			if errors.As(err, &waitErr) {
				c.deferEIPWait(job, waitErr.Error(), 30)
				return
			}
			c.deferEIPJob(job, cfg, "恢复尚未确认，将自动重试："+c.eipSafeErr(err, cfg), 30)
			return
		}
	}

	if job.Stage == "sync_dns" {
		c.syncEIPDNS(job, *srv, cfg)
		job.Data.Warning = ""
		c.saveEIPJob(job, "cleanup_old", 0)
	}

	if job.Stage == "cleanup_old" || job.Stage == "cleanup_new" {
		c.cleanupEIPJob(job, *srv, cfg)
		return
	}

	if job.Stage == "rollback_old" {
		if err := c.rollbackKeptEIP(job, *srv, cfg); err != nil {
			var waitErr *eipWaitError
			if errors.As(err, &waitErr) {
				c.deferEIPWait(job, waitErr.Error(), 30)
				return
			}
			c.deferEIPJob(job, cfg, "回退旧 IP 尚未完成，将自动重试："+c.eipSafeErr(err, cfg), 30)
			return
		}
	}

	if job.Stage == "rollback_cleanup" {
		c.rollbackCleanupEIP(job, *srv, cfg)
		return
	}

	if job.Stage == "release_old" {
		if err := c.releaseKeptEIP(job, *srv, cfg); err != nil {
			var waitErr *eipWaitError
			if errors.As(err, &waitErr) {
				c.deferEIPWait(job, waitErr.Error(), 30)
				return
			}
			c.deferEIPJob(job, cfg, "释放旧 IP 尚未完成，将自动重试："+c.eipSafeErr(err, cfg), 30)
		}
	}
}

// ProcessOneEIP advances at most one runnable EIP replacement/rollback/release job under exclusive gate.
func (c *Coordinator) ProcessOneEIP() bool {
	c.eipGateMu.Lock()
	if c.eipReaders > 0 || c.eipExclusive {
		c.eipGateMu.Unlock()
		return false
	}
	job, err := c.Store.NextRunnableEIPJob(c.Clk.Unix())
	if err != nil || job == nil {
		c.eipGateMu.Unlock()
		return false
	}
	c.eipExclusive = true
	c.eipGateMu.Unlock()

	defer func() {
		c.eipGateMu.Lock()
		c.eipExclusive = false
		c.eipGateMu.Unlock()
	}()

	c.runEIPJob(job)
	return true
}
