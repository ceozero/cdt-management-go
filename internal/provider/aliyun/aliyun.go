package aliyun

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	CDTDomain  = "cdt.aliyuncs.com"
	CDTRegion  = "cn-hongkong"
	CDTVersion = "2021-08-13"
	ECSVersion = "2014-05-26"
	VPCVersion = "2016-04-28"
	BSSVersion = "2017-12-14"
	BalanceTTL = 6 * 3600
)

var (
	netErrorHints = []string{
		"network is unreachable",
		"max retries exceeded",
		"newconnectionerror",
		"failed to establish a new connection",
		"connection refused",
		"connection reset",
		"connection aborted",
		"temporary failure in name resolution",
		"name or service not known",
		"no such host",
		"dial tcp",
	}
	timeoutHints   = []string{"timed out", "timeout", "readtimeout", "context deadline exceeded"}
	authErrorHints = []string{
		"signaturedoesnotmatch",
		"invalidaccesskeyid",
		"invalidaccesskeysecret",
		"authfailure",
		"authsitefail",
		"forbidden",
		"unauthorized",
		"accessdenied",
	}
	throttleHints = []string{"throttling", "requestlimitexceeded", "serviceunavailable"}
	noStockHints  = []string{"insufficientinventory", "nostock"}
	siteErrHints  = []string{"AuthSiteFail", "NotApplicable", "site matches", "AuthPrincipal"}

	secretParamRe = regexp.MustCompile(`(?i)\b(Signature|AccessKeyId|AccessKeySecret|SecurityToken|SignatureNonce)=([^&\s'"]+)`)
	pyObjAddrRe   = regexp.MustCompile(`<[^>]*object at 0x[0-9a-fA-F]+>`)
	hexAddrRe     = regexp.MustCompile(`\b0x[0-9a-fA-F]{4,}\b`)
	hostExtractRe = regexp.MustCompile(`host=(?:'|")?([^'",\s\)]+)`)
)

type Error struct {
	Message string
	Kind    string // "stock" | "auth" | "throttle" | "transient" | "other" | ""
	Code    string
	Host    string
	Status  int
	AKTail  string
}

func (e *Error) Error() string { return e.Message }

type InstanceInfo struct {
	Status        string
	StoppedMode   string
	PublicIP      string
	IPv6Addr      string
	RegionID      string
	SpotReclaimAt int64
	EIPID         string
	EIPDetachable bool
}

type DiscoveredInstance struct {
	InstanceID   string  `json:"instance_id"`
	InstanceName string  `json:"instance_name"`
	RegionID     string  `json:"region_id"`
	PublicIP     string  `json:"public_ip"`
	IPv6Addr     string  `json:"ipv6_addr"`
	Status       string  `json:"status"`
	StoppedMode  string  `json:"stopped_mode"`
	ChargeType   string  `json:"charge_type"`
	SpotStrategy string  `json:"spot_strategy"`
	Site         string  `json:"site"`
	QuotaGB      float64 `json:"quota_gb"`
}

var DefaultDiscoverRegions = []string{
	"cn-hongkong",
	"ap-southeast-1",
	"ap-northeast-1",
	"ap-northeast-2",
	"ap-southeast-3",
	"ap-southeast-5",
	"us-west-1",
	"us-east-1",
	"eu-central-1",
	"eu-west-1",
	"cn-shenzhen",
	"cn-guangzhou",
	"cn-shanghai",
	"cn-hangzhou",
	"cn-beijing",
	"cn-zhangjiakou",
	"cn-chengdu",
	"cn-qingdao",
}

type BalanceSnapshot struct {
	Amount   float64
	Currency string
	Site     string
}

type BillSnapshot struct {
	Total float64
	Site  string
}

type Client interface {
	SDKReady() bool
	GetTrafficGB(srv store.Server) (*float64, error)
	GetInstance(srv store.Server) (InstanceInfo, error)
	GetSpotInterruption(srv store.Server) (int64, error)
	DiscoverInstances(akID, akSecret, site string, regions []string) ([]DiscoveredInstance, error)
	StartInstance(srv store.Server) error
	StopInstance(srv store.Server, mode string, fallback bool) (string, error)
	GetAccountBalance(srv store.Server, force bool) (BalanceSnapshot, error)
	GetInstanceBill(srv store.Server, cycle string) (BillSnapshot, error)
	DescribeEIP(srv store.Server, allocationID, name string) (map[string]any, error)
	DescribeEIPAddress(srv store.Server, ip string, timeout time.Duration) (map[string]any, error)
	AllocateEIP(srv store.Server, profile map[string]string, name, token string) (string, error)
	AssociateEIP(srv store.Server, allocationID, token string) error
	UnassociateEIP(srv store.Server, allocationID, token string) error
	ReleaseEIP(srv store.Server, allocationID string) error
	DescribeBandwidthPackage(srv store.Server, packageID string) (map[string]any, error)
	AddBandwidthPackageIP(srv store.Server, packageID, allocationID, token string) error
	RemoveBandwidthPackageIP(srv store.Server, packageID, allocationID, token string) error
}

func ClassifyError(err error) string {
	if err == nil {
		return "other"
	}
	var ae *Error
	if errors.As(err, &ae) && ae.Kind != "" {
		return ae.Kind
	}
	low := strings.ToLower(err.Error())
	if containsAny(low, authErrorHints) {
		return "auth"
	}
	if containsAny(low, throttleHints) {
		return "throttle"
	}
	if containsAny(low, noStockHints) {
		return "stock"
	}
	if containsAny(low, netErrorHints) || containsAny(low, timeoutHints) {
		return "transient"
	}
	return "other"
}

func Redact(text string) string {
	s := secretParamRe.ReplaceAllString(text, "${1}=***")
	s = pyObjAddrRe.ReplaceAllString(s, "<sdk-error>")
	s = hexAddrRe.ReplaceAllString(s, "0x***")
	return strings.TrimSpace(s)
}

func BriefError(err error) string {
	if err == nil {
		return ""
	}
	var eipErr *EIPRequestError
	if errors.As(err, &eipErr) && eipErr.Message != "" {
		return clipRunes(Redact(eipErr.Message), 180)
	}
	text := err.Error()
	low := strings.ToLower(text)
	host := ""
	var ae *Error
	if errors.As(err, &ae) {
		host = ae.Host
	}
	if host == "" {
		if m := hostExtractRe.FindStringSubmatch(text); len(m) > 1 {
			host = m[1]
		}
	}

	if containsAny(low, netErrorHints) {
		if host != "" {
			return fmt.Sprintf("网络不可达（%s）", host)
		}
		return "网络不可达"
	}
	if containsAny(low, timeoutHints) {
		if host != "" {
			return fmt.Sprintf("连接超时（%s）", host)
		}
		return "连接超时"
	}
	if errors.As(err, &ae) && strings.EqualFold(ae.Code, "Forbidden.RAM") && ae.AKTail != "" {
		msg := fmt.Sprintf("鉴权失败（AK 尾号 %s 无权限）", ae.AKTail)
		if ae.Message != "" {
			msg += "：" + ae.Message
		}
		return clipRunes(Redact(msg), 160)
	}
	if containsAny(low, authErrorHints) {
		return "鉴权失败（AccessKey 无效或无权限）"
	}
	if containsAny(low, throttleHints) {
		return "接口限流，稍后重试"
	}

	if errors.As(err, &ae) && ae.Code != "" {
		cl := strings.ToLower(ae.Code)
		if cl != "sdk.httperror" && cl != "sdk.servererror" && cl != "sdk.clienterror" {
			msg := ae.Code
			if ae.Message != "" && ae.Message != ae.Code {
				msg = ae.Code + "：" + ae.Message
			}
			return clipRunes(Redact(msg), 140)
		}
	}
	return clipRunes(Redact(text), 140)
}

func BSSEndpoint(site string) (region, domain string) {
	if strings.ToLower(strings.TrimSpace(site)) == "international" {
		return "ap-southeast-1", "business.ap-southeast-1.aliyuncs.com"
	}
	return "cn-hangzhou", "business.aliyuncs.com"
}

func ECSDomain(region string) string {
	return fmt.Sprintf("ecs.%s.aliyuncs.com", strings.TrimSpace(region))
}

// ---------------------------------------------------------------------------
// RPC Client + Dry-Run Mock State Machine
// ---------------------------------------------------------------------------

type MockState struct {
	Status        string
	StoppedMode   string
	PublicIP      string
	IPv6Addr      string
	Traffic       float64
	Cost          float64
	Balance       float64
	Currency      string
	PendingUntil  float64
	TargetStatus  string
	SpotReclaimAt int64
	EIPs          map[string]map[string]any
}

type mockState = MockState

type cachedBalance struct {
	at   float64
	snap BalanceSnapshot
}

type inflightBalance struct {
	done chan struct{}
	snap BalanceSnapshot
	err  error
}

type RPCClient struct {
	Scheme      string // "https" default (customizable in unit tests)
	DryRun      bool
	MockOpDelay float64
	HTTP        *http.Client
	Clk         clock.Clock

	balMu       sync.Mutex
	balCache    map[string]cachedBalance
	balInflight map[string]*inflightBalance

	mockMu sync.Mutex
	mocks  map[string]*mockState
}

func NewClient(timeoutSec float64, dryRun bool, mockDelaySec float64, clk clock.Clock) *RPCClient {
	if clk == nil {
		clk = clock.RealClock{}
	}
	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec * float64(time.Second))}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			// Force IPv4 to avoid broken container IPv6 routes hanging requests
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &RPCClient{
		Scheme:      "https",
		DryRun:      dryRun,
		MockOpDelay: math.Max(0, mockDelaySec),
		HTTP: &http.Client{
			Timeout:   time.Duration(timeoutSec * float64(time.Second)),
			Transport: transport,
		},
		Clk:         clk,
		balCache:    make(map[string]cachedBalance),
		balInflight: make(map[string]*inflightBalance),
		mocks:       make(map[string]*mockState),
	}
}

func (c *RPCClient) SDKReady() bool { return true }

// SetMockState allows deterministic tests to inspect or mutate dry-run instance state.
func (c *RPCClient) SetMockState(srv store.Server, mutate func(st *MockState)) {
	c.mockMu.Lock()
	defer c.mockMu.Unlock()
	st := c.ensureMockLocked(srv)
	mutate(st)
}

func mockKey(srv store.Server) string {
	if strings.TrimSpace(srv.InstanceID) != "" {
		return strings.TrimSpace(srv.InstanceID)
	}
	if strings.TrimSpace(srv.AccessKeyID) != "" {
		return strings.TrimSpace(srv.AccessKeyID)
	}
	return "mock"
}

func (c *RPCClient) ensureMockLocked(srv store.Server) *mockState {
	key := mockKey(srv)
	if st, ok := c.mocks[key]; ok {
		return st
	}
	index := len(c.mocks) + 10
	seed := 0
	for _, r := range key {
		seed += int(r)
	}
	quota := srv.QuotaGB
	if quota <= 0 {
		quota = 200
	}
	var cost, balance float64
	var currency string
	if store.NormalizeSite(srv.Site) == "international" {
		cost = quota*0.011 + 1.2 + float64(seed%90)/100.0
		balance = 120.0 + float64(seed%480) + float64((seed*7)%100)/100.0
		currency = "USD"
	} else {
		cost = quota*0.072 + 9.0 + float64(seed%420)/100.0
		balance = 800.0 + float64(seed%1600) + float64((seed*7)%100)/100.0
		currency = "CNY"
	}
	st := &mockState{
		Status:      "Stopped",
		StoppedMode: "StopCharging",
		PublicIP:    fmt.Sprintf("47.243.%d.%d", index, 20+index),
		IPv6Addr:    fmt.Sprintf("240b:4000:93:%x::%x", index, 20+index),
		Traffic:     math.Round(quota*0.42*100) / 100,
		Cost:        math.Round(cost*100) / 100,
		Balance:     math.Round(balance*100) / 100,
		Currency:    currency,
	}
	c.mocks[key] = st
	return st
}

func (c *RPCClient) advanceMockLocked(st *mockState) {
	now := c.Clk.UnixFloat()
	if st.PendingUntil > 0 && st.TargetStatus != "" && now >= st.PendingUntil {
		target := st.TargetStatus
		st.PendingUntil = 0
		st.TargetStatus = ""
		st.Status = target
		if target == "Stopped" {
			if st.StoppedMode == "" {
				st.StoppedMode = "StopCharging"
			}
		} else {
			st.StoppedMode = ""
		}
	}
}

// POP RPC v1 Signature
func popEscape(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func SignRPCQuery(method string, accessKeySecret string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, popEscape(k)+"="+popEscape(params[k]))
	}
	canonical := strings.Join(pairs, "&")
	stringToSign := strings.ToUpper(method) + "&" + popEscape("/") + "&" + popEscape(canonical)

	mac := hmac.New(sha1.New, []byte(accessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return canonical + "&Signature=" + popEscape(sig)
}

func randomNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *RPCClient) doRPC(srv store.Server, domain, region, version, action string, extra map[string]string) (map[string]any, error) {
	params := map[string]string{
		"Format":           "JSON",
		"Version":          version,
		"AccessKeyId":      strings.TrimSpace(srv.AccessKeyID),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        c.Clk.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   randomNonce(),
		"Action":           action,
	}
	if region != "" {
		params["RegionId"] = region
	}
	for k, v := range extra {
		params[k] = v
	}

	signedQuery := SignRPCQuery(http.MethodPost, strings.TrimSpace(srv.AccessKeySecret), params)
	scheme := c.Scheme
	if scheme == "" {
		scheme = "https"
	}
	reqURL := fmt.Sprintf("%s://%s/?%s", scheme, domain, signedQuery)
	req, err := http.NewRequest(http.MethodPost, reqURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &Error{
			Message: err.Error(),
			Kind:    ClassifyError(err),
			Host:    domain,
		}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &Error{Message: err.Error(), Kind: "transient", Host: domain}
	}

	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		if resp.StatusCode >= 400 {
			return nil, &Error{
				Message: fmt.Sprintf("HTTP %d", resp.StatusCode),
				Kind:    "other",
				Host:    domain,
			}
		}
		return nil, &Error{Message: "无法解析阿里云响应 JSON", Kind: "other", Host: domain}
	}

	if resp.StatusCode >= 400 {
		code, _ := data["Code"].(string)
		msg, _ := data["Message"].(string)
		full := fmt.Sprintf("%s %s", code, msg)
		akTail := ""
		if ak := strings.TrimSpace(srv.AccessKeyID); len(ak) >= 4 {
			akTail = ak[len(ak)-4:]
		}
		return nil, &Error{
			Code:    code,
			Message: msg,
			Kind:    ClassifyError(errors.New(full)),
			Host:    domain,
			Status:  resp.StatusCode,
			AKTail:  akTail,
		}
	}
	return data, nil
}

// ---------------------------------------------------------------------------
// CDT Traffic
// ---------------------------------------------------------------------------

func (c *RPCClient) cdtTrafficDetails(srv store.Server) ([]map[string]any, bool, error) {
	var all []map[string]any
	token := ""
	for range 5 {
		extra := map[string]string{}
		if token != "" {
			extra["NextToken"] = token
		}
		data, err := c.doRPC(srv, CDTDomain, CDTRegion, CDTVersion, "ListCdtInternetTraffic", extra)
		if err != nil {
			return nil, false, err
		}
		payload := data
		if sub, ok := data["Data"].(map[string]any); ok {
			payload = sub
		}
		if arr, ok := payload["TrafficDetails"].([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					all = append(all, m)
				}
			}
		}
		nextTop, _ := data["NextToken"].(string)
		nextSub, _ := payload["NextToken"].(string)
		token = strings.TrimSpace(nextTop)
		if token == "" {
			token = strings.TrimSpace(nextSub)
		}
		if token == "" {
			return all, true, nil
		}
	}
	return all, false, nil
}

func (c *RPCClient) GetTrafficGB(srv store.Server) (*float64, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		val := st.Traffic
		c.mockMu.Unlock()
		return &val, nil
	}
	details, complete, err := c.cdtTrafficDetails(srv)
	if err != nil {
		return nil, &Error{
			Message: "CDT 流量查询失败：" + BriefError(err),
			Kind:    ClassifyError(err),
		}
	}
	// Guard 1: Empty detail list -> return nil so engine preserves existing same-month reading
	if len(details) == 0 {
		return nil, nil
	}
	// Guard 2: Empty server region
	region := strings.TrimSpace(srv.RegionID)
	if region == "" {
		return nil, nil
	}

	pool := store.PoolOf(region)
	var matched []map[string]any
	for _, item := range details {
		itemReg, _ := item["BusinessRegionId"].(string)
		if strings.TrimSpace(itemReg) == "" {
			itemReg, _ = item["RegionId"].(string)
		}
		itemReg = strings.TrimSpace(itemReg)
		if itemReg == "" {
			continue
		}
		if store.PoolOf(itemReg) == pool {
			matched = append(matched, item)
		}
	}
	// Guard 3: Incomplete pagination with zero matched rows
	if len(matched) == 0 && !complete {
		return nil, nil
	}
	totalBytes := 0.0
	for _, item := range matched {
		totalBytes += anyToFloat(item["Traffic"])
	}
	gb := totalBytes / (1024.0 * 1024.0 * 1024.0)
	return &gb, nil
}

// ---------------------------------------------------------------------------
// ECS Describe / Start / Stop
// ---------------------------------------------------------------------------

func extractInstanceNetworkAndLocks(inst map[string]any) (pubIP string, ipv6 string, lockedRecycling bool) {
	pubIP, ipv6, lockedRecycling, _, _ = extractInstanceNetworkEIPAndLocks(inst)
	return pubIP, ipv6, lockedRecycling
}

func extractInstanceNetworkEIPAndLocks(inst map[string]any) (pubIP string, ipv6 string, lockedRecycling bool, eipID string, eipDetachable bool) {
	eipDetachable = true
	if eip, ok := inst["EipAddress"].(map[string]any); ok {
		pubIP, _ = eip["IpAddress"].(string)
		eipID, _ = eip["AllocationId"].(string)
		if unassoc, exists := eip["IsSupportUnassociate"]; exists && unassoc != nil {
			eipDetachable = !strings.EqualFold(strings.TrimSpace(fmt.Sprint(unassoc)), "false")
		}
	}
	if strings.TrimSpace(pubIP) == "" {
		if pubObj, ok := inst["PublicIpAddress"].(map[string]any); ok {
			if ipArr, ok := pubObj["IpAddress"].([]any); ok && len(ipArr) > 0 {
				pubIP, _ = ipArr[0].(string)
			}
		}
	}
	if nics, ok := inst["NetworkInterfaces"].(map[string]any); ok {
		if nicArr, ok := nics["NetworkInterface"].([]any); ok {
			for _, rawNic := range nicArr {
				nic, _ := rawNic.(map[string]any)
				if v6Sets, ok := nic["Ipv6Sets"].(map[string]any); ok {
					if v6Arr, ok := v6Sets["Ipv6Set"].([]any); ok && len(v6Arr) > 0 {
						if first, ok := v6Arr[0].(map[string]any); ok {
							addr, _ := first["Ipv6Address"].(string)
							if strings.TrimSpace(addr) != "" {
								ipv6 = strings.TrimSpace(addr)
								break
							}
						}
					}
				}
			}
		}
	}
	if locks, ok := inst["OperationLocks"].(map[string]any); ok {
		if lockArr, ok := locks["LockReason"].([]any); ok {
			for _, lr := range lockArr {
				m, _ := lr.(map[string]any)
				reason, _ := m["LockReason"].(string)
				if strings.EqualFold(strings.TrimSpace(reason), "Recycling") {
					lockedRecycling = true
				}
			}
		}
	}
	return strings.TrimSpace(pubIP), strings.TrimSpace(ipv6), lockedRecycling, strings.TrimSpace(eipID), eipDetachable
}

func (c *RPCClient) GetInstance(srv store.Server) (InstanceInfo, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		c.advanceMockLocked(st)
		eipID := c.mockInstanceEIPLocked(srv, st)
		ip := st.PublicIP
		ip6 := st.IPv6Addr
		if strings.HasPrefix(st.Status, "Stop") {
			ip6 = ""
		}
		info := InstanceInfo{
			Status:        st.Status,
			StoppedMode:   st.StoppedMode,
			PublicIP:      ip,
			IPv6Addr:      ip6,
			RegionID:      srv.RegionID,
			SpotReclaimAt: st.SpotReclaimAt,
			EIPID:         eipID,
			EIPDetachable: true,
		}
		c.mockMu.Unlock()
		return info, nil
	}

	idsBytes, _ := json.Marshal([]string{strings.TrimSpace(srv.InstanceID)})
	data, err := c.doRPC(srv, ECSDomain(srv.RegionID), srv.RegionID, ECSVersion, "DescribeInstances", map[string]string{
		"InstanceIds": string(idsBytes),
	})
	if err != nil {
		return InstanceInfo{}, &Error{
			Message: "实例状态查询失败：" + BriefError(err),
			Kind:    ClassifyError(err),
		}
	}

	instancesObj, _ := data["Instances"].(map[string]any)
	arr, _ := instancesObj["Instance"].([]any)
	if len(arr) == 0 {
		return InstanceInfo{}, &Error{
			Message: "实例状态查询失败：实例不存在或已释放，请检查实例 ID 与地域",
			Kind:    "other",
		}
	}
	inst, _ := arr[0].(map[string]any)
	status, _ := inst["Status"].(string)
	stoppedMode, _ := inst["StoppedMode"].(string)
	regionID, _ := inst["RegionId"].(string)
	if strings.TrimSpace(regionID) == "" {
		regionID, _ = inst["ZoneId"].(string)
	}
	pubIP, ipv6, recycling, eipID, eipDetachable := extractInstanceNetworkEIPAndLocks(inst)
	var reclaimAt int64
	if recycling {
		reclaimAt = c.Clk.Unix() + 60
	}

	return InstanceInfo{
		Status:        strings.TrimSpace(status),
		StoppedMode:   strings.TrimSpace(stoppedMode),
		PublicIP:      pubIP,
		IPv6Addr:      ipv6,
		RegionID:      strings.TrimSpace(regionID),
		SpotReclaimAt: reclaimAt,
		EIPID:         eipID,
		EIPDetachable: eipDetachable,
	}, nil
}

// GetSpotInterruption checks ECS DescribeInstanceHistoryEvents for scheduled spot reclamation or system stop notices.
func (c *RPCClient) GetSpotInterruption(srv store.Server) (int64, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		at := st.SpotReclaimAt
		c.mockMu.Unlock()
		return at, nil
	}
	if strings.TrimSpace(srv.RegionID) == "" || strings.TrimSpace(srv.InstanceID) == "" {
		return 0, nil
	}
	data, err := c.doRPC(srv, ECSDomain(srv.RegionID), srv.RegionID, ECSVersion, "DescribeInstanceHistoryEvents", map[string]string{
		"InstanceId":          strings.TrimSpace(srv.InstanceID),
		"EventCycleStatus.1":  "Scheduled",
		"EventCycleStatus.2":  "Inquiring",
		"InstanceEventType.1": "InstanceExpiration.Stop",
		"InstanceEventType.2": "InstanceExpiration.Delete",
		"InstanceEventType.3": "SystemMaintenance.Stop",
		"InstanceEventType.4": "SystemFailure.Stop",
		"InstanceEventType.5": "SystemFailure.Reboot",
	})
	if err != nil {
		return 0, err
	}
	evSet, _ := data["InstanceSystemEventSet"].(map[string]any)
	arr, _ := evSet["InstanceSystemEventType"].([]any)
	for _, raw := range arr {
		m, _ := raw.(map[string]any)
		nb, _ := m["NotBefore"].(string)
		if t, pErr := time.Parse(time.RFC3339, strings.TrimSpace(nb)); pErr == nil {
			return t.Unix(), nil
		}
		if t, pErr := time.Parse("2006-01-02T15:04:05Z", strings.TrimSpace(nb)); pErr == nil {
			return t.Unix(), nil
		}
		return c.Clk.Unix() + 300, nil
	}
	return 0, nil
}

// DiscoverInstances scans multiple Alibaba Cloud regions concurrently with bounded parallelism to list ECS instances.
func (c *RPCClient) DiscoverInstances(akID, akSecret, site string, regions []string) ([]DiscoveredInstance, error) {
	akID = strings.TrimSpace(akID)
	akSecret = strings.TrimSpace(akSecret)
	if akID == "" || akSecret == "" {
		return nil, store.Validationf("请填写完整的 AccessKey ID 与 AccessKey Secret")
	}
	normSite := store.NormalizeSite(site)
	if len(regions) == 0 {
		regions = DefaultDiscoverRegions
	}

	if c.DryRun {
		return []DiscoveredInstance{
			{
				InstanceID:   "i-j6cdiscoverhk01",
				InstanceName: "hk-spot-edge-01",
				RegionID:     "cn-hongkong",
				PublicIP:     "47.243.88.101",
				IPv6Addr:     "240b:4000:93:88::101",
				Status:       "Running",
				ChargeType:   "PostPaid",
				SpotStrategy: "SpotAsPriceGo",
				Site:         normSite,
				QuotaGB:      200,
			},
			{
				InstanceID:   "i-t4ndiscoversg02",
				InstanceName: "sg-spot-edge-02",
				RegionID:     "ap-southeast-1",
				PublicIP:     "47.236.52.102",
				IPv6Addr:     "240b:4000:94:52::102",
				Status:       "Stopped",
				StoppedMode:  "StopCharging",
				ChargeType:   "PostPaid",
				SpotStrategy: "SpotWithPriceLimit",
				Site:         normSite,
				QuotaGB:      200,
			},
			{
				InstanceID:   "i-wz9discoversz03",
				InstanceName: "sz-cdt-relay-03",
				RegionID:     "cn-shenzhen",
				PublicIP:     "120.79.16.103",
				Status:       "Stopped",
				StoppedMode:  "StopCharging",
				ChargeType:   "PostPaid",
				SpotStrategy: "NoSpot",
				Site:         normSite,
				QuotaGB:      20,
			},
		}, nil
	}

	probeSrv := store.Server{
		AccessKeyID:     akID,
		AccessKeySecret: akSecret,
		Site:            normSite,
	}

	var (
		mu      sync.Mutex
		found   []DiscoveredInstance
		authErr error
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 6)
	)

	for _, rawReg := range regions {
		reg := strings.TrimSpace(rawReg)
		if reg == "" {
			continue
		}
		wg.Add(1)
		go func(regionID string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			mu.Lock()
			abort := authErr != nil
			mu.Unlock()
			if abort {
				return
			}

			page := 1
			for page <= 5 {
				data, err := c.doRPC(probeSrv, ECSDomain(regionID), regionID, ECSVersion, "DescribeInstances", map[string]string{
					"PageSize":   "50",
					"PageNumber": strconv.Itoa(page),
				})
				if err != nil {
					if ClassifyError(err) == "auth" {
						mu.Lock()
						if authErr == nil {
							authErr = &Error{Message: "AccessKey 鉴权失败：" + BriefError(err), Kind: "auth"}
						}
						mu.Unlock()
					}
					return
				}
				instancesObj, _ := data["Instances"].(map[string]any)
				arr, _ := instancesObj["Instance"].([]any)
				if len(arr) == 0 {
					break
				}
				var batch []DiscoveredInstance
				for _, item := range arr {
					inst, _ := item.(map[string]any)
					iid, _ := inst["InstanceId"].(string)
					if strings.TrimSpace(iid) == "" {
						continue
					}
					name, _ := inst["InstanceName"].(string)
					status, _ := inst["Status"].(string)
					sm, _ := inst["StoppedMode"].(string)
					ct, _ := inst["InstanceChargeType"].(string)
					spot, _ := inst["SpotStrategy"].(string)
					pubIP, ipv6, _ := extractInstanceNetworkAndLocks(inst)
					batch = append(batch, DiscoveredInstance{
						InstanceID:   strings.TrimSpace(iid),
						InstanceName: strings.TrimSpace(name),
						RegionID:     regionID,
						PublicIP:     pubIP,
						IPv6Addr:     ipv6,
						Status:       strings.TrimSpace(status),
						StoppedMode:  strings.TrimSpace(sm),
						ChargeType:   strings.TrimSpace(ct),
						SpotStrategy: strings.TrimSpace(spot),
						Site:         normSite,
						QuotaGB:      store.PoolQuotaGB(regionID),
					})
				}
				mu.Lock()
				found = append(found, batch...)
				mu.Unlock()

				totalCount := int(anyToFloat(data["TotalCount"]))
				if page*50 >= totalCount {
					break
				}
				page++
			}
		}(reg)
	}
	wg.Wait()

	if authErr != nil && len(found) == 0 {
		return nil, authErr
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].RegionID != found[j].RegionID {
			return found[i].RegionID < found[j].RegionID
		}
		return found[i].InstanceID < found[j].InstanceID
	})
	return found, nil
}

func (c *RPCClient) StartInstance(srv store.Server) error {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		if c.MockOpDelay <= 0 {
			st.Status = "Running"
			st.StoppedMode = ""
			st.PendingUntil = 0
			st.TargetStatus = ""
		} else {
			st.Status = "Starting"
			st.StoppedMode = ""
			st.TargetStatus = "Running"
			st.PendingUntil = c.Clk.UnixFloat() + c.MockOpDelay
		}
		c.mockMu.Unlock()
		return nil
	}

	_, err := c.doRPC(srv, ECSDomain(srv.RegionID), srv.RegionID, ECSVersion, "StartInstances", map[string]string{
		"InstanceId.1": strings.TrimSpace(srv.InstanceID),
	})
	if err == nil {
		return nil
	}

	kind := ClassifyError(err)
	if kind == "transient" {
		if info, qErr := c.GetInstance(srv); qErr == nil {
			if info.Status == "Running" || info.Status == "Starting" || info.Status == "Pending" {
				return nil
			}
		}
	}

	var ae *Error
	code := ""
	if errors.As(err, &ae) {
		code = ae.Code
	}
	if containsAny(strings.ToLower(code+" "+err.Error()), noStockHints) {
		if code == "" {
			code = "InsufficientInventory"
		}
		reg := strings.TrimSpace(srv.RegionID)
		if reg == "" {
			reg = "该地域"
		}
		return &Error{
			Message: fmt.Sprintf("库存不足（%s），%s 暂无可用实例库存", code, reg),
			Kind:    "stock",
			Code:    code,
		}
	}

	return &Error{
		Message: "启动实例失败：" + BriefError(err),
		Kind:    kind,
	}
}

func (c *RPCClient) StopInstance(srv store.Server, mode string, fallback bool) (string, error) {
	if mode == "" {
		mode = "StopCharging"
	}
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		if c.MockOpDelay <= 0 {
			st.Status = "Stopped"
			st.StoppedMode = mode
			st.PendingUntil = 0
			st.TargetStatus = ""
		} else {
			st.Status = "Stopping"
			st.StoppedMode = mode
			st.TargetStatus = "Stopped"
			st.PendingUntil = c.Clk.UnixFloat() + c.MockOpDelay
		}
		c.mockMu.Unlock()
		return mode, nil
	}

	_, err := c.doRPC(srv, ECSDomain(srv.RegionID), srv.RegionID, ECSVersion, "StopInstances", map[string]string{
		"InstanceId.1": strings.TrimSpace(srv.InstanceID),
		"StoppedMode":  mode,
	})
	if err == nil {
		return mode, nil
	}

	kind := ClassifyError(err)
	if kind == "transient" {
		if info, qErr := c.GetInstance(srv); qErr == nil {
			if info.Status == "Stopped" || info.Status == "Stopping" {
				return mode, nil
			}
		}
	}

	if fallback && mode != "Stop" {
		_, retryErr := c.doRPC(srv, ECSDomain(srv.RegionID), srv.RegionID, ECSVersion, "StopInstances", map[string]string{
			"InstanceId.1": strings.TrimSpace(srv.InstanceID),
			"StoppedMode":  "Stop",
		})
		if retryErr == nil {
			return "Stop", nil
		}
		return "", &Error{
			Message: "停止实例失败：" + BriefError(retryErr),
			Kind:    ClassifyError(retryErr),
		}
	}

	return "", &Error{
		Message: "停止实例失败：" + BriefError(err),
		Kind:    kind,
	}
}

// ---------------------------------------------------------------------------
// BSS Balance & Instance Bill (with china <-> international site fallback)
// ---------------------------------------------------------------------------

func balanceCacheKey(srv store.Server) string {
	raw := fmt.Sprintf("%s:%s", strings.TrimSpace(srv.AccessKeyID), store.NormalizeSite(srv.Site))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:20]
}

func looksLikeSiteError(err error) bool {
	if err == nil {
		return false
	}
	var ae *Error
	txt := err.Error()
	if errors.As(err, &ae) {
		txt = ae.Code + " " + ae.Message
	}
	for _, h := range siteErrHints {
		if strings.Contains(txt, h) {
			return true
		}
	}
	return false
}

func (c *RPCClient) bssWithFallback(srv store.Server, action string, params map[string]string) (map[string]any, string, error) {
	site := store.NormalizeSite(srv.Site)
	reg, dom := BSSEndpoint(site)
	data, err := c.doRPC(srv, dom, reg, BSSVersion, action, params)
	if err == nil {
		return data, site, nil
	}
	if !looksLikeSiteError(err) {
		return nil, site, err
	}

	other := "international"
	if site == "international" {
		other = "china"
	}
	reg2, dom2 := BSSEndpoint(other)
	data2, err2 := c.doRPC(srv, dom2, reg2, BSSVersion, action, params)
	if err2 != nil {
		// Re-return original error if fallback also failed
		return nil, site, err
	}
	return data2, other, nil
}

func (c *RPCClient) GetAccountBalance(srv store.Server, force bool) (BalanceSnapshot, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		snap := BalanceSnapshot{
			Amount:   st.Balance,
			Currency: st.Currency,
			Site:     store.NormalizeSite(srv.Site),
		}
		c.mockMu.Unlock()
		return snap, nil
	}

	key := balanceCacheKey(srv)
	now := c.Clk.UnixFloat()
	c.balMu.Lock()
	if cached, ok := c.balCache[key]; ok && !force && now-cached.at < BalanceTTL {
		c.balMu.Unlock()
		return cached.snap, nil
	}
	if flight, busy := c.balInflight[key]; busy {
		c.balMu.Unlock()
		<-flight.done
		return flight.snap, flight.err
	}
	flight := &inflightBalance{done: make(chan struct{})}
	c.balInflight[key] = flight
	c.balMu.Unlock()

	data, site, err := c.bssWithFallback(srv, "QueryAccountBalance", nil)
	if err != nil {
		retErr := &Error{
			Message: "账户余额查询失败：" + BriefError(err),
			Kind:    ClassifyError(err),
		}
		c.balMu.Lock()
		flight.err = retErr
		delete(c.balInflight, key)
		close(flight.done)
		c.balMu.Unlock()
		return BalanceSnapshot{}, retErr
	}

	payload, _ := data["Data"].(map[string]any)
	amount := anyToFloat(payload["AvailableAmount"])
	cur, _ := payload["Currency"].(string)
	cur = strings.TrimSpace(cur)
	if cur == "" {
		cur = "CNY"
	}
	snap := BalanceSnapshot{Amount: amount, Currency: cur, Site: site}

	c.balMu.Lock()
	c.balCache[key] = cachedBalance{at: c.Clk.UnixFloat(), snap: snap}
	flight.snap = snap
	delete(c.balInflight, key)
	close(flight.done)
	c.balMu.Unlock()
	return snap, nil
}

func (c *RPCClient) GetInstanceBill(srv store.Server, cycle string) (BillSnapshot, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		snap := BillSnapshot{
			Total: math.Round(st.Cost*100) / 100,
			Site:  store.NormalizeSite(srv.Site),
		}
		c.mockMu.Unlock()
		return snap, nil
	}

	total := 0.0
	site := store.NormalizeSite(srv.Site)
	nextToken := ""

	for range 100 {
		params := map[string]string{
			"BillingCycle": cycle,
			"InstanceID":   strings.TrimSpace(srv.InstanceID),
			"Granularity":  "MONTHLY",
			"MaxResults":   "300",
		}
		if nextToken != "" {
			params["NextToken"] = nextToken
		}
		srvCopy := srv
		srvCopy.Site = site
		data, actualSite, err := c.bssWithFallback(srvCopy, "DescribeInstanceBill", params)
		if err != nil {
			return BillSnapshot{}, &Error{
				Message: "实例账单查询失败：" + BriefError(err),
				Kind:    ClassifyError(err),
			}
		}
		site = actualSite

		payload, _ := data["Data"].(map[string]any)
		var rows []any
		switch items := payload["Items"].(type) {
		case []any:
			rows = items
		case map[string]any:
			rows, _ = items["Item"].([]any)
		}
		for _, r := range rows {
			if m, ok := r.(map[string]any); ok {
				total += anyToFloat(m["PretaxAmount"])
			}
		}

		nt, _ := payload["NextToken"].(string)
		nextToken = strings.TrimSpace(nt)
		if nextToken == "" {
			break
		}
	}

	return BillSnapshot{
		Total: math.Round(total*100) / 100,
		Site:  site,
	}, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func containsAny(low string, hints []string) bool {
	for _, h := range hints {
		if strings.Contains(low, h) {
			return true
		}
	}
	return false
}

func clipRunes(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}

func anyToFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		clean := strings.ReplaceAll(strings.TrimSpace(x), ",", "")
		f, err := strconv.ParseFloat(clean, 64)
		if err != nil {
			return 0
		}
		return f
	default:
		return 0
	}
}
