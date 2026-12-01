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
}

func (e *Error) Error() string { return e.Message }

type InstanceInfo struct {
	Status      string
	StoppedMode string
	PublicIP    string
	RegionID    string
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
	StartInstance(srv store.Server) error
	StopInstance(srv store.Server, mode string, fallback bool) (string, error)
	GetAccountBalance(srv store.Server, force bool) (BalanceSnapshot, error)
	GetInstanceBill(srv store.Server, cycle string) (BillSnapshot, error)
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
	Status       string
	StoppedMode  string
	PublicIP     string
	Traffic      float64
	Cost         float64
	Balance      float64
	Currency     string
	PendingUntil float64
	TargetStatus string
}

type mockState = MockState

type cachedBalance struct {
	at   float64
	snap BalanceSnapshot
}

type RPCClient struct {
	Scheme      string // "https" default (customizable in unit tests)
	DryRun      bool
	MockOpDelay float64
	HTTP        *http.Client
	Clk         clock.Clock

	balMu    sync.Mutex
	balCache map[string]cachedBalance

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
		Clk:      clk,
		balCache: make(map[string]cachedBalance),
		mocks:    make(map[string]*mockState),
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
		return nil, &Error{
			Code:    code,
			Message: msg,
			Kind:    ClassifyError(errors.New(full)),
			Host:    domain,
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

func (c *RPCClient) GetInstance(srv store.Server) (InstanceInfo, error) {
	if c.DryRun {
		c.mockMu.Lock()
		st := c.ensureMockLocked(srv)
		c.advanceMockLocked(st)
		info := InstanceInfo{
			Status:      st.Status,
			StoppedMode: st.StoppedMode,
			PublicIP:    st.PublicIP,
			RegionID:    srv.RegionID,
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

	var pubIP string
	if eip, ok := inst["EipAddress"].(map[string]any); ok {
		pubIP, _ = eip["IpAddress"].(string)
	}
	if strings.TrimSpace(pubIP) == "" {
		if pubObj, ok := inst["PublicIpAddress"].(map[string]any); ok {
			if ipArr, ok := pubObj["IpAddress"].([]any); ok && len(ipArr) > 0 {
				pubIP, _ = ipArr[0].(string)
			}
		}
	}

	return InstanceInfo{
		Status:      strings.TrimSpace(status),
		StoppedMode: strings.TrimSpace(stoppedMode),
		PublicIP:    strings.TrimSpace(pubIP),
		RegionID:    strings.TrimSpace(regionID),
	}, nil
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
	c.balMu.Unlock()

	data, site, err := c.bssWithFallback(srv, "QueryAccountBalance", nil)
	if err != nil {
		return BalanceSnapshot{}, &Error{
			Message: "账户余额查询失败：" + BriefError(err),
			Kind:    ClassifyError(err),
		}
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
	c.balCache[key] = cachedBalance{at: now, snap: snap}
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
