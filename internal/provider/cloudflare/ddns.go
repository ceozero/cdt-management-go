package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ceozero/cdt-management-go/internal/clock"
)

const (
	DefaultBaseURL = "https://api.cloudflare.com/client/v4"

	StatusSynced       = "✅ 已同步"
	StatusUnchanged    = "✅ 已同步"
	StatusInvalidIP    = "⚠️ IP 无效跳过"
	StatusNoRecordID   = "❌ 获取 ID 失败"
	StatusUpdateFailed = "❌ 更新失败"
	StatusDisabled     = "⏸ 未启用"
	StatusError        = "❌ 同步异常"
)

type Result struct {
	Status   string
	Detail   string
	Changed  bool
	IP       string
	Previous string
}

func (r Result) String() string { return r.Status }

// IsValidRecord returns true iff name contains at least one dot and no whitespace.
func IsValidRecord(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || !strings.Contains(name, ".") {
		return false
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// ParseRecords parses config["ddns_records"].
// Returns (nil, false) when raw value is present but malformed/corrupted (must NOT wipe bindings!).
// Returns ([]string{}, true) when intentionally empty.
func ParseRecords(cfg map[string]string) ([]string, bool) {
	raw := strings.TrimSpace(cfg["ddns_records"])
	if raw == "" {
		return []string{}, true
	}
	var parsed []string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		// Also accept newline-separated manual format if JSON decode fails,
		// UNLESS it was valid JSON of non-array type (e.g. number/object/bool).
		var anyJSON any
		if json.Unmarshal([]byte(raw), &anyJSON) == nil {
			return nil, false
		}
		parsed = strings.Split(raw, "\n")
	}
	items := make([]string, 0, len(parsed))
	for _, item := range parsed {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if !IsValidRecord(s) {
			return nil, false
		}
		items = append(items, s)
	}
	return items, true
}

func Records(cfg map[string]string) []string {
	items, ok := ParseRecords(cfg)
	if !ok {
		items = nil
	}
	if len(items) == 0 {
		single := strings.TrimSpace(cfg["ddns_record"])
		if IsValidRecord(single) {
			items = []string{single}
		}
	}
	seen := make(map[string]bool, len(items))
	unique := make([]string, 0, len(items))
	for _, item := range items {
		low := strings.ToLower(item)
		if !seen[low] {
			seen[low] = true
			unique = append(unique, item)
		}
	}
	return unique
}

func DefaultRecord(cfg map[string]string) string {
	items := Records(cfg)
	if len(items) == 0 {
		return ""
	}
	return items[0]
}

// IsPublicIPv4 validates that value is a publicly routable global unicast IPv4 address.
func IsPublicIPv4(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	b := addr.As4()
	// Reserved ranges: 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 240.0.0.0/4
	if b[0] == 0 || b[0] >= 240 {
		return false
	}
	if b[0] == 100 && (b[1]&0xC0) == 64 {
		return false
	}
	if b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2) {
		return false
	}
	if b[0] == 198 && (b[1] == 18 || b[1] == 19 || (b[1] == 51 && b[2] == 100)) {
		return false
	}
	if b[0] == 203 && b[1] == 0 && b[2] == 113 {
		return false
	}
	return true
}

// IsPublicIPv6 validates that value is a publicly routable global unicast IPv6 address.
func IsPublicIPv6(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	b := addr.As16()
	// Exclude RFC 3849 documentation prefix 2001:db8::/32
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 {
		return false
	}
	return true
}

type RecordSnapshot struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	RecordID string `json:"record_id"`
	ZoneID   string `json:"zone_id"`
}

type Client interface {
	Sync(ip string, cfg map[string]string, record string, force bool, verify bool) Result
	SyncRecordType(ip string, cfg map[string]string, record string, recordType string, force bool, verify bool) Result
	SnapshotIP(cfg map[string]string, name string, mockIP string) (RecordSnapshot, error)
	MoveIP(cfg map[string]string, snap RecordSnapshot, previous string, ip string, mockIP string) (string, error)
	Test(cfg map[string]string) Result
}

type HTTPClient struct {
	BaseURL string
	DryRun  bool
	HTTP    *http.Client
	Clk     clock.Clock
}

func NewClient(timeoutSec float64, dryRun bool, clk clock.Clock) *HTTPClient {
	if clk == nil {
		clk = clock.RealClock{}
	}
	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec * float64(time.Second))}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	return &HTTPClient{
		BaseURL: DefaultBaseURL,
		DryRun:  dryRun,
		HTTP: &http.Client{
			Timeout:   time.Duration(timeoutSec * float64(time.Second)),
			Transport: transport,
		},
		Clk: clk,
	}
}

func buildHeaders(cfg map[string]string) (http.Header, error) {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	mode := strings.ToLower(strings.TrimSpace(cfg["ddns_cf_auth_mode"]))
	if mode == "" {
		mode = "token"
	}
	if mode == "global_key" {
		email := strings.TrimSpace(cfg["ddns_cf_email"])
		key := strings.TrimSpace(cfg["ddns_cf_key"])
		if email == "" || key == "" {
			return nil, errors.New("Cloudflare Global API Key 模式需要同时填写邮箱和 Key")
		}
		h.Set("X-Auth-Email", email)
		h.Set("X-Auth-Key", key)
		return h, nil
	}
	tok := strings.TrimSpace(cfg["ddns_cf_token"])
	if tok == "" {
		return nil, errors.New("Cloudflare API Token 未配置")
	}
	h.Set("Authorization", "Bearer "+tok)
	return h, nil
}

func rootDomain(record string) string {
	parts := strings.Split(strings.TrimSpace(record), ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return record
}

func (c *HTTPClient) resolveZoneID(headers http.Header, cfg map[string]string, record string) (string, error) {
	if zid := strings.TrimSpace(cfg["ddns_zone_id"]); zid != "" {
		return zid, nil
	}
	if record == "" {
		return "", errors.New("DDNS 记录名未配置")
	}
	root := rootDomain(record)
	u := fmt.Sprintf("%s/zones?name=%s&status=active", strings.TrimRight(c.BaseURL, "/"), url.QueryEscape(root))
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header = headers.Clone()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("无法连接 Cloudflare：%w", err)
	}
	defer resp.Body.Close()

	var payload struct {
		Result []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	if resp.StatusCode != http.StatusOK || len(payload.Result) == 0 || payload.Result[0].ID == "" {
		return "", fmt.Errorf("无法自动识别 %s 的 Zone ID，请手动填写", root)
	}
	return payload.Result[0].ID, nil
}

func (c *HTTPClient) findRecord(headers http.Header, zoneID, record, recordType string) (string, string, bool, error) {
	return c.findRecordOpts(headers, zoneID, record, recordType, false)
}

func (c *HTTPClient) findRecordOpts(headers http.Header, zoneID, record, recordType string, unique bool) (string, string, bool, error) {
	if recordType != "AAAA" {
		recordType = "A"
	}
	u := fmt.Sprintf("%s/zones/%s/dns_records?name=%s&type=%s",
		strings.TrimRight(c.BaseURL, "/"), url.PathEscape(zoneID), url.QueryEscape(record), recordType)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header = headers.Clone()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", false, fmt.Errorf("Cloudflare 查询记录失败（HTTP %d）", resp.StatusCode)
	}
	var payload struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
		ResultInfo struct {
			TotalCount int `json:"total_count"`
		} `json:"result_info"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", "", false, err
	}
	if payload.Success && len(payload.Result) > 0 {
		if unique && (len(payload.Result) != 1 || (payload.ResultInfo.TotalCount > 1)) {
			return "", "", false, fmt.Errorf("%s 有多条 A 记录，无法安全切换 IP", record)
		}
		return payload.Result[0].ID, payload.Result[0].Content, true, nil
	}
	return "", "", false, nil
}

// SnapshotIP reads the unique Cloudflare A record and its zone/record IDs for EIP replacement & rollback.
func (c *HTTPClient) SnapshotIP(cfg map[string]string, name string, mockIP string) (RecordSnapshot, error) {
	name = strings.TrimSpace(name)
	if c.DryRun {
		return RecordSnapshot{Name: name, IP: mockIP}, nil
	}
	headers, err := buildHeaders(cfg)
	if err != nil {
		return RecordSnapshot{}, err
	}
	zoneID, err := c.resolveZoneID(headers, cfg, name)
	if err != nil {
		return RecordSnapshot{}, err
	}
	recID, ip, found, err := c.findRecordOpts(headers, zoneID, name, "A", true)
	if err != nil {
		return RecordSnapshot{}, err
	}
	if !found || recID == "" {
		return RecordSnapshot{}, fmt.Errorf("无法读取 %s 的 Cloudflare A 记录", name)
	}
	return RecordSnapshot{
		Name:     name,
		IP:       ip,
		RecordID: recID,
		ZoneID:   zoneID,
	}, nil
}

// MoveIP atomically updates only the `content` field of an existing Cloudflare A record (preserving TTL & proxied),
// aborting without overwriting if the live record no longer points to `previous`.
func (c *HTTPClient) MoveIP(cfg map[string]string, snap RecordSnapshot, previous string, ip string, mockIP string) (string, error) {
	if c.DryRun {
		if mockIP == previous || mockIP == ip {
			return ip, nil
		}
		return mockIP, nil
	}
	headers, err := buildHeaders(cfg)
	if err != nil {
		return "", err
	}
	recURL := fmt.Sprintf("%s/zones/%s/dns_records/%s",
		strings.TrimRight(c.BaseURL, "/"), url.PathEscape(snap.ZoneID), url.PathEscape(snap.RecordID))

	lastErr := ""
	wantName := strings.ToLower(strings.TrimRight(strings.TrimSpace(snap.Name), "."))
	for attempt := 0; attempt < 3; attempt++ {
		getReq, reqErr := http.NewRequest(http.MethodGet, recURL, nil)
		if reqErr != nil {
			lastErr = reqErr.Error()
		} else {
			getReq.Header = headers.Clone()
			resp, doErr := c.HTTP.Do(getReq)
			if doErr != nil {
				lastErr = doErr.Error()
			} else {
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				var payload struct {
					Success bool `json:"success"`
					Result  struct {
						Name    string `json:"name"`
						Type    string `json:"type"`
						Content string `json:"content"`
					} `json:"result"`
				}
				_ = json.Unmarshal(raw, &payload)
				gotName := strings.ToLower(strings.TrimRight(strings.TrimSpace(payload.Result.Name), "."))
				if resp.StatusCode != http.StatusOK || !payload.Success || gotName != wantName || payload.Result.Type != "A" || payload.Result.Content == "" {
					lastErr = fmt.Sprintf("%s 的 Cloudflare 记录已变更", snap.Name)
				} else {
					current := payload.Result.Content
					if current != previous {
						return current, nil
					}
					if attempt < 2 {
						patchBody, _ := json.Marshal(map[string]string{"content": ip})
						patchReq, pErr := http.NewRequest(http.MethodPatch, recURL, bytes.NewReader(patchBody))
						if pErr != nil {
							lastErr = pErr.Error()
						} else {
							patchReq.Header = headers.Clone()
							pResp, pDoErr := c.HTTP.Do(patchReq)
							if pDoErr != nil {
								lastErr = pDoErr.Error()
							} else {
								pRaw, _ := io.ReadAll(pResp.Body)
								_ = pResp.Body.Close()
								var pOut struct {
									Success bool `json:"success"`
									Result  struct {
										Content string `json:"content"`
									} `json:"result"`
								}
								_ = json.Unmarshal(pRaw, &pOut)
								if pResp.StatusCode == http.StatusOK && pOut.Success && pOut.Result.Content == ip {
									return ip, nil
								}
								lastErr = "Cloudflare 未确认写入"
							}
						}
					}
				}
			}
		}
		if attempt < 2 {
			c.Clk.Sleep(time.Second)
		}
	}
	if lastErr == "" {
		lastErr = "仍指向先前的 IP"
	}
	return "", fmt.Errorf("无法确认 %s 的 DNS 已更新（%s）", snap.Name, lastErr)
}

func (c *HTTPClient) createRecord(headers http.Header, zoneID, name, recordType, ip string, ttl int, proxied bool) (bool, string) {
	bodyBytes, _ := json.Marshal(map[string]any{
		"type":    recordType,
		"name":    name,
		"content": ip,
		"ttl":     ttl,
		"proxied": proxied,
	})
	postURL := fmt.Sprintf("%s/zones/%s/dns_records", strings.TrimRight(c.BaseURL, "/"), url.PathEscape(zoneID))
	req, err := http.NewRequest(http.MethodPost, postURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, err.Error()
	}
	req.Header = headers.Clone()
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, err.Error()
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	_ = json.Unmarshal(raw, &out)
	if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated) && out.Success {
		return true, ""
	}
	return false, fmt.Sprintf("记录不存在且自动创建失败（HTTP %d）", resp.StatusCode)
}

func (c *HTTPClient) Sync(ip string, cfg map[string]string, record string, force bool, verify bool) Result {
	return c.SyncRecordType(ip, cfg, record, "A", force, verify)
}

func (c *HTTPClient) SyncRecordType(ip string, cfg map[string]string, record string, recordType string, force bool, verify bool) Result {
	if recordType != "AAAA" {
		recordType = "A"
	}
	if cfg["ddns_enabled"] != "1" {
		return Result{Status: StatusDisabled, IP: ip}
	}
	name := strings.TrimSpace(record)
	if name == "" {
		name = DefaultRecord(cfg)
	}
	if name == "" {
		return Result{Status: StatusError, Detail: "记录名未配置", IP: ip}
	}
	validIP := false
	if recordType == "AAAA" {
		validIP = IsPublicIPv6(ip)
	} else {
		validIP = IsPublicIPv4(ip)
	}
	if !validIP {
		disp := ip
		if disp == "" {
			disp = "空"
		}
		return Result{Status: StatusInvalidIP, Detail: recordType + "=" + disp, IP: ip}
	}

	lastKey := "ddns_last_ip"
	if recordType == "AAAA" {
		lastKey = "ddns_last_ipv6"
	}

	if c.DryRun {
		prev := cfg[lastKey]
		same := verify && !force && prev == ip
		if same {
			return Result{Status: StatusUnchanged, Detail: recordType + " 未变化", Changed: false, IP: ip, Previous: prev}
		}
		return Result{Status: StatusSynced, Detail: name + " (" + recordType + ") → " + ip, Changed: true, IP: ip, Previous: prev}
	}

	if !force && !verify && cfg[lastKey] == ip && strings.HasPrefix(cfg["ddns_last_status"], "✅") {
		return Result{Status: StatusUnchanged, Detail: recordType + " 未变化", Changed: false, IP: ip, Previous: cfg[lastKey]}
	}

	headers, err := buildHeaders(cfg)
	if err != nil {
		return Result{Status: StatusError, Detail: err.Error(), IP: ip}
	}
	zoneID, err := c.resolveZoneID(headers, cfg, name)
	if err != nil {
		return Result{Status: StatusError, Detail: err.Error(), IP: ip}
	}

	ttl, err := strconv.Atoi(strings.TrimSpace(cfg["ddns_ttl"]))
	if err != nil || ttl <= 0 {
		ttl = 60
	}
	proxied := cfg["ddns_proxied"] == "1"

	var lastErr string
	const attempts = 3
	for attempt := 1; attempt <= attempts; attempt++ {
		recID, current, found, fErr := c.findRecord(headers, zoneID, name, recordType)
		if fErr != nil {
			lastErr = fErr.Error()
			if attempt < attempts {
				c.Clk.Sleep(time.Second)
			}
			continue
		}
		if !found {
			if created, cErr := c.createRecord(headers, zoneID, name, recordType, ip, ttl, proxied); created {
				return Result{
					Status:   StatusSynced,
					Detail:   name + " (" + recordType + ") → " + ip,
					Changed:  true,
					IP:       ip,
					Previous: "",
				}
			} else {
				lastErr = cErr
			}
			if attempt < attempts {
				c.Clk.Sleep(time.Second)
			}
			continue
		}

		if verify && !force && current == ip {
			return Result{Status: StatusUnchanged, Detail: recordType + " 未变化", Changed: false, IP: ip, Previous: current}
		}

		bodyBytes, _ := json.Marshal(map[string]any{
			"type":    recordType,
			"name":    name,
			"content": ip,
			"ttl":     ttl,
			"proxied": proxied,
		})
		putURL := fmt.Sprintf("%s/zones/%s/dns_records/%s",
			strings.TrimRight(c.BaseURL, "/"), url.PathEscape(zoneID), url.PathEscape(recID))
		req, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(bodyBytes))
		req.Header = headers.Clone()
		resp, err := c.HTTP.Do(req)
		if err != nil {
			lastErr = err.Error()
		} else {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var putResp struct {
				Success bool `json:"success"`
			}
			_ = json.Unmarshal(raw, &putResp)
			if resp.StatusCode == http.StatusOK && putResp.Success {
				return Result{
					Status:   StatusSynced,
					Detail:   name + " → " + ip,
					Changed:  true,
					IP:       ip,
					Previous: current,
				}
			}
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if attempt < attempts {
			c.Clk.Sleep(time.Second)
		}
	}

	if strings.Contains(lastErr, "Zone ID") {
		return Result{Status: StatusError, Detail: lastErr, IP: ip}
	}
	if strings.Contains(lastErr, "记录") {
		return Result{Status: StatusNoRecordID, Detail: lastErr, IP: ip}
	}
	return Result{Status: StatusUpdateFailed, Detail: lastErr, IP: ip}
}

func (c *HTTPClient) Test(cfg map[string]string) Result {
	names := Records(cfg)
	if len(names) == 0 {
		return Result{Status: StatusError, Detail: "记录名未配置"}
	}
	if c.DryRun {
		return Result{
			Status: "✅ 连接正常",
			Detail: fmt.Sprintf("%d 条记录（DRY RUN，未真的访问 Cloudflare）", len(names)),
		}
	}
	headers, err := buildHeaders(cfg)
	if err != nil {
		return Result{Status: StatusError, Detail: err.Error()}
	}
	var zones []string
	var missing []string
	for _, name := range names {
		zid, err := c.resolveZoneID(headers, cfg, name)
		if err != nil {
			return Result{Status: StatusError, Detail: err.Error()}
		}
		zones = append(zones, zid)
		_, _, found, err := c.findRecord(headers, zid, name, "A")
		if err != nil {
			return Result{Status: StatusError, Detail: err.Error()}
		}
		if !found {
			_, _, found6, _ := c.findRecord(headers, zid, name, "AAAA")
			found = found6
		}
		if !found {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return Result{Status: StatusNoRecordID, Detail: strings.Join(missing, "、") + " 未找到 A 记录"}
	}
	prefix := zones[0]
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	detail := fmt.Sprintf("Zone %s… / %s 已就绪", prefix, names[0])
	if len(names) > 1 {
		detail = fmt.Sprintf("%d 条记录均就绪", len(names))
	}
	return Result{Status: "✅ 连接正常", Detail: detail}
}
