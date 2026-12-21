package aliyun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/store"
)

// EIPRequestError distinguishes definite API rejections (`Uncertain=false`) from
// transport/timeout/throttling/conflict ambiguities (`Uncertain=true`, requiring cloud read-back).
type EIPRequestError struct {
	Message   string
	Uncertain bool
}

func (e *EIPRequestError) Error() string { return e.Message }

func VPCDomain(region string) string {
	return fmt.Sprintf("vpc.%s.aliyuncs.com", strings.TrimSpace(region))
}

func (c *RPCClient) vpcEIPRequest(srv store.Server, action string, timeout time.Duration, extra map[string]string) (map[string]any, error) {
	region := strings.TrimSpace(srv.RegionID)
	domain := VPCDomain(region)
	params := map[string]string{
		"Format":           "JSON",
		"Version":          VPCVersion,
		"AccessKeyId":      strings.TrimSpace(srv.AccessKeyID),
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        c.Clk.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   randomNonce(),
		"Action":           action,
		"RegionId":         region,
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

	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return nil, &EIPRequestError{Message: BriefError(err), Uncertain: true}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &EIPRequestError{
			Message:   BriefError(&Error{Message: err.Error(), Kind: ClassifyError(err), Host: domain}),
			Uncertain: true,
		}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &EIPRequestError{Message: "读取阿里云响应失败", Uncertain: true}
	}

	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, &EIPRequestError{
			Message:   fmt.Sprintf("无法解析 VPC 响应（HTTP %d）", resp.StatusCode),
			Uncertain: true,
		}
	}

	if resp.StatusCode >= 400 {
		code, _ := data["Code"].(string)
		msg, _ := data["Message"].(string)
		codeLow := strings.ToLower(code)
		rejected := (resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404) &&
			code != "" &&
			!containsAny(codeLow, []string{"sdk.", "timeout", "throttl", "internal", "busy", "conflict"})

		ak := strings.TrimSpace(srv.AccessKeyID)
		akTail := "----"
		if len(ak) >= 4 {
			akTail = ak[len(ak)-4:]
		}

		var detail string
		if code == "Forbidden.RAM" {
			detail = fmt.Sprintf("当前 RAM 凭据（AK 尾号 %s）未获准执行 vpc:%s", akTail, action)
			cleanMsg := strings.Join(strings.Fields(msg), " ")
			if len(ak) >= 8 {
				cleanMsg = strings.ReplaceAll(cleanMsg, ak, "***"+akTail)
			}
			if sk := strings.TrimSpace(srv.AccessKeySecret); len(sk) >= 4 {
				cleanMsg = strings.ReplaceAll(cleanMsg, sk, "***")
			}
			if cleanMsg != "" {
				detail += "；阿里云：" + clipRunes(Redact(cleanMsg), 140)
			}
		} else {
			detail = BriefError(&Error{
				Code:    code,
				Message: msg,
				Kind:    ClassifyError(errors.New(code + " " + msg)),
				Host:    domain,
				Status:  resp.StatusCode,
			})
		}
		return nil, &EIPRequestError{Message: detail, Uncertain: !rejected}
	}

	return data, nil
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	maps.Copy(cp, m)
	return cp
}

func (c *RPCClient) DescribeEIP(srv store.Server, allocationID, name string) (map[string]any, error) {
	hasID := strings.TrimSpace(allocationID) != ""
	hasName := strings.TrimSpace(name) != ""
	if hasID == hasName {
		return nil, errors.New("查询 IP 必须提供 AllocationId 或名称")
	}
	field, value := "AllocationId", strings.TrimSpace(allocationID)
	if !hasID {
		field, value = "Name", strings.TrimSpace(name)
	}

	var matches []map[string]any
	if c.DryRun {
		c.mockMu.Lock()
		resources := c.mockEIPsLocked(srv)
		for _, row := range resources {
			if fmt.Sprint(row[field]) == value {
				matches = append(matches, cloneAnyMap(row))
			}
		}
		c.mockMu.Unlock()
	} else {
		params := map[string]string{"PageSize": "10"}
		if hasID {
			params["AllocationId"] = value
		} else {
			params["EipName"] = value
		}
		payload, err := c.vpcEIPRequest(srv, "DescribeEipAddresses", 0, params)
		if err != nil {
			return nil, err
		}
		wrap, _ := payload["EipAddresses"].(map[string]any)
		rawRows, _ := wrap["EipAddress"].([]any)
		if int(anyToFloat(payload["TotalCount"])) != len(rawRows) {
			return nil, &EIPRequestError{Message: "IP 查询结果不完整", Uncertain: true}
		}
		for _, r := range rawRows {
			m, ok := r.(map[string]any)
			if ok && fmt.Sprint(m[field]) == value {
				matches = append(matches, m)
			}
		}
		if len(matches) != len(rawRows) {
			return nil, &EIPRequestError{Message: "IP 查询结果与筛选条件不一致", Uncertain: true}
		}
	}
	if len(matches) > 1 {
		return nil, &EIPRequestError{Message: "IP 查询返回多个匹配资源", Uncertain: true}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	return matches[0], nil
}

// DescribeEIPAddress queries an EIP by IPv4 address in a single VPC call (with custom timeout for preview).
func (c *RPCClient) DescribeEIPAddress(srv store.Server, ip string, timeout time.Duration) (map[string]any, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, nil
	}
	if c.DryRun {
		c.mockMu.Lock()
		defer c.mockMu.Unlock()
		for _, row := range c.mockEIPsLocked(srv) {
			if fmt.Sprint(row["IpAddress"]) == ip {
				return cloneAnyMap(row), nil
			}
		}
		return nil, nil
	}
	payload, err := c.vpcEIPRequest(srv, "DescribeEipAddresses", timeout, map[string]string{
		"EipAddress": ip,
		"PageSize":   "50",
	})
	if err != nil {
		return nil, err
	}
	wrap, _ := payload["EipAddresses"].(map[string]any)
	rawRows, _ := wrap["EipAddress"].([]any)
	var matches []map[string]any
	for _, r := range rawRows {
		if m, ok := r.(map[string]any); ok && fmt.Sprint(m["IpAddress"]) == ip {
			matches = append(matches, m)
		}
	}
	if len(matches) > 1 {
		return nil, &EIPRequestError{Message: "同一 IP 返回了多个 IP 资源", Uncertain: true}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	return matches[0], nil
}

func (c *RPCClient) AllocateEIP(srv store.Server, profile map[string]string, name, token string) (string, error) {
	if c.DryRun {
		c.mockMu.Lock()
		defer c.mockMu.Unlock()
		resources := c.mockEIPsLocked(srv)
		allocID := "eip-mock-" + token
		if _, exists := resources[allocID]; !exists {
			octets := uint64(1)
			if len(token) >= 4 {
				if parsed, err := strconv.ParseUint(token[:4], 16, 64); err == nil {
					octets = parsed % (254 * 254)
				}
			}
			row := map[string]any{
				"AllocationId":       allocID,
				"Name":               name,
				"IpAddress":          fmt.Sprintf("47.246.%d.%d", octets/254+1, octets%254+1),
				"Status":             "Available",
				"InstanceId":         "",
				"InstanceType":       "",
				"ChargeType":         profile["InstanceChargeType"],
				"InternetChargeType": profile["InternetChargeType"],
				"Bandwidth":          profile["Bandwidth"],
				"ISP":                profile["ISP"],
				"Netmode":            profile["Netmode"],
			}
			if rg := profile["ResourceGroupId"]; rg != "" {
				row["ResourceGroupId"] = rg
			}
			resources[allocID] = row
		}
		return allocID, nil
	}
	params := make(map[string]string, len(profile)+2)
	for k, v := range profile {
		params[k] = v
	}
	params["Name"] = name
	params["ClientToken"] = token

	payload, err := c.vpcEIPRequest(srv, "AllocateEipAddress", 0, params)
	if err != nil {
		return "", err
	}
	allocID, _ := payload["AllocationId"].(string)
	if strings.TrimSpace(allocID) == "" {
		return "", &EIPRequestError{Message: "申请接口未返回 AllocationId", Uncertain: true}
	}
	return strings.TrimSpace(allocID), nil
}

func (c *RPCClient) AssociateEIP(srv store.Server, allocationID, token string) error {
	if c.DryRun {
		return c.mockEIPChange(srv, allocationID, "Associating", "InUse")
	}
	_, err := c.vpcEIPRequest(srv, "AssociateEipAddress", 0, map[string]string{
		"AllocationId": allocationID,
		"ClientToken":  token,
		"InstanceType": "EcsInstance",
		"InstanceId":   strings.TrimSpace(srv.InstanceID),
	})
	return err
}

func (c *RPCClient) UnassociateEIP(srv store.Server, allocationID, token string) error {
	if c.DryRun {
		return c.mockEIPChange(srv, allocationID, "Unassociating", "Available")
	}
	_, err := c.vpcEIPRequest(srv, "UnassociateEipAddress", 0, map[string]string{
		"AllocationId": allocationID,
		"ClientToken":  token,
		"InstanceType": "EcsInstance",
		"InstanceId":   strings.TrimSpace(srv.InstanceID),
	})
	return err
}

func (c *RPCClient) ReleaseEIP(srv store.Server, allocationID string) error {
	if c.DryRun {
		return c.mockEIPChange(srv, allocationID, "Releasing", "")
	}
	_, err := c.vpcEIPRequest(srv, "ReleaseEipAddress", 0, map[string]string{
		"AllocationId": allocationID,
	})
	return err
}

func (c *RPCClient) DescribeBandwidthPackage(srv store.Server, packageID string) (map[string]any, error) {
	if c.DryRun {
		c.mockMu.Lock()
		defer c.mockMu.Unlock()
		return c.mockBandwidthPackageLocked(srv, packageID), nil
	}
	payload, err := c.vpcEIPRequest(srv, "DescribeCommonBandwidthPackages", 0, map[string]string{
		"BandwidthPackageId": packageID,
		"PageSize":           "10",
	})
	if err != nil {
		return nil, err
	}
	wrap, _ := payload["CommonBandwidthPackages"].(map[string]any)
	rawRows, _ := wrap["CommonBandwidthPackage"].([]any)
	if int(anyToFloat(payload["TotalCount"])) != len(rawRows) {
		return nil, &EIPRequestError{Message: "共享带宽包查询结果不完整", Uncertain: true}
	}
	if len(rawRows) > 1 {
		return nil, &EIPRequestError{Message: "共享带宽包查询结果与请求不一致", Uncertain: true}
	}
	if len(rawRows) == 0 {
		return nil, nil
	}
	m, _ := rawRows[0].(map[string]any)
	if m != nil && fmt.Sprint(m["BandwidthPackageId"]) != packageID {
		return nil, &EIPRequestError{Message: "共享带宽包查询结果与请求不一致", Uncertain: true}
	}
	return m, nil
}

func (c *RPCClient) AddBandwidthPackageIP(srv store.Server, packageID, allocationID, token string) error {
	if c.DryRun {
		return c.mockBandwidthPackageChange(srv, packageID, allocationID, true)
	}
	_, err := c.vpcEIPRequest(srv, "AddCommonBandwidthPackageIp", 0, map[string]string{
		"BandwidthPackageId": packageID,
		"IpInstanceId":       allocationID,
		"IpType":             "EIP",
		"ClientToken":        token,
	})
	return err
}

func (c *RPCClient) RemoveBandwidthPackageIP(srv store.Server, packageID, allocationID, token string) error {
	if c.DryRun {
		return c.mockBandwidthPackageChange(srv, packageID, allocationID, false)
	}
	_, err := c.vpcEIPRequest(srv, "RemoveCommonBandwidthPackageIp", 0, map[string]string{
		"BandwidthPackageId": packageID,
		"IpInstanceId":       allocationID,
		"ClientToken":        token,
	})
	return err
}

// ---------------------------------------------------------------------------
// Deterministic Dry-Run Mock EIP & CommonBandwidthPackage State Machine
// ---------------------------------------------------------------------------

func mockInitialEIPID(srv store.Server) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(srv.RegionID) + ":" + mockKey(srv)))
	return "eip-mock-" + hex.EncodeToString(sum[:8])
}

// ConfigureMockInitialBandwidthPackage attaches the server's initial mock EIP to a simulated CommonBandwidthPackage (for unit tests).
func (c *RPCClient) ConfigureMockInitialBandwidthPackage(srv store.Server, packageID, pkgBandwidth, eipBandwidth string) {
	c.mockMu.Lock()
	defer c.mockMu.Unlock()
	resources := c.mockEIPsLocked(srv)
	for _, row := range resources {
		if fmt.Sprint(row["InstanceId"]) == strings.TrimSpace(srv.InstanceID) {
			row["BandwidthPackageId"] = packageID
			row["BandwidthPackageType"] = "CommonBandwidthPackage"
			row["BandwidthPackageBandwidth"] = pkgBandwidth
			row["EipBandwidth"] = eipBandwidth
			row["Bandwidth"] = pkgBandwidth
		}
	}
}

func (c *RPCClient) mockInstanceEIPLocked(srv store.Server, st *mockState) string {
	if st.EIPs != nil {
		resources := c.mockEIPsLocked(srv)
		for _, row := range resources {
			status := fmt.Sprint(row["Status"])
			if status == "InUse" || status == "Unassociating" {
				return fmt.Sprint(row["AllocationId"])
			}
		}
		return ""
	}
	return mockInitialEIPID(srv)
}

func (c *RPCClient) mockEIPsLocked(srv store.Server) map[string]map[string]any {
	st := c.ensureMockLocked(srv)
	if st.EIPs == nil {
		allocID := mockInitialEIPID(srv)
		st.EIPs = map[string]map[string]any{
			allocID: {
				"AllocationId":       allocID,
				"IpAddress":          st.PublicIP,
				"Status":             "InUse",
				"InstanceId":         strings.TrimSpace(srv.InstanceID),
				"InstanceType":       "EcsInstance",
				"Bandwidth":          "200",
				"ISP":                "BGP",
				"ChargeType":         "PostPaid",
				"InternetChargeType": "PayByTraffic",
				"Netmode":            "public",
			},
		}
	}
	now := c.Clk.UnixFloat()
	for allocID, row := range st.EIPs {
		if pkgUntil, hasPkg := row["_package_until"].(float64); hasPkg && now >= pkgUntil {
			act := fmt.Sprint(row["_package_action"])
			delete(row, "_package_until")
			delete(row, "_package_action")
			if act == "join" {
				row["Bandwidth"] = row["BandwidthPackageBandwidth"]
			} else {
				row["Bandwidth"] = row["EipBandwidth"]
				delete(row, "EipBandwidth")
				delete(row, "BandwidthPackageId")
				delete(row, "BandwidthPackageBandwidth")
				delete(row, "BandwidthPackageType")
				delete(row, "_package_charge_type")
			}
		}
		until, hasUntil := row["_until"].(float64)
		if !hasUntil || now < until {
			continue
		}
		target := fmt.Sprint(row["_target"])
		delete(row, "_until")
		delete(row, "_target")
		if target == "" {
			delete(st.EIPs, allocID)
			continue
		}
		row["Status"] = target
		if target == "InUse" {
			row["InstanceId"] = strings.TrimSpace(srv.InstanceID)
			row["InstanceType"] = "EcsInstance"
			st.PublicIP = fmt.Sprint(row["IpAddress"])
		} else {
			row["InstanceId"] = ""
			row["InstanceType"] = ""
			if st.PublicIP == fmt.Sprint(row["IpAddress"]) {
				st.PublicIP = ""
			}
		}
	}
	return st.EIPs
}

func (c *RPCClient) mockEIPChange(srv store.Server, allocationID, status, target string) error {
	c.mockMu.Lock()
	defer c.mockMu.Unlock()
	resources := c.mockEIPsLocked(srv)
	row := resources[allocationID]
	expected := "Available"
	if status == "Unassociating" {
		expected = "InUse"
	}
	if row == nil || fmt.Sprint(row["Status"]) != expected {
		return &EIPRequestError{Message: "模拟 IP 状态不允许此操作", Uncertain: false}
	}
	if status == "Releasing" && fmt.Sprint(row["BandwidthPackageId"]) != "" && row["BandwidthPackageId"] != nil {
		return &EIPRequestError{Message: "模拟 IP 必须先移出共享带宽包", Uncertain: false}
	}
	if status == "Associating" {
		for _, other := range resources {
			ost := fmt.Sprint(other["Status"])
			if ost == "InUse" || ost == "Unassociating" || ost == "Associating" {
				return &EIPRequestError{Message: "模拟实例仍有 IP 关联", Uncertain: false}
			}
		}
	}
	row["Status"] = status
	row["_until"] = c.Clk.UnixFloat() + c.MockOpDelay
	row["_target"] = target
	_ = c.mockEIPsLocked(srv)
	return nil
}

func (c *RPCClient) mockBandwidthPackageLocked(srv store.Server, packageID string) map[string]any {
	var members []map[string]any
	for _, row := range c.mockEIPsLocked(srv) {
		if fmt.Sprint(row["BandwidthPackageId"]) == packageID {
			members = append(members, row)
		}
	}
	if len(members) == 0 {
		return nil
	}
	first := members[0]
	pubList := make([]any, 0, len(members))
	for _, row := range members {
		relStatus := "BINDED"
		switch fmt.Sprint(row["_package_action"]) {
		case "join":
			relStatus = "BINDING"
		case "leave":
			relStatus = "UNBINDING"
		}
		aid := fmt.Sprint(row["AllocationId"])
		pubList = append(pubList, map[string]any{
			"AllocationId":                     aid,
			"IpInstanceId":                     aid,
			"IpType":                           "EIP",
			"BandwidthPackageIpRelationStatus": relStatus,
			"CommonBandwidthPackageIpBandwidth": strOrEmpty(row["CommonBandwidthPackageIpBandwidth"]),
		})
	}
	pkgCharge := strOrEmpty(first["_package_charge_type"])
	if pkgCharge == "" {
		pkgCharge = "PayByDominantTraffic"
	}
	return map[string]any{
		"BandwidthPackageId": packageID,
		"RegionId":           strings.TrimSpace(srv.RegionID),
		"Bandwidth":          strOrEmpty(first["BandwidthPackageBandwidth"]),
		"ISP":                strOrEmpty(first["ISP"]),
		"Status":             "Available",
		"BusinessStatus":     "Normal",
		"BizType":            "Default",
		"InstanceChargeType": "PostPaid",
		"InternetChargeType": pkgCharge,
		"PublicIpAddresses": map[string]any{
			"PublicIpAddresse": pubList,
		},
	}
}

func (c *RPCClient) mockBandwidthPackageChange(srv store.Server, packageID, allocationID string, joining bool) error {
	c.mockMu.Lock()
	defer c.mockMu.Unlock()
	pkg := c.mockBandwidthPackageLocked(srv, packageID)
	resources := c.mockEIPsLocked(srv)
	row := resources[allocationID]
	if pkg == nil || row == nil || fmt.Sprint(row["Status"]) != "Available" || strOrEmpty(row["_package_action"]) != "" {
		return &EIPRequestError{Message: "模拟 IP 状态不允许修改共享带宽包", Uncertain: false}
	}
	curPkg := strOrEmpty(row["BandwidthPackageId"])
	if joining {
		if curPkg != "" || strOrEmpty(row["ISP"]) != strOrEmpty(pkg["ISP"]) {
			return &EIPRequestError{Message: "模拟 IP 的包归属或线路不符合加包条件", Uncertain: false}
		}
		row["EipBandwidth"] = strOrEmpty(row["Bandwidth"])
		row["BandwidthPackageId"] = packageID
		row["BandwidthPackageType"] = "CommonBandwidthPackage"
		row["BandwidthPackageBandwidth"] = strOrEmpty(pkg["Bandwidth"])
		row["_package_charge_type"] = strOrEmpty(pkg["InternetChargeType"])
		row["_package_action"] = "join"
	} else if curPkg == packageID {
		row["_package_action"] = "leave"
	} else {
		return &EIPRequestError{Message: "模拟 IP 不在此共享带宽包", Uncertain: false}
	}
	row["_package_until"] = c.Clk.UnixFloat() + c.MockOpDelay
	_ = c.mockEIPsLocked(srv)
	return nil
}

func strOrEmpty(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
