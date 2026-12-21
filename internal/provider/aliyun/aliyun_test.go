package aliyun

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

func TestSignRPCQueryDeterministic(t *testing.T) {
	params := map[string]string{
		"Action":           "DescribeInstances",
		"AccessKeyId":      "testid",
		"Format":           "JSON",
		"RegionId":         "cn-hongkong",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   "nonce-123",
		"SignatureVersion": "1.0",
		"Timestamp":        "2026-04-17T12:00:00Z",
		"Version":          "2014-05-26",
	}
	q1 := SignRPCQuery("POST", "testsecret", params)
	q2 := SignRPCQuery("POST", "testsecret", params)
	if q1 != q2 {
		t.Fatalf("signature non-deterministic: %s vs %s", q1, q2)
	}
	if !strings.Contains(q1, "&Signature=") {
		t.Fatalf("missing Signature parameter: %s", q1)
	}
}

func TestRedactAndClassify(t *testing.T) {
	raw := "HTTP error AccessKeyId=LTAI5tSecret123&Signature=abc123def== <object at 0x7f8b1c2d3e40> 0xdeadbeef"
	got := Redact(raw)
	if strings.Contains(got, "LTAI5tSecret123") || strings.Contains(got, "abc123def") || strings.Contains(got, "0xdeadbeef") {
		t.Fatalf("Redact leaked secret or address: %s", got)
	}

	if k := ClassifyError(errors.New("InvalidAccessKeyId.NotFound")); k != "auth" {
		t.Fatalf("ClassifyError auth = %s", k)
	}
	if k := ClassifyError(errors.New("OperationDenied.NoStock")); k != "stock" {
		t.Fatalf("ClassifyError stock = %s", k)
	}
	if k := ClassifyError(errors.New("Throttling.User")); k != "throttle" {
		t.Fatalf("ClassifyError throttle = %s", k)
	}
	if k := ClassifyError(errors.New("dial tcp 47.1.1.1:443: connection refused")); k != "transient" {
		t.Fatalf("ClassifyError transient = %s", k)
	}
}

func TestGetTrafficGBEmptyNilAndPoolSum(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, 0, clk)

	// Case 1: Empty TrafficDetails -> must return (nil, nil) so caller preserves same-month positive traffic!
	cli.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, `{"TrafficDetails":[]}`), nil
	})}
	srv := store.Server{RegionID: "cn-hongkong", AccessKeyID: "ak", AccessKeySecret: "sk"}
	gb, err := cli.GetTrafficGB(srv)
	if err != nil || gb != nil {
		t.Fatalf("empty TrafficDetails = (%v, %v), want (nil, nil)", gb, err)
	}

	// Case 2: Sum only matching pool (non-mainland vs mainland) across pages
	calls := 0
	cli.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			// 2 GiB in cn-hongkong (non_mainland), 5 GiB in cn-shanghai (mainland - must be excluded)
			return jsonResp(200, `{"TrafficDetails":[{"BusinessRegionId":"cn-hongkong","Traffic":2147483648},{"BusinessRegionId":"cn-shanghai","Traffic":5368709120}],"NextToken":"p2"}`), nil
		}
		// 1 GiB in ap-southeast-1 (non_mainland - same 200GB pool!)
		return jsonResp(200, `{"TrafficDetails":[{"BusinessRegionId":"ap-southeast-1","Traffic":1073741824}]}`), nil
	})}
	gb, err = cli.GetTrafficGB(srv)
	if err != nil || gb == nil || *gb != 3.0 {
		t.Fatalf("pooled GetTrafficGB = (%v, %v), want 3.0", gb, err)
	}
}

func TestStopInstanceFallbackAndBSSSiteSwitch(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, 0, clk)
	srv := store.Server{
		InstanceID:      "i-hk001",
		RegionID:        "cn-hongkong",
		Site:            "china",
		AccessKeyID:     "ak_test_1234",
		AccessKeySecret: "sk_test_5678",
	}

	var stopModes []string
	cli.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		action := q.Get("Action")
		switch action {
		case "StopInstances":
			mode := q.Get("StoppedMode")
			stopModes = append(stopModes, mode)
			if mode == "StopCharging" {
				return jsonResp(400, `{"Code":"ChargeTypeViolation","Message":"StopCharging not supported"}`), nil
			}
			return jsonResp(200, `{"RequestId":"ok"}`), nil
		case "QueryAccountBalance":
			if r.URL.Host == "business.aliyuncs.com" {
				return jsonResp(400, `{"Code":"AuthSiteFail","Message":"site mismatch"}`), nil
			}
			return jsonResp(200, `{"Data":{"AvailableAmount":"1,234.50","Currency":"USD"}}`), nil
		default:
			return jsonResp(500, `{}`), nil
		}
	})}

	actualMode, err := cli.StopInstance(srv, "StopCharging", true)
	if err != nil {
		t.Fatalf("StopInstance fallback failed: %v", err)
	}
	if actualMode != "Stop" || len(stopModes) != 2 {
		t.Fatalf("StopInstance actualMode=%s modes=%v, want Stop after fallback", actualMode, stopModes)
	}

	bal, err := cli.GetAccountBalance(srv, true)
	if err != nil {
		t.Fatalf("GetAccountBalance site fallback failed: %v", err)
	}
	if bal.Site != "international" || bal.Amount != 1234.50 || bal.Currency != "USD" {
		t.Fatalf("GetAccountBalance = %+v, want international 1234.50 USD", bal)
	}
}

func TestDiscoverSpotInterruptionAndBalanceSingleflight(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))

	// 1. Dry-run DiscoverInstances returns 3 realistic instances
	dryCli := NewClient(5, true, 0, clk)
	discDry, err := dryCli.DiscoverInstances("LTAI_DRY", "SK_DRY", "china", nil)
	if err != nil || len(discDry) != 3 {
		t.Fatalf("dry-run DiscoverInstances = (%d, %v), want 3", len(discDry), err)
	}

	// 2. Live RPC mock: DiscoverInstances + GetSpotInterruption + GetAccountBalance concurrent singleflight
	cli := NewClient(5, false, 0, clk)
	var balCalls atomic.Int32
	cli.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		switch q.Get("Action") {
		case "DescribeInstances":
			if q.Get("RegionId") == "cn-hongkong" {
				return jsonResp(200, `{
					"Instances":{"Instance":[{
						"InstanceId":"i-hkspot01",
						"InstanceName":"HK-Spot-01",
						"Status":"Running",
						"InstanceChargeType":"PostPaid",
						"SpotStrategy":"SpotAsPriceGo",
						"PublicIpAddress":{"IpAddress":["47.243.88.99"]},
						"NetworkInterfaces":{"NetworkInterface":[{"Ipv6Sets":{"Ipv6Set":[{"Ipv6Address":"240b:4000:93:10::88"}]}}]}
					}]}
				}`), nil
			}
			return jsonResp(200, `{"Instances":{"Instance":[]}}`), nil
		case "DescribeInstanceHistoryEvents":
			return jsonResp(200, `{
				"InstanceSystemEventSet":{"InstanceSystemEventType":[{
					"EventType":{"Name":"InstancePreempted"},
					"NotBefore":"2026-04-17T12:05:00Z"
				}]}
			}`), nil
		case "QueryAccountBalance":
			balCalls.Add(1)
			time.Sleep(35 * time.Millisecond)
			return jsonResp(200, `{"Data":{"AvailableAmount":"512.00","Currency":"CNY"}}`), nil
		default:
			return jsonResp(404, `{}`), nil
		}
	})}

	disc, err := cli.DiscoverInstances("LTAI_LIVE", "SK_LIVE", "china", []string{"cn-hongkong", "ap-southeast-1"})
	if err != nil || len(disc) != 1 || disc[0].InstanceID != "i-hkspot01" || disc[0].IPv6Addr != "240b:4000:93:10::88" {
		t.Fatalf("DiscoverInstances = (%+v, %v)", disc, err)
	}

	srv := store.Server{
		InstanceID:      "i-hkspot01",
		RegionID:        "cn-hongkong",
		Site:            "china",
		AccessKeyID:     "LTAI_SAME_AK",
		AccessKeySecret: "SK_SAME_AK",
	}
	reclaimAt, err := cli.GetSpotInterruption(srv)
	if err != nil || reclaimAt <= 0 {
		t.Fatalf("GetSpotInterruption = (%d, %v), want > 0", reclaimAt, err)
	}

	// 8 concurrent force=true balance requests for same AK+Site MUST coalesce into 1 upstream RPC call!
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap, bErr := cli.GetAccountBalance(srv, true)
			if bErr != nil || snap.Amount != 512.0 {
				t.Errorf("concurrent GetAccountBalance: (%+v, %v)", snap, bErr)
			}
		}()
	}
	wg.Wait()
	if got := balCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 8 concurrent QueryAccountBalance calls into 1, got %d", got)
	}
}

func TestForbiddenRAMAkTailDiagnostic(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, 0, clk)
	cli.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(403, `{"Code":"Forbidden.RAM","Message":"User not authorized to operate on the specified resource, or this API doesn't support RAM."}`), nil
	})}
	srv := store.Server{
		InstanceID:      "i-hkram01",
		RegionID:        "cn-hongkong",
		AccessKeyID:     "LTAI5tPrefixAbcd9876",
		AccessKeySecret: "SuperSecretSKValue123",
	}
	_, err := cli.GetInstance(srv)
	if err == nil {
		t.Fatal("expected Forbidden.RAM error")
	}
	msg := BriefError(err)
	if !strings.Contains(msg, "AK 尾号 9876") || !strings.Contains(msg, "User not authorized") {
		t.Fatalf("expected AK tail 9876 and RAM detail in BriefError, got %q", msg)
	}
	if strings.Contains(msg, "LTAI5tPrefix") || strings.Contains(msg, "SuperSecretSKValue123") {
		t.Fatalf("BriefError leaked full AK or SK: %q", msg)
	}
}
