package aliyun

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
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
