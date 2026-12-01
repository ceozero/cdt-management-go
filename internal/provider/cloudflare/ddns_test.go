package cloudflare

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cfResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

func TestIsPublicIPv4AndParseRecords(t *testing.T) {
	if !IsPublicIPv4("47.243.10.20") {
		t.Fatal("47.243.10.20 should be valid public IPv4")
	}
	for _, bad := range []string{"", "10.0.0.1", "100.64.1.2", "192.168.1.1", "127.0.0.1", "198.51.100.5", "2001:db8::1"} {
		if IsPublicIPv4(bad) {
			t.Fatalf("%s should NOT be accepted as public IPv4", bad)
		}
	}

	// Corrupted JSON must return ok=false so engine never wipes DNS bindings!
	if _, ok := ParseRecords(map[string]string{"ddns_records": `{"broken":1}`}); ok {
		t.Fatal("non-array JSON must return ok=false")
	}
	if _, ok := ParseRecords(map[string]string{"ddns_records": `["invalid_no_dot"]`}); ok {
		t.Fatal("invalid hostname must return ok=false")
	}
	recs, ok := ParseRecords(map[string]string{"ddns_records": `["a.example.com", "b.example.com"]`})
	if !ok || len(recs) != 2 {
		t.Fatalf("valid ParseRecords = (%v, %v)", recs, ok)
	}
}

func TestCloudflareSyncAndVerify(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, clk)
	currentIP := "47.243.1.1"
	putCalls := 0
	cli.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones" {
			return cfResp(200, `{"success":true,"result":[{"id":"zone123"}]}`), nil
		}
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/zone123/dns_records" {
			return cfResp(200, `{"success":true,"result":[{"id":"rec456","content":"`+currentIP+`","proxied":false}]}`), nil
		}
		if r.Method == http.MethodPut && r.URL.Path == "/client/v4/zones/zone123/dns_records/rec456" {
			putCalls++
			currentIP = "47.243.2.2"
			return cfResp(200, `{"success":true,"result":{"id":"rec456","content":"47.243.2.2"}}`), nil
		}
		return cfResp(404, `{}`), nil
	})}

	cfg := map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_tok_secret",
		"ddns_records":  `["hk.example.com"]`,
	}
	res := cli.Sync("47.243.2.2", cfg, "hk.example.com", false, true)
	if res.Status != StatusSynced || !res.Changed || res.Previous != "47.243.1.1" || putCalls != 1 {
		t.Fatalf("unexpected Sync result: %+v (putCalls=%d)", res, putCalls)
	}
}
