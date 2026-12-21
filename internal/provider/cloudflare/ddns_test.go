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

func TestIPv6ValidationAndAAAASyncAutoCreate(t *testing.T) {
	if !IsPublicIPv6("240b:4000:93:10::1e") {
		t.Fatal("240b:4000:93:10::1e should be valid public IPv6")
	}
	for _, bad := range []string{"", "47.243.1.1", "::1", "fe80::1", "fd12:3456::1", "2001:db8::1"} {
		if IsPublicIPv6(bad) {
			t.Fatalf("%s should NOT be accepted as public IPv6", bad)
		}
	}

	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, clk)
	created := false
	postCalls := 0
	cli.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones" {
			return cfResp(200, `{"success":true,"result":[{"id":"zone_v6"}]}`), nil
		}
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/zone_v6/dns_records" {
			if !created {
				return cfResp(200, `{"success":true,"result":[]}`), nil
			}
			return cfResp(200, `{"success":true,"result":[{"id":"rec_v6","type":"AAAA","content":"240b:4000:93:10::1e","proxied":false}]}`), nil
		}
		if r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/zone_v6/dns_records" {
			postCalls++
			created = true
			return cfResp(200, `{"success":true,"result":{"id":"rec_v6","type":"AAAA","content":"240b:4000:93:10::1e"}}`), nil
		}
		return cfResp(404, `{}`), nil
	})}

	cfg := map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_tok_secret",
		"ddns_records":  `["v6.example.com"]`,
	}
	res := cli.SyncRecordType("240b:4000:93:10::1e", cfg, "v6.example.com", "AAAA", false, true)
	if res.Status != StatusSynced || !res.Changed || postCalls != 1 {
		t.Fatalf("expected AAAA record auto-created via POST, got %+v (postCalls=%d)", res, postCalls)
	}
}

func TestSnapshotIPUniqueAndMoveIPCAS(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	cli := NewClient(5, false, clk)

	multiRecords := true
	liveIP := "47.243.1.1"
	patchCalls := 0
	cli.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones" {
			return cfResp(200, `{"success":true,"result":[{"id":"zone_cas"}]}`), nil
		}
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/zone_cas/dns_records" {
			if multiRecords {
				return cfResp(200, `{"success":true,"result":[{"id":"r1","content":"1.1.1.1"},{"id":"r2","content":"2.2.2.2"}],"result_info":{"total_count":2}}`), nil
			}
			return cfResp(200, `{"success":true,"result":[{"id":"rec_cas","content":"`+liveIP+`"}],"result_info":{"total_count":1}}`), nil
		}
		if r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/zone_cas/dns_records/rec_cas" {
			return cfResp(200, `{"success":true,"result":{"id":"rec_cas","name":"eip.example.com","type":"A","content":"`+liveIP+`"}}`), nil
		}
		if r.Method == http.MethodPatch && r.URL.Path == "/client/v4/zones/zone_cas/dns_records/rec_cas" {
			patchCalls++
			liveIP = "47.246.8.8"
			return cfResp(200, `{"success":true,"result":{"id":"rec_cas","name":"eip.example.com","type":"A","content":"47.246.8.8"}}`), nil
		}
		return cfResp(404, `{}`), nil
	})}

	cfg := map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_tok_secret",
	}

	// 1. Multiple A records must be rejected by SnapshotIP
	if _, err := cli.SnapshotIP(cfg, "eip.example.com", ""); err == nil {
		t.Fatal("expected SnapshotIP to reject multiple A records")
	}

	// 2. Unique A record succeeds
	multiRecords = false
	snap, err := cli.SnapshotIP(cfg, "eip.example.com", "")
	if err != nil || snap.RecordID != "rec_cas" || snap.ZoneID != "zone_cas" || snap.IP != "47.243.1.1" {
		t.Fatalf("SnapshotIP = (%+v, %v)", snap, err)
	}

	// 3. CAS guard: if live record changed externally, MoveIP returns current IP WITHOUT issuing PATCH!
	liveIP = "198.51.100.77"
	gotIP, err := cli.MoveIP(cfg, snap, "47.243.1.1", "47.246.8.8", "")
	if err != nil || gotIP != "198.51.100.77" || patchCalls != 0 {
		t.Fatalf("CAS mismatch should skip PATCH: gotIP=%q err=%v patchCalls=%d", gotIP, err, patchCalls)
	}

	// 4. CAS match: updates via PATCH and confirms new IP
	liveIP = "47.243.1.1"
	gotIP, err = cli.MoveIP(cfg, snap, "47.243.1.1", "47.246.8.8", "")
	if err != nil || gotIP != "47.246.8.8" || patchCalls != 1 {
		t.Fatalf("MoveIP failed: gotIP=%q err=%v patchCalls=%d", gotIP, err, patchCalls)
	}
}
