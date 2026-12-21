package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/store"
)

func newTestHTTPServer(t *testing.T) (*httptest.Server, *store.Store, *clock.FakeClock) {
	t.Helper()
	dir := t.TempDir()
	kr := security.NewKeyring(filepath.Join(dir, "master.key"))
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	st, err := store.Open(filepath.Join(dir, "test.db"), kr, clk, 60)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	cfg := config.Load(func(k string) string {
		switch k {
		case "CDT_DRY_RUN":
			return "1"
		case "CDT_MOCK_OP_DELAY":
			return "0"
		default:
			return ""
		}
	})
	cfg.DataDir = dir
	ali := aliyun.NewClient(5, true, 0, clk)
	ddns := cloudflare.NewClient(5, true, clk)
	ntf := notify.NewDispatcher("CDT-Test", 5, clk)
	coord := engine.NewCoordinator(cfg, st, ali, ddns, ntf, clk)
	srv := New(cfg, st, kr, coord, clk)
	srv.WebFS = fstest.MapFS{
		"index.html":       &fstest.MapFile{Data: []byte("<!doctype html><html><head><title>classic</title></head><body></body></html>")},
		"glass/index.html": &fstest.MapFile{Data: []byte("<!doctype html><html><head><title>glass</title></head><body></body></html>")},
		"assets/app.js":    &fstest.MapFile{Data: []byte("console.log('ok')")},
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})
	return ts, st, clk
}

func doJSON(t *testing.T, cli *http.Client, method, url, csrf string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CDT-CSRF", csrf)
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func csrfCookieOf(cli *http.Client, rawURL string) string {
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	for _, c := range cli.Jar.Cookies(req.URL) {
		if c.Name == config.CSRFCookie {
			return c.Value
		}
	}
	return ""
}

func TestAuthCSRFRevocationFailClosedAndRateLimit(t *testing.T) {
	ts, st, _ := newTestHTTPServer(t)
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}

	// 1. Setup admin account
	resp, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/setup", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup status = %d, want 200", resp.StatusCode)
	}
	csrf := csrfCookieOf(cli, ts.URL)
	if csrf == "" {
		t.Fatal("missing cdt_csrf cookie after setup")
	}

	// 2. Mutating request WITHOUT X-CSRF-Token must fail with 403!
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/settings", "", map[string]any{"timezone": "Asia/Shanghai"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF token status = %d, want 403", resp.StatusCode)
	}

	// 3. With matching X-CSRF-Token -> 200 OK
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/settings", csrf, map[string]any{"timezone": "Asia/Shanghai"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid CSRF settings status = %d, want 200", resp.StatusCode)
	}

	// 4. Logout revokes session -> reusing old session cookie must return 401!
	reqURL, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	savedCookies := append([]*http.Cookie(nil), cli.Jar.Cookies(reqURL.URL)...)

	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/logout", csrf, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}

	replayJar, _ := cookiejar.New(nil)
	replayJar.SetCookies(reqURL.URL, savedCookies)
	replayCli := &http.Client{Jar: replayJar}
	resp, _ = doJSON(t, replayCli, http.MethodGet, ts.URL+"/api/v1/auth/me", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session status = %d, want 401", resp.StatusCode)
	}

	// 4b. Re-login after setup + logout MUST succeed with setup credentials and issue working session + CSRF!
	loginJar, _ := cookiejar.New(nil)
	loginCli := &http.Client{Jar: loginJar}
	resp, loginOut := doJSON(t, loginCli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK || loginOut["username"] != "admin" {
		t.Fatalf("re-login after setup failed: status = %d, body = %+v", resp.StatusCode, loginOut)
	}
	resp, meOut := doJSON(t, loginCli, http.MethodGet, ts.URL+"/api/v1/auth/me", "", nil)
	if resp.StatusCode != http.StatusOK || meOut["username"] != "admin" {
		t.Fatalf("/auth/me after re-login failed: status = %d, body = %+v", resp.StatusCode, meOut)
	}
	loginCSRF := csrfCookieOf(loginCli, ts.URL)
	if loginCSRF == "" {
		t.Fatal("missing CSRF cookie after re-login")
	}
	resp, _ = doJSON(t, loginCli, http.MethodPost, ts.URL+"/api/v1/auth/logout", loginCSRF, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second logout status = %d", resp.StatusCode)
	}

	// 5. Rate limiter: 8 failed login attempts allowed, 9th returns 429
	freshCli := &http.Client{}
	for i := 1; i <= 8; i++ {
		r, _ := doJSON(t, freshCli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
			"username": "admin",
			"password": "wrong-password-123",
		})
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, r.StatusCode)
		}
	}
	r9, _ := doJSON(t, freshCli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "wrong-password-123",
	})
	if r9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("9th login attempt status=%d, want 429", r9.StatusCode)
	}

	// 6. Fail-closed DB check: login on new client, then close SQLite -> auth check must fail closed (401)!
	ts2, st2, _ := newTestHTTPServer(t)
	jar2, _ := cookiejar.New(nil)
	cli2 := &http.Client{Jar: jar2}
	resp, _ = doJSON(t, cli2, http.MethodPost, ts2.URL+"/api/v1/setup", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ts2 setup status = %d", resp.StatusCode)
	}
	_ = st2.Close()
	resp, _ = doJSON(t, cli2, http.MethodGet, ts2.URL+"/api/v1/servers", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("closed DB session check must fail closed with 401, got %d", resp.StatusCode)
	}
	_ = st
}

func TestEndToEndSmokeAndDualSkinBootInjection(t *testing.T) {
	ts, _, _ := newTestHTTPServer(t)
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}

	// Health & Init status
	resp, initData := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/system/init-status", "", nil)
	if resp.StatusCode != 200 || initData["initialized"] != false {
		t.Fatalf("init-status = %d %+v", resp.StatusCode, initData)
	}

	// Setup
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/setup", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("setup failed: %d", resp.StatusCode)
	}
	csrf := csrfCookieOf(cli, ts.URL)

	// Add 2 servers
	resp, s1Data := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers", csrf, map[string]any{
		"label":             "HK-01",
		"access_key_id":     "LTAI5tHK0001",
		"access_key_secret": "SecretHK0001",
		"region_id":         "cn-hongkong",
		"instance_id":       "i-hk0001",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("create server 1 failed: %d %+v", resp.StatusCode, s1Data)
	}
	s1ID := int64(s1Data["id"].(float64))

	resp, s2Data := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers", csrf, map[string]any{
		"label":             "HK-02",
		"access_key_id":     "LTAI5tHK0002",
		"access_key_secret": "SecretHK0002",
		"region_id":         "cn-hongkong",
		"instance_id":       "i-hk0002",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("create server 2 failed: %d %+v", resp.StatusCode, s2Data)
	}
	s2ID := int64(s2Data["id"].(float64))

	// Create shift group & verify Managed.kind == "group" (NOT "shift") and no "duty" field!
	resp, gData := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/groups", csrf, map[string]any{
		"name":             "HK双机轮换",
		"enabled":          true,
		"failover_enabled": true,
		"cycle":            "day",
		"members": []map[string]any{
			{"server_id": s1ID, "hours": 12, "enabled": true},
			{"server_id": s2ID, "hours": 12, "enabled": true},
		},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("create shift group failed: %d %+v", resp.StatusCode, gData)
	}
	gid := int64(gData["id"].(float64))

	resp, overview := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/overview", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("overview failed: %d", resp.StatusCode)
	}
	srvs, _ := overview["servers"].([]any)
	if len(srvs) != 2 {
		t.Fatalf("expected 2 servers in overview, got %d", len(srvs))
	}
	m0, _ := srvs[0].(map[string]any)["managed"].(map[string]any)
	if m0["kind"] != "group" {
		t.Fatalf("expected managed.kind == 'group', got %+v", m0)
	}
	if _, hasDuty := m0["duty"]; hasDuty {
		t.Fatalf("shift group managed info must NOT serialize 'duty' field: %+v", m0)
	}

	// Dissolve shift group, then create balance group & verify Managed.kind == "balance" WITH "duty" boolean
	resp, _ = doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/groups/"+strconv.FormatInt(gid, 10), csrf, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("dissolve shift group failed: %d", resp.StatusCode)
	}

	resp, bData := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/balances", csrf, map[string]any{
		"name":              "HK流量均衡",
		"enabled":           true,
		"failover_enabled":  true,
		"interval_minutes":  60,
		"diff_gb":           5,
		"min_duty_minutes":  30,
		"members": []map[string]any{
			{"server_id": s1ID, "off_action": "stop", "enabled": true},
			{"server_id": s2ID, "off_action": "stop", "enabled": true},
		},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("create balance group failed: %d %+v", resp.StatusCode, bData)
	}

	resp, overview2 := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/overview", "", nil)
	srvs2, _ := overview2["servers"].([]any)
	s0Map, _ := srvs2[0].(map[string]any)
	// H-2 regression: access_key_masked MUST mask AccessKeyID (LTAI******0001), never leaking AccessKeySecret!
	maskedAK, _ := s0Map["access_key_masked"].(string)
	if maskedAK != "LTAI******0001" || strings.Contains(maskedAK, "Secr") || strings.Contains(maskedAK, "0001Secret") {
		t.Fatalf("access_key_masked = %q, want LTAI******0001 without secret leak", maskedAK)
	}
	bm0, _ := s0Map["managed"].(map[string]any)
	if bm0["kind"] != "balance" {
		t.Fatalf("expected managed.kind == 'balance', got %+v", bm0)
	}
	if _, hasDuty := bm0["duty"]; !hasDuty {
		t.Fatalf("balance group managed info MUST serialize 'duty' field: %+v", bm0)
	}

	// M-1 regression: second setup call must return 409 Conflict
	dupSetup, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/setup", "", map[string]any{
		"username": "attacker",
		"password": "AttackerPassword123!",
	})
	if dupSetup.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate setup status = %d, want 409", dupSetup.StatusCode)
	}

	// Dual-skin frontend boot script injection check (/ and /glass/) + M-7 404 on missing /assets/*
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/settings", csrf, map[string]any{
		"theme": "dark",
		"skin":  "glass",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("update theme/skin failed: %d", resp.StatusCode)
	}

	for _, path := range []string{"/", "/glass/"} {
		r, err := cli.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		htmlBytes, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		htmlStr := string(htmlBytes)
		if r.StatusCode != 200 || !strings.Contains(htmlStr, `window.__BOOT_THEME__="dark"`) || !strings.Contains(htmlStr, `window.__BOOT_SKIN__="glass"`) {
			t.Fatalf("GET %s missing boot theme/skin injection: status=%d len=%d", path, r.StatusCode, len(htmlStr))
		}
	}

	for _, miss := range []string{"/assets/missing.js", "/glass/assets/missing.css"} {
		r, err := cli.Get(ts.URL + miss)
		if err != nil {
			t.Fatalf("GET %s: %v", miss, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", miss, r.StatusCode)
		}
	}

	// H-5 regression: adding a standalone server with running event then deleting server closes running event as error
	resp, s3Data := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers", csrf, map[string]any{
		"label":             "HK-Temp",
		"access_key_id":     "LTAI5tHK9999",
		"access_key_secret": "SecretHK9999",
		"region_id":         "cn-hongkong",
		"instance_id":       "i-hk9999",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("create server 3 failed: %d", resp.StatusCode)
	}
	s3ID := int64(s3Data["id"].(float64))
	resp, actData := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(s3ID, 10)+"/actions/start", csrf, map[string]any{})
	if resp.StatusCode != 200 {
		t.Fatalf("start server 3 failed: %d %+v", resp.StatusCode, actData)
	}
	evID := int64(actData["event_id"].(float64))
	resp, _ = doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/servers/"+strconv.FormatInt(s3ID, 10), csrf, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("delete server 3 failed: %d", resp.StatusCode)
	}
	resp, evList := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/events?limit=20", "", nil)
	foundClosed := false
	for _, rawEv := range evList["items"].([]any) {
		em := rawEv.(map[string]any)
		if int64(em["id"].(float64)) == evID {
			if em["status"] != "error" || em["detail"] != "服务器已被删除" {
				t.Fatalf("deleted server running event not closed as error: %+v", em)
			}
			foundClosed = true
		}
	}
	if !foundClosed {
		t.Fatalf("event %d not found after server delete", evID)
	}
}

func TestDiscoverBatchTrafficHistoryDualDNSBackupSSEAndMiddleware(t *testing.T) {
	ts, st, _ := newTestHTTPServer(t)
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}

	// Setup admin
	resp, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/setup", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %d", resp.StatusCode)
	}
	csrf := csrfCookieOf(cli, ts.URL)

	// 1. Immutable cache & Security headers on hashed asset
	assetResp, err := cli.Get(ts.URL + "/assets/app.js")
	if err != nil {
		t.Fatalf("GET /assets/app.js: %v", err)
	}
	_ = assetResp.Body.Close()
	if cc := assetResp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("expected immutable Cache-Control on /assets/app.js, got %q", cc)
	}
	if assetResp.Header.Get("X-Content-Type-Options") != "nosniff" || assetResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", assetResp.Header)
	}

	// 2. Discover & Batch import
	resp, discOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers/discover", csrf, map[string]any{
		"access_key_id":     "LTAI5tBatch01",
		"access_key_secret": "SecretBatch01",
		"site":              "china",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discover failed: %d %+v", resp.StatusCode, discOut)
	}
	discItems, _ := discOut["items"].([]any)
	if len(discItems) != 3 {
		t.Fatalf("expected 3 discovered mock instances, got %d", len(discItems))
	}

	resp, batchOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers/batch", csrf, map[string]any{
		"access_key_id":     "LTAI5tBatch01",
		"access_key_secret": "SecretBatch01",
		"site":              "china",
		"stop_mode":         "StopCharging",
		"items": []map[string]any{
			{"label": "Disc-HK-1", "region_id": "cn-hongkong", "instance_id": "i-mockdisc101", "quota_gb": 200},
			{"label": "Disc-SG-1", "region_id": "ap-southeast-1", "instance_id": "i-mockdisc102", "quota_gb": 200},
		},
	})
	if resp.StatusCode != http.StatusOK || int(batchOut["count"].(float64)) != 2 {
		t.Fatalf("batch import failed: %d %+v", resp.StatusCode, batchOut)
	}
	idsArr, _ := batchOut["ids"].([]any)
	firstID := int64(idsArr[0].(float64))

	// Reuse credential via source_server_id + configure TCP health probe
	resp, reuseOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers", csrf, map[string]any{
		"label":               "Reuse-Cred-Node",
		"source_server_id":    firstID,
		"region_id":           "ap-northeast-1",
		"instance_id":         "i-reusenode99",
		"health_check_mode":   "tcp",
		"health_check_target": "443",
		"max_monthly_cost":    40,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create server with source_server_id failed: %d %+v", resp.StatusCode, reuseOut)
	}
	reuseID := int64(reuseOut["id"].(float64))

	// 3. Refresh + TrafficHistory + Health Probe
	_, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(reuseID, 10)+"/refresh", csrf, nil)
	resp, histOut := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/servers/"+strconv.FormatInt(reuseID, 10)+"/traffic-history?range=24h", "", nil)
	if resp.StatusCode != http.StatusOK || histOut["range"] != "24h" {
		t.Fatalf("traffic-history failed: %d %+v", resp.StatusCode, histOut)
	}
	resp, probeOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(reuseID, 10)+"/probe", csrf, nil)
	if resp.StatusCode != http.StatusOK || probeOut["ok"] != true {
		t.Fatalf("probe failed: %d %+v", resp.StatusCode, probeOut)
	}

	// 4. Dual-stack DNS record add & type switch
	resp, dnsAdd := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/dns/records", csrf, map[string]any{
		"record":      "dual.example.com",
		"record_type": "DUAL",
	})
	if resp.StatusCode != http.StatusOK || dnsAdd["record_type"] != "DUAL" {
		t.Fatalf("add DUAL dns record failed: %d %+v", resp.StatusCode, dnsAdd)
	}
	resp, dnsType := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/dns/records/dual.example.com/type", csrf, map[string]any{
		"record_type": "AAAA",
	})
	if resp.StatusCode != http.StatusOK || dnsType["record_type"] != "AAAA" {
		t.Fatalf("switch dns record type failed: %d %+v", resp.StatusCode, dnsType)
	}

	// 5. Gzip compression check on /api/v1/overview
	gzReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/overview", nil)
	gzReq.Header.Set("Accept-Encoding", "gzip")
	gzResp, err := cli.Do(gzReq)
	if err != nil {
		t.Fatalf("gzip GET overview: %v", err)
	}
	if gzResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip on overview, got %q", gzResp.Header.Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(gzResp.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	var decodedOverview map[string]any
	if err := json.NewDecoder(gr).Decode(&decodedOverview); err != nil {
		t.Fatalf("decode gzipped overview: %v", err)
	}
	_ = gr.Close()
	_ = gzResp.Body.Close()

	// 6. SSE /api/v1/events/stream real-time push (must NOT be gzipped!)
	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
	sseReq.Header.Set("Accept-Encoding", "gzip")
	sseResp, err := cli.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /events/stream: %v", err)
	}
	if sseResp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("SSE stream MUST NOT be gzipped, got Content-Encoding=%q", sseResp.Header.Get("Content-Encoding"))
	}
	lineCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()
	// Trigger a store mutation so SSE emits `event: change`
	go func() {
		time.Sleep(50 * time.Millisecond)
		st.AddEvent(store.AddEventOpts{Kind: "system", Title: "SSE-Ping"})
	}()
	gotChangeEvent := false
	deadline := time.After(2 * time.Second)
sseLoop:
	for {
		select {
		case ln, ok := <-lineCh:
			if !ok {
				break sseLoop
			}
			if ln == "event: change" {
				gotChangeEvent = true
				break sseLoop
			}
		case <-deadline:
			break sseLoop
		}
	}
	cancelSSE()
	_ = sseResp.Body.Close()
	if !gotChangeEvent {
		t.Fatal("did not receive real-time 'event: change' over SSE stream")
	}

	// 7. Encrypted Backup Export + Wrong Password Reject + Live Atomic Restore
	badExp, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/backup/export", csrf, map[string]any{
		"current_password": "WrongAdminPassword!",
		"passphrase":       "ExportSecret888!",
	})
	if badExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("export with wrong admin password = %d, want 401", badExp.StatusCode)
	}

	expResp, expOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/backup/export", csrf, map[string]any{
		"current_password": "StrongPassword123!",
		"passphrase":       "ExportSecret888!",
	})
	if expResp.StatusCode != http.StatusOK || asString(expOut["data_b64"]) == "" {
		t.Fatalf("backup export failed: %d %+v", expResp.StatusCode, expOut)
	}

	// Delete reuseID server, then restore from backup and verify all 3 servers are back!
	_, _ = doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/servers/"+strconv.FormatInt(reuseID, 10), csrf, nil)
	impResp, impOut := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/backup/import", csrf, map[string]any{
		"data_b64":   expOut["data_b64"],
		"passphrase": "ExportSecret888!",
	})
	if impResp.StatusCode != http.StatusOK || impOut["ok"] != true {
		t.Fatalf("backup import failed: %d %+v", impResp.StatusCode, impOut)
	}
	newCSRF := csrfCookieOf(cli, ts.URL)
	if newCSRF == "" {
		t.Fatal("expected refreshed session/CSRF cookies after backup import")
	}
	_, ovAfter := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/overview", "", nil)
	if gotSrvs, _ := ovAfter["servers"].([]any); len(gotSrvs) != 3 {
		t.Fatalf("expected 3 servers restored after live backup import, got %d", len(gotSrvs))
	}

	// 8. TrustedProxies anti-spoofing: X-Forwarded-For from untrusted peer MUST NOT bypass login rate limit!
	spoofCli := &http.Client{}
	for i := 1; i <= 9; i++ {
		b, _ := json.Marshal(map[string]any{"username": "admin", "password": "bad-password-000"})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "203.0.113."+strconv.Itoa(i)) // different spoofed IP every attempt!
		r, dErr := spoofCli.Do(req)
		if dErr != nil {
			t.Fatalf("spoof login %d: %v", i, dErr)
		}
		_ = r.Body.Close()
		if i == 9 && r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("untrusted X-Forwarded-For bypassed rate limiter! status=%d, want 429", r.StatusCode)
		}
	}
}

func TestTOTP2FALoginAlertsSkipAppearanceEventsBackupRestoreAndEIPAPI(t *testing.T) {
	ts, st, clk := newTestHTTPServer(t)
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}

	// 1. Setup admin
	resp, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/setup", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup status = %d", resp.StatusCode)
	}
	csrf := csrfCookieOf(cli, ts.URL)

	// 2. Changing theme / skin / privacy_mask MUST NOT create "配置已更新" event
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/settings", csrf, map[string]any{
		"theme":        "dark",
		"skin":         "glass",
		"privacy_mask": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update appearance settings status = %d", resp.StatusCode)
	}
	evs, _ := st.ListEvents(20, "", "", 0)
	for _, ev := range evs {
		if strings.Contains(ev.Title, "配置已更新") {
			t.Fatalf("switching theme/skin/privacy_mask should NOT write 配置已更新 event, got %+v", ev)
		}
	}

	// 3. Enable TOTP 2FA -> verify require_2fa -> login via TOTP -> login via Recovery Code -> disable 2FA
	resp, setup2FA := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/2fa/setup", csrf, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2fa setup status = %d", resp.StatusCode)
	}
	secret := asString(setup2FA["secret"])
	if len(secret) < 16 || !strings.HasPrefix(asString(setup2FA["uri"]), "otpauth://totp/") {
		t.Fatalf("invalid 2fa setup payload: %+v", setup2FA)
	}
	codeNow, err := security.TOTPCode(secret, clk.Now())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	resp, enable2FA := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/2fa/enable", csrf, map[string]any{
		"password": "StrongPassword123!",
		"secret":   secret,
		"code":     codeNow,
	})
	if resp.StatusCode != http.StatusOK || enable2FA["ok"] != true {
		t.Fatalf("2fa enable failed: %d %+v", resp.StatusCode, enable2FA)
	}
	rcRaw, _ := enable2FA["recovery_codes"].([]any)
	if len(rcRaw) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(rcRaw))
	}
	firstRecovery := asString(rcRaw[0])

	// Re-enabling 2FA when already enabled MUST be rejected with 409 Conflict (prevent bypass of existing 2FA)
	dupEnableResp, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/2fa/enable", csrf, map[string]any{
		"password": "StrongPassword123!",
		"secret":   secret,
		"code":     codeNow,
	})
	if dupEnableResp.StatusCode != http.StatusConflict {
		t.Fatalf("re-enabling already active 2FA status = %d, want 409", dupEnableResp.StatusCode)
	}

	// Logout and verify step-1 password login returns require_2fa without issuing session
	_, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/logout", csrf, map[string]any{})
	jar2, _ := cookiejar.New(nil)
	cli2 := &http.Client{Jar: jar2}
	resp, step1 := doJSON(t, cli2, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusOK || step1["require_2fa"] != true {
		t.Fatalf("expected require_2fa=true, got %d %+v", resp.StatusCode, step1)
	}
	if meResp, _ := doJSON(t, cli2, http.MethodGet, ts.URL+"/api/v1/auth/me", "", nil); meResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("require_2fa response must NOT establish session, got %d", meResp.StatusCode)
	}

	// Replaying the same TOTP code used at enable time MUST be blocked (RFC 6238 §5.2)
	replayResp, _ := doJSON(t, cli2, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username":  "admin",
		"password":  "StrongPassword123!",
		"totp_code": codeNow,
	})
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replaying already-used TOTP code status = %d, want 401", replayResp.StatusCode)
	}

	// Advance 30s to next TOTP step and complete login with fresh 6-digit TOTP code
	clk.Advance(30 * time.Second)
	codeNext, err := security.TOTPCode(secret, clk.Now())
	if err != nil {
		t.Fatalf("TOTPCode next: %v", err)
	}
	resp, step2 := doJSON(t, cli2, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username":  "admin",
		"password":  "StrongPassword123!",
		"totp_code": codeNext,
	})
	if resp.StatusCode != http.StatusOK || step2["ok"] != true {
		t.Fatalf("2FA TOTP login failed: %d %+v", resp.StatusCode, step2)
	}
	csrf2 := csrfCookieOf(cli2, ts.URL)
	_, _ = doJSON(t, cli2, http.MethodPost, ts.URL+"/api/v1/auth/logout", csrf2, map[string]any{})

	// Login with one-time recovery code (must succeed once, decrement remaining to 7, and fail on reuse)
	jar3, _ := cookiejar.New(nil)
	cli3 := &http.Client{Jar: jar3}
	resp, rcLogin := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username":  "admin",
		"password":  "StrongPassword123!",
		"totp_code": strings.ToLower(strings.ReplaceAll(firstRecovery, "-", "")),
	})
	if resp.StatusCode != http.StatusOK || rcLogin["ok"] != true {
		t.Fatalf("recovery code login failed: %d %+v", resp.StatusCode, rcLogin)
	}
	csrf3 := csrfCookieOf(cli3, ts.URL)
	_, cfgOut := doJSON(t, cli3, http.MethodGet, ts.URL+"/api/v1/settings", "", nil)
	if int(cfgOut["totp_recovery_remaining"].(float64)) != 7 || cfgOut["privacy_mask"] != true {
		t.Fatalf("expected 7 remaining recovery codes & privacy_mask=true, got %+v", cfgOut)
	}

	// Reusing the same recovery code must fail with 401
	badReuseCli := &http.Client{}
	reuseResp, _ := doJSON(t, badReuseCli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username":  "admin",
		"password":  "StrongPassword123!",
		"totp_code": firstRecovery,
	})
	if reuseResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("consumed recovery code reuse status = %d, want 401", reuseResp.StatusCode)
	}

	// Disable 2FA with fresh 30s step TOTP code
	clk.Advance(30 * time.Second)
	codeDisable, err := security.TOTPCode(secret, clk.Now())
	if err != nil {
		t.Fatalf("TOTPCode disable: %v", err)
	}
	resp, disOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/auth/2fa/disable", csrf3, map[string]any{
		"password": "StrongPassword123!",
		"code":     codeDisable,
	})
	if resp.StatusCode != http.StatusOK || disOut["ok"] != true {
		t.Fatalf("disable 2FA failed: %d %+v", resp.StatusCode, disOut)
	}

	// 4. 3 consecutive failed logins emit security event
	clk.Advance(10 * time.Minute) // fresh rate-limit window
	for range 3 {
		r, _ := doJSON(t, badReuseCli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]any{
			"username": "admin",
			"password": "WrongPassword999!",
		})
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong password status = %d", r.StatusCode)
		}
	}
	evsAfterFail, _ := st.ListEvents(20, "", "", 0)
	foundFailAlert := false
	for _, ev := range evsAfterFail {
		if strings.Contains(ev.Title, "登录异常警告") {
			foundFailAlert = true
		}
	}
	if !foundFailAlert {
		t.Fatalf("expected 登录异常警告 security event after 3 failed logins")
	}

	// 5. EIP Preview + Enqueue + 409 Conflict Guard + Backup Preview/Restore
	resp, srvOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/servers", csrf3, map[string]any{
		"label":             "HK-EIP-01",
		"access_key_id":     "LTAI5tEipKey0001",
		"access_key_secret": "SecretEipKey0001",
		"region_id":         "cn-hongkong",
		"instance_id":       "i-hkeip0001",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create server failed: %d %+v", resp.StatusCode, srvOut)
	}
	sid := int64(srvOut["id"].(float64))
	_, srvListOut := doJSON(t, cli3, http.MethodGet, ts.URL+"/api/v1/servers", "", nil)
	srvItems, _ := srvListOut["items"].([]any)
	if len(srvItems) != 1 || asString(srvItems[0].(map[string]any)["access_key_id_masked"]) != "LTAI******0001" {
		t.Fatalf("expected access_key_id_masked in GET /api/v1/servers: %+v", srvListOut)
	}

	// Refresh so server gets mock Running status & PublicIP
	_, _ = doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10)+"/refresh", csrf3, nil)

	// Saving Bark URL with embedded credentials MUST be rejected with 400
	badBarkResp, _ := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/settings", csrf3, map[string]any{
		"bark": map[string]any{
			"url": "https://user:secretpass@bark.example.com",
		},
	})
	if badBarkResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bark URL with inline creds status = %d, want 400", badBarkResp.StatusCode)
	}

	// Exporting backup without current_password MUST be rejected with 401
	noPwExpResp, _ := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/backup/export", csrf3, map[string]any{
		"passphrase": "CrossBackupPass88!",
	})
	if noPwExpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("backup export without current_password status = %d, want 401", noPwExpResp.StatusCode)
	}

	// Export logical backup (.cdtbackup.json), preview it, and restore it
	expResp, expOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/backup/export", csrf3, map[string]any{
		"current_password": "StrongPassword123!",
		"passphrase":       "CrossBackupPass88!",
	})
	if expResp.StatusCode != http.StatusOK || !strings.HasSuffix(asString(expOut["filename"]), ".cdtbackup.json") {
		t.Fatalf("logical backup export failed: %d %+v", expResp.StatusCode, expOut)
	}
	prevResp, prevOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/backup/preview", csrf3, map[string]any{
		"backup":     expOut["backup"],
		"passphrase": "CrossBackupPass88!",
	})
	if prevResp.StatusCode != http.StatusOK || prevOut["ok"] != true {
		t.Fatalf("backup preview failed: %d %+v", prevResp.StatusCode, prevOut)
	}
	resResp, resOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/backup/restore", csrf3, map[string]any{
		"backup":     expOut["backup"],
		"passphrase": "CrossBackupPass88!",
	})
	if resResp.StatusCode != http.StatusOK || resOut["ok"] != true {
		t.Fatalf("backup restore failed: %d %+v", resResp.StatusCode, resOut)
	}
	// Refresh restored server so PublicIP & Running status are live
	_, _ = doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10)+"/refresh", csrf3, nil)

	// EIP Preview
	eipPrevResp, eipPrev := doJSON(t, cli3, http.MethodGet, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10)+"/replace-eip/preview", "", nil)
	if eipPrevResp.StatusCode != http.StatusOK || asString(eipPrev["problem"]) != "" || asString(eipPrev["confirmation"]) == "" {
		t.Fatalf("replace-eip preview failed: %d %+v", eipPrevResp.StatusCode, eipPrev)
	}

	// Enqueue EIP replacement (returns 202 Accepted)
	enqResp, enqOut := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10)+"/replace-eip", csrf3, map[string]any{
		"request_id":   "0123456789abcdef0123456789abcdef",
		"expected_ip":  eipPrev["old_ip"],
		"confirmation": eipPrev["confirmation"],
		"keep_old":     true,
	})
	if enqResp.StatusCode != http.StatusAccepted {
		t.Fatalf("enqueue replace-eip status = %d, want 202 (%+v)", enqResp.StatusCode, enqOut)
	}

	// Manual stop, server delete, and backup restore while EIP job is pending MUST return 409 Conflict!
	conflictResp, _ := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10)+"/actions/stop", csrf3, map[string]any{})
	if conflictResp.StatusCode != http.StatusConflict {
		t.Fatalf("manual stop during pending EIP status = %d, want 409", conflictResp.StatusCode)
	}
	delConflictResp, _ := doJSON(t, cli3, http.MethodDelete, ts.URL+"/api/v1/servers/"+strconv.FormatInt(sid, 10), csrf3, nil)
	if delConflictResp.StatusCode != http.StatusConflict {
		t.Fatalf("delete server during pending EIP status = %d, want 409", delConflictResp.StatusCode)
	}
	resConflictResp, _ := doJSON(t, cli3, http.MethodPost, ts.URL+"/api/v1/backup/restore", csrf3, map[string]any{
		"backup":     expOut["backup"],
		"passphrase": "CrossBackupPass88!",
	})
	if resConflictResp.StatusCode != http.StatusConflict {
		t.Fatalf("backup restore during pending EIP status = %d, want 409", resConflictResp.StatusCode)
	}
}
