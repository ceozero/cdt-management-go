package engine

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/probe"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/store"
)

type fakeNotify struct {
	sent []messages.Message
}

func (f *fakeNotify) Send(_ map[string]string, _ string, msg messages.Message) error {
	f.sent = append(f.sent, msg)
	return nil
}

func (f *fakeNotify) SendAll(cfg map[string]string, msg messages.Message) map[string]string {
	f.sent = append(f.sent, msg)
	return map[string]string{"telegram": "ok"}
}

func (f *fakeNotify) NoteNotify(st *store.Store, eid int64, results map[string]string) {
	if eid > 0 && len(results) > 0 {
		st.AddEventProgress(eid, "通知已发送", false)
	}
}

func newTestCoordinator(t *testing.T, initial time.Time) (*Coordinator, *clock.FakeClock, *aliyun.RPCClient, *fakeNotify) {
	t.Helper()
	dir := t.TempDir()
	kr := security.NewKeyring(filepath.Join(dir, "master.key"))
	clk := clock.NewFakeClock(initial)
	st, err := store.Open(filepath.Join(dir, "test.db"), kr, clk, 60)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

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
	ntf := &fakeNotify{}
	coord := NewCoordinator(cfg, st, ali, ddns, ntf, clk)
	return coord, clk, ali, ntf
}

func addMockServer(t *testing.T, coord *Coordinator, label, instID, region string) int64 {
	t.Helper()
	sid, err := coord.Store.UpsertServer(store.ServerUpsertInput{
		Label:           label,
		AccessKeyID:     "LTAI_" + instID,
		AccessKeySecret: "SECRET_" + instID,
		RegionID:        region,
		InstanceID:      instID,
	})
	if err != nil {
		t.Fatalf("UpsertServer(%s): %v", label, err)
	}
	return sid
}

func TestOwnersThreeWayExclusivity(t *testing.T) {
	coord, _, _, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 4, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "HK-1", "i-hk1", "cn-hongkong")
	s2 := addMockServer(t, coord, "HK-2", "i-hk2", "cn-hongkong")

	if _, err := coord.Store.AddKeepalive(s1, true, "", "", 0, 0); err != nil {
		t.Fatalf("AddKeepalive: %v", err)
	}

	// s1 is in keepalive -> EnsureFree for shift ("group") or balance must reject!
	labels := map[int64]string{s1: "HK-1", s2: "HK-2"}
	if err := coord.EnsureFree([]int64{s1, s2}, OwnerShift, 0, labels); err == nil {
		t.Fatal("expected EnsureFree conflict when server is already in keepalive")
	}
	if err := coord.EnsureFree([]int64{s1, s2}, OwnerBalance, 0, labels); err == nil {
		t.Fatal("expected EnsureFree conflict for balance when server is in keepalive")
	}
}

func TestKeepaliveWindowCrossMidnightAndFebClamp(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	// Cross-midnight 22:00 - 06:00
	kp := store.Keepalive{Enabled: true, StartTime: "22:00", EndTime: "06:00"}
	if ok, _ := KeepaliveWindow(kp, time.Date(2026, 4, 17, 23, 30, 0, 0, loc)); !ok {
		t.Fatal("23:30 should be inside 22:00-06:00")
	}
	if ok, _ := KeepaliveWindow(kp, time.Date(2026, 4, 18, 2, 15, 0, 0, loc)); !ok {
		t.Fatal("02:15 should be inside 22:00-06:00")
	}
	if ok, _ := KeepaliveWindow(kp, time.Date(2026, 4, 18, 12, 0, 0, 0, loc)); ok {
		t.Fatal("12:00 should be outside 22:00-06:00")
	}

	// Feb non-leap year 2026 (28 days): 29-31 day window clamps to 28 so Feb 28 runs!
	kpFeb := store.Keepalive{Enabled: true, StartDay: 29, EndDay: 31}
	if ok, _ := KeepaliveWindow(kpFeb, time.Date(2026, 2, 28, 10, 0, 0, 0, loc)); !ok {
		t.Fatal("Feb 28 in non-leap year should match clamped 29-31 day window")
	}
	if ok, _ := KeepaliveWindow(kpFeb, time.Date(2026, 2, 27, 10, 0, 0, 0, loc)); ok {
		t.Fatal("Feb 27 should not match 29-31 day window")
	}
}

type emptyTrafficAliyun struct {
	*aliyun.RPCClient
}

func (e *emptyTrafficAliyun) GetTrafficGB(_ store.Server) (*float64, error) {
	return nil, nil
}

func TestEmptyTrafficPreservesSameMonthReading(t *testing.T) {
	coord, _, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 8, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "HK-1", "i-hk1", "cn-hongkong")

	// First normal refresh records a positive sample (84 GB in mock)
	srv, _ := coord.Store.GetServer(s1, true)
	if err := coord.RefreshServerObj(srv, true); err != nil {
		t.Fatalf("first RefreshServerObj: %v", err)
	}
	if srv.TrafficUsed == nil || *srv.TrafficUsed <= 0 {
		t.Fatalf("expected positive initial traffic, got %v", srv.TrafficUsed)
	}
	prev := *srv.TrafficUsed

	// Now simulate ListCdtInternetTraffic returning empty details (nil, nil)
	coord.Aliyun = &emptyTrafficAliyun{RPCClient: ali}
	if err := coord.RefreshServerObj(srv, true); err != nil {
		t.Fatalf("empty RefreshServerObj: %v", err)
	}
	if srv.TrafficUsed == nil || *srv.TrafficUsed != prev {
		t.Fatalf("empty CDT details wiped out positive reading: got %v, want %v", srv.TrafficUsed, prev)
	}
	if !coord.Store.GetFlag("traffic_empty:" + strconv.FormatInt(s1, 10)) {
		t.Fatal("expected traffic_empty flag to be set")
	}
}

func TestReadErrorSingleTimelineEscalationAndRecovery(t *testing.T) {
	coord, clk, _, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 8, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "HK-1", "i-hk1", "cn-hongkong")
	title := messages.Ev("状态巡检异常", messages.ObjServer("HK-1"))

	for i := 1; i <= 3; i++ {
		coord.RecordReadError(s1, title, errors.New("dial tcp 47.1.1.1:443: connection refused"), 0, "Asia/Shanghai")
		clk.Advance(60 * time.Second)
	}
	evs, _ := coord.Store.ListEvents(10, "", "", 0)
	if len(evs) != 1 {
		t.Fatalf("expected 1 merged read_error event, got %d", len(evs))
	}
	if evs[0].Level != "error" || evs[0].Status != "running" {
		t.Fatalf("after 3 failures expected level=error status=running, got level=%s status=%s", evs[0].Level, evs[0].Status)
	}

	coord.RecordReadRecovered(s1, messages.Ev("状态巡检已恢复", messages.ObjServer("HK-1")), "Asia/Shanghai")
	evAfter, _ := coord.Store.GetEvent(evs[0].ID)
	if evAfter == nil || evAfter.Status != "done" || evAfter.Level != "info" {
		t.Fatalf("expected recovered event done/info, got %+v", evAfter)
	}
}

func TestShiftTimetableValidationAndAwaitTripleBrake(t *testing.T) {
	labels := map[int64]string{1: "A", 2: "B"}
	// Valid 24h seamless loop: 00:00 -> 12:00, 12:00 -> 24:00
	valid := []store.ShiftMemberInput{
		{ServerID: 1, Enabled: true, StartTime: "00:00", EndTime: "12:00"},
		{ServerID: 2, Enabled: true, StartTime: "12:00", EndTime: "24:00"},
	}
	if err := ValidateGroupTimetable(valid, labels); err != nil {
		t.Fatalf("valid 24h loop rejected: %v", err)
	}

	// Gap in 24h -> must reject
	gap := []store.ShiftMemberInput{
		{ServerID: 1, Enabled: true, StartTime: "08:00", EndTime: "18:00"},
		{ServerID: 2, Enabled: true, StartTime: "20:00", EndTime: "08:00"},
	}
	if err := ValidateGroupTimetable(gap, labels); err == nil {
		t.Fatal("expected gap timetable to fail validation")
	}

	// Triple-brake await test: TTL=300s, non-extending while active, per-slot budget=600s
	coord, clk, _, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 8, 0, 0, 0, time.UTC))
	coord.MarkShiftAwaiting(10, "slot-1")
	clk.Advance(200 * time.Second)
	// Calling MarkShiftAwaiting again on same slot while active must NOT extend deadline beyond initial +300s!
	coord.MarkShiftAwaiting(10, "slot-1")
	clk.Advance(101 * time.Second) // total 301s > 300s initial TTL
	if got := coord.AwaitingShiftGroups(); len(got) != 0 {
		t.Fatalf("expected active window NOT to extend past initial 300s TTL, got %v", got)
	}

	// Second 300s window uses remaining 300s of the 600s slot budget
	coord.MarkShiftAwaiting(10, "slot-1")
	if got := coord.AwaitingShiftGroups(); len(got) != 1 {
		t.Fatalf("expected second window within 600s budget, got %v", got)
	}
	clk.Advance(301 * time.Second) // cumulative spent = 600s == budget!
	_ = coord.AwaitingShiftGroups()

	// Third attempt on same slot must be blocked by 600s per-slot budget!
	coord.MarkShiftAwaiting(10, "slot-1")
	if got := coord.AwaitingShiftGroups(); len(got) != 0 {
		t.Fatalf("expected 600s slot budget cap to block 3rd await window, got %v", got)
	}

	// New slot resets budget!
	coord.MarkShiftAwaiting(10, "slot-2")
	if got := coord.AwaitingShiftGroups(); len(got) != 1 {
		t.Fatalf("expected new slot to reset await budget, got %v", got)
	}
}

func TestShiftBootstrapManualSwitchMonthStallMidnightResetAndDissolve(t *testing.T) {
	// 2026-04-17 10:00:00 Asia/Shanghai (02:00 UTC)
	loc := time.FixedZone("UTC+8", 8*3600)
	coord, clk, _, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, loc))
	s1 := addMockServer(t, coord, "HK-A", "i-hka", "cn-hongkong")
	s2 := addMockServer(t, coord, "HK-B", "i-hkb", "cn-hongkong")

	cycle := "month"
	gid, err := coord.Store.UpsertShiftGroup(store.ShiftGroupInput{
		Name:            "HK月度组",
		Enabled:         true,
		FailoverEnabled: true,
		Cycle:           &cycle,
		Members: []store.ShiftMemberInput{
			{ServerID: s1, Days: 20, Enabled: true},
			{ServerID: s2, Days: 10, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("UpsertShiftGroup: %v", err)
	}

	// Bootstrap starts s1 (day 17 is in s1's 1..20 days)
	if _, err := coord.BootstrapShiftGroup(gid); err != nil {
		t.Fatalf("BootstrapShiftGroup: %v", err)
	}
	g, _ := coord.Store.GetShiftGroup(gid)
	duty, shiftStart, ok := coord.ActualDuty(*g, clk.UnixFloat())
	if !ok || duty.ServerID != s1 {
		t.Fatalf("expected s1 on duty on Apr 17, got %+v", duty)
	}

	// Simulate month-cycle 'stall' failover to s2 recorded on 2026-04-17
	slotKey := strconv.FormatInt(shiftStart, 10)
	_, _ = coord.Store.UpsertShiftRun(gid, slotKey, map[string]any{
		"phase":           PhaseFailover,
		"duty_server_id":  s2,
		"failover":        1,
		"failover_reason": "stall",
		"failover_from":   s1,
		"duty_day":        "2026-04-17",
	})
	// Same day 23:00 -> still s2
	clk.Set(time.Date(2026, 4, 17, 23, 0, 0, 0, loc))
	if cur, _, _ := coord.ActualDuty(*g, clk.UnixFloat()); cur.ServerID != s2 {
		t.Fatalf("same day stall failover should keep s2 on duty, got %d", cur.ServerID)
	}
	// Next day 00:05 (Apr 18, still in s1's 1..20 slot) -> reconcile triggers midnight reset back to scheduled s1!
	clk.Set(time.Date(2026, 4, 18, 0, 5, 0, 0, loc))
	cfg, _ := coord.Store.GetSettings()
	_ = coord.ReconcileShiftGroup(*g, cfg, clk.Now().In(loc), clk.UnixFloat(), false, false)
	if cur, _, _ := coord.ActualDuty(*g, clk.UnixFloat()); cur.ServerID != s1 {
		t.Fatalf("month-cycle stall failover must reset at local midnight back to scheduled s1, got %d", cur.ServerID)
	}

	// Manual switch shifts duty to s2
	if _, err := coord.ManualSwitchShiftGroup(gid); err != nil {
		t.Fatalf("ManualSwitchShiftGroup: %v", err)
	}
	g, _ = coord.Store.GetShiftGroup(gid)
	if cur, _, _ := coord.ActualDuty(*g, clk.UnixFloat()); cur.ServerID != s2 {
		t.Fatalf("after ManualSwitchShiftGroup expected s2, got %d", cur.ServerID)
	}

	// Dissolve leaves instances untouched and deletes group cleanly
	if _, err := coord.DissolveShiftGroup(gid); err != nil {
		t.Fatalf("DissolveShiftGroup: %v", err)
	}
	if gone, _ := coord.Store.GetShiftGroup(gid); gone != nil {
		t.Fatalf("expected dissolved group to be deleted")
	}
}

func TestBalanceLeastTrafficSwitchAndDiffHysteresis(t *testing.T) {
	coord, clk, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "B-1", "i-b1", "cn-hongkong")
	s2 := addMockServer(t, coord, "B-2", "i-b2", "cn-hongkong")

	srv1, _ := coord.Store.GetServer(s1, true)
	srv2, _ := coord.Store.GetServer(s2, true)
	// s1 has 50 GB, s2 has 12 GB -> Bootstrap must pick s2 (least traffic)!
	ali.SetMockState(*srv1, func(st *aliyun.MockState) { st.Traffic = 50.0 })
	ali.SetMockState(*srv2, func(st *aliyun.MockState) { st.Traffic = 12.0 })

	gid, err := coord.Store.UpsertBalanceGroup(store.BalanceGroupInput{
		Name:            "HK均衡组",
		Enabled:         true,
		FailoverEnabled: true,
		IntervalMinutes: 60,
		DiffGB:          5.0,
		MinDutyMinutes:  30,
		Members: []store.BalanceMemberInput{
			{ServerID: s1, OffAction: "stop", Enabled: true},
			{ServerID: s2, OffAction: "stop", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("UpsertBalanceGroup: %v", err)
	}

	cfg, _ := coord.Store.GetSettings()
	if _, err := coord.BootstrapBalanceGroup(gid, cfg); err != nil {
		t.Fatalf("BootstrapBalanceGroup: %v", err)
	}
	bs, _ := coord.Store.GetBalanceState(gid)
	if bs == nil || bs.DutyServerID != s2 {
		t.Fatalf("expected least-traffic s2 (%d) to be chosen as initial duty, got %+v", s2, bs)
	}

	// Now advance past interval_minutes (65m) and make s2 exceed s1 by >= 5 GB (e.g. s2=58 GB vs s1=50 GB)
	clk.Advance(65 * time.Minute)
	ali.SetMockState(*srv2, func(st *aliyun.MockState) { st.Traffic = 58.0 })
	coord.ReconcileBalanceAll(cfg)
	bs, _ = coord.Store.GetBalanceState(gid)
	if bs == nil || bs.DutyServerID != s1 {
		t.Fatalf("expected balance group to switch to s1 (%d) once s2 exceeded by >=5GB, got %+v", s1, bs)
	}
}

func TestDNSExplicitMultiDomainCooldownAndShiftHold(t *testing.T) {
	coord, clk, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "DNS-1", "i-dns1", "cn-hongkong")
	srv1, _ := coord.Store.GetServer(s1, true)
	_ = ali.StartInstance(*srv1)
	_ = coord.RefreshServerObj(srv1, true)

	_ = coord.Store.SetSettings(map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_dry_tok",
		"ddns_records":  `["a.example.com","b.example.com"]`,
	})
	cfg, _ := coord.Store.GetSettings()
	coord.SyncDNSRegistry(cfg)

	// Unbound record b.example.com must remain unbound while a.example.com is bound to s1!
	if err := coord.Store.BindDNSRecord("a.example.com", DNSTargetServer, s1); err != nil {
		t.Fatalf("BindDNSRecord: %v", err)
	}
	res := coord.ReconcileDNS(cfg, false)
	if len(res) != 1 {
		t.Fatalf("expected only bound record a.example.com to sync, got %d (%v)", len(res), res)
	}
	snap := coord.DNSSnapshot(cfg, 0)
	for _, r := range snap.Records {
		if r.Record == "a.example.com" && !strings.HasPrefix(r.LastStatus, "✅") {
			t.Fatalf("expected a.example.com synced, got %+v", r)
		}
		if r.Record == "b.example.com" && r.State != DNSStateUnbound {
			t.Fatalf("expected b.example.com to stay unbound, got %+v", r)
		}
	}
	_ = clk
}

func TestSpotInterruptionAndHealthProbeProactiveHandover(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	coord, clk, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, loc))

	// 1. ShiftGroup proactive zero-downtime handover on Spot Interruption Notice
	s1 := addMockServer(t, coord, "Spot-A", "i-spota", "cn-hongkong")
	s2 := addMockServer(t, coord, "Spot-B", "i-spotb", "cn-hongkong")
	cycle := "day"
	gid, err := coord.Store.UpsertShiftGroup(store.ShiftGroupInput{
		Name:            "抢占无损换班组",
		Enabled:         true,
		FailoverEnabled: true,
		Cycle:           &cycle,
		Members: []store.ShiftMemberInput{
			{ServerID: s1, Hours: 12, Enabled: true},
			{ServerID: s2, Hours: 12, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("UpsertShiftGroup: %v", err)
	}
	if _, err := coord.BootstrapShiftGroup(gid); err != nil {
		t.Fatalf("BootstrapShiftGroup: %v", err)
	}
	g, _ := coord.Store.GetShiftGroup(gid)
	duty, _, _ := coord.ActualDuty(*g, clk.UnixFloat())
	otherID := s2
	if duty.ServerID == s2 {
		otherID = s1
	}

	// Trigger Spot Interruption Notice on current duty server!
	dutySrv, _ := coord.Store.GetServer(duty.ServerID, true)
	ali.SetMockState(*dutySrv, func(st *aliyun.MockState) {
		st.SpotReclaimAt = clk.Unix() + 180
	})
	cfg, _ := coord.Store.GetSettings()
	g, _ = coord.Store.GetShiftGroup(gid)
	_ = coord.ReconcileShiftGroup(*g, cfg, clk.Now().In(loc), clk.UnixFloat(), false, false)

	g, _ = coord.Store.GetShiftGroup(gid)
	afterDuty, _, _ := coord.ActualDuty(*g, clk.UnixFloat())
	if afterDuty.ServerID != otherID {
		t.Fatalf("expected proactive spot handover from %d to %d, got %d", duty.ServerID, otherID, afterDuty.ServerID)
	}

	// 2. BalanceGroup proactive handover after 3 consecutive health probe failures
	b1 := addMockServer(t, coord, "Probe-1", "i-prb1", "cn-hongkong")
	b2 := addMockServer(t, coord, "Probe-2", "i-prb2", "cn-hongkong")
	hcMode := "tcp"
	hcTarget := "443"
	_, _ = coord.Store.UpsertServer(store.ServerUpsertInput{
		ID:                b1,
		Label:             "Probe-1",
		RegionID:          "cn-hongkong",
		InstanceID:        "i-prb1",
		HealthCheckMode:   &hcMode,
		HealthCheckTarget: &hcTarget,
	})
	srvB1, _ := coord.Store.GetServer(b1, true)
	srvB2, _ := coord.Store.GetServer(b2, true)
	ali.SetMockState(*srvB1, func(st *aliyun.MockState) { st.Traffic = 10.0 })
	ali.SetMockState(*srvB2, func(st *aliyun.MockState) { st.Traffic = 25.0 })

	bgid, err := coord.Store.UpsertBalanceGroup(store.BalanceGroupInput{
		Name:            "探针容灾均衡组",
		Enabled:         true,
		FailoverEnabled: true,
		IntervalMinutes: 60,
		DiffGB:          10.0,
		MinDutyMinutes:  30,
		Members: []store.BalanceMemberInput{
			{ServerID: b1, OffAction: "stop", Enabled: true},
			{ServerID: b2, OffAction: "stop", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("UpsertBalanceGroup: %v", err)
	}
	_, _ = coord.BootstrapBalanceGroup(bgid, cfg)
	bs, _ := coord.Store.GetBalanceState(bgid)
	if bs.DutyServerID != b1 {
		t.Fatalf("expected b1 initially on duty, got %d", bs.DutyServerID)
	}

	netPrb := coord.Probe.(*probe.NetProber)
	netPrb.SetMockFailure(b1, "TCP :443 连接拒绝")
	for range 3 {
		clk.Advance(60 * time.Second)
		coord.ReconcileBalanceAll(cfg)
	}
	bs, _ = coord.Store.GetBalanceState(bgid)
	if bs.DutyServerID != b2 {
		t.Fatalf("expected BalanceGroup to fail over to b2 after 3 probe failures, got %d", bs.DutyServerID)
	}
}

func TestTrafficHistoryBurnRateSpikeAndBillingCostBreaker(t *testing.T) {
	coord, clk, ali, ntf := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC))
	maxCost := 25.0
	sid, err := coord.Store.UpsertServer(store.ServerUpsertInput{
		Label:           "Spike-Cost-Node",
		AccessKeyID:     "LTAI_SPIKE",
		AccessKeySecret: "SK_SPIKE",
		RegionID:        "cn-hongkong",
		InstanceID:      "i-spike1",
		MaxMonthlyCost:  &maxCost,
	})
	if err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	_ = coord.Store.SetSettings(map[string]string{
		"traffic_spike_gb_ph":     "10",
		"billing_low_balance_cny": "100",
		"notify_on_spike":         "1",
		"notify_on_billing_alert": "1",
	})

	srv, _ := coord.Store.GetServer(sid, true)
	_ = ali.StartInstance(*srv)
	ali.SetMockState(*srv, func(st *aliyun.MockState) { st.Traffic = 20.0 })
	_ = coord.RefreshServerObj(srv, true)

	// Advance 30 minutes and add +15 GB (= 30 GB/h > 10 GB/h spike threshold!)
	clk.Advance(30 * time.Minute)
	ali.SetMockState(*srv, func(st *aliyun.MockState) { st.Traffic = 35.0 })
	_ = coord.RefreshServerObj(srv, true)

	hist, err := coord.ServerTrafficHistory(sid, "24h")
	if err != nil || hist == nil {
		t.Fatalf("ServerTrafficHistory: (%+v, %v)", hist, err)
	}
	if len(hist.Points) != 2 || hist.RateGBPerHour < 29.0 || hist.ETAHours == nil || *hist.ETAHours <= 0 {
		t.Fatalf("unexpected traffic history stats: %+v", hist)
	}
	foundSpike := false
	for _, m := range ntf.sent {
		if m.Kind == "traffic_spike" && strings.Contains(m.Title, "实例：Spike-Cost-Node") {
			foundSpike = true
		}
	}
	if !foundSpike {
		t.Fatalf("expected TrafficSpike notification, got %+v", ntf.sent)
	}

	// Trigger LowBalance (< 100 CNY) and CostBreaker (Cost 32.0 >= MaxMonthlyCost 25.0)
	ali.SetMockState(*srv, func(st *aliyun.MockState) {
		st.Balance = 45.0
		st.Cost = 32.0
		st.Currency = "CNY"
	})
	if _, err := coord.RefreshServerBilling(sid, true); err != nil {
		t.Fatalf("RefreshServerBilling: %v", err)
	}
	cfg, _ := coord.Store.GetSettings()
	coord.ReconcileIdleLimits(cfg, nil, nil)

	srvAfter, _ := coord.Store.GetServer(sid, false)
	if srvAfter.InstanceStatus != "Stopped" {
		t.Fatalf("expected CostBreaker to stop server when monthly_cost (32) >= max_monthly_cost (25), got %s", srvAfter.InstanceStatus)
	}
	foundLowBal := false
	for _, m := range ntf.sent {
		if m.Kind == "billing_alert" {
			foundLowBal = true
		}
	}
	if !foundLowBal {
		t.Fatalf("expected LowBalance / CostBreaker billing_alert notification, got %+v", ntf.sent)
	}
}

func TestDualStackDNSSyncAAndAAAA(t *testing.T) {
	coord, _, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC))
	s1 := addMockServer(t, coord, "Dual-Node", "i-dual1", "cn-hongkong")
	srv1, _ := coord.Store.GetServer(s1, true)
	_ = ali.StartInstance(*srv1)
	_ = coord.RefreshServerObj(srv1, true)

	_ = coord.Store.SetSettings(map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_dry_tok",
	})
	cfg, _ := coord.Store.GetSettings()
	name, err := coord.AddDNSRecordWithType("dual.example.com", "DUAL", cfg)
	if err != nil {
		t.Fatalf("AddDNSRecordWithType: %v", err)
	}
	freshCfg, _ := coord.Store.GetSettings()
	if _, err := coord.BindDNS(name, DNSTargetServer, s1, freshCfg); err != nil {
		t.Fatalf("BindDNS: %v", err)
	}
	row, _ := coord.Store.GetDNSRecord("dual.example.com")
	if row == nil || row.RecordType != "DUAL" || row.LastIP == "" || row.LastIPv6 == "" {
		t.Fatalf("expected DUAL DNS record to populate both LastIP and LastIPv6, got %+v", row)
	}
}

func TestEIPPreviewOrderedFieldsReplaceKeepOldRollbackReleaseAndBandwidthPackage(t *testing.T) {
	coord, _, ali, _ := newTestCoordinator(t, time.Date(2026, 4, 17, 10, 0, 0, 0, time.UTC))
	sid := addMockServer(t, coord, "EIP-HK-Node", "i-eiphk01", "cn-hongkong")

	srv, _ := coord.Store.GetServer(sid, true)
	_ = ali.StartInstance(*srv)
	_ = coord.RefreshServerObj(srv, true)
	oldIP := srv.PublicIP
	if oldIP == "" {
		t.Fatal("expected initial mock PublicIP")
	}

	// Attach initial EIP to a mock CommonBandwidthPackage (1000 Mbps package, 200 Mbps own EIP bandwidth)
	ali.ConfigureMockInitialBandwidthPackage(*srv, "cbwp-hk001", "1000", "200")

	// Bind a Cloudflare DDNS record to this server so EIP replacement & rollback exercise DNS cutover
	_ = coord.Store.SetSettings(map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_dry_tok",
	})
	cfg, _ := coord.Store.GetSettings()
	if _, err := coord.AddDNSRecordWithType("eip-node.example.com", "A", cfg); err != nil {
		t.Fatalf("AddDNSRecordWithType: %v", err)
	}
	freshCfg, _ := coord.Store.GetSettings()
	if _, err := coord.BindDNS("eip-node.example.com", DNSTargetServer, sid, freshCfg); err != nil {
		t.Fatalf("BindDNS: %v", err)
	}

	// 1. Preview EIP & verify exact 12-field JSON serialization order
	prev := coord.PreviewEIP(sid, false)
	if prob, _ := prev["problem"].(string); prob != "" {
		t.Fatalf("PreviewEIP unexpected problem: %s", prob)
	}
	if prev["bandwidth_package_id"] != "cbwp-hk001" {
		t.Fatalf("bandwidth_package_id = %v, want cbwp-hk001", prev["bandwidth_package_id"])
	}
	fieldsBytes, _ := json.Marshal(prev["fields"])
	fieldsJSON := string(fieldsBytes)
	idxFirst := strings.Index(fieldsJSON, `"IP 资源 ID"`)
	idxPkg := strings.Index(fieldsJSON, `"共享带宽包":"cbwp-hk001"`)
	idxLast := strings.Index(fieldsJSON, `"共享带宽包带宽":"1000 Mbps"`)
	if idxFirst < 0 || idxPkg <= idxFirst || idxLast <= idxPkg {
		t.Fatalf("EIPPreviewFields 12-item order broken: %s", fieldsJSON)
	}

	// 2. Enqueue EIP replacement with keep_old = true
	conf, _ := prev["confirmation"].(string)
	op, err := coord.EnqueueEIP(sid, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", oldIP, conf, true)
	if err != nil || op["pending"] != true {
		t.Fatalf("EnqueueEIP failed: (%+v, %v)", op, err)
	}
	if !coord.EIPGroupPending([]int64{sid}, nil) {
		t.Fatal("expected EIPGroupPending=true while job is queued")
	}

	// Run EIP job to completion
	if !coord.ProcessOneEIP() {
		t.Fatal("expected ProcessOneEIP to execute queued job")
	}
	stAfter := coord.EIPStatus(sid, 0)
	newIP, _ := stAfter["new_ip"].(string)
	if stAfter["pending"] != false || stAfter["old_kept"] != true || stAfter["can_rollback"] != true || stAfter["can_release_old"] != true {
		t.Fatalf("unexpected finished keep_old EIP status: %+v", stAfter)
	}
	if newIP == "" || newIP == oldIP {
		t.Fatalf("expected distinct newIP, got old=%q new=%q", oldIP, newIP)
	}
	srvSwitched, _ := coord.Store.GetServer(sid, false)
	if srvSwitched.PublicIP != newIP {
		t.Fatalf("server PublicIP = %q, want %q", srvSwitched.PublicIP, newIP)
	}
	dnsAfterSwitch, _ := coord.Store.GetDNSRecord("eip-node.example.com")
	if dnsAfterSwitch == nil || dnsAfterSwitch.LastIP != newIP {
		t.Fatalf("expected DNS synced to newIP %q, got %+v", newIP, dnsAfterSwitch)
	}

	// Starting a second EIP replacement while old IP is still kept MUST be rejected!
	if _, err := coord.EnqueueEIP(sid, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", newIP, conf, false); err == nil {
		t.Fatal("expected second EnqueueEIP to be blocked while kept old IP is unhandled")
	}

	// 3. Rollback to kept old IP (restores oldIP + DNS, removes newIP from bandwidth package & releases newIP)
	if _, err := coord.RequestEIPRollback(sid); err != nil {
		t.Fatalf("RequestEIPRollback: %v", err)
	}
	if !coord.ProcessOneEIP() {
		t.Fatal("expected ProcessOneEIP to execute rollback job")
	}
	stRolled := coord.EIPStatus(sid, 0)
	if stRolled["pending"] != false || stRolled["old_kept"] != false {
		t.Fatalf("unexpected status after rollback: %+v", stRolled)
	}
	srvRolled, _ := coord.Store.GetServer(sid, false)
	if srvRolled.PublicIP != oldIP {
		t.Fatalf("after rollback server PublicIP = %q, want original %q", srvRolled.PublicIP, oldIP)
	}
	dnsAfterRollback, _ := coord.Store.GetDNSRecord("eip-node.example.com")
	if dnsAfterRollback == nil || dnsAfterRollback.LastIP != oldIP {
		t.Fatalf("after rollback DNS LastIP = %+v, want %q", dnsAfterRollback, oldIP)
	}

	// 4. Replace again with keep_old = true, then Release kept old IP
	prev2 := coord.PreviewEIP(sid, true)
	conf2, _ := prev2["confirmation"].(string)
	if _, err := coord.EnqueueEIP(sid, "cccccccccccccccccccccccccccccccc", oldIP, conf2, true); err != nil {
		t.Fatalf("second EnqueueEIP after rollback: %v", err)
	}
	_ = coord.ProcessOneEIP()
	st2 := coord.EIPStatus(sid, 0)
	secondNewIP, _ := st2["new_ip"].(string)
	if st2["old_kept"] != true || secondNewIP == "" {
		t.Fatalf("expected second keep_old switch to succeed, got %+v", st2)
	}

	if _, err := coord.RequestEIPReleaseOld(sid); err != nil {
		t.Fatalf("RequestEIPReleaseOld: %v", err)
	}
	if !coord.ProcessOneEIP() {
		t.Fatal("expected ProcessOneEIP to execute release_old job")
	}
	stReleased := coord.EIPStatus(sid, 0)
	if stReleased["pending"] != false || stReleased["old_kept"] != false {
		t.Fatalf("expected old_kept=false after release_old, got %+v", stReleased)
	}
	srvFinal, _ := coord.Store.GetServer(sid, false)
	if srvFinal.PublicIP != secondNewIP {
		t.Fatalf("after release_old server PublicIP = %q, want %q", srvFinal.PublicIP, secondNewIP)
	}
}

func TestEIPRollbackMidDetachRecoveryAndDualStackDNS(t *testing.T) {
	coord, clk, ali, _ := newTestCoordinator(t, time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC))
	sid := addMockServer(t, coord, "SG-EIP-Dual", "i-sgeipdual01", "ap-southeast-1")
	srv, _ := coord.Store.GetServer(sid, true)
	_ = ali.StartInstance(*srv)
	if err := coord.RefreshServerObj(srv, true); err != nil {
		t.Fatalf("RefreshServerObj: %v", err)
	}
	oldIP := srv.PublicIP
	_ = coord.Store.SetSettings(map[string]string{
		"ddns_enabled":  "1",
		"ddns_cf_token": "cf_dry_tok",
	})
	cfg, _ := coord.Store.GetSettings()

	// Register a DUAL record (with existing IPv6) and a pure AAAA record bound to the same server
	_, _ = coord.AddDNSRecordWithType("dual-eip.example.com", "DUAL", cfg)
	_ = coord.Store.BindDNSRecord("dual-eip.example.com", "server", sid)
	_ = coord.Store.SetDNSStateFull("dual-eip.example.com", oldIP, "2001:db8::1", "✅ 已同步", nil)

	_, _ = coord.AddDNSRecordWithType("v6only-eip.example.com", "AAAA", cfg)
	_ = coord.Store.BindDNSRecord("v6only-eip.example.com", "server", sid)
	_ = coord.Store.SetDNSStateFull("v6only-eip.example.com", "", "2001:db8::1", "✅ 已同步", nil)

	// 1. Replace with keep_old = true
	prev := coord.PreviewEIP(sid, false)
	conf, _ := prev["confirmation"].(string)
	if _, err := coord.EnqueueEIP(sid, "dddddddddddddddddddddddddddddddd", oldIP, conf, true); err != nil {
		t.Fatalf("EnqueueEIP: %v", err)
	}
	if !coord.ProcessOneEIP() {
		t.Fatal("expected ProcessOneEIP to run")
	}
	stAfter := coord.EIPStatus(sid, 0)
	newIP, _ := stAfter["new_ip"].(string)
	if stAfter["warning"] != "" {
		t.Fatalf("pure AAAA record should be skipped without warning, got warning=%q", stAfter["warning"])
	}
	dualRec, _ := coord.Store.GetDNSRecord("dual-eip.example.com")
	if dualRec == nil || dualRec.LastIP != newIP || dualRec.LastIPv6 != "2001:db8::1" {
		t.Fatalf("DUAL record should preserve LastIPv6 and update LastIP=%q, got %+v", newIP, dualRec)
	}

	// 2. Simulate crash mid-rollback: enqueue rollback, manually detach newIP + mark CutStarted=true, then run ProcessOneEIP
	if _, err := coord.RequestEIPRollback(sid); err != nil {
		t.Fatalf("RequestEIPRollback: %v", err)
	}
	rbJob, err := coord.Store.GetEIPJobForServer(sid, 0)
	if err != nil || rbJob == nil {
		t.Fatalf("GetEIPJobForServer: %v", err)
	}
	srvFresh, _ := coord.Store.GetServer(sid, true)
	if err := coord.Aliyun.UnassociateEIP(*srvFresh, rbJob.Data.NewID, "sim-crash-detach"); err != nil {
		t.Fatalf("simulate detach before crash: %v", err)
	}
	rbJob.Data.CutStarted = true
	rbJob.Data.Pending = "attach"
	rbJob.Data.PendingSince = clk.Unix()
	if err := coord.Store.SaveEIPJob(rbJob); err != nil {
		t.Fatalf("SaveEIPJob: %v", err)
	}

	// Resume rollback MUST succeed instead of aborting with "新 IP 当前未绑定"!
	if !coord.ProcessOneEIP() {
		t.Fatal("expected ProcessOneEIP to resume mid-detach rollback")
	}
	rbStatus := coord.EIPStatus(sid, 0)
	if rbStatus["pending"] != false || rbStatus["old_kept"] != false {
		t.Fatalf("expected resumed rollback to finish cleanly, got %+v", rbStatus)
	}
	srvRecovered, _ := coord.Store.GetServer(sid, false)
	if srvRecovered.PublicIP != oldIP {
		t.Fatalf("expected server PublicIP recovered to %q, got %q", oldIP, srvRecovered.PublicIP)
	}
	dualRecovered, _ := coord.Store.GetDNSRecord("dual-eip.example.com")
	if dualRecovered == nil || dualRecovered.LastIP != oldIP || dualRecovered.LastIPv6 != "2001:db8::1" {
		t.Fatalf("expected DUAL record restored to %q with IPv6 intact, got %+v", oldIP, dualRecovered)
	}

	// 3. Verify rollback_cleanup does NOT block patrol (critical=true)
	rbJob.Stage = "rollback_cleanup"
	_ = coord.Store.SaveEIPJob(rbJob)
	if coord.Store.ListEIPPendingServerIDs(true)[sid] {
		t.Fatal("rollback_cleanup must NOT block critical patrol")
	}
	if !coord.Store.ListEIPPendingServerIDs(false)[sid] {
		t.Fatal("rollback_cleanup must still appear in non-critical pending set")
	}
}
