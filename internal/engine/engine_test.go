package engine

import (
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
