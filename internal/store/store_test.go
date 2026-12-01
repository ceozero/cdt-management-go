package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/security"
)

func newTestStore(t *testing.T) (*Store, *clock.FakeClock) {
	t.Helper()
	dir := t.TempDir()
	kr := security.NewKeyring(filepath.Join(dir, "master.key"))
	clk := clock.NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	st, err := Open(filepath.Join(dir, "test.db"), kr, clk, 60)
	if err != nil {
		t.Fatalf("Open store failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, clk
}

func TestStoreSettingsServersCascadeAndEvents(t *testing.T) {
	st, _ := newTestStore(t)

	// Encrypted setting round-trip
	if err := st.SetSettings(map[string]string{
		"notify_tg_token": "123456:ABCDEF-secret-token",
		"timezone":        "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	if got := st.GetSetting("notify_tg_token", ""); got != "123456:ABCDEF-secret-token" {
		t.Fatalf("decrypted tg token mismatch: %q", got)
	}

	// Traffic pool quota auto-adjust vs user custom quota preservation
	id1, err := st.UpsertServer(ServerUpsertInput{
		Label:           "HK-1",
		AccessKeyID:     "LTAI5t111122223333",
		AccessKeySecret: "secret-hk-1",
		RegionID:        "cn-hongkong-b",
		InstanceID:      "i-hk001",
	})
	if err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	srv, _ := st.GetServer(id1, false)
	if srv.QuotaGB != 200 || srv.ThresholdGB != 180 {
		t.Fatalf("expected HK pool 200/180, got %v/%v", srv.QuotaGB, srv.ThresholdGB)
	}

	// Runtime region backfill to mainland adjusts default quota 200 -> 20
	if err := st.UpdateServerRuntime(id1, nil, nil, nil, nil, "cn-shenzhen"); err != nil {
		t.Fatalf("UpdateServerRuntime: %v", err)
	}
	srv, _ = st.GetServer(id1, false)
	if srv.QuotaGB != 20 || srv.ThresholdGB != 18 {
		t.Fatalf("expected mainland pool 20/18, got %v/%v", srv.QuotaGB, srv.ThresholdGB)
	}

	// Custom quota should NOT be overwritten on region change
	customQ := 500.0
	customTh := 450.0
	_, err = st.UpsertServer(ServerUpsertInput{
		ID:          id1,
		Label:       "SZ-Custom",
		RegionID:    "cn-shenzhen",
		InstanceID:  "i-hk001",
		QuotaGB:     &customQ,
		ThresholdGB: &customTh,
	})
	if err != nil {
		t.Fatalf("UpsertServer custom quota: %v", err)
	}
	_ = st.UpdateServerRuntime(id1, nil, nil, nil, nil, "ap-southeast-1")
	srv, _ = st.GetServer(id1, true)
	if srv.QuotaGB != 500 || srv.AccessKeySecret != "secret-hk-1" {
		t.Fatalf("custom quota or secret lost: quota=%v sk=%q", srv.QuotaGB, srv.AccessKeySecret)
	}

	// Keepalive + DNS unbind + cascade delete on DeleteServer
	_, err = st.AddKeepalive(id1, true, "08:00", "22:00", 1, 28)
	if err != nil {
		t.Fatalf("AddKeepalive: %v", err)
	}
	_ = st.EnsureDNSRecord("node1.example.com")
	_ = st.BindDNSRecord("node1.example.com", "server", id1)
	if err := st.DeleteServer(id1); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	kList, _ := st.ListKeepalives()
	if len(kList) != 0 {
		t.Fatalf("expected cascade delete of keepalive, got %d", len(kList))
	}
	rec, _ := st.GetDNSRecord("node1.example.com")
	if rec == nil || rec.TargetKind != "" || rec.TargetID != 0 {
		t.Fatalf("expected DNS record unbound after server delete, got %+v", rec)
	}

	// Event progress adjacent dedup, once dedup, and max-50 cap
	eid := st.AddEvent(AddEventOpts{Kind: "test", Title: "t", Status: "running"})
	st.AddEventProgress(eid, "step-a", false)
	st.AddEventProgress(eid, "step-a", false) // adjacent duplicate
	st.AddEventProgress(eid, "step-b", false)
	st.AddEventProgress(eid, "step-a", true) // once=true duplicate
	ev, _ := st.GetEvent(eid)
	if len(ev.Progress) != 2 {
		t.Fatalf("expected 2 deduplicated steps, got %d", len(ev.Progress))
	}
	for i := range 60 {
		st.AddEventProgress(eid, fmt.Sprintf("bulk-%d", i), false)
	}
	ev, _ = st.GetEvent(eid)
	if len(ev.Progress) != ProgressMaxSteps {
		t.Fatalf("expected progress capped at %d, got %d", ProgressMaxSteps, len(ev.Progress))
	}
}

func TestEncryptedBackupExportWrongPasswordAndLiveAtomicImport(t *testing.T) {
	st, _ := newTestStore(t)

	pwHash, err := security.HashPassword("AdminSecret123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.InitializeAdmin("admin", pwHash); err != nil {
		t.Fatalf("InitializeAdmin: %v", err)
	}
	if err := st.SetSettings(map[string]string{
		"notify_tg_token": "998877:TG-SUPER-SECRET",
		"ddns_cf_token":   "cf_live_token_abc",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}

	maxCost := 35.5
	hcMode := "tcp"
	hcTarget := "443"
	sid, err := st.UpsertServer(ServerUpsertInput{
		Label:             "Tokyo-Spot-1",
		AccessKeyID:       "LTAI5tTokyoKey01",
		AccessKeySecret:   "SuperSecretSK_Tokyo_999",
		RegionID:          "ap-northeast-1",
		InstanceID:        "i-tokyo001",
		MaxMonthlyCost:    &maxCost,
		HealthCheckMode:   &hcMode,
		HealthCheckTarget: &hcTarget,
	})
	if err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	_ = st.EnsureDNSRecordWithType("dual.example.com", "DUAL")
	_ = st.BindDNSRecord("dual.example.com", "server", sid)

	// Export password-encrypted backup
	envelope, err := st.ExportEncryptedBackup("BackupPassphrase2026!")
	if err != nil {
		t.Fatalf("ExportEncryptedBackup: %v", err)
	}

	// Mutate live database AND rotate master key so current state diverges completely
	if err := st.DeleteServer(sid); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	newKey := make([]byte, 32)
	for i := range newKey {
		newKey[i] = byte(i + 1)
	}
	if err := st.keyring.ReplaceKey(newKey); err != nil {
		t.Fatalf("ReplaceKey: %v", err)
	}

	// Wrong passphrase MUST fail without corrupting the live store
	if _, err := st.ImportEncryptedBackup(envelope, "WrongPassphrase999!", 60); err == nil {
		t.Fatal("expected ImportEncryptedBackup with wrong passphrase to fail")
	}
	if srvs, _ := st.ListServers(false); len(srvs) != 0 {
		t.Fatalf("live store should still have 0 servers after failed import, got %d", len(srvs))
	}

	// Valid passphrase restores SQLite snapshot + original master.key atomically!
	restoredAdmin, err := st.ImportEncryptedBackup(envelope, "BackupPassphrase2026!", 60)
	if err != nil {
		t.Fatalf("ImportEncryptedBackup: %v", err)
	}
	if restoredAdmin != "admin" {
		t.Fatalf("restoredAdmin = %q, want admin", restoredAdmin)
	}

	restoredSrv, err := st.GetServer(sid, true)
	if err != nil || restoredSrv == nil {
		t.Fatalf("GetServer after restore: %v, %+v", err, restoredSrv)
	}
	if restoredSrv.AccessKeySecret != "SuperSecretSK_Tokyo_999" {
		t.Fatalf("decrypted SK after restore = %q, want SuperSecretSK_Tokyo_999", restoredSrv.AccessKeySecret)
	}
	if restoredSrv.MaxMonthlyCost != 35.5 || restoredSrv.HealthCheckMode != "tcp" || restoredSrv.HealthCheckTarget != "443" {
		t.Fatalf("V2 server fields lost after restore: %+v", restoredSrv)
	}
	if got := st.GetSetting("notify_tg_token", ""); got != "998877:TG-SUPER-SECRET" {
		t.Fatalf("decrypted setting after restore = %q", got)
	}
	rec, _ := st.GetDNSRecord("dual.example.com")
	if rec == nil || rec.RecordType != "DUAL" || rec.TargetID != sid {
		t.Fatalf("DNS record after restore = %+v", rec)
	}
}
