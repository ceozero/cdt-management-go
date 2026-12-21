package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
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

func TestCrossPlatformLogicalBackupOrphanFilteringAndPreserveLocalAuth(t *testing.T) {
	st, clk := newTestStore(t)

	localPwHash, err := security.HashPassword("LocalAdminPassword123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.InitializeAdmin("localadmin", localPwHash); err != nil {
		t.Fatalf("InitializeAdmin: %v", err)
	}
	if err := st.SetSettings(map[string]string{
		"totp_enabled": "1",
		"totp_secret":  "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
	}); err != nil {
		t.Fatalf("SetSettings local 2FA: %v", err)
	}

	// Simulate an upstream Python .cdtbackup.json archive (including legacy inline ddns_record & orphan FK rows)
	pythonPayload := map[string]any{
		"schema_version": 1,
		"app_version":    "1.8.16",
		"exported_at":    clk.Unix(),
		"settings": map[string]any{
			"admin_username":             "upstream_other_admin", // MUST be ignored!
			"admin_password":             "forged_hash",          // MUST be ignored!
			"totp_enabled":               "0",                    // MUST be ignored!
			"timezone":                   "Asia/Tokyo",
			"notify_bark_enabled":        "1",
			"notify_bark_device_key":     "BARK_SECRET_FROM_PYTHON",
			"notify_bark_basic_password": "BARK_PASS_FROM_PYTHON",
			"ddns_enabled":               "1",
			"ddns_cf_token":              "CF_TOK_FROM_PYTHON",
		},
		"servers": []map[string]any{
			{
				"id":                10,
				"label":             "Py-HK-1",
				"access_key_id":     "LTAI5tPythonHK01",
				"access_key_secret": "PythonPlainSKInsideEncryptedBackup",
				"region_id":         "cn-hongkong",
				"site":              "china",
				"instance_id":       "i-pyhk01",
				"quota_gb":          200,
				"threshold_gb":      180,
			},
			{
				"id":                11,
				"label":             "Py-HK-2",
				"access_key_id":     "LTAI5tPythonHK02",
				"access_key_secret": "PythonPlainSK2",
				"region_id":         "cn-hongkong",
				"site":              "china",
				"instance_id":       "i-pyhk02",
				"quota_gb":          200,
				"threshold_gb":      180,
			},
		},
		"keepalives": []map[string]any{
			// Orphan server_id=99999 from old SQLite without FK enforcement -> must be skipped cleanly!
			{"id": 1, "server_id": 99999, "enabled": 1, "start_time": "08:00", "end_time": "20:00"},
		},
		"shift_groups": []map[string]any{
			{
				"id":               5,
				"name":             "Py换班组",
				"enabled":          1,
				"failover_enabled": 1,
				"ddns_record":      "legacy-py.example.com",
				"cycle":            "day",
			},
		},
		"shift_members": []map[string]any{
			{"group_id": 5, "server_id": 10, "position": 0, "hours": 12, "enabled": 1},
			{"group_id": 5, "server_id": 11, "position": 1, "hours": 12, "enabled": 1},
			// Orphan member referencing missing server 88888 -> must be skipped!
			{"group_id": 5, "server_id": 88888, "position": 2, "hours": 12, "enabled": 1},
		},
		"dns_records": []map[string]any{
			// Orphan target_id=77777 -> record kept as unbound instead of failing FK!
			{"record": "orphan.example.com", "record_type": "A", "target_kind": "server", "target_id": 77777},
		},
	}
	rawJSON, _ := json.Marshal(pythonPayload)
	env, err := security.EncryptLogicalBackup(rawJSON, "PythonBackupPass99!", "1.8.16", clk.Unix())
	if err != nil {
		t.Fatalf("EncryptLogicalBackup: %v", err)
	}
	envBytes, _ := json.Marshal(env)

	// Preview must NOT mutate live database
	preview, err := st.PreviewEncryptedBackup(envBytes, "PythonBackupPass99!")
	if err != nil {
		t.Fatalf("PreviewEncryptedBackup: %v", err)
	}
	if preview.AppVersion != "1.8.16" || preview.Counts.Servers != 2 || preview.Counts.ShiftGroups != 1 {
		t.Fatalf("unexpected preview summary: %+v", preview)
	}
	if existing, _ := st.ListServers(false); len(existing) != 0 {
		t.Fatalf("PreviewEncryptedBackup mutated live servers: %d", len(existing))
	}

	// Restore logical backup
	summary, adminUser, sessionSwapped, err := st.RestoreAnyEncryptedBackup(envBytes, "PythonBackupPass99!", 60)
	if err != nil {
		t.Fatalf("RestoreAnyEncryptedBackup: %v", err)
	}
	if sessionSwapped || adminUser != "localadmin" || summary.Counts.Servers != 2 {
		t.Fatalf("unexpected restore result: swapped=%v user=%q summary=%+v", sessionSwapped, adminUser, summary)
	}

	// Local admin credentials & 2FA MUST remain untouched!
	if !security.VerifyPassword("LocalAdminPassword123!", st.GetSetting("admin_password", "")) {
		t.Fatal("RestoreLogicalBackup overwrote local admin_password!")
	}
	if st.GetSetting("totp_enabled", "") != "1" || st.GetSetting("totp_secret", "") != "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" {
		t.Fatal("RestoreLogicalBackup overwrote local TOTP 2FA!")
	}

	// Imported sensitive settings & server SK must be decrypted properly and encrypted at rest (v1:...)
	if got := st.GetSetting("notify_bark_device_key", ""); got != "BARK_SECRET_FROM_PYTHON" {
		t.Fatalf("bark device key mismatch: %q", got)
	}
	var rawCipher string
	_ = st.readDB.QueryRow(`SELECT value FROM settings WHERE key = 'notify_bark_device_key'`).Scan(&rawCipher)
	if !strings.HasPrefix(rawCipher, "v1:") {
		t.Fatalf("notify_bark_device_key not AES-GCM encrypted at rest: %q", rawCipher)
	}

	srv10, err := st.GetServer(10, true)
	if err != nil || srv10 == nil || srv10.AccessKeySecret != "PythonPlainSKInsideEncryptedBackup" {
		t.Fatalf("restored server 10 SK mismatch: %+v, err=%v", srv10, err)
	}
	if srv10.AccessKeyIDMasked != "LTAI******HK01" {
		t.Fatalf("unexpected AccessKeyIDMasked: %q", srv10.AccessKeyIDMasked)
	}

	// Legacy inline shift_groups.ddns_record migrated & orphan target unbound
	legacyRec, _ := st.GetDNSRecord("legacy-py.example.com")
	if legacyRec == nil || legacyRec.TargetKind != "group" || legacyRec.TargetID != 5 {
		t.Fatalf("expected legacy shift group ddns_record bound to group 5, got %+v", legacyRec)
	}
	orphanRec, _ := st.GetDNSRecord("orphan.example.com")
	if orphanRec == nil || orphanRec.TargetKind != "" || orphanRec.TargetID != 0 {
		t.Fatalf("expected orphan DNS target unbound cleanly, got %+v", orphanRec)
	}
}
