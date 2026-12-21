package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ceozero/cdt-management-go/internal/security"
)

type BackupCounts struct {
	Servers       int `json:"servers"`
	Keepalives    int `json:"keepalives"`
	ShiftGroups   int `json:"shift_groups"`
	BalanceGroups int `json:"balance_groups"`
	DNSRecords    int `json:"dns_records"`
	Settings      int `json:"settings"`
}

type BackupSummary struct {
	AppVersion string       `json:"app_version"`
	ExportedAt int64        `json:"exported_at"`
	Counts     BackupCounts `json:"counts"`
}

// skipBackupSettings are host-local authentication/session/2FA keys that are intentionally
// neither exported nor overwritten during logical backup restore (matching upstream Python).
var skipBackupSettings = map[string]bool{
	"admin_username":      true,
	"admin_password":      true,
	"initialized":         true,
	"session_epoch":       true,
	"totp_enabled":        true,
	"totp_secret":         true,
	"totp_recovery_codes": true,
	"totp_last_step":      true,
	"last_login_ip":       true,
}

type backupInnerPayload struct {
	Magic        string `json:"magic"`
	CreatedAt    int64  `json:"created_at"`
	DBBase64     string `json:"db_b64"`
	MasterKeyB64 string `json:"master_key_b64"`
	DBSHA256     string `json:"db_sha256"`
}

// ExportLogicalBackup exports a cross-platform, schema-agnostic `.cdtbackup.json` encrypted archive
// fully compatible with upstream Python `CDT-Management` (while also preserving Go-specific extensions).
func (s *Store) ExportLogicalBackup(passphrase, appVersion string) (*security.LogicalBackupEnvelope, BackupSummary, []byte, error) {
	if len([]rune(passphrase)) < 8 {
		return nil, BackupSummary{}, nil, Validationf("备份口令至少需要 8 个字符")
	}
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	now := s.clk.Unix()
	allSettings, err := s.GetSettings()
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	exportSettings := make(map[string]string, len(allSettings))
	for k, v := range allSettings {
		if !skipBackupSettings[k] {
			exportSettings[k] = v
		}
	}

	// Servers (with decrypted SK inside the PBKDF2+AES-GCM encrypted backup payload)
	srvRows, err := s.readDB.Query(`SELECT ` + serverColumns + ` FROM servers ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	serversOut := make([]map[string]any, 0, 16)
	for srvRows.Next() {
		// Scan without failing whole export if a single old secret fails decryption
		var srv Server
		var rawSecret string
		var trafficUsed, monthlyCost, balanceAmount sql.NullFloat64
		if err := srvRows.Scan(
			&srv.ID, &srv.Label, &srv.AccessKeyID, &rawSecret, &srv.RegionID, &srv.Site, &srv.InstanceID,
			&srv.QuotaGB, &srv.ThresholdGB, &srv.Remark, &trafficUsed, &srv.InstanceStatus, &srv.StopMode, &srv.StoppedMode,
			&srv.PublicIP, &srv.IPv6Addr, &srv.TrafficCheckedAt, &srv.StatusCheckedAt, &monthlyCost, &balanceAmount,
			&srv.BillingCurrency, &srv.BillingCycle, &srv.BillingUpdatedAt, &srv.BillingError,
			&srv.MaxMonthlyCost, &srv.HealthCheckMode, &srv.HealthCheckTarget, &srv.HealthStatus, &srv.HealthFailStreak, &srv.HealthCheckedAt, &srv.HealthDetail, &srv.SpotReclaimAt,
			&srv.CreatedAt, &srv.SortOrder,
		); err != nil {
			_ = srvRows.Close()
			return nil, BackupSummary{}, nil, err
		}
		plainSK := ""
		if rawSecret != "" {
			if dec, dErr := s.keyring.Decrypt(rawSecret); dErr == nil {
				plainSK = dec
			}
		}
		var tUsed, mCost, bAmt any
		if trafficUsed.Valid {
			tUsed = FiniteGB(trafficUsed.Float64, 0)
		}
		if monthlyCost.Valid {
			mCost = FiniteGB(monthlyCost.Float64, 0)
		}
		if balanceAmount.Valid {
			bAmt = FiniteGB(balanceAmount.Float64, 0)
		}
		serversOut = append(serversOut, map[string]any{
			"id":                  srv.ID,
			"label":               srv.Label,
			"access_key_id":       srv.AccessKeyID,
			"access_key_secret":   plainSK,
			"region_id":           srv.RegionID,
			"site":                NormalizeSite(srv.Site),
			"instance_id":         srv.InstanceID,
			"quota_gb":            FiniteGB(srv.QuotaGB, 200),
			"threshold_gb":        FiniteGB(srv.ThresholdGB, 180),
			"remark":              srv.Remark,
			"sort_order":          srv.SortOrder,
			"stop_mode":           NormalizeStopMode(srv.StopMode),
			"public_ip":           srv.PublicIP,
			"ipv6_addr":           srv.IPv6Addr,
			"traffic_used":        tUsed,
			"traffic_checked_at":  srv.TrafficCheckedAt,
			"monthly_cost":        mCost,
			"balance_amount":      bAmt,
			"billing_currency":    srv.BillingCurrency,
			"billing_cycle":       srv.BillingCycle,
			"billing_updated_at":  srv.BillingUpdatedAt,
			"max_monthly_cost":    FiniteGB(srv.MaxMonthlyCost, 0),
			"health_check_mode":   NormalizeHealthMode(srv.HealthCheckMode),
			"health_check_target": srv.HealthCheckTarget,
		})
	}
	if err := srvRows.Err(); err != nil {
		_ = srvRows.Close()
		return nil, BackupSummary{}, nil, err
	}
	_ = srvRows.Close()

	keepList, err := s.ListKeepalives()
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	keepOut := make([]map[string]any, 0, len(keepList))
	for _, k := range keepList {
		en := 0
		if k.Enabled {
			en = 1
		}
		keepOut = append(keepOut, map[string]any{
			"id":         k.ID,
			"server_id":  k.ServerID,
			"enabled":    en,
			"start_time": k.StartTime,
			"end_time":   k.EndTime,
			"start_day":  k.StartDay,
			"end_day":    k.EndDay,
			"created_at": k.CreatedAt,
		})
	}

	sGroups, err := s.ListShiftGroups()
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	sgOut := make([]map[string]any, 0, len(sGroups))
	smOut := make([]map[string]any, 0, len(sGroups)*2)
	for _, g := range sGroups {
		en, fo := 0, 0
		if g.Enabled {
			en = 1
		}
		if g.FailoverEnabled {
			fo = 1
		}
		recs, _ := s.DNSRecordsOf("group", g.ID)
		ddnsRec := ""
		if len(recs) > 0 {
			ddnsRec = recs[0]
		}
		sgOut = append(sgOut, map[string]any{
			"id":               g.ID,
			"name":             g.Name,
			"enabled":          en,
			"failover_enabled": fo,
			"ddns_record":      ddnsRec,
			"anchor_at":        g.AnchorAt,
			"created_at":       g.CreatedAt,
			"cycle":            g.Cycle,
		})
		for _, m := range g.Members {
			men := 0
			if m.Enabled {
				men = 1
			}
			smOut = append(smOut, map[string]any{
				"group_id":   g.ID,
				"server_id":  m.ServerID,
				"position":   m.Position,
				"hours":      FiniteGB(m.Hours, 12),
				"enabled":    men,
				"slot_name":  m.SlotName,
				"start_time": m.StartTime,
				"end_time":   m.EndTime,
				"days":       m.Days,
			})
		}
	}

	bGroups, err := s.ListBalanceGroups()
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	bgOut := make([]map[string]any, 0, len(bGroups))
	bmOut := make([]map[string]any, 0, len(bGroups)*2)
	for _, g := range bGroups {
		en, fo := 0, 0
		if g.Enabled {
			en = 1
		}
		if g.FailoverEnabled {
			fo = 1
		}
		bgOut = append(bgOut, map[string]any{
			"id":               g.ID,
			"name":             g.Name,
			"enabled":          en,
			"failover_enabled": fo,
			"interval_minutes": g.IntervalMinutes,
			"diff_gb":          FiniteGB(g.DiffGB, 10),
			"min_duty_minutes": g.MinDutyMinutes,
			"created_at":       g.CreatedAt,
		})
		for _, m := range g.Members {
			men := 0
			if m.Enabled {
				men = 1
			}
			bmOut = append(bmOut, map[string]any{
				"group_id":   g.ID,
				"server_id":  m.ServerID,
				"position":   m.Position,
				"off_action": m.OffAction,
				"enabled":    men,
			})
		}
	}

	dnsList, err := s.ListDNSRecords()
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	dnsOut := make([]map[string]any, 0, len(dnsList))
	for _, r := range dnsList {
		dnsOut = append(dnsOut, map[string]any{
			"record":      r.Record,
			"record_type": NormalizeDNSRecordType(r.RecordType),
			"target_kind": r.TargetKind,
			"target_id":   r.TargetID,
			"sort_order":  r.SortOrder,
		})
	}

	cutoff30d := now - 30*86400
	sampRows, err := s.readDB.Query(
		`SELECT server_id, ts, used, status FROM traffic_samples WHERE ts >= ? ORDER BY ts DESC LIMIT 5000`,
		cutoff30d,
	)
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	samplesOut := make([]map[string]any, 0, 256)
	for sampRows.Next() {
		var sid, ts int64
		var used float64
		var st string
		if err := sampRows.Scan(&sid, &ts, &used, &st); err == nil {
			samplesOut = append(samplesOut, map[string]any{
				"server_id": sid,
				"ts":        ts,
				"used":      FiniteGB(used, 0),
				"status":    st,
				"source":    "api",
			})
		}
	}
	if err := sampRows.Err(); err != nil {
		_ = sampRows.Close()
		return nil, BackupSummary{}, nil, err
	}
	_ = sampRows.Close()

	payload := map[string]any{
		"schema_version":  1,
		"app_version":     appVersion,
		"exported_at":     now,
		"settings":        exportSettings,
		"servers":         serversOut,
		"keepalives":      keepOut,
		"shift_groups":    sgOut,
		"shift_members":   smOut,
		"balance_groups":  bgOut,
		"balance_members": bmOut,
		"dns_records":     dnsOut,
		"traffic_samples": samplesOut,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	env, err := security.EncryptLogicalBackup(payloadBytes, passphrase, appVersion, now)
	if err != nil {
		return nil, BackupSummary{}, nil, Validationf("%s", err.Error())
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return nil, BackupSummary{}, nil, err
	}
	summary := BackupSummary{
		AppVersion: appVersion,
		ExportedAt: now,
		Counts: BackupCounts{
			Servers:       len(serversOut),
			Keepalives:    len(keepOut),
			ShiftGroups:   len(sgOut),
			BalanceGroups: len(bgOut),
			DNSRecords:    len(dnsOut),
			Settings:      len(exportSettings),
		},
	}
	return env, summary, envBytes, nil
}

func detectEnvelopeFormat(raw []byte) string {
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &probe); err != nil {
		return ""
	}
	return probe.Format
}

func summarizeLogicalPayload(payload map[string]any, env *security.LogicalBackupEnvelope) BackupSummary {
	ver := anyStr(payload["app_version"])
	if ver == "" && env != nil {
		ver = env.AppVersion
	}
	expAt := anyInt64(payload["exported_at"])
	if expAt == 0 && env != nil {
		expAt = env.CreatedAt
	}
	cntSlice := func(k string) int {
		if arr, ok := payload[k].([]any); ok {
			return len(arr)
		}
		return 0
	}
	cntMap := func(k string) int {
		if m, ok := payload[k].(map[string]any); ok {
			return len(m)
		}
		return 0
	}
	return BackupSummary{
		AppVersion: ver,
		ExportedAt: expAt,
		Counts: BackupCounts{
			Servers:       cntSlice("servers"),
			Keepalives:    cntSlice("keepalives"),
			ShiftGroups:   cntSlice("shift_groups"),
			BalanceGroups: cntSlice("balance_groups"),
			DNSRecords:    cntSlice("dns_records"),
			Settings:      cntMap("settings"),
		},
	}
}

// PreviewEncryptedBackup decrypts and validates either an upstream/Go `.cdtbackup.json` logical archive
// or a legacy Go `.cdtbackup` SQLite snapshot without modifying live state.
func (s *Store) PreviewEncryptedBackup(raw []byte, passphrase string) (BackupSummary, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return BackupSummary{}, Validationf("请选择备份文件")
	}
	format := detectEnvelopeFormat(trimmed)
	if format == "cdt-backup-v1" {
		return s.previewSnapshotBackup(trimmed, passphrase)
	}
	plain, env, err := security.DecryptLogicalBackup(trimmed, passphrase)
	if err != nil {
		return BackupSummary{}, Validationf("%s", err.Error())
	}
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil || payload == nil {
		return BackupSummary{}, Validationf("备份内容格式无效")
	}
	return summarizeLogicalPayload(payload, env), nil
}

func (s *Store) previewSnapshotBackup(envelopeBytes []byte, passphrase string) (BackupSummary, error) {
	plain, err := security.OpenWithPassphrase(envelopeBytes, passphrase)
	if err != nil {
		return BackupSummary{}, Validationf("%s", err.Error())
	}
	var inner backupInnerPayload
	if err := json.Unmarshal(plain, &inner); err != nil || inner.Magic != "CDT_BACKUP_V1" {
		return BackupSummary{}, Validationf("备份文件内容格式不合法")
	}
	dbBytes, err := base64.StdEncoding.DecodeString(inner.DBBase64)
	if err != nil || len(dbBytes) < 100 || !bytes.HasPrefix(dbBytes, []byte("SQLite format 3\x00")) {
		return BackupSummary{}, Validationf("备份中的数据库镜像无效")
	}
	sum := sha256.Sum256(dbBytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), inner.DBSHA256) {
		return BackupSummary{}, Validationf("备份数据库摘要校验失败，文件可能损坏")
	}
	tmpDir, err := os.MkdirTemp("", "cdt-preview-*")
	if err != nil {
		return BackupSummary{}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	snapPath := filepath.Join(tmpDir, "preview.db")
	if err := os.WriteFile(snapPath, dbBytes, 0o600); err != nil {
		return BackupSummary{}, err
	}
	if err := verifySQLiteFile(snapPath); err != nil {
		return BackupSummary{}, Validationf("备份数据库完整性检查未通过：%v", err)
	}
	db, err := sql.Open("sqlite", buildSQLiteDSN(snapPath))
	if err != nil {
		return BackupSummary{}, err
	}
	defer db.Close()

	qCount := func(tbl string) int {
		var n int
		_ = db.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&n)
		return n
	}
	return BackupSummary{
		AppVersion: "snapshot",
		ExportedAt: inner.CreatedAt,
		Counts: BackupCounts{
			Servers:       qCount("servers"),
			Keepalives:    qCount("keepalives"),
			ShiftGroups:   qCount("shift_groups"),
			BalanceGroups: qCount("balance_groups"),
			DNSRecords:    qCount("dns_records"),
			Settings:      qCount("settings"),
		},
	}, nil
}

// RestoreAnyEncryptedBackup restores either an upstream Python / Go `.cdtbackup.json` logical archive
// or a legacy Go `.cdtbackup` SQLite snapshot.
// Returns `(summary, adminUsername, sessionReplaced, error)`.
func (s *Store) RestoreAnyEncryptedBackup(raw []byte, passphrase string, defaultReconcileInterval int) (BackupSummary, string, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return BackupSummary{}, "", false, Validationf("请选择备份文件")
	}
	if detectEnvelopeFormat(trimmed) == "cdt-backup-v1" {
		summary, adminUser, err := s.restoreSnapshotBackup(trimmed, passphrase, defaultReconcileInterval)
		if err != nil {
			return BackupSummary{}, "", false, err
		}
		return summary, adminUser, true, nil
	}
	summary, err := s.restoreLogicalBackupWithInterval(trimmed, passphrase, defaultReconcileInterval)
	if err != nil {
		return BackupSummary{}, "", false, err
	}
	return summary, s.GetSetting("admin_username", "admin"), false, nil
}

// RestoreLogicalBackup atomically imports an upstream Python or Go `.cdtbackup.json` archive:
// re-encrypts secrets with the local `master.key`, preserves local admin password & 2FA,
// clears transient runtime state, and enforces foreign-key integrity.
func (s *Store) RestoreLogicalBackup(envelopeBytes []byte, passphrase string) (BackupSummary, error) {
	return s.restoreLogicalBackupWithInterval(envelopeBytes, passphrase, 60)
}

func (s *Store) restoreLogicalBackupWithInterval(envelopeBytes []byte, passphrase string, defaultReconcileInterval int) (BackupSummary, error) {
	plain, env, err := security.DecryptLogicalBackup(envelopeBytes, passphrase)
	if err != nil {
		return BackupSummary{}, Validationf("%s", err.Error())
	}
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil || payload == nil {
		return BackupSummary{}, Validationf("备份内容格式无效")
	}
	if rawSV, hasSV := payload["schema_version"]; hasSV && rawSV != nil {
		if sv := anyInt64(rawSV); sv != 1 {
			return BackupSummary{}, Validationf("不支持的备份数据结构版本（schema_version=%d）", sv)
		}
	}

	var inSettings map[string]any
	if rawSet, ok := payload["settings"]; ok && rawSet != nil {
		m, ok := rawSet.(map[string]any)
		if !ok {
			return BackupSummary{}, Validationf("备份中的设置项格式异常")
		}
		inSettings = m
	}

	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	now := s.clk.Unix()
	tx, err := s.writeDB.Begin()
	if err != nil {
		return BackupSummary{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Finalize any previously running events so restored server IDs cannot collide with stale pending tasks
	if _, err := tx.Exec(
		`UPDATE events SET status='error', finished_at=?, detail='配置已从备份恢复，旧任务已中止', pending_status='', pending_kind=''
		 WHERE status='running'`,
		now,
	); err != nil {
		return BackupSummary{}, err
	}

	// Clear business & transient runtime tables (events history and admin session tables stay intact)
	for _, tbl := range []string{
		"shift_members",
		"shift_groups",
		"shift_runs",
		"balance_members",
		"balance_groups",
		"balance_states",
		"keepalives",
		"dns_records",
		"traffic_samples",
		"eip_replacements",
		"runtime_flags",
		"servers",
	} {
		if _, err := tx.Exec(`DELETE FROM ` + tbl); err != nil {
			return BackupSummary{}, err
		}
	}

	// 1. Reset non-host-local settings to defaults first so stale credentials/limits never leak across restores
	if _, err := tx.Exec(
		`DELETE FROM settings WHERE key NOT IN (
			'admin_username', 'admin_password', 'initialized', 'session_epoch',
			'totp_enabled', 'totp_secret', 'totp_recovery_codes', 'totp_last_step', 'last_login_ip'
		)`,
	); err != nil {
		return BackupSummary{}, err
	}
	for k, v := range DefaultSettings(defaultReconcileInterval) {
		if skipBackupSettings[k] {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			k, v,
		); err != nil {
			return BackupSummary{}, err
		}
	}
	// Restore settings (skipping host auth & 2FA keys, re-encrypting sensitive values with local master.key)
	for rawKey, rawVal := range inSettings {
		k := strings.TrimSpace(rawKey)
		if k == "" || skipBackupSettings[k] {
			continue
		}
		v := anyStr(rawVal)
		stored := v
		if SensitiveSettingKeys[k] && v != "" {
			enc, encErr := s.keyring.Encrypt(v)
			if encErr != nil {
				return BackupSummary{}, encErr
			}
			stored = enc
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			k, stored,
		); err != nil {
			return BackupSummary{}, err
		}
	}

	// 2. Restore servers (preserving IDs for foreign keys; re-encrypting SK with local master.key)
	validServers := make(map[int64]bool)
	for _, item := range sliceOfMaps(payload["servers"]) {
		sid := anyInt64(item["id"])
		if sid <= 0 {
			continue
		}
		skPlain := anyStr(item["access_key_secret"])
		skEnc := ""
		if skPlain != "" {
			var encErr error
			skEnc, encErr = s.keyring.Encrypt(skPlain)
			if encErr != nil {
				return BackupSummary{}, encErr
			}
		}
		region := strings.TrimSpace(anyStr(item["region_id"]))
		if region == "" {
			region = "cn-hongkong"
		}
		quota := anyFloat(item["quota_gb"], PoolQuotaGB(region))
		if quota <= 0 {
			quota = PoolQuotaGB(region)
		}
		thresh := anyFloat(item["threshold_gb"], quota*0.9)
		if thresh <= 0 || thresh > quota {
			thresh = quota * 0.9
		}
		var tUsed, mCost, bAmt any
		if f, ok := optFloat(item["traffic_used"]); ok {
			tUsed = f
		}
		if f, ok := optFloat(item["monthly_cost"]); ok {
			mCost = f
		}
		if f, ok := optFloat(item["balance_amount"]); ok {
			bAmt = f
		}
		hcMode := NormalizeHealthMode(anyStr(item["health_check_mode"]))
		hcTarget := strings.TrimSpace(anyStr(item["health_check_target"]))
		if hcMode == "none" || ValidateHealthTarget(hcMode, hcTarget) != nil {
			hcMode = "none"
			hcTarget = ""
		}

		if _, err := tx.Exec(
			`INSERT INTO servers(
				id, label, access_key_id, access_key_secret, region_id, site,
				instance_id, quota_gb, threshold_gb, remark, sort_order, stop_mode,
				public_ip, ipv6_addr, traffic_used, traffic_checked_at,
				monthly_cost, balance_amount, billing_currency, billing_cycle, billing_updated_at,
				max_monthly_cost, health_check_mode, health_check_target, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sid,
			anyStr(item["label"]),
			anyStr(item["access_key_id"]),
			skEnc,
			region,
			NormalizeSite(anyStr(item["site"])),
			anyStr(item["instance_id"]),
			quota,
			thresh,
			anyStr(item["remark"]),
			anyInt64(item["sort_order"]),
			NormalizeStopMode(anyStr(item["stop_mode"])),
			anyStr(item["public_ip"]),
			anyStr(item["ipv6_addr"]),
			tUsed,
			anyInt64(item["traffic_checked_at"]),
			mCost,
			bAmt,
			anyStr(item["billing_currency"]),
			anyStr(item["billing_cycle"]),
			anyInt64(item["billing_updated_at"]),
			max(0.0, anyFloat(item["max_monthly_cost"], 0)),
			hcMode,
			hcTarget,
			now,
		); err != nil {
			return BackupSummary{}, err
		}
		validServers[sid] = true
	}

	// 3. Restore keepalives (skipping any orphan rows from legacy DBs without FK enforcement)
	seenKeepSrv := make(map[int64]bool)
	for _, item := range sliceOfMaps(payload["keepalives"]) {
		sid := anyInt64(item["server_id"])
		if !validServers[sid] || seenKeepSrv[sid] {
			continue
		}
		seenKeepSrv[sid] = true
		kid := anyInt64(item["id"])
		createdAt := anyInt64(item["created_at"])
		if createdAt <= 0 {
			createdAt = now
		}
		if kid > 0 {
			_, err = tx.Exec(
				`INSERT INTO keepalives(id, server_id, enabled, start_time, end_time, start_day, end_day, created_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
				kid, sid, anyBoolInt(item["enabled"], 1),
				anyStr(item["start_time"]), anyStr(item["end_time"]),
				int(anyInt64(item["start_day"])), int(anyInt64(item["end_day"])), createdAt,
			)
		} else {
			_, err = tx.Exec(
				`INSERT INTO keepalives(server_id, enabled, start_time, end_time, start_day, end_day, created_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?)`,
				sid, anyBoolInt(item["enabled"], 1),
				anyStr(item["start_time"]), anyStr(item["end_time"]),
				int(anyInt64(item["start_day"])), int(anyInt64(item["end_day"])), createdAt,
			)
		}
		if err != nil {
			return BackupSummary{}, err
		}
	}

	// 4. Restore shift_groups & shift_members
	validShiftGroups := make(map[int64]bool)
	legacyGroupRecord := make(map[int64]string)
	for _, item := range sliceOfMaps(payload["shift_groups"]) {
		gid := anyInt64(item["id"])
		if gid <= 0 {
			continue
		}
		cycle := anyStr(item["cycle"])
		if cycle != "month" {
			cycle = "day"
		}
		createdAt := anyInt64(item["created_at"])
		if createdAt <= 0 {
			createdAt = now
		}
		if _, err := tx.Exec(
			`INSERT INTO shift_groups(id, name, enabled, failover_enabled, cycle, anchor_at, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			gid,
			anyStrDefault(item["name"], "默认换班组"),
			anyBoolInt(item["enabled"], 1),
			anyBoolInt(item["failover_enabled"], 1),
			cycle,
			anyInt64(item["anchor_at"]),
			createdAt,
		); err != nil {
			return BackupSummary{}, err
		}
		validShiftGroups[gid] = true
		if rec := strings.TrimSpace(strings.ToLower(anyStr(item["ddns_record"]))); rec != "" {
			legacyGroupRecord[gid] = rec
		}
	}

	shiftPosUsed := make(map[[2]int64]bool)
	for idx, item := range sliceOfMaps(payload["shift_members"]) {
		gid := anyInt64(item["group_id"])
		sid := anyInt64(item["server_id"])
		if !validShiftGroups[gid] || !validServers[sid] {
			continue
		}
		pos := anyInt64(item["position"])
		for shiftPosUsed[[2]int64{gid, pos}] {
			pos = int64(idx + 1000)
			idx++
		}
		shiftPosUsed[[2]int64{gid, pos}] = true
		hours := anyFloat(item["hours"], 12)
		if hours <= 0 {
			hours = 12
		}
		if _, err := tx.Exec(
			`INSERT INTO shift_members(group_id, server_id, position, hours, days, slot_name, start_time, end_time, enabled)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			gid, sid, pos, hours,
			int(anyInt64(item["days"])),
			anyStr(item["slot_name"]),
			anyStr(item["start_time"]),
			anyStr(item["end_time"]),
			anyBoolInt(item["enabled"], 1),
		); err != nil {
			return BackupSummary{}, err
		}
	}

	// 5. Restore balance_groups & balance_members
	validBalGroups := make(map[int64]bool)
	for _, item := range sliceOfMaps(payload["balance_groups"]) {
		gid := anyInt64(item["id"])
		if gid <= 0 {
			continue
		}
		iv := int(anyInt64(item["interval_minutes"]))
		if !allowedBalanceIntervals[iv] {
			iv = 60
		}
		diff := anyFloat(item["diff_gb"], 10)
		if diff < 1 {
			diff = 10
		}
		minDuty := int(anyInt64(item["min_duty_minutes"]))
		if minDuty < 5 {
			minDuty = 30
		}
		createdAt := anyInt64(item["created_at"])
		if createdAt <= 0 {
			createdAt = now
		}
		if _, err := tx.Exec(
			`INSERT INTO balance_groups(id, name, enabled, failover_enabled, interval_minutes, diff_gb, min_duty_minutes, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			gid,
			anyStrDefault(item["name"], "均衡组"),
			anyBoolInt(item["enabled"], 1),
			anyBoolInt(item["failover_enabled"], 1),
			iv, diff, minDuty, createdAt,
		); err != nil {
			return BackupSummary{}, err
		}
		validBalGroups[gid] = true
	}

	balPosUsed := make(map[[2]int64]bool)
	for idx, item := range sliceOfMaps(payload["balance_members"]) {
		gid := anyInt64(item["group_id"])
		sid := anyInt64(item["server_id"])
		if !validBalGroups[gid] || !validServers[sid] {
			continue
		}
		pos := anyInt64(item["position"])
		for balPosUsed[[2]int64{gid, pos}] {
			pos = int64(idx + 1000)
			idx++
		}
		balPosUsed[[2]int64{gid, pos}] = true
		offAct := anyStr(item["off_action"])
		if offAct != "stop" {
			offAct = "keep"
		}
		if _, err := tx.Exec(
			`INSERT INTO balance_members(group_id, server_id, position, off_action, enabled)
			 VALUES(?, ?, ?, ?, ?)`,
			gid, sid, pos, offAct, anyBoolInt(item["enabled"], 1),
		); err != nil {
			return BackupSummary{}, err
		}
	}

	// 6. Restore dns_records & synchronize ddns_records JSON list in settings
	type dnsRowOrder struct {
		rec   string
		order int64
	}
	var orderedDNS []dnsRowOrder
	seenDNS := make(map[string]bool)
	for idx, item := range sliceOfMaps(payload["dns_records"]) {
		rec := strings.ToLower(strings.TrimSpace(anyStr(item["record"])))
		if rec == "" || seenDNS[rec] {
			continue
		}
		seenDNS[rec] = true
		kind := strings.TrimSpace(anyStr(item["target_kind"]))
		tid := anyInt64(item["target_id"])
		// Clear dangling target bindings if referenced target no longer exists
		switch kind {
		case "server":
			if !validServers[tid] {
				kind, tid = "", 0
			}
		case "group":
			if !validShiftGroups[tid] {
				kind, tid = "", 0
			}
		case "balance":
			if !validBalGroups[tid] {
				kind, tid = "", 0
			}
		default:
			kind, tid = "", 0
		}
		sortOrd := anyInt64(item["sort_order"])
		if sortOrd == 0 {
			sortOrd = int64(idx + 1)
		}
		if _, err := tx.Exec(
			`INSERT INTO dns_records(record, record_type, target_kind, target_id, last_ip, last_ipv6, last_status, last_at, updated_at, sort_order)
			 VALUES(?, ?, ?, ?, '', '', '', 0, ?, ?)`,
			rec,
			NormalizeDNSRecordType(anyStr(item["record_type"])),
			kind,
			tid,
			now,
			sortOrd,
		); err != nil {
			return BackupSummary{}, err
		}
		orderedDNS = append(orderedDNS, dnsRowOrder{rec: rec, order: sortOrd})
	}
	// If legacy shift_group had ddns_record not in dns_records, ensure it isn't lost
	for gid, rec := range legacyGroupRecord {
		if !seenDNS[rec] && strings.Contains(rec, ".") {
			seenDNS[rec] = true
			ord := int64(len(orderedDNS) + 1)
			_, _ = tx.Exec(
				`INSERT INTO dns_records(record, record_type, target_kind, target_id, last_ip, last_ipv6, last_status, last_at, updated_at, sort_order)
				 VALUES(?, 'A', 'group', ?, '', '', '', 0, ?, ?)`,
				rec, gid, now, ord,
			)
			orderedDNS = append(orderedDNS, dnsRowOrder{rec: rec, order: ord})
		}
	}
	if len(orderedDNS) > 0 {
		sort.Slice(orderedDNS, func(i, j int) bool { return orderedDNS[i].order < orderedDNS[j].order })
		names := make([]string, len(orderedDNS))
		for i, d := range orderedDNS {
			names[i] = d.rec
		}
		rawRecs, _ := json.Marshal(names)
		_, _ = tx.Exec(
			`INSERT INTO settings(key, value) VALUES('ddns_records', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			string(rawRecs),
		)
	}

	// 7. Restore traffic_samples (filtering out any orphan server_ids)
	for _, item := range sliceOfMaps(payload["traffic_samples"]) {
		sid := anyInt64(item["server_id"])
		ts := anyInt64(item["ts"])
		if !validServers[sid] || ts <= 0 {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO traffic_samples(server_id, ts, used, status) VALUES(?, ?, ?, ?)`,
			sid, ts, anyFloat(item["used"], 0), anyStr(item["status"]),
		); err != nil {
			return BackupSummary{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return BackupSummary{}, err
	}
	s.EmitChange("restore")
	return summarizeLogicalPayload(payload, env), nil
}

// ExportEncryptedBackup creates an online consistent SQLite snapshot via VACUUM INTO,
// bundles it with the 32-byte master.key, and encrypts everything with PBKDF2-SHA256 + AES-256-GCM.
func (s *Store) ExportEncryptedBackup(passphrase string) ([]byte, error) {
	if len([]rune(passphrase)) < 8 {
		return nil, Validationf("备份加密口令至少需要 8 个字符")
	}
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	masterKey, err := s.keyring.MasterKey()
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "cdt-backup-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	snapPath := filepath.Join(tmpDir, "snapshot.db")
	escapedPath := strings.ReplaceAll(filepath.ToSlash(snapPath), "'", "''")
	if _, err := s.writeDB.Exec(fmt.Sprintf("VACUUM INTO '%s'", escapedPath)); err != nil {
		return nil, fmt.Errorf("生成数据库一致性快照失败: %w", err)
	}

	dbBytes, err := os.ReadFile(snapPath)
	if err != nil {
		return nil, fmt.Errorf("读取快照文件失败: %w", err)
	}
	sum := sha256.Sum256(dbBytes)

	inner, err := json.Marshal(backupInnerPayload{
		Magic:        "CDT_BACKUP_V1",
		CreatedAt:    s.clk.Unix(),
		DBBase64:     base64.StdEncoding.EncodeToString(dbBytes),
		MasterKeyB64: base64.StdEncoding.EncodeToString(masterKey),
		DBSHA256:     hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return nil, err
	}
	return security.SealWithPassphrase(inner, passphrase)
}

// ImportEncryptedBackup validates and decrypts an encrypted backup archive (supporting both
// upstream/Go logical `.cdtbackup.json` and legacy physical SQLite `.cdtbackup` snapshots).
func (s *Store) ImportEncryptedBackup(envelopeBytes []byte, passphrase string, defaultReconcileInterval int) (string, error) {
	if len([]rune(passphrase)) < 8 {
		return "", Validationf("备份口令至少需要 8 个字符")
	}
	if detectEnvelopeFormat(envelopeBytes) == "cdt-management-backup" {
		if _, err := s.restoreLogicalBackupWithInterval(envelopeBytes, passphrase, defaultReconcileInterval); err != nil {
			return "", err
		}
		return s.GetSetting("admin_username", "admin"), nil
	}
	_, adminUser, err := s.restoreSnapshotBackup(envelopeBytes, passphrase, defaultReconcileInterval)
	return adminUser, err
}

// restoreSnapshotBackup decrypts a legacy `.cdtbackup` SQLite snapshot once, opens it in an isolated
// temporary store with its bundled master.key, and atomically copies its data into the live SQLite DB
// inside one write transaction (re-encrypting with local master.key, avoiding any *sql.DB pointer swap
// race or unfinished EIP job resurrection).
func (s *Store) restoreSnapshotBackup(envelopeBytes []byte, passphrase string, defaultReconcileInterval int) (BackupSummary, string, error) {
	if len([]rune(passphrase)) < 8 {
		return BackupSummary{}, "", Validationf("备份口令至少需要 8 个字符")
	}
	plain, err := security.OpenWithPassphrase(envelopeBytes, passphrase)
	if err != nil {
		return BackupSummary{}, "", Validationf("%s", err.Error())
	}

	var inner backupInnerPayload
	if err := json.Unmarshal(plain, &inner); err != nil || inner.Magic != "CDT_BACKUP_V1" {
		return BackupSummary{}, "", Validationf("备份文件内容格式不合法")
	}
	masterKey, err := base64.StdEncoding.DecodeString(inner.MasterKeyB64)
	if err != nil || len(masterKey) != 32 {
		return BackupSummary{}, "", Validationf("备份中的主密钥无效")
	}
	dbBytes, err := base64.StdEncoding.DecodeString(inner.DBBase64)
	if err != nil || len(dbBytes) < 100 || !bytes.HasPrefix(dbBytes, []byte("SQLite format 3\x00")) {
		return BackupSummary{}, "", Validationf("备份中的数据库镜像无效")
	}
	sum := sha256.Sum256(dbBytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), inner.DBSHA256) {
		return BackupSummary{}, "", Validationf("备份数据库摘要校验失败，文件可能损坏")
	}

	tmpDir, err := os.MkdirTemp("", "cdt-snap-restore-*")
	if err != nil {
		return BackupSummary{}, "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	stagePath := filepath.Join(tmpDir, "snapshot.db")
	if err := os.WriteFile(stagePath, dbBytes, 0o600); err != nil {
		return BackupSummary{}, "", err
	}
	if err := verifySQLiteFile(stagePath); err != nil {
		return BackupSummary{}, "", Validationf("备份数据库完整性检查未通过：%v", err)
	}

	snapKeyring, err := security.NewKeyringFromBytes(masterKey)
	if err != nil {
		return BackupSummary{}, "", err
	}
	snapStore, err := Open(stagePath, snapKeyring, s.clk, defaultReconcileInterval)
	if err != nil {
		return BackupSummary{}, "", fmt.Errorf("打开快照数据库失败: %w", err)
	}
	snapSettings, err := snapStore.GetSettings()
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	snapServers, err := snapStore.ListServers(true)
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	snapKeepalives, err := snapStore.ListKeepalives()
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	snapShiftGroups, err := snapStore.ListShiftGroups()
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	snapBalanceGroups, err := snapStore.ListBalanceGroups()
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	snapDNS, err := snapStore.ListDNSRecords()
	if err != nil {
		_ = snapStore.Close()
		return BackupSummary{}, "", err
	}
	type snapSample struct {
		sid    int64
		ts     int64
		used   float64
		status string
	}
	var snapSamples []snapSample
	if rows, qErr := snapStore.readDB.Query(`SELECT server_id, ts, used, status FROM traffic_samples ORDER BY ts DESC LIMIT 5000`); qErr == nil {
		for rows.Next() {
			var sm snapSample
			if rows.Scan(&sm.sid, &sm.ts, &sm.used, &sm.status) == nil {
				snapSamples = append(snapSamples, sm)
			}
		}
		_ = rows.Close()
	}
	_ = snapStore.Close()

	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	now := s.clk.Unix()
	tx, err := s.writeDB.Begin()
	if err != nil {
		return BackupSummary{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	// Read current epoch before wiping settings so session_epoch is strictly monotonic
	var curEpochRaw string
	_ = tx.QueryRow(`SELECT value FROM settings WHERE key='session_epoch'`).Scan(&curEpochRaw)
	curEpoch, _ := strconv.ParseInt(strings.TrimSpace(curEpochRaw), 10, 64)
	newEpoch := max(now, curEpoch+1)

	if _, err := tx.Exec(
		`UPDATE events SET status='error', finished_at=?, detail='配置已从快照恢复，旧任务已中止', pending_status='', pending_kind=''
		 WHERE status='running'`,
		now,
	); err != nil {
		return BackupSummary{}, "", err
	}

	for _, tbl := range []string{
		"shift_members",
		"shift_groups",
		"shift_runs",
		"balance_members",
		"balance_groups",
		"balance_states",
		"keepalives",
		"dns_records",
		"traffic_samples",
		"eip_replacements",
		"runtime_flags",
		"revoked_sessions",
		"servers",
		"settings",
	} {
		if _, err := tx.Exec(`DELETE FROM ` + tbl); err != nil {
			return BackupSummary{}, "", err
		}
	}

	mergedSettings := DefaultSettings(defaultReconcileInterval)
	for k, v := range snapSettings {
		mergedSettings[k] = v
	}
	mergedSettings["session_epoch"] = strconv.FormatInt(newEpoch, 10)
	for k, v := range mergedSettings {
		stored := v
		if SensitiveSettingKeys[k] && v != "" {
			enc, encErr := s.keyring.Encrypt(v)
			if encErr != nil {
				return BackupSummary{}, "", encErr
			}
			stored = enc
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			k, stored,
		); err != nil {
			return BackupSummary{}, "", err
		}
	}

	validServers := make(map[int64]bool, len(snapServers))
	for _, srv := range snapServers {
		skEnc := ""
		if srv.AccessKeySecret != "" {
			var encErr error
			skEnc, encErr = s.keyring.Encrypt(srv.AccessKeySecret)
			if encErr != nil {
				return BackupSummary{}, "", encErr
			}
		}
		var tUsed, mCost, bAmt any
		if srv.TrafficUsed != nil {
			tUsed = FiniteGB(*srv.TrafficUsed, 0)
		}
		if srv.MonthlyCost != nil {
			mCost = FiniteGB(*srv.MonthlyCost, 0)
		}
		if srv.BalanceAmount != nil {
			bAmt = FiniteGB(*srv.BalanceAmount, 0)
		}
		if _, err := tx.Exec(
			`INSERT INTO servers(
				id, label, access_key_id, access_key_secret, region_id, site,
				instance_id, quota_gb, threshold_gb, remark, sort_order, stop_mode,
				public_ip, ipv6_addr, traffic_used, traffic_checked_at,
				monthly_cost, balance_amount, billing_currency, billing_cycle, billing_updated_at,
				max_monthly_cost, health_check_mode, health_check_target, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			srv.ID, srv.Label, srv.AccessKeyID, skEnc, srv.RegionID, NormalizeSite(srv.Site),
			srv.InstanceID, srv.QuotaGB, srv.ThresholdGB, srv.Remark, srv.SortOrder, NormalizeStopMode(srv.StopMode),
			srv.PublicIP, srv.IPv6Addr, tUsed, srv.TrafficCheckedAt,
			mCost, bAmt, srv.BillingCurrency, srv.BillingCycle, srv.BillingUpdatedAt,
			max(0.0, srv.MaxMonthlyCost), NormalizeHealthMode(srv.HealthCheckMode), srv.HealthCheckTarget, srv.CreatedAt,
		); err != nil {
			return BackupSummary{}, "", err
		}
		validServers[srv.ID] = true
	}

	for _, k := range snapKeepalives {
		if !validServers[k.ServerID] {
			continue
		}
		en := 0
		if k.Enabled {
			en = 1
		}
		if _, err := tx.Exec(
			`INSERT INTO keepalives(id, server_id, enabled, start_time, end_time, start_day, end_day, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			k.ID, k.ServerID, en, k.StartTime, k.EndTime, k.StartDay, k.EndDay, k.CreatedAt,
		); err != nil {
			return BackupSummary{}, "", err
		}
	}

	validShift := make(map[int64]bool, len(snapShiftGroups))
	for _, g := range snapShiftGroups {
		en, fo := 0, 0
		if g.Enabled {
			en = 1
		}
		if g.FailoverEnabled {
			fo = 1
		}
		if _, err := tx.Exec(
			`INSERT INTO shift_groups(id, name, enabled, failover_enabled, cycle, anchor_at, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Name, en, fo, g.Cycle, g.AnchorAt, g.CreatedAt,
		); err != nil {
			return BackupSummary{}, "", err
		}
		validShift[g.ID] = true
		for _, m := range g.Members {
			if !validServers[m.ServerID] {
				continue
			}
			men := 0
			if m.Enabled {
				men = 1
			}
			if _, err := tx.Exec(
				`INSERT INTO shift_members(group_id, server_id, position, hours, days, slot_name, start_time, end_time, enabled)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				g.ID, m.ServerID, m.Position, m.Hours, m.Days, m.SlotName, m.StartTime, m.EndTime, men,
			); err != nil {
				return BackupSummary{}, "", err
			}
		}
	}

	validBal := make(map[int64]bool, len(snapBalanceGroups))
	for _, g := range snapBalanceGroups {
		en, fo := 0, 0
		if g.Enabled {
			en = 1
		}
		if g.FailoverEnabled {
			fo = 1
		}
		if _, err := tx.Exec(
			`INSERT INTO balance_groups(id, name, enabled, failover_enabled, interval_minutes, diff_gb, min_duty_minutes, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Name, en, fo, g.IntervalMinutes, g.DiffGB, g.MinDutyMinutes, g.CreatedAt,
		); err != nil {
			return BackupSummary{}, "", err
		}
		validBal[g.ID] = true
		for _, m := range g.Members {
			if !validServers[m.ServerID] {
				continue
			}
			men := 0
			if m.Enabled {
				men = 1
			}
			offAct := m.OffAction
			if offAct != "stop" {
				offAct = "keep"
			}
			if _, err := tx.Exec(
				`INSERT INTO balance_members(group_id, server_id, position, off_action, enabled)
				 VALUES(?, ?, ?, ?, ?)`,
				g.ID, m.ServerID, m.Position, offAct, men,
			); err != nil {
				return BackupSummary{}, "", err
			}
		}
	}

	for _, r := range snapDNS {
		tk, tid := r.TargetKind, r.TargetID
		if (tk == "server" && !validServers[tid]) ||
			(tk == "group" && !validShift[tid]) ||
			(tk == "balance" && !validBal[tid]) {
			tk, tid = "", 0
		}
		if _, err := tx.Exec(
			`INSERT INTO dns_records(record, record_type, target_kind, target_id, sort_order, last_ip, last_ipv6, last_status, last_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, '', '', '', 0, ?)`,
			r.Record, NormalizeDNSRecordType(r.RecordType), tk, tid, r.SortOrder, now,
		); err != nil {
			return BackupSummary{}, "", err
		}
	}

	for _, sm := range snapSamples {
		if !validServers[sm.sid] {
			continue
		}
		_, _ = tx.Exec(
			`INSERT INTO traffic_samples(server_id, ts, used, status) VALUES(?, ?, ?, ?)`,
			sm.sid, sm.ts, FiniteGB(sm.used, 0), sm.status,
		)
	}

	if err := tx.Commit(); err != nil {
		return BackupSummary{}, "", err
	}

	adminUser := strings.TrimSpace(mergedSettings["admin_username"])
	if adminUser == "" {
		adminUser = "admin"
	}
	summary := BackupSummary{
		AppVersion: "snapshot",
		ExportedAt: inner.CreatedAt,
		Counts: BackupCounts{
			Servers:       len(snapServers),
			Keepalives:    len(snapKeepalives),
			ShiftGroups:   len(snapShiftGroups),
			BalanceGroups: len(snapBalanceGroups),
			DNSRecords:    len(snapDNS),
			Settings:      len(snapSettings),
		},
	}
	s.EmitChange("restore")
	return summary, adminUser, nil
}

func verifySQLiteFile(path string) error {
	db, err := sql.Open("sqlite", buildSQLiteDSN(path))
	if err != nil {
		return err
	}
	defer func() {
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = db.Close()
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	}()

	var checkRes string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&checkRes); err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(checkRes)) != "ok" {
		return fmt.Errorf("integrity_check=%s", checkRes)
	}
	var tblCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('settings', 'servers')`).Scan(&tblCount); err != nil || tblCount < 2 {
		return fmt.Errorf("缺少核心数据表")
	}
	return nil
}

func sliceOfMaps(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, it := range arr {
		if m, ok := it.(map[string]any); ok && m != nil {
			out = append(out, m)
		}
	}
	return out
}

func anyStr(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "1"
		}
		return "0"
	default:
		return fmt.Sprint(x)
	}
}

func anyStrDefault(v any, fallback string) string {
	s := strings.TrimSpace(anyStr(v))
	if s == "" {
		return fallback
	}
	return s
}

func anyInt64(v any) int64 {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}

func optFloat(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return FiniteGB(x, 0), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		return FiniteGB(f, 0), true
	default:
		return 0, false
	}
}

func anyFloat(v any, fallback float64) float64 {
	if f, ok := optFloat(v); ok {
		return f
	}
	return fallback
}

func anyBoolInt(v any, fallback int) int {
	if v == nil {
		return fallback
	}
	switch x := v.(type) {
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		if x != 0 {
			return 1
		}
		return 0
	case int:
		if x != 0 {
			return 1
		}
		return 0
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		if s == "1" || s == "true" || s == "yes" {
			return 1
		}
		if s == "0" || s == "false" || s == "no" {
			return 0
		}
		return fallback
	default:
		return fallback
	}
}
