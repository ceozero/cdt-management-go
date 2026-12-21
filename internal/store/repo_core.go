package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ceozero/cdt-management-go/internal/security"
)

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func (s *Store) GetSettings() (map[string]string, error) {
	rows, err := s.readDB.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	data := make(map[string]string, 48)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if SensitiveSettingKeys[k] && v != "" {
			if dec, err := s.keyring.Decrypt(v); err == nil {
				v = dec
			} else {
				v = ""
			}
		}
		data[k] = v
	}
	return data, rows.Err()
}

func (s *Store) GetSetting(key, fallback string) string {
	var v string
	err := s.readDB.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err != nil {
		return fallback
	}
	if SensitiveSettingKeys[key] && v != "" {
		dec, err := s.keyring.Decrypt(v)
		if err != nil {
			return fallback
		}
		return dec
	}
	return v
}

func (s *Store) SetSettings(values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for k, v := range values {
		stored := v
		if SensitiveSettingKeys[k] && v != "" {
			enc, err := s.keyring.Encrypt(v)
			if err != nil {
				return err
			}
			stored = enc
		}
		if _, err := stmt.Exec(k, stored); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.EmitChange("settings")
	return nil
}

// InitializeAdmin atomically checks `initialized != '1'` and stores the initial admin credentials inside a single write transaction.
// Returns (false, nil) if the system was already initialized (preventing TOCTOU setup races).
func (s *Store) InitializeAdmin(username, pwHash string) (bool, error) {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var cur string
	if err := tx.QueryRow(`SELECT value FROM settings WHERE key='initialized'`).Scan(&cur); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if cur == "1" {
		return false, nil
	}

	for _, kv := range [][2]string{
		{"admin_username", username},
		{"admin_password", pwHash},
		{"initialized", "1"},
	} {
		stored := kv[1]
		if SensitiveSettingKeys[kv[0]] && stored != "" {
			enc, err := s.keyring.Encrypt(stored)
			if err != nil {
				return false, err
			}
			stored = enc
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			kv[0], stored,
		); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// VerifyAndConsume2FA atomically validates either a 6-digit TOTP code (blocking replay within the same
// or earlier 30-second time step per RFC 6238 §5.2) or consumes a single-use recovery code inside one
// SQLite write transaction. Any database error is returned so callers fail closed.
func (s *Store) VerifyAndConsume2FA(code string, at time.Time) (usedRecovery bool, ok bool, err error) {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback() }()

	readVal := func(key string) (string, error) {
		var raw string
		qErr := tx.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&raw)
		if errors.Is(qErr, sql.ErrNoRows) {
			return "", nil
		}
		if qErr != nil {
			return "", qErr
		}
		if SensitiveSettingKeys[key] && raw != "" {
			// Support legacy unencrypted JSON array on upgrade cleanly while decrypting v1: values
			if strings.HasPrefix(raw, "v1:") {
				return s.keyring.Decrypt(raw)
			}
			if key == "totp_recovery_codes" && strings.HasPrefix(strings.TrimSpace(raw), "[") {
				return raw, nil
			}
			return s.keyring.Decrypt(raw)
		}
		return raw, nil
	}

	enabled, err := readVal("totp_enabled")
	if err != nil {
		return false, false, err
	}
	if enabled != "1" {
		return false, true, nil
	}

	secret, err := readVal("totp_secret")
	if err != nil {
		return false, false, err
	}
	lastStepRaw, err := readVal("totp_last_step")
	if err != nil {
		return false, false, err
	}
	lastStep := int64(-1)
	if strings.TrimSpace(lastStepRaw) != "" {
		if parsed, pErr := strconv.ParseInt(strings.TrimSpace(lastStepRaw), 10, 64); pErr == nil {
			lastStep = parsed
		}
	}

	if step, matched := security.VerifyTOTPStep(secret, code, 1, at); matched {
		if step <= lastStep {
			return false, false, nil
		}
		if _, err := tx.Exec(
			`INSERT INTO settings(key, value) VALUES('totp_last_step', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			strconv.FormatInt(step, 10),
		); err != nil {
			return false, false, err
		}
		if err := tx.Commit(); err != nil {
			return false, false, err
		}
		return false, true, nil
	}

	rcRaw, err := readVal("totp_recovery_codes")
	if err != nil {
		return false, false, err
	}
	var hashes []string
	if strings.TrimSpace(rcRaw) != "" {
		_ = json.Unmarshal([]byte(strings.TrimSpace(rcRaw)), &hashes)
	}
	matched, remaining := security.ConsumeRecoveryCode(code, hashes)
	if !matched {
		return false, false, nil
	}
	remBytes, err := json.Marshal(remaining)
	if err != nil {
		return false, false, err
	}
	encRem, err := s.keyring.Encrypt(string(remBytes))
	if err != nil {
		return false, false, err
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key, value) VALUES('totp_recovery_codes', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		encRem,
	); err != nil {
		return false, false, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	s.EmitChange("settings")
	return true, true, nil
}

// ---------------------------------------------------------------------------
// Runtime Flags
// ---------------------------------------------------------------------------

func (s *Store) GetFlag(key string) bool {
	var one int
	err := s.readDB.QueryRow(`SELECT 1 FROM runtime_flags WHERE key=?`, key).Scan(&one)
	return err == nil
}

func (s *Store) SetFlag(key string) {
	_, _ = s.writeDB.Exec(
		`INSERT INTO runtime_flags(key, created_at, value) VALUES(?, ?, 0) ON CONFLICT(key) DO NOTHING`,
		key, s.clk.Unix(),
	)
}

// ResetFlag atomically clears and sets a flag so created_at is refreshed to now.
func (s *Store) ResetFlag(key string) {
	now := s.clk.Unix()
	_, _ = s.writeDB.Exec(
		`INSERT INTO runtime_flags(key, created_at, value) VALUES(?, ?, 0) ON CONFLICT(key) DO UPDATE SET created_at=excluded.created_at, value=0`,
		key, now,
	)
}

func (s *Store) ClearFlag(key string) {
	_, _ = s.writeDB.Exec(`DELETE FROM runtime_flags WHERE key=?`, key)
}

func (s *Store) BumpFlag(key string) int {
	now := s.clk.Unix()
	var val int
	err := s.writeDB.QueryRow(
		`INSERT INTO runtime_flags(key, created_at, value) VALUES(?, ?, 1)
		 ON CONFLICT(key) DO UPDATE SET value = value + 1
		 RETURNING value`,
		key, now,
	).Scan(&val)
	if err != nil {
		return 1
	}
	return val
}

// FlagAge returns elapsed seconds since flag creation, or -1 if flag does not exist.
func (s *Store) FlagAge(key string) float64 {
	var createdAt int64
	if err := s.readDB.QueryRow(`SELECT created_at FROM runtime_flags WHERE key=?`, key).Scan(&createdAt); err != nil {
		return -1.0
	}
	return s.clk.UnixFloat() - float64(createdAt)
}

func (s *Store) FlagValue(key string) int {
	var val int
	if err := s.readDB.QueryRow(`SELECT value FROM runtime_flags WHERE key=?`, key).Scan(&val); err != nil {
		return 0
	}
	return val
}

func (s *Store) ClearFlagsPrefix(prefix string) {
	if prefix == "" {
		return
	}
	n := utf8.RuneCountInString(prefix)
	_, _ = s.writeDB.Exec(`DELETE FROM runtime_flags WHERE substr(key, 1, ?) = ?`, n, prefix)
}

// ---------------------------------------------------------------------------
// Revoked Sessions (Fail-Closed Supported)
// ---------------------------------------------------------------------------

func (s *Store) RevokeSession(tokenID string, expiresAt int64) error {
	if tokenID == "" {
		return nil
	}
	now := s.clk.Unix()
	_, _ = s.writeDB.Exec(`DELETE FROM revoked_sessions WHERE expires_at <= ?`, now)
	if expiresAt <= now {
		return nil
	}
	_, err := s.writeDB.Exec(
		`INSERT INTO revoked_sessions(token_id, expires_at) VALUES(?, ?) ON CONFLICT(token_id) DO UPDATE SET expires_at=excluded.expires_at`,
		tokenID, expiresAt,
	)
	return err
}

func (s *Store) IsSessionRevoked(tokenID string) (bool, error) {
	if s.ForceRevokeCheckErr != nil {
		return false, s.ForceRevokeCheckErr
	}
	if tokenID == "" {
		return false, nil
	}
	var one int
	err := s.readDB.QueryRow(
		`SELECT 1 FROM revoked_sessions WHERE token_id=? AND expires_at > ?`,
		tokenID, s.clk.Unix(),
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ---------------------------------------------------------------------------
// Servers & Traffic Samples
// ---------------------------------------------------------------------------

const serverColumns = `id, label, access_key_id, access_key_secret, region_id, site, instance_id,
quota_gb, threshold_gb, remark, traffic_used, instance_status, stop_mode, stopped_mode,
public_ip, ipv6_addr, traffic_checked_at, status_checked_at, monthly_cost, balance_amount,
billing_currency, billing_cycle, billing_updated_at, billing_error,
max_monthly_cost, health_check_mode, health_check_target, health_status, health_fail_streak, health_checked_at, health_detail, spot_reclaim_at,
created_at, sort_order`

func (s *Store) scanServer(scanner interface{ Scan(...any) error }, decryptSecret bool) (Server, error) {
	var srv Server
	var rawSecret string
	var trafficUsed, monthlyCost, balanceAmount sql.NullFloat64

	err := scanner.Scan(
		&srv.ID, &srv.Label, &srv.AccessKeyID, &rawSecret, &srv.RegionID, &srv.Site, &srv.InstanceID,
		&srv.QuotaGB, &srv.ThresholdGB, &srv.Remark, &trafficUsed, &srv.InstanceStatus, &srv.StopMode, &srv.StoppedMode,
		&srv.PublicIP, &srv.IPv6Addr, &srv.TrafficCheckedAt, &srv.StatusCheckedAt, &monthlyCost, &balanceAmount,
		&srv.BillingCurrency, &srv.BillingCycle, &srv.BillingUpdatedAt, &srv.BillingError,
		&srv.MaxMonthlyCost, &srv.HealthCheckMode, &srv.HealthCheckTarget, &srv.HealthStatus, &srv.HealthFailStreak, &srv.HealthCheckedAt, &srv.HealthDetail, &srv.SpotReclaimAt,
		&srv.CreatedAt, &srv.SortOrder,
	)
	if err != nil {
		return Server{}, err
	}
	srv.Site = NormalizeSite(srv.Site)
	srv.StopMode = NormalizeStopMode(srv.StopMode)
	if trafficUsed.Valid {
		v := FiniteGB(trafficUsed.Float64, 0)
		srv.TrafficUsed = &v
	}
	if monthlyCost.Valid {
		v := FiniteGB(monthlyCost.Float64, 0)
		srv.MonthlyCost = &v
	}
	if balanceAmount.Valid {
		v := FiniteGB(balanceAmount.Float64, 0)
		srv.BalanceAmount = &v
	}

	srv.SecretConfigured = rawSecret != ""
	srv.AccessKeyIDMasked = security.Mask(srv.AccessKeyID)
	if decryptSecret {
		if rawSecret != "" {
			dec, decErr := s.keyring.Decrypt(rawSecret)
			if decErr != nil {
				label := srv.Label
				if label == "" {
					label = "该服务器"
				}
				return Server{}, Validationf("%s 的 AccessKey Secret 解密失败，通常是 master.key 被替换或丢失，请重新填写一遍 Secret", label)
			}
			srv.AccessKeySecret = dec
			srv.AccessKeyMasked = srv.AccessKeyIDMasked
		} else {
			srv.AccessKeyMasked = srv.AccessKeyIDMasked
		}
	} else {
		if rawSecret == "" {
			srv.AccessKeyMasked = srv.AccessKeyIDMasked
		} else if _, decErr := s.keyring.Decrypt(rawSecret); decErr == nil {
			srv.AccessKeyMasked = srv.AccessKeyIDMasked
		} else {
			srv.AccessKeyMasked = "⚠️ 解密失败"
			srv.SecretConfigured = false
		}
	}
	return srv, nil
}

func (s *Store) ListServers(decryptSecret bool) ([]Server, error) {
	rows, err := s.readDB.Query(
		`SELECT ` + serverColumns + ` FROM servers ORDER BY CASE WHEN sort_order=0 THEN id + 1000000 ELSE sort_order END, id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Server, 0, 16)
	for rows.Next() {
		srv, err := s.scanServer(rows, decryptSecret)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *Store) GetServer(id int64, decryptSecret bool) (*Server, error) {
	row := s.readDB.QueryRow(`SELECT `+serverColumns+` FROM servers WHERE id=?`, id)
	srv, err := s.scanServer(row, decryptSecret)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &srv, nil
}

func (s *Store) defaultThreshold(quota float64) float64 {
	pctRaw := s.GetSetting("traffic_threshold_pct", "90")
	pct, err := strconv.ParseFloat(pctRaw, 64)
	if err != nil || pct <= 0 || pct > 100 {
		pct = 90.0
	}
	return math.Round(quota*pct/100.0*10) / 10
}

func (s *Store) UpsertServer(in ServerUpsertInput) (int64, error) {
	label := strings.TrimSpace(in.Label)
	ak := strings.TrimSpace(in.AccessKeyID)
	sk := strings.TrimSpace(in.AccessKeySecret)
	region := strings.TrimSpace(in.RegionID)
	instance := strings.TrimSpace(in.InstanceID)
	remark := strings.TrimSpace(in.Remark)

	if region == "" {
		return 0, Validationf("地域不能为空")
	}

	var existing struct {
		ak                string
		sk                string
		site              string
		instance          string
		stopMode          string
		region            string
		quota             float64
		threshold         float64
		maxMonthlyCost    float64
		healthCheckMode   string
		healthCheckTarget string
	}
	hasExisting := false
	if in.ID > 0 {
		err := s.readDB.QueryRow(
			`SELECT access_key_id, access_key_secret, site, instance_id, stop_mode, region_id, quota_gb, threshold_gb, max_monthly_cost, health_check_mode, health_check_target FROM servers WHERE id=?`,
			in.ID,
		).Scan(&existing.ak, &existing.sk, &existing.site, &existing.instance, &existing.stopMode, &existing.region, &existing.quota, &existing.threshold, &existing.maxMonthlyCost, &existing.healthCheckMode, &existing.healthCheckTarget)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, Validationf("服务器不存在")
		}
		if err != nil {
			return 0, err
		}
		hasExisting = true
	}

	defaultQuota := PoolQuotaGB(region)
	var quota float64
	if in.QuotaGB != nil {
		if math.IsNaN(*in.QuotaGB) || math.IsInf(*in.QuotaGB, 0) {
			return 0, Validationf("配额必须是有限数字")
		}
		quota = *in.QuotaGB
	} else if hasExisting {
		followsDefault := existing.quota <= 0 || (region != existing.region && math.Abs(existing.quota-PoolQuotaGB(existing.region)) < 1e-6)
		if followsDefault {
			quota = defaultQuota
		} else {
			quota = existing.quota
		}
	} else {
		quota = defaultQuota
	}
	if quota <= 0 {
		return 0, Validationf("配额必须是大于 0 的数字")
	}

	var threshold float64
	if in.ThresholdGB != nil {
		if math.IsNaN(*in.ThresholdGB) || math.IsInf(*in.ThresholdGB, 0) {
			return 0, Validationf("阈值必须是有限数字")
		}
		threshold = *in.ThresholdGB
	} else if hasExisting && existing.threshold > 0 && existing.threshold <= quota {
		threshold = existing.threshold
	} else {
		threshold = s.defaultThreshold(quota)
	}
	if threshold <= 0 || threshold > quota {
		return 0, Validationf("阈值必须大于 0 且不超过配额 %g GB", quota)
	}

	maxCost := existing.maxMonthlyCost
	if in.MaxMonthlyCost != nil {
		if math.IsNaN(*in.MaxMonthlyCost) || math.IsInf(*in.MaxMonthlyCost, 0) || *in.MaxMonthlyCost < 0 {
			return 0, Validationf("月度费用熔断上限必须是大于等于 0 的数字")
		}
		maxCost = *in.MaxMonthlyCost
	}

	hcMode := NormalizeHealthMode(existing.healthCheckMode)
	if in.HealthCheckMode != nil {
		hcMode = NormalizeHealthMode(*in.HealthCheckMode)
	}
	hcTarget := existing.healthCheckTarget
	if in.HealthCheckTarget != nil {
		hcTarget = strings.TrimSpace(*in.HealthCheckTarget)
	}
	if hcMode == "" {
		hcTarget = ""
	} else if err := ValidateHealthTarget(hcMode, hcTarget); err != nil {
		return 0, err
	}

	if hasExisting {
		if ak == "" {
			ak = existing.ak
		}
		site := NormalizeSite(existing.site)
		if in.Site != nil {
			site = NormalizeSite(*in.Site)
		}
		stopMode := NormalizeStopMode(existing.stopMode)
		if in.StopMode != nil {
			stopMode = NormalizeStopMode(*in.StopMode)
		}
		encSecret := existing.sk
		if sk != "" {
			var err error
			encSecret, err = s.keyring.Encrypt(sk)
			if err != nil {
				return 0, err
			}
		}
		if label == "" {
			label = tailRunes(ak, 6)
		}

		billingChanged := ak != existing.ak || instance != existing.instance || site != NormalizeSite(existing.site)
		hcChanged := hcMode != NormalizeHealthMode(existing.healthCheckMode) || hcTarget != existing.healthCheckTarget
		resetSQL := ""
		if billingChanged {
			resetSQL += `, monthly_cost=NULL, balance_amount=NULL, billing_currency='', billing_cycle='', billing_updated_at=0, billing_error=''`
		}
		if hcChanged {
			resetSQL += `, health_status='', health_fail_streak=0, health_checked_at=0, health_detail=''`
		}
		_, err := s.writeDB.Exec(
			`UPDATE servers SET label=?, access_key_id=?, access_key_secret=?, region_id=?, site=?, instance_id=?, quota_gb=?, threshold_gb=?, remark=?, stop_mode=?, max_monthly_cost=?, health_check_mode=?, health_check_target=?`+resetSQL+` WHERE id=?`,
			label, ak, encSecret, region, site, instance, quota, threshold, remark, stopMode, maxCost, hcMode, hcTarget, in.ID,
		)
		if err == nil {
			s.EmitChange("servers")
		}
		return in.ID, err
	}

	if ak == "" {
		return 0, Validationf("AccessKey ID 不能为空")
	}
	if sk == "" {
		return 0, Validationf("新建服务器必须填写 AccessKey Secret")
	}
	encSecret, err := s.keyring.Encrypt(sk)
	if err != nil {
		return 0, err
	}
	site := "china"
	if in.Site != nil {
		site = NormalizeSite(*in.Site)
	}
	stopMode := "StopCharging"
	if in.StopMode != nil {
		stopMode = NormalizeStopMode(*in.StopMode)
	}
	if label == "" {
		label = tailRunes(ak, 6)
	}
	res, err := s.writeDB.Exec(
		`INSERT INTO servers(label, access_key_id, access_key_secret, region_id, site, instance_id, quota_gb, threshold_gb, remark, stop_mode, max_monthly_cost, health_check_mode, health_check_target, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		label, ak, encSecret, region, site, instance, quota, threshold, remark, stopMode, maxCost, hcMode, hcTarget, s.clk.Unix(),
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		s.EmitChange("servers")
	}
	return id, err
}

func ValidateHealthTarget(mode, target string) error {
	target = strings.TrimSpace(target)
	switch mode {
	case "tcp":
		p, err := strconv.Atoi(target)
		if err != nil || p < 1 || p > 65535 {
			return Validationf("TCP 健康探针请填写 1～65535 的端口号")
		}
		return nil
	case "http":
		if target == "" {
			return Validationf("HTTP 健康探针目标不能为空（例如 8080/health 或 https://443/）")
		}
		// Disallow arbitrary hostnames/IPs to prevent SSRF; only allow [http(s)://][port][/path]
		raw := target
		if strings.HasPrefix(raw, "http://") {
			raw = strings.TrimPrefix(raw, "http://")
		} else if strings.HasPrefix(raw, "https://") {
			raw = strings.TrimPrefix(raw, "https://")
		}
		raw = strings.TrimPrefix(raw, ":")
		portPart := raw
		if slash := strings.IndexByte(raw, '/'); slash >= 0 {
			portPart = raw[:slash]
		}
		if portPart != "" {
			p, err := strconv.Atoi(portPart)
			if err != nil || p < 1 || p > 65535 {
				return Validationf("HTTP 探针仅允许指定端口与路径（如 8080/health 或 /health），探针固定连接该实例自身公网 IP")
			}
		} else if !strings.HasPrefix(raw, "/") {
			return Validationf("HTTP 探针格式示例：8080/health、https://443/health 或 /")
		}
		return nil
	default:
		return nil
	}
}

func tailRunes(str string, n int) string {
	r := []rune(str)
	if len(r) <= n {
		return str
	}
	return string(r[len(r)-n:])
}

func (s *Store) ReorderServers(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE servers SET sort_order=0`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`UPDATE servers SET sort_order=? WHERE id=?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for idx, id := range ids {
		if _, err := stmt.Exec(idx+1, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.EmitChange("settings")
	return nil
}

func (s *Store) DeleteServer(id int64) error {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var used int
	if err := tx.QueryRow(`SELECT 1 FROM shift_members WHERE server_id=? LIMIT 1`, id).Scan(&used); err == nil {
		return Validationf("该服务器仍在某个换班组里，请先移出")
	}
	if err := tx.QueryRow(`SELECT 1 FROM balance_members WHERE server_id=? LIMIT 1`, id).Scan(&used); err == nil {
		return Validationf("该服务器仍在某个流量均衡组里，请先移出")
	}
	if err := tx.QueryRow(
		`SELECT 1 FROM eip_replacements e
		 JOIN servers orig ON orig.id = e.server_id
		 JOIN servers s ON s.instance_id = orig.instance_id AND s.region_id = orig.region_id
		 WHERE s.id = ? AND e.stage <> 'finished' LIMIT 1`, id,
	).Scan(&used); err == nil {
		return Validationf("此实例正在更换 IP 或清理 IP，请等待完成后再删除")
	}

	now := s.clk.Unix()
	// Close any running events bound to this server before ON DELETE CASCADE removes keepalives
	_, _ = tx.Exec(
		`UPDATE events SET status='error', finished_at=?, detail='服务器已被删除', pending_status='', pending_kind=''
		 WHERE server_id=? AND status='running'`,
		now, id,
	)
	_, _ = tx.Exec(`DELETE FROM eip_replacements WHERE server_id=? AND stage='finished'`, id)

	// Foreign keys ON DELETE CASCADE automatically remove keepalives & traffic_samples
	if _, err := tx.Exec(`DELETE FROM servers WHERE id=?`, id); err != nil {
		return err
	}
	_, _ = tx.Exec(
		`DELETE FROM runtime_flags WHERE key IN (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) OR key LIKE ? OR key LIKE ?`,
		fmt.Sprintf("read_err:%d", id),
		fmt.Sprintf("billing_err:%d", id),
		fmt.Sprintf("traffic_empty:%d", id),
		fmt.Sprintf("stop_sent:%d", id),
		fmt.Sprintf("stop_err:%d", id),
		fmt.Sprintf("keepalive_err:%d", id),
		fmt.Sprintf("keepalive_fail:%d", id),
		fmt.Sprintf("keepalive_tries:%d", id),
		fmt.Sprintf("keepalive_rest:%d", id),
		fmt.Sprintf("keepalive_rest_fail:%d", id),
		fmt.Sprintf("keepalive_resume_pending:%d", id),
		fmt.Sprintf("keepalive_conflict:%d", id),
		fmt.Sprintf("spike_alert:%d", id),
		fmt.Sprintf("spot_notice:%d", id),
		fmt.Sprintf("health_err:%d", id),
		fmt.Sprintf("cost_limit:%d", id),
		fmt.Sprintf("limit_stop:%%:%d", id),
		fmt.Sprintf("cost_breaker:%d:%%", id),
	)
	if _, err := tx.Exec(
		`UPDATE dns_records SET target_kind='', target_id=0, last_ip='', last_ipv6='', last_status='', last_at=0, updated_at=? WHERE target_kind='server' AND target_id=?`,
		now, id,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.EmitChange("settings")
	return nil
}

func (s *Store) UpdateServerSite(id int64, site string) error {
	_, err := s.writeDB.Exec(`UPDATE servers SET site=? WHERE id=?`, NormalizeSite(site), id)
	return err
}

func (s *Store) UpdateServerBilling(id int64, monthlyCost *float64, balance *float64, currency string, cycle string, errText string, touch bool) error {
	sets := make([]string, 0, 6)
	args := make([]any, 0, 7)

	if monthlyCost != nil {
		sets = append(sets, "monthly_cost=?")
		args = append(args, *monthlyCost)
	}
	if balance != nil {
		sets = append(sets, "balance_amount=?")
		args = append(args, *balance)
	}
	if currency != "" {
		sets = append(sets, "billing_currency=?")
		args = append(args, currency)
	}
	if cycle != "" {
		sets = append(sets, "billing_cycle=?")
		args = append(args, cycle)
	}
	sets = append(sets, "billing_error=?")
	args = append(args, errText)
	if touch {
		sets = append(sets, "billing_updated_at=?")
		args = append(args, s.clk.Unix())
	}
	args = append(args, id)
	_, err := s.writeDB.Exec(`UPDATE servers SET `+strings.Join(sets, ", ")+` WHERE id=?`, args...)
	return err
}

func (s *Store) UpdateServerRuntime(id int64, traffic *float64, status *string, stoppedMode *string, publicIP *string, regionID string) error {
	return s.UpdateServerRuntimeV2(id, traffic, status, stoppedMode, publicIP, nil, regionID, nil)
}

func (s *Store) UpdateServerRuntimeV2(id int64, traffic *float64, status *string, stoppedMode *string, publicIP *string, ipv6Addr *string, regionID string, spotReclaimAt *int64) error {
	now := s.clk.Unix()
	if traffic != nil {
		if _, err := s.writeDB.Exec(`UPDATE servers SET traffic_used=?, traffic_checked_at=? WHERE id=?`, *traffic, now, id); err != nil {
			return err
		}
	}
	if status != nil {
		sm := ""
		if stoppedMode != nil {
			sm = *stoppedMode
		}
		ip := ""
		if publicIP != nil {
			ip = *publicIP
		}
		ip6 := ""
		if ipv6Addr != nil {
			ip6 = *ipv6Addr
		}
		isStopped := strings.HasPrefix(*status, "Stop") || strings.Contains(*status, "Releas")
		if ip != "" || ipv6Addr != nil {
			if isStopped && ip == "" {
				_, err := s.writeDB.Exec(
					`UPDATE servers SET instance_status=?, stopped_mode=?, public_ip='', ipv6_addr=?, status_checked_at=? WHERE id=?`,
					*status, sm, ip6, now, id,
				)
				if err != nil {
					return err
				}
			} else if ip != "" {
				_, err := s.writeDB.Exec(
					`UPDATE servers SET instance_status=?, stopped_mode=?, public_ip=?, ipv6_addr=CASE WHEN ?<>'' THEN ? ELSE ipv6_addr END, status_checked_at=? WHERE id=?`,
					*status, sm, ip, ip6, ip6, now, id,
				)
				if err != nil {
					return err
				}
			} else {
				_, err := s.writeDB.Exec(
					`UPDATE servers SET instance_status=?, stopped_mode=?, ipv6_addr=?, status_checked_at=? WHERE id=?`,
					*status, sm, ip6, now, id,
				)
				if err != nil {
					return err
				}
			}
		} else if isStopped {
			if _, err := s.writeDB.Exec(
				`UPDATE servers SET instance_status=?, stopped_mode=?, public_ip='', ipv6_addr='', status_checked_at=? WHERE id=?`,
				*status, sm, now, id,
			); err != nil {
				return err
			}
		} else {
			if _, err := s.writeDB.Exec(
				`UPDATE servers SET instance_status=?, stopped_mode=?, status_checked_at=? WHERE id=?`,
				*status, sm, now, id,
			); err != nil {
				return err
			}
		}
	}
	if spotReclaimAt != nil {
		_, _ = s.writeDB.Exec(`UPDATE servers SET spot_reclaim_at=? WHERE id=?`, *spotReclaimAt, id)
	}
	if regionID != "" {
		var oldRegion string
		var quota, threshold float64
		err := s.readDB.QueryRow(`SELECT region_id, quota_gb, threshold_gb FROM servers WHERE id=?`, id).Scan(&oldRegion, &quota, &threshold)
		if err == nil && oldRegion != regionID {
			if quota <= 0 || math.Abs(quota-PoolQuotaGB(oldRegion)) < 1e-6 {
				quota = PoolQuotaGB(regionID)
			}
			if threshold <= 0 || threshold > quota {
				threshold = s.defaultThreshold(quota)
			}
			_, _ = s.writeDB.Exec(`UPDATE servers SET region_id=?, quota_gb=?, threshold_gb=? WHERE id=?`, regionID, quota, threshold, id)
		}
	}
	s.EmitChange("runtime")
	return nil
}

func (s *Store) UpdateServerHealth(id int64, status string, failStreak int, detail string) error {
	_, err := s.writeDB.Exec(
		`UPDATE servers SET health_status=?, health_fail_streak=?, health_checked_at=?, health_detail=? WHERE id=?`,
		status, failStreak, s.clk.Unix(), detail, id,
	)
	if err == nil {
		s.EmitChange("health")
	}
	return err
}

func (s *Store) AddSample(serverID int64, used float64, status string) {
	now := s.clk.Unix()
	var lastUsed float64
	var lastTS int64
	err := s.readDB.QueryRow(
		`SELECT used, ts FROM traffic_samples WHERE server_id=? ORDER BY ts DESC LIMIT 1`, serverID,
	).Scan(&lastUsed, &lastTS)
	if err == nil && now-lastTS < 600 && math.Abs(lastUsed-used) < 0.001 {
		return
	}
	_, _ = s.writeDB.Exec(
		`INSERT INTO traffic_samples(server_id, ts, used, status) VALUES(?,?,?,?)`,
		serverID, now, used, status,
	)
}

func (s *Store) LastSampleTS(serverID int64) int64 {
	var ts sql.NullInt64
	if err := s.readDB.QueryRow(`SELECT MAX(ts) FROM traffic_samples WHERE server_id=?`, serverID).Scan(&ts); err != nil || !ts.Valid {
		return 0
	}
	return ts.Int64
}

func (s *Store) ListSamples(serverID int64, hours int) ([]TrafficSample, error) {
	since := s.clk.Unix() - int64(hours)*3600
	rows, err := s.readDB.Query(
		`SELECT ts, used, status FROM traffic_samples WHERE server_id=? AND ts>=? ORDER BY ts`,
		serverID, since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]TrafficSample, 0, 32)
	for rows.Next() {
		var item TrafficSample
		if err := rows.Scan(&item.TS, &item.Used, &item.Status); err != nil {
			return nil, err
		}
		item.Used = FiniteGB(item.Used, 0)
		out = append(out, item)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Keepalives
// ---------------------------------------------------------------------------

func (s *Store) ListKeepalives() ([]Keepalive, error) {
	rows, err := s.readDB.Query(
		`SELECT k.id, k.server_id, k.enabled, k.created_at, k.start_time, k.end_time,
		 k.start_day, k.end_day, s.label, s.instance_status, s.stop_mode,
		 s.stopped_mode, s.public_ip, s.traffic_used, s.quota_gb, s.threshold_gb,
		 s.instance_id, s.region_id, s.site, s.status_checked_at
		 FROM keepalives k JOIN servers s ON s.id=k.server_id ORDER BY k.id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Keepalive, 0, 8)
	for rows.Next() {
		var k Keepalive
		var enabled int
		var used sql.NullFloat64
		if err := rows.Scan(
			&k.ID, &k.ServerID, &enabled, &k.CreatedAt, &k.StartTime, &k.EndTime,
			&k.StartDay, &k.EndDay, &k.Label, &k.InstanceStatus, &k.StopMode,
			&k.StoppedMode, &k.PublicIP, &used, &k.QuotaGB, &k.ThresholdGB,
			&k.InstanceID, &k.RegionID, &k.Site, &k.StatusCheckedAt,
		); err != nil {
			return nil, err
		}
		k.Enabled = enabled != 0
		k.StopMode = NormalizeStopMode(k.StopMode)
		k.Site = NormalizeSite(k.Site)
		if used.Valid {
			v := FiniteGB(used.Float64, 0)
			k.TrafficUsed = &v
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) GetKeepalive(id int64) (*Keepalive, error) {
	var k Keepalive
	var enabled int
	err := s.readDB.QueryRow(
		`SELECT id, server_id, enabled, created_at, start_time, end_time, start_day, end_day FROM keepalives WHERE id=?`, id,
	).Scan(&k.ID, &k.ServerID, &enabled, &k.CreatedAt, &k.StartTime, &k.EndTime, &k.StartDay, &k.EndDay)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.Enabled = enabled != 0
	return &k, nil
}

func (s *Store) KeepaliveServerIDs() (map[int64]bool, error) {
	rows, err := s.readDB.Query(`SELECT server_id FROM keepalives WHERE enabled=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make(map[int64]bool)
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		ids[sid] = true
	}
	return ids, rows.Err()
}

func (s *Store) KeepaliveSchedules() (map[int64]Keepalive, error) {
	rows, err := s.readDB.Query(`SELECT id, server_id, enabled, start_time, end_time, start_day, end_day FROM keepalives`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]Keepalive)
	for rows.Next() {
		var k Keepalive
		var enabled int
		if err := rows.Scan(&k.ID, &k.ServerID, &enabled, &k.StartTime, &k.EndTime, &k.StartDay, &k.EndDay); err != nil {
			return nil, err
		}
		k.Enabled = enabled != 0
		out[k.ServerID] = k
	}
	return out, rows.Err()
}

func (s *Store) clearKeepaliveFlags(serverID int64) {
	_, _ = s.writeDB.Exec(
		`DELETE FROM runtime_flags WHERE key IN (?,?,?)`,
		fmt.Sprintf("keepalive_rest:%d", serverID),
		fmt.Sprintf("keepalive_rest_fail:%d", serverID),
		fmt.Sprintf("keepalive_resume_pending:%d", serverID),
	)
}

func (s *Store) AddKeepalive(serverID int64, enabled bool, startTime, endTime string, startDay, endDay int) (int64, error) {
	var one int
	if err := s.readDB.QueryRow(`SELECT 1 FROM servers WHERE id=?`, serverID).Scan(&one); err != nil {
		return 0, Validationf("服务器不存在")
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.writeDB.Exec(
		`INSERT INTO keepalives(server_id, enabled, start_time, end_time, start_day, end_day, created_at)
		 VALUES(?,?,?,?,?,?,?)
		 ON CONFLICT(server_id) DO UPDATE SET enabled=excluded.enabled,
		 start_time=excluded.start_time, end_time=excluded.end_time,
		 start_day=excluded.start_day, end_day=excluded.end_day`,
		serverID, en, startTime, endTime, startDay, endDay, s.clk.Unix(),
	)
	if err != nil {
		return 0, err
	}
	s.clearKeepaliveFlags(serverID)
	var id int64
	_ = s.writeDB.QueryRow(`SELECT id FROM keepalives WHERE server_id=?`, serverID).Scan(&id)
	return id, nil
}

func (s *Store) UpdateKeepalive(id int64, enabled bool, startTime, endTime string, startDay, endDay int) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.writeDB.Exec(
		`UPDATE keepalives SET enabled=?, start_time=?, end_time=?, start_day=?, end_day=? WHERE id=?`,
		en, startTime, endTime, startDay, endDay, id,
	)
	return err
}

func (s *Store) SetKeepaliveEnabled(id int64, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	if _, err := s.writeDB.Exec(`UPDATE keepalives SET enabled=? WHERE id=?`, en, id); err != nil {
		return err
	}
	if !enabled {
		var sid int64
		if err := s.readDB.QueryRow(`SELECT server_id FROM keepalives WHERE id=?`, id).Scan(&sid); err == nil {
			s.clearKeepaliveFlags(sid)
		}
	}
	return nil
}

func (s *Store) DeleteKeepalive(id int64) error {
	var sid int64
	hasSID := s.readDB.QueryRow(`SELECT server_id FROM keepalives WHERE id=?`, id).Scan(&sid) == nil
	if _, err := s.writeDB.Exec(`DELETE FROM keepalives WHERE id=?`, id); err != nil {
		return err
	}
	if hasSID {
		s.clearKeepaliveFlags(sid)
	}
	return nil
}

// ---------------------------------------------------------------------------
// DNS Records
// ---------------------------------------------------------------------------

func (s *Store) ListDNSRecords() ([]DNSRecord, error) {
	rows, err := s.readDB.Query(
		`SELECT record, record_type, target_kind, target_id, last_ip, last_ipv6, last_status, last_at, updated_at, sort_order
		 FROM dns_records
		 ORDER BY CASE WHEN sort_order=0 THEN rowid + 1000000 ELSE sort_order END, rowid`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DNSRecord, 0, 8)
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.Record, &r.RecordType, &r.TargetKind, &r.TargetID, &r.LastIP, &r.LastIPv6, &r.LastStatus, &r.LastAt, &r.UpdatedAt, &r.SortOrder); err != nil {
			return nil, err
		}
		r.RecordType = NormalizeDNSRecordType(r.RecordType)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetDNSRecord(record string) (*DNSRecord, error) {
	var r DNSRecord
	err := s.readDB.QueryRow(
		`SELECT record, record_type, target_kind, target_id, last_ip, last_ipv6, last_status, last_at, updated_at, sort_order FROM dns_records WHERE record=?`,
		record,
	).Scan(&r.Record, &r.RecordType, &r.TargetKind, &r.TargetID, &r.LastIP, &r.LastIPv6, &r.LastStatus, &r.LastAt, &r.UpdatedAt, &r.SortOrder)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.RecordType = NormalizeDNSRecordType(r.RecordType)
	return &r, nil
}

func (s *Store) EnsureDNSRecord(record string) error {
	return s.EnsureDNSRecordWithType(record, "A")
}

func (s *Store) EnsureDNSRecordWithType(record, recordType string) error {
	rt := NormalizeDNSRecordType(recordType)
	_, err := s.writeDB.Exec(
		`INSERT INTO dns_records(record, record_type, updated_at) VALUES(?, ?, ?) ON CONFLICT(record) DO NOTHING`,
		record, rt, s.clk.Unix(),
	)
	if err == nil {
		s.EmitChange("dns")
	}
	return err
}

func (s *Store) SetDNSRecordType(record, recordType string) error {
	rt := NormalizeDNSRecordType(recordType)
	_, err := s.writeDB.Exec(
		`UPDATE dns_records SET record_type=?, updated_at=? WHERE record=?`,
		rt, s.clk.Unix(), record,
	)
	if err == nil {
		s.EmitChange("dns")
	}
	return err
}

func (s *Store) DeleteDNSRecord(record string) error {
	_, err := s.writeDB.Exec(`DELETE FROM dns_records WHERE record=?`, record)
	return err
}

func (s *Store) ReorderDNSRecords(ordered []string) error {
	if len(ordered) == 0 {
		return nil
	}
	existing, err := s.ListDNSRecords()
	if err != nil {
		return err
	}
	known := make(map[string]bool, len(existing))
	for _, r := range existing {
		known[r.Record] = true
	}
	anyKnown := false
	for _, name := range ordered {
		if known[name] {
			anyKnown = true
			break
		}
	}
	if !anyKnown {
		return nil
	}

	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE dns_records SET sort_order=0`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`UPDATE dns_records SET sort_order=? WHERE record=?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for idx, name := range ordered {
		if !known[name] {
			continue
		}
		if _, err := stmt.Exec(idx+1, name); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.EmitChange("settings")
	return nil
}

func (s *Store) BindDNSRecord(record, kind string, targetID int64) error {
	if kind == "" {
		targetID = 0
	}
	_, err := s.writeDB.Exec(
		`UPDATE dns_records SET target_kind=?, target_id=?, updated_at=? WHERE record=?`,
		kind, targetID, s.clk.Unix(), record,
	)
	return err
}

func (s *Store) UnbindDNSRecord(record string) error {
	_, err := s.writeDB.Exec(
		`UPDATE dns_records SET target_kind='', target_id=0, last_ip='', last_ipv6='', last_status='', last_at=0, updated_at=? WHERE record=?`,
		s.clk.Unix(), record,
	)
	if err == nil {
		s.EmitChange("dns")
	}
	return err
}

func (s *Store) DNSRecordsOf(kind string, targetID int64) ([]string, error) {
	if kind == "" || targetID <= 0 {
		return nil, nil
	}
	rows, err := s.readDB.Query(
		`SELECT record FROM dns_records WHERE target_kind=? AND target_id=?
		 ORDER BY CASE WHEN sort_order=0 THEN rowid + 1000000 ELSE sort_order END, rowid`,
		kind, targetID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetDNSState(record, ip, status string, at *int64) error {
	return s.SetDNSStateFull(record, ip, "", status, at)
}

func (s *Store) SetDNSStateFull(record, ip, ipv6, status string, at *int64) error {
	ts := s.clk.Unix()
	if at != nil {
		ts = *at
	}
	_, err := s.writeDB.Exec(
		`UPDATE dns_records SET last_ip=?, last_ipv6=?, last_status=?, last_at=? WHERE record=?`,
		ip, ipv6, status, ts, record,
	)
	if err == nil {
		s.EmitChange("dns")
	}
	return err
}
