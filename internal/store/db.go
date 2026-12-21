package store

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/security"
	_ "modernc.org/sqlite"
)

const schemaV1 = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS revoked_sessions (
    token_id    TEXT PRIMARY KEY,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);

CREATE TABLE IF NOT EXISTS servers (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    label               TEXT    NOT NULL,
    access_key_id       TEXT    NOT NULL,
    access_key_secret   TEXT    NOT NULL,
    region_id           TEXT    NOT NULL,
    site                TEXT    NOT NULL DEFAULT 'china',
    instance_id         TEXT    NOT NULL,
    quota_gb            REAL    NOT NULL DEFAULT 200,
    threshold_gb        REAL    NOT NULL DEFAULT 180,
    remark              TEXT    NOT NULL DEFAULT '',
    traffic_used        REAL,
    instance_status     TEXT    NOT NULL DEFAULT '',
    stop_mode           TEXT    NOT NULL DEFAULT 'StopCharging',
    stopped_mode        TEXT    NOT NULL DEFAULT '',
    public_ip           TEXT    NOT NULL DEFAULT '',
    traffic_checked_at  INTEGER NOT NULL DEFAULT 0,
    status_checked_at   INTEGER NOT NULL DEFAULT 0,
    monthly_cost        REAL,
    balance_amount      REAL,
    billing_currency    TEXT    NOT NULL DEFAULT '',
    billing_cycle       TEXT    NOT NULL DEFAULT '',
    billing_updated_at  INTEGER NOT NULL DEFAULT 0,
    billing_error       TEXT    NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL DEFAULT 0,
    sort_order          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_servers_sort ON servers(sort_order, id);

CREATE TABLE IF NOT EXISTS keepalives (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL UNIQUE REFERENCES servers(id) ON DELETE CASCADE,
    enabled         INTEGER NOT NULL DEFAULT 1,
    start_time      TEXT    NOT NULL DEFAULT '',
    end_time        TEXT    NOT NULL DEFAULT '',
    start_day       INTEGER NOT NULL DEFAULT 0,
    end_day         INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS shift_groups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failover_enabled  INTEGER NOT NULL DEFAULT 1,
    cycle             TEXT    NOT NULL DEFAULT 'day',
    anchor_at         INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS shift_members (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES shift_groups(id) ON DELETE CASCADE,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL DEFAULT 0,
    hours       REAL    NOT NULL DEFAULT 12,
    days        INTEGER NOT NULL DEFAULT 0,
    slot_name   TEXT    NOT NULL DEFAULT '',
    start_time  TEXT    NOT NULL DEFAULT '',
    end_time    TEXT    NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,
    UNIQUE(group_id, position)
);
CREATE INDEX IF NOT EXISTS idx_shift_members_group ON shift_members(group_id, position);

CREATE TABLE IF NOT EXISTS shift_runs (
    group_id            INTEGER NOT NULL REFERENCES shift_groups(id) ON DELETE CASCADE,
    slot                TEXT    NOT NULL,
    phase               TEXT    NOT NULL DEFAULT 'pending',
    stage               TEXT    NOT NULL DEFAULT '',
    event_id            INTEGER NOT NULL DEFAULT 0,
    duty_server_id      INTEGER NOT NULL DEFAULT 0,
    standby_ids_json    TEXT    NOT NULL DEFAULT '[]',
    failover            INTEGER NOT NULL DEFAULT 0,
    failover_reason     TEXT    NOT NULL DEFAULT '',
    failover_from       INTEGER NOT NULL DEFAULT 0,
    duty_day            TEXT    NOT NULL DEFAULT '',
    manual              INTEGER NOT NULL DEFAULT 0,
    origin              TEXT    NOT NULL DEFAULT '',
    dns_before_json     TEXT    NOT NULL DEFAULT '{}',
    attempts            INTEGER NOT NULL DEFAULT 0,
    started_at          INTEGER NOT NULL DEFAULT 0,
    updated_at          INTEGER NOT NULL DEFAULT 0,
    note                TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (group_id, slot)
);

CREATE TABLE IF NOT EXISTS balance_groups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failover_enabled  INTEGER NOT NULL DEFAULT 1,
    interval_minutes  INTEGER NOT NULL DEFAULT 60,
    diff_gb           REAL    NOT NULL DEFAULT 10,
    min_duty_minutes  INTEGER NOT NULL DEFAULT 30,
    created_at        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS balance_members (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES balance_groups(id) ON DELETE CASCADE,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL DEFAULT 0,
    off_action  TEXT    NOT NULL DEFAULT 'keep',
    enabled     INTEGER NOT NULL DEFAULT 1,
    UNIQUE(group_id, position)
);
CREATE INDEX IF NOT EXISTS idx_balance_members_group ON balance_members(group_id, position);

CREATE TABLE IF NOT EXISTS balance_states (
    group_id        INTEGER PRIMARY KEY REFERENCES balance_groups(id) ON DELETE CASCADE,
    duty_server_id  INTEGER NOT NULL DEFAULT 0,
    prev_duty_id    INTEGER NOT NULL DEFAULT 0,
    phase           TEXT    NOT NULL DEFAULT 'idle',
    stage           TEXT    NOT NULL DEFAULT '',
    slot_base_gb    REAL    NOT NULL DEFAULT 0,
    cycle_key       TEXT    NOT NULL DEFAULT '',
    event_id        INTEGER NOT NULL DEFAULT 0,
    last_switch_at  INTEGER NOT NULL DEFAULT 0,
    next_eval_at    INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0,
    note            TEXT    NOT NULL DEFAULT '',
    settle_json     TEXT    NOT NULL DEFAULT '',
    updated_at      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dns_records (
    record          TEXT    PRIMARY KEY,
    target_kind     TEXT    NOT NULL DEFAULT '',
    target_id       INTEGER NOT NULL DEFAULT 0,
    last_ip         TEXT    NOT NULL DEFAULT '',
    last_status     TEXT    NOT NULL DEFAULT '',
    last_at         INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL DEFAULT 0,
    sort_order      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dns_target_lookup
    ON dns_records(target_kind, target_id) WHERE target_kind <> '';

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL DEFAULT 0,
    level           TEXT    NOT NULL DEFAULT 'info',
    kind            TEXT    NOT NULL DEFAULT '',
    group_id        INTEGER NOT NULL DEFAULT 0,
    server_id       INTEGER NOT NULL DEFAULT 0,
    title           TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'done',
    progress_json   TEXT    NOT NULL DEFAULT '[]',
    finished_at     INTEGER NOT NULL DEFAULT 0,
    pending_status  TEXT    NOT NULL DEFAULT '',
    pending_kind    TEXT    NOT NULL DEFAULT '',
    pending_ts      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_pending ON events(status) WHERE pending_status <> '';

CREATE TABLE IF NOT EXISTS runtime_flags (
    key         TEXT    PRIMARY KEY,
    created_at  INTEGER NOT NULL DEFAULT 0,
    value       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS traffic_samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL DEFAULT 0,
    used        REAL    NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_samples_server_ts ON traffic_samples(server_id, ts DESC);
`

var SensitiveSettingKeys = map[string]bool{
	"admin_password":             true,
	"totp_secret":                true,
	"totp_recovery_codes":        true,
	"ddns_cf_token":              true,
	"ddns_cf_key":                true,
	"notify_tg_token":            true,
	"notify_mail_password":       true,
	"notify_wh_headers":          true,
	"notify_bark_device_key":     true,
	"notify_bark_basic_password": true,
}

func DefaultSettings(defaultReconcileInterval int) map[string]string {
	if defaultReconcileInterval < 30 {
		defaultReconcileInterval = 60
	}
	return map[string]string{
		"admin_username":             "",
		"admin_password":             "",
		"initialized":                "0",
		"session_epoch":              "0",
		"totp_enabled":               "0",
		"totp_secret":                "",
		"totp_recovery_codes":        "",
		"totp_last_step":             "",
		"last_login_ip":              "",
		"theme":                      "system",
		"skin":                       "classic",
		"privacy_mask":               "0",
		"timezone":                   "Asia/Shanghai",
		"public_url":                 "",
		"traffic_threshold_pct":      "90",
		"reconcile_interval":         strconv.Itoa(defaultReconcileInterval),
		"reconcile_offset":           "0",
		"billing_enabled":            "1",
		"billing_interval":           "600",
		"daily_report_enabled":       "1",
		"daily_report_time":          "23:58",
		"notify_on_shift":            "1",
		"notify_on_failover":         "1",
		"notify_on_balance":          "1",
		"notify_on_balance_error":    "1",
		"notify_on_recovery":         "1",
		"notify_on_breaker":          "1",
		"notify_on_limit_stop":       "1",
		"notify_on_error":            "1",
		"notify_on_keepalive":        "1",
		"notify_on_login":            "1",
		"notify_on_spike":            "1",
		"notify_on_billing_alert":    "1",
		"traffic_spike_gb_ph":        "0",
		"preempt_advance_switch":     "1",
		"billing_low_balance_cny":    "0",
		"billing_low_balance_usd":    "0",
		"billing_cost_limit":         "0",
		"ddns_enabled":               "0",
		"ddns_provider":              "cloudflare",
		"ddns_cf_auth_mode":          "token",
		"ddns_cf_token":              "",
		"ddns_cf_email":              "",
		"ddns_cf_key":                "",
		"ddns_zone_id":               "",
		"ddns_records":               "[]",
		"ddns_record":                "",
		"ddns_ttl":                   "60",
		"ddns_proxied":               "0",
		"ddns_last_ip":               "",
		"ddns_last_status":            "",
		"ddns_last_at":               "0",
		"notify_tg_enabled":          "0",
		"notify_tg_token":            "",
		"notify_tg_chat_id":          "",
		"notify_tg_proxy":            "",
		"notify_mail_enabled":        "0",
		"notify_mail_host":           "",
		"notify_mail_port":           "465",
		"notify_mail_security":       "ssl",
		"notify_mail_username":       "",
		"notify_mail_password":       "",
		"notify_mail_to":             "",
		"notify_wh_enabled":          "0",
		"notify_wh_url":              "",
		"notify_wh_method":           "POST",
		"notify_wh_headers":          "",
		"notify_wh_body":             "",
		"notify_bark_enabled":        "0",
		"notify_bark_url":            "",
		"notify_bark_device_key":     "",
		"notify_bark_group":          "",
		"notify_bark_sound":          "",
		"notify_bark_basic_username": "",
		"notify_bark_basic_password": "",
	}
}

type Store struct {
	dbPath    string
	writeDB   *sql.DB
	readDB    *sql.DB
	keyring   *security.Keyring
	clk       clock.Clock
	eventMu   sync.Mutex
	changeMu  sync.RWMutex
	onChange  func(topic string)
	restoreMu sync.Mutex

	// Test hook to simulate revoked_sessions DB read error (for fail-closed auth test)
	ForceRevokeCheckErr error
}

func (s *Store) SetOnChange(fn func(topic string)) {
	s.changeMu.Lock()
	s.onChange = fn
	s.changeMu.Unlock()
}

func (s *Store) EmitChange(topic string) {
	s.changeMu.RLock()
	fn := s.onChange
	s.changeMu.RUnlock()
	if fn != nil {
		fn(topic)
	}
}

func openPools(dbPath string) (*sql.DB, *sql.DB, error) {
	dsn := buildSQLiteDSN(dbPath)
	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("open write sqlite: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = writeDB.Close()
		return nil, nil, fmt.Errorf("open read sqlite: %w", err)
	}
	maxReaders := max(4, runtime.NumCPU())
	readDB.SetMaxOpenConns(maxReaders)
	readDB.SetMaxIdleConns(maxReaders)
	return writeDB, readDB, nil
}

func Open(dbPath string, keyring *security.Keyring, clk clock.Clock, defaultReconcileInterval int) (*Store, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, err
	}

	writeDB, readDB, err := openPools(dbPath)
	if err != nil {
		return nil, err
	}

	s := &Store{
		dbPath:  dbPath,
		writeDB: writeDB,
		readDB:  readDB,
		keyring: keyring,
		clk:     clk,
	}
	if err := s.migrateAndSeed(defaultReconcileInterval); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func buildSQLiteDSN(dbPath string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "busy_timeout(15000)")
	q.Add("_pragma", "foreign_keys(ON)")
	// Convert backslashes to forward slashes so file: URI works cleanly on Windows & Linux.
	cleanPath := filepath.ToSlash(dbPath)
	return fmt.Sprintf("file:%s?%s", cleanPath, q.Encode())
}

func ensureColumn(db *sql.DB, table, column, ddl string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	_ = rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + ddl)
	return err
}

func (s *Store) applySchemaV2(now int64) error {
	v2Cols := [][3]string{
		{"servers", "ipv6_addr", "TEXT NOT NULL DEFAULT ''"},
		{"servers", "max_monthly_cost", "REAL NOT NULL DEFAULT 0"},
		{"servers", "health_check_mode", "TEXT NOT NULL DEFAULT ''"},
		{"servers", "health_check_target", "TEXT NOT NULL DEFAULT ''"},
		{"servers", "health_status", "TEXT NOT NULL DEFAULT ''"},
		{"servers", "health_fail_streak", "INTEGER NOT NULL DEFAULT 0"},
		{"servers", "health_checked_at", "INTEGER NOT NULL DEFAULT 0"},
		{"servers", "health_detail", "TEXT NOT NULL DEFAULT ''"},
		{"servers", "spot_reclaim_at", "INTEGER NOT NULL DEFAULT 0"},
		{"dns_records", "record_type", "TEXT NOT NULL DEFAULT 'A'"},
		{"dns_records", "last_ipv6", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, c := range v2Cols {
		if err := ensureColumn(s.writeDB, c[0], c[1], c[2]); err != nil {
			return fmt.Errorf("schema v2 column %s.%s: %w", c[0], c[1], err)
		}
	}
	_, _ = s.writeDB.Exec(
		`INSERT INTO schema_migrations(version, applied_at) VALUES(2, ?) ON CONFLICT(version) DO NOTHING`,
		now,
	)
	return nil
}

func (s *Store) applySchemaV3(now int64) error {
	ddl := `
CREATE TABLE IF NOT EXISTS eip_replacements (
    event_id    INTEGER PRIMARY KEY,
    request_id  TEXT    NOT NULL UNIQUE,
    server_id   INTEGER NOT NULL,
    stage       TEXT    NOT NULL DEFAULT 'queued',
    retry_at    INTEGER NOT NULL DEFAULT 0,
    data        TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_eip_replacements_server ON eip_replacements(server_id, event_id DESC);
CREATE INDEX IF NOT EXISTS idx_eip_replacements_pending ON eip_replacements(stage, retry_at);
`
	if _, err := s.writeDB.Exec(ddl); err != nil {
		return fmt.Errorf("schema v3 eip_replacements: %w", err)
	}
	_, _ = s.writeDB.Exec(
		`INSERT INTO schema_migrations(version, applied_at) VALUES(3, ?) ON CONFLICT(version) DO NOTHING`,
		now,
	)
	return nil
}

func (s *Store) migrateAndSeed(defaultReconcileInterval int) error {
	if _, err := s.writeDB.Exec(schemaV1); err != nil {
		return fmt.Errorf("apply schema v1: %w", err)
	}
	now := s.clk.Unix()
	_, _ = s.writeDB.Exec(
		`INSERT INTO schema_migrations(version, applied_at) VALUES(1, ?) ON CONFLICT(version) DO NOTHING`,
		now,
	)
	if err := s.applySchemaV2(now); err != nil {
		return err
	}
	if err := s.applySchemaV3(now); err != nil {
		return err
	}

	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for k, v := range DefaultSettings(defaultReconcileInterval) {
		if _, err := stmt.Exec(k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CheckpointPassive() {
	if s.writeDB == nil {
		return
	}
	_, _ = s.writeDB.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	_, _ = s.writeDB.Exec(`PRAGMA optimize`)
}

func (s *Store) Close() error {
	var firstErr error
	if s.readDB != nil {
		if err := s.readDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.writeDB != nil {
		_, _ = s.writeDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		if err := s.writeDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
