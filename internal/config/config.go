package config

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	SessionCookie   = "cdt_mgmt_session"
	CSRFCookie      = "cdt_mgmt_csrf"
	SessionTTLSec   = 14 * 24 * 3600
	EventPollSec    = 5
	EventConfirmSec = 600
)

type Config struct {
	DataDir             string
	DBPath              string
	MasterKeyPath       string
	LogDir              string
	ListenHost          string
	ListenPort          int
	BootstrapUsername   string
	BootstrapPassword   string
	Brand               string
	Repo                string
	ReconcileInterval   int
	HTTPTimeoutSec      float64
	EventRetainDays     int
	ShiftTimeoutMinutes int
	DutyStartTries      int
	DutyStallSeconds    int
	DutyStartGrace      int
	GraceOrderBroken    bool
	DutyStartRetrySec   int
	ShiftAwaitInterval  int
	ShiftAwaitTTL       int
	ShiftAwaitBudget    int
	ShiftStopRetrySec   int
	BalanceAwaitSec     int
	DryRun              bool
	MockOpDelaySec      float64
	LogLevel            string
	TrustedProxies      []netip.Prefix
}

func LoadFromEnv() Config {
	return Load(os.Getenv)
}

func Load(getenv func(string) string) Config {
	dataRaw := strings.TrimSpace(getenv("CDT_DATA_DIR"))
	if dataRaw == "" {
		dataRaw = "./data"
	}
	dataDir, err := filepath.Abs(dataRaw)
	if err != nil {
		dataDir = filepath.Clean(dataRaw)
	}

	host := strings.TrimSpace(getenv("CDT_LISTEN_HOST"))
	if host == "" {
		host = "0.0.0.0"
	}
	port := envInt(getenv, "CDT_LISTEN_PORT", 8080)
	if port < 1 || port > 65535 {
		port = 8080
	}

	brand := strings.TrimSpace(getenv("CDT_BRAND"))
	if brand == "" {
		brand = "CDT-Management"
	}
	repo := strings.TrimSpace(getenv("CDT_REPO"))
	if repo == "" {
		repo = "ceozero/cdt-management-go"
	}

	reconcileInterval := max(30, envInt(getenv, "CDT_RECONCILE_INTERVAL", 60))
	httpTimeout := math.Max(2.0, envFloat(getenv, "CDT_HTTP_TIMEOUT", 12.0))
	eventRetainDays := max(1, envInt(getenv, "CDT_EVENT_RETAIN_DAYS", 14))
	shiftTimeoutMinutes := max(2, envInt(getenv, "CDT_SHIFT_TIMEOUT_MINUTES", 10))
	dutyStartTries := max(2, envInt(getenv, "CDT_DUTY_START_TRIES", 3))
	dutyStallSeconds := max(60, envInt(getenv, "CDT_DUTY_STALL_SECONDS", 180))

	graceConfigured := max(60, envInt(getenv, "CDT_DUTY_START_GRACE", 480))
	dutyStartGrace := max(dutyStallSeconds, min(graceConfigured, shiftTimeoutMinutes*60-60))
	graceOrderBroken := dutyStartGrace >= shiftTimeoutMinutes*60

	dutyStartRetrySec := max(30, envInt(getenv, "CDT_DUTY_START_RETRY_SECONDS", 60))
	shiftAwaitInterval := max(5, envInt(getenv, "CDT_SHIFT_AWAIT_INTERVAL", 10))
	shiftAwaitTTL := max(60, envInt(getenv, "CDT_SHIFT_AWAIT_TTL", 300))
	shiftAwaitBudget := max(60, envInt(getenv, "CDT_SHIFT_AWAIT_BUDGET", 600))
	shiftStopRetrySec := max(30, envInt(getenv, "CDT_SHIFT_STOP_RETRY_SECONDS", 60))
	balanceAwaitSec := max(5, envInt(getenv, "CDT_BALANCE_AWAIT_INTERVAL", 10))

	dryRun := strings.TrimSpace(getenv("CDT_DRY_RUN")) == "1"
	mockOpDelay := math.Max(0.0, envFloat(getenv, "CDT_MOCK_OP_DELAY", 3.0))

	logLevel := strings.ToLower(strings.TrimSpace(getenv("CDT_LOG_LEVEL")))
	if logLevel == "" {
		logLevel = "info"
	}

	trustedProxies := parseTrustedProxies(getenv("CDT_TRUSTED_PROXIES"))

	return Config{
		DataDir:             dataDir,
		DBPath:              filepath.Join(dataDir, "cdt-management.db"),
		MasterKeyPath:       filepath.Join(dataDir, "master.key"),
		LogDir:              filepath.Join(dataDir, "logs"),
		ListenHost:          host,
		ListenPort:          port,
		BootstrapUsername:   strings.TrimSpace(getenv("CDT_ADMIN_USERNAME")),
		BootstrapPassword:   strings.TrimSpace(getenv("CDT_ADMIN_PASSWORD")),
		Brand:               brand,
		Repo:                repo,
		ReconcileInterval:   reconcileInterval,
		HTTPTimeoutSec:      httpTimeout,
		EventRetainDays:     eventRetainDays,
		ShiftTimeoutMinutes: shiftTimeoutMinutes,
		DutyStartTries:      dutyStartTries,
		DutyStallSeconds:    dutyStallSeconds,
		DutyStartGrace:      dutyStartGrace,
		GraceOrderBroken:    graceOrderBroken,
		DutyStartRetrySec:   dutyStartRetrySec,
		ShiftAwaitInterval:  shiftAwaitInterval,
		ShiftAwaitTTL:       shiftAwaitTTL,
		ShiftAwaitBudget:    shiftAwaitBudget,
		ShiftStopRetrySec:   shiftStopRetrySec,
		BalanceAwaitSec:     balanceAwaitSec,
		DryRun:              dryRun,
		MockOpDelaySec:      mockOpDelay,
		LogLevel:            logLevel,
		TrustedProxies:      trustedProxies,
	}
}

func parseTrustedProxies(raw string) []netip.Prefix {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "none") || strings.EqualFold(raw, "off") {
		return nil
	}
	if raw == "" {
		raw = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(a, bits))
		}
	}
	return out
}

func (c Config) IsTrustedProxy(addrStr string) bool {
	if len(c.TrustedProxies) == 0 {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(addrStr))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range c.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (c Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.ListenHost, c.ListenPort)
}

func (c Config) EnsureDirs() error {
	if err := os.MkdirAll(c.DataDir, 0o755); err != nil {
		return fmt.Errorf("数据目录 %s 不可写: %w", c.DataDir, err)
	}
	if err := os.MkdirAll(c.LogDir, 0o755); err != nil {
		return fmt.Errorf("日志目录 %s 不可写: %w", c.LogDir, err)
	}
	return nil
}

func envInt(getenv func(string) string, key string, def int) int {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

func envFloat(getenv func(string) string, key string, def float64) float64 {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return def
	}
	return v
}
