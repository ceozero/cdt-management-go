package store

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ValidationError represents a user-facing 400 invalid_request error (equivalent to Python ValueError).
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

func Validationf(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// PoolOf returns "china" or "international" for a given Alibaba Cloud region ID.
// cn-hongkong* (including availability-zone suffixes like cn-hongkong-b) belongs to "international".
func PoolOf(regionID string) string {
	r := strings.TrimSpace(regionID)
	if strings.HasPrefix(r, "cn-hongkong") {
		return "international"
	}
	if strings.HasPrefix(r, "cn-") {
		return "china"
	}
	return "international"
}

// PoolQuotaGB returns default free CDT monthly quota for the region's pool (20 GB mainland, 200 GB international).
func PoolQuotaGB(regionID string) float64 {
	if PoolOf(regionID) == "china" {
		return 20.0
	}
	return 200.0
}

func NormalizeSite(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "international" {
		return "international"
	}
	return "china"
}

func NormalizeStopMode(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "Stop" {
		return "Stop"
	}
	return "StopCharging"
}

func NormalizeHealthMode(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "tcp", "http":
		return s
	default:
		return ""
	}
}

func NormalizeDNSRecordType(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "AAAA":
		return "AAAA"
	case "DUAL":
		return "DUAL"
	default:
		return "A"
	}
}

func IsHHMM(val string) bool {
	parts := strings.Split(strings.TrimSpace(val), ":")
	if len(parts) != 2 {
		return false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

func FiniteGB(val float64, fallback float64) float64 {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return fallback
	}
	return val
}

type Server struct {
	ID                int64
	Label             string
	AccessKeyID       string
	AccessKeySecret   string // populated only when decryptSecret=true
	AccessKeyMasked   string // populated when decryptSecret=false
	AccessKeyIDMasked string // populated when decryptSecret=false
	SecretConfigured  bool
	RegionID          string
	Site              string
	InstanceID        string
	QuotaGB           float64
	ThresholdGB       float64
	Remark            string
	TrafficUsed       *float64
	InstanceStatus    string
	StopMode          string
	StoppedMode       string
	PublicIP          string
	IPv6Addr          string
	TrafficCheckedAt  int64
	StatusCheckedAt   int64
	MonthlyCost       *float64
	BalanceAmount     *float64
	BillingCurrency   string
	BillingCycle      string
	BillingUpdatedAt  int64
	BillingError      string
	MaxMonthlyCost    float64
	HealthCheckMode   string
	HealthCheckTarget string
	HealthStatus      string
	HealthFailStreak  int
	HealthCheckedAt   int64
	HealthDetail      string
	SpotReclaimAt     int64
	CreatedAt         int64
	SortOrder         int64
}

type ServerUpsertInput struct {
	ID                int64
	Label             string
	AccessKeyID       string
	AccessKeySecret   string
	RegionID          string
	Site              *string
	InstanceID        string
	QuotaGB           *float64
	ThresholdGB       *float64
	Remark            string
	StopMode          *string
	MaxMonthlyCost    *float64
	HealthCheckMode   *string
	HealthCheckTarget *string
}

type Keepalive struct {
	ID              int64
	ServerID        int64
	Enabled         bool
	CreatedAt       int64
	StartTime       string
	EndTime         string
	StartDay        int
	EndDay          int
	Label           string
	InstanceStatus  string
	StopMode        string
	StoppedMode     string
	PublicIP        string
	TrafficUsed     *float64
	QuotaGB         float64
	ThresholdGB     float64
	InstanceID      string
	RegionID        string
	Site            string
	StatusCheckedAt int64
}

type ShiftMember struct {
	ID              int64
	GroupID         int64
	ServerID        int64
	Position        int
	Hours           float64
	Days            int
	Enabled         bool
	SlotName        string
	StartTime       string
	EndTime         string
	Label           string
	InstanceID      string
	RegionID        string
	Site            string
	InstanceStatus  string
	StopMode        string
	StoppedMode     string
	PublicIP        string
	TrafficUsed     *float64
	QuotaGB         float64
	ThresholdGB     float64
	StatusCheckedAt int64
}

type ShiftGroup struct {
	ID              int64
	Name            string
	Enabled         bool
	FailoverEnabled bool
	Cycle           string // "day" | "month"
	AnchorAt        int64
	CreatedAt       int64
	Members         []ShiftMember
	Timezone        string // optional runtime override
}

type ShiftGroupInput struct {
	ID              int64
	Name            string
	Enabled         bool
	FailoverEnabled bool
	Cycle           *string
	Members         []ShiftMemberInput
}

type ShiftMemberInput struct {
	ServerID  int64
	Hours     float64
	Days      int
	Enabled   bool
	SlotName  string
	StartTime string
	EndTime   string
}

type ShiftRun struct {
	GroupID        int64
	Slot           string
	Phase          string
	Stage          string
	EventID        int64
	DutyServerID   int64
	StandbyIDsJSON string
	Failover       int
	FailoverReason string
	FailoverFrom   int64
	DutyDay        string
	Manual         int
	Origin         string
	DNSBeforeJSON  string
	Attempts       int
	StartedAt      int64
	UpdatedAt      int64
	Note           string
}

type BalanceMember struct {
	ID              int64
	GroupID         int64
	ServerID        int64
	Position        int
	OffAction       string // "keep" | "stop"
	Enabled         bool
	Label           string
	InstanceID      string
	RegionID        string
	Site            string
	InstanceStatus  string
	StopMode        string
	StoppedMode     string
	PublicIP        string
	TrafficUsed     *float64
	QuotaGB         float64
	ThresholdGB     float64
	StatusCheckedAt int64
}

type BalanceGroup struct {
	ID              int64
	Name            string
	Enabled         bool
	FailoverEnabled bool
	IntervalMinutes int
	DiffGB          float64
	MinDutyMinutes  int
	CreatedAt       int64
	Members         []BalanceMember
}

type BalanceGroupInput struct {
	ID              int64
	Name            string
	Enabled         bool
	FailoverEnabled bool
	IntervalMinutes int
	DiffGB          float64
	MinDutyMinutes  int
	Members         []BalanceMemberInput
}

type BalanceMemberInput struct {
	ServerID  int64
	OffAction string
	Enabled   bool
}

type BalanceState struct {
	GroupID      int64
	DutyServerID int64
	PrevDutyID   int64
	Phase        string
	Stage        string
	SlotBaseGB   float64
	CycleKey     string
	EventID      int64
	LastSwitchAt int64
	NextEvalAt   int64
	Attempts     int
	Note         string
	SettleJSON   string
	UpdatedAt    int64
}

type DNSRecord struct {
	Record     string
	RecordType string
	TargetKind string
	TargetID   int64
	LastIP     string
	LastIPv6   string
	LastStatus string
	LastAt     int64
	UpdatedAt  int64
	SortOrder  int64
}

type ProgressStep struct {
	TS   int64  `json:"ts"`
	Text string `json:"text"`
}

type Event struct {
	ID            int64          `json:"id"`
	TS            int64          `json:"ts"`
	Level         string         `json:"level"`
	Kind          string         `json:"kind"`
	GroupID       int64          `json:"group_id"`
	ServerID      int64          `json:"server_id"`
	Title         string         `json:"title"`
	Detail        string         `json:"detail"`
	Status        string         `json:"status"`
	Progress      []ProgressStep `json:"progress"`
	FinishedAt    int64          `json:"finished_at"`
	PendingStatus string         `json:"-"`
	PendingKind   string         `json:"-"`
	PendingTS     int64          `json:"-"`
}

type TrafficSample struct {
	TS     int64   `json:"ts"`
	Used   float64 `json:"used"`
	Status string  `json:"status"`
}
