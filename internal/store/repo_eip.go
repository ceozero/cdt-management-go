package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// EIPDNSRecordSnap captures a Cloudflare A record's pre-cutover identity for atomic move & rollback.
type EIPDNSRecordSnap struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	RecordID string `json:"record_id"`
	ZoneID   string `json:"zone_id"`
}

// EIPJobData is serialized into `eip_replacements.data`.
type EIPJobData struct {
	Label               string             `json:"label"`
	InstanceID          string             `json:"instance_id"`
	RegionID            string             `json:"region_id"`
	ExpectedIP          string             `json:"expected_ip"`
	DryRun              bool               `json:"dry_run"`
	Confirmation        string             `json:"confirmation,omitempty"`
	AccessKeyHash       string             `json:"access_key_hash"`
	KeepOld             bool               `json:"keep_old"`
	OldKept             bool               `json:"old_kept,omitempty"`
	Action              string             `json:"action,omitempty"` // "" | "rollback" | "release"
	SourceEventID       int64              `json:"source_event_id,omitempty"`
	OldID               string             `json:"old_id,omitempty"`
	OldIP               string             `json:"old_ip,omitempty"`
	NewID               string             `json:"new_id,omitempty"`
	NewIP               string             `json:"new_ip,omitempty"`
	Released            string             `json:"released,omitempty"`
	Name                string             `json:"name,omitempty"`
	AllocationStarted   int64              `json:"allocation_started,omitempty"`
	AllocationRejected  bool               `json:"allocation_rejected,omitempty"`
	BandwidthPackageID  string             `json:"bandwidth_package_id,omitempty"`
	Bandwidth           string             `json:"bandwidth,omitempty"`
	PackageBandwidth    string             `json:"package_bandwidth,omitempty"`
	CutStarted          bool               `json:"cut_started,omitempty"`
	Pending             string             `json:"pending,omitempty"`
	PendingSince        int64              `json:"pending_since,omitempty"`
	Records             []EIPDNSRecordSnap `json:"records,omitempty"`
	Attempted           []string           `json:"attempted,omitempty"`
	DNSOutcomes         map[string]string  `json:"dns_outcomes,omitempty"`
	DNSChanged          []string           `json:"dns_changed,omitempty"`
	DNSWarning          string             `json:"dns_warning,omitempty"`
	Warning             string             `json:"warning,omitempty"`
	Reason              string             `json:"reason,omitempty"`
	Summary             string             `json:"summary,omitempty"`
	ConsecutiveFailures int                `json:"consecutive_failures,omitempty"`
}

type EIPJob struct {
	EventID   int64
	RequestID string
	ServerID  int64
	Stage     string
	RetryAt   int64
	Data      EIPJobData
}

type EIPSummary struct {
	Pending bool   `json:"pending"`
	Stage   string `json:"stage"`
	OldIP   string `json:"old_ip"`
	NewIP   string `json:"new_ip"`
	OldKept bool   `json:"old_kept"`
}

func AccessKeyHash(akID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(akID)))
	return hex.EncodeToString(sum[:])
}

// HMACMasterHex signs `payload` with the 32-byte master.key using HMAC-SHA256 and returns lowercase hex.
func (s *Store) HMACMasterHex(payload []byte) (string, error) {
	return s.keyring.HMACSHA256Hex(payload)
}

func scanEIPJob(scanner interface{ Scan(...any) error }) (EIPJob, error) {
	var job EIPJob
	var raw string
	if err := scanner.Scan(&job.EventID, &job.RequestID, &job.ServerID, &job.Stage, &job.RetryAt, &raw); err != nil {
		return EIPJob{}, err
	}
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &job.Data)
	}
	return job, nil
}

// GetEIPJobForServer returns the active (non-finished) or most recent EIP job associated with the same (instance_id, region_id).
func (s *Store) GetEIPJobForServer(serverID, eventID int64) (*EIPJob, error) {
	row := s.readDB.QueryRow(
		`SELECT e.event_id, e.request_id, e.server_id, e.stage, e.retry_at, e.data
		 FROM eip_replacements e
		 JOIN servers original ON original.id = e.server_id
		 JOIN servers s ON s.instance_id = original.instance_id AND s.region_id = original.region_id
		 WHERE s.id = ? AND (? = 0 OR e.event_id = ?)
		 ORDER BY CASE WHEN e.stage = 'finished' THEN 1 ELSE 0 END, e.event_id DESC
		 LIMIT 1`,
		serverID, eventID, eventID,
	)
	job, err := scanEIPJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		// Fallback direct server_id lookup if original server row was modified
		row2 := s.readDB.QueryRow(
			`SELECT event_id, request_id, server_id, stage, retry_at, data
			 FROM eip_replacements
			 WHERE server_id = ? AND (? = 0 OR event_id = ?)
			 ORDER BY CASE WHEN stage = 'finished' THEN 1 ELSE 0 END, event_id DESC
			 LIMIT 1`,
			serverID, eventID, eventID,
		)
		job2, err2 := scanEIPJob(row2)
		if errors.Is(err2, sql.ErrNoRows) {
			return nil, nil
		}
		if err2 != nil {
			return nil, err2
		}
		return &job2, nil
	}
	if err != nil {
		return nil, err
	}
	return &job, nil
}

// ListEIPSummaries returns a map keyed by "region_id:instance_id" for card/table rendering without N+1 queries.
func (s *Store) ListEIPSummaries() map[string]EIPSummary {
	rows, err := s.readDB.Query(
		`SELECT e.data, e.stage, s.instance_id, s.region_id
		 FROM eip_replacements e
		 JOIN (SELECT server_id, MAX(event_id) AS event_id FROM eip_replacements GROUP BY server_id) latest
		   ON latest.event_id = e.event_id
		 JOIN servers s ON s.id = e.server_id
		 ORDER BY e.event_id ASC`,
	)
	if err != nil {
		return map[string]EIPSummary{}
	}
	defer rows.Close()

	out := make(map[string]EIPSummary)
	for rows.Next() {
		var raw, stage, instID, regionID string
		if err := rows.Scan(&raw, &stage, &instID, &regionID); err != nil {
			continue
		}
		var data EIPJobData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			continue
		}
		key := strings.TrimSpace(regionID) + ":" + strings.TrimSpace(instID)
		out[key] = EIPSummary{
			Pending: stage != "finished",
			Stage:   stage,
			OldIP:   data.OldIP,
			NewIP:   data.NewIP,
			OldKept: data.OldKept && stage == "finished",
		}
	}
	return out
}

// ListEIPPendingServerIDs returns all server IDs sharing `(instance_id, region_id)` with an active EIP job.
// When `critical` is true, background cleanup stages (`cleanup_old`, `cleanup_new`) do not block patrol/DNS.
func (s *Store) ListEIPPendingServerIDs(critical bool) map[int64]bool {
	query := `SELECT s.id
		FROM eip_replacements e
		JOIN servers original ON original.id = e.server_id
		JOIN servers s ON s.instance_id = original.instance_id AND s.region_id = original.region_id
		WHERE e.stage <> 'finished'`
	if critical {
		query += ` AND e.stage NOT IN ('cleanup_old', 'cleanup_new', 'rollback_cleanup')`
	}
	rows, err := s.readDB.Query(query)
	if err != nil {
		return map[int64]bool{}
	}
	defer rows.Close()

	out := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil && id > 0 {
			out[id] = true
		}
	}
	return out
}

// ServerIDsSharingInstance returns all registered panel server IDs pointing to the same `(instance_id, region_id)`.
func (s *Store) ServerIDsSharingInstance(instanceID, regionID string) []int64 {
	rows, err := s.readDB.Query(
		`SELECT id FROM servers WHERE instance_id = ? AND region_id = ? ORDER BY id`,
		strings.TrimSpace(instanceID), strings.TrimSpace(regionID),
	)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// EnqueueEIPReplacement atomically validates idempotency / old_kept constraints, creates the running event,
// and inserts the `eip_replacements` job in a single write transaction.
func (s *Store) EnqueueEIPReplacement(
	serverID int64,
	requestID string,
	expectedIP string,
	confirmation string,
	keepOld bool,
	dryRun bool,
	eventTitle string,
) (*EIPJob, error) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	tx, err := s.writeDB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var label, instanceID, regionID, akID string
	err = tx.QueryRow(
		`SELECT label, instance_id, region_id, access_key_id FROM servers WHERE id = ?`,
		serverID,
	).Scan(&label, &instanceID, &regionID, &akID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, Validationf("服务器不存在")
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(instanceID) == "" {
		return nil, Validationf("请先填写 ECS 实例 ID")
	}

	// 1. Idempotency check on request_id
	existing, err := scanEIPJob(tx.QueryRow(
		`SELECT event_id, request_id, server_id, stage, retry_at, data FROM eip_replacements WHERE request_id = ?`,
		requestID,
	))
	if err == nil {
		if existing.ServerID != serverID {
			return nil, Validationf("更换 IP 请求标识已用于另一台实例")
		}
		_ = tx.Commit()
		return &existing, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// 2. If an active job is already running for this (instance_id, region_id), return it idempotently
	activeJob, err := scanEIPJob(tx.QueryRow(
		`SELECT e.event_id, e.request_id, e.server_id, e.stage, e.retry_at, e.data
		 FROM eip_replacements e
		 JOIN servers s ON s.id = e.server_id
		 WHERE e.stage <> 'finished' AND s.instance_id = ? AND s.region_id = ?
		 ORDER BY e.event_id DESC LIMIT 1`,
		instanceID, regionID,
	))
	if err == nil {
		_ = tx.Commit()
		return &activeJob, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// 3. Block new replacement if previous finished job left old_kept=true unreleased
	var lastDataRaw string
	err = tx.QueryRow(
		`SELECT e.data
		 FROM eip_replacements e
		 JOIN servers s ON s.id = e.server_id
		 WHERE e.stage = 'finished' AND s.instance_id = ? AND s.region_id = ?
		 ORDER BY e.event_id DESC LIMIT 1`,
		instanceID, regionID,
	).Scan(&lastDataRaw)
	if err == nil && lastDataRaw != "" {
		var prev EIPJobData
		if json.Unmarshal([]byte(lastDataRaw), &prev) == nil && prev.OldKept {
			return nil, Validationf("旧 IP 未释放，请先回退或释放旧 IP，再更换")
		}
	}

	if expectedIP == "" || len(confirmation) != 64 {
		return nil, Validationf("请刷新页面，从「更换 IP」查询并确认当前 IP 配置")
	}
	for _, ch := range confirmation {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return nil, Validationf("请刷新页面，从「更换 IP」查询并确认当前 IP 配置")
		}
	}

	now := s.clk.Unix()
	evRes, err := tx.Exec(
		`INSERT INTO events(ts, level, kind, group_id, server_id, title, detail, status, progress_json)
		 VALUES(?, 'info', 'eip_replace', 0, ?, ?, '等待执行', 'running', '[]')`,
		now, serverID, eventTitle,
	)
	if err != nil {
		return nil, err
	}
	evID, err := evRes.LastInsertId()
	if err != nil {
		return nil, err
	}

	data := EIPJobData{
		Label:         label,
		InstanceID:    instanceID,
		RegionID:      regionID,
		ExpectedIP:    expectedIP,
		DryRun:        dryRun,
		Confirmation:  confirmation,
		AccessKeyHash: AccessKeyHash(akID),
		KeepOld:       keepOld,
	}
	rawBytes, _ := json.Marshal(data)

	if _, err := tx.Exec(
		`INSERT INTO eip_replacements(event_id, request_id, server_id, stage, retry_at, data)
		 VALUES(?, ?, ?, 'queued', 0, ?)`,
		evID, requestID, serverID, string(rawBytes),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.EmitChange("events")
	return &EIPJob{
		EventID:   evID,
		RequestID: requestID,
		ServerID:  serverID,
		Stage:     "queued",
		Data:      data,
	}, nil
}

// EnqueueEIPFollowupAction creates a `rollback_old` or `release_old` job from the latest `old_kept=true` job.
func (s *Store) EnqueueEIPFollowupAction(
	serverID int64,
	requestID string,
	stage string,
	action string,
	dryRun bool,
	eventTitle string,
) (*EIPJob, error) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	tx, err := s.writeDB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var label, instanceID, regionID, akID string
	err = tx.QueryRow(
		`SELECT label, instance_id, region_id, access_key_id FROM servers WHERE id = ?`,
		serverID,
	).Scan(&label, &instanceID, &regionID, &akID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, Validationf("服务器不存在")
	}
	if err != nil {
		return nil, err
	}

	prev, err := scanEIPJob(tx.QueryRow(
		`SELECT e.event_id, e.request_id, e.server_id, e.stage, e.retry_at, e.data
		 FROM eip_replacements e
		 JOIN servers s ON s.id = e.server_id
		 WHERE s.instance_id = ? AND s.region_id = ?
		 ORDER BY e.event_id DESC LIMIT 1`,
		instanceID, regionID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, Validationf("这台实例还没有更换 IP 的记录")
	}
	if err != nil {
		return nil, err
	}
	if prev.Stage != "finished" {
		return nil, Validationf("此实例还有未完成的 IP 任务")
	}
	if !prev.Data.OldKept {
		return nil, Validationf("旧 IP 已释放，没有可回退或释放的旧 IP")
	}

	now := s.clk.Unix()
	evRes, err := tx.Exec(
		`INSERT INTO events(ts, level, kind, group_id, server_id, title, detail, status, progress_json)
		 VALUES(?, 'info', 'eip_replace', 0, ?, ?, '等待执行', 'running', '[]')`,
		now, serverID, eventTitle,
	)
	if err != nil {
		return nil, err
	}
	evID, err := evRes.LastInsertId()
	if err != nil {
		return nil, err
	}

	payload := EIPJobData{
		Label:              label,
		InstanceID:         instanceID,
		RegionID:           regionID,
		ExpectedIP:         prev.Data.NewIP,
		DryRun:             dryRun,
		AccessKeyHash:      AccessKeyHash(akID),
		OldID:              prev.Data.OldID,
		OldIP:              prev.Data.OldIP,
		NewID:              prev.Data.NewID,
		NewIP:              prev.Data.NewIP,
		Records:            prev.Data.Records,
		Attempted:          prev.Data.Attempted,
		BandwidthPackageID: prev.Data.BandwidthPackageID,
		Bandwidth:          prev.Data.Bandwidth,
		PackageBandwidth:   prev.Data.PackageBandwidth,
		SourceEventID:      prev.EventID,
		OldKept:            true,
		Action:             action,
	}
	rawBytes, _ := json.Marshal(payload)

	if _, err := tx.Exec(
		`INSERT INTO eip_replacements(event_id, request_id, server_id, stage, retry_at, data)
		 VALUES(?, ?, ?, ?, 0, ?)`,
		evID, requestID, serverID, stage, string(rawBytes),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.EmitChange("events")
	return &EIPJob{
		EventID:   evID,
		RequestID: requestID,
		ServerID:  serverID,
		Stage:     stage,
		Data:      payload,
	}, nil
}

// NextRunnableEIPJob returns the highest-priority unfinished EIP job ready to execute at `nowUnix`.
func (s *Store) NextRunnableEIPJob(nowUnix int64) (*EIPJob, error) {
	row := s.readDB.QueryRow(
		`SELECT event_id, request_id, server_id, stage, retry_at, data
		 FROM eip_replacements
		 WHERE stage <> 'finished' AND retry_at <= ?
		 ORDER BY CASE
		   WHEN stage IN ('allocating','switching','reverting','sync_dns') THEN 0
		   WHEN stage IN ('queued','preparing','rollback_old','release_old') THEN 1
		   ELSE 2
		 END, event_id ASC
		 LIMIT 1`,
		nowUnix,
	)
	job, err := scanEIPJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) SaveEIPJob(job *EIPJob) error {
	raw, err := json.Marshal(job.Data)
	if err != nil {
		return err
	}
	_, err = s.writeDB.Exec(
		`UPDATE eip_replacements SET stage = ?, retry_at = ?, data = ? WHERE event_id = ?`,
		job.Stage, job.RetryAt, string(raw), job.EventID,
	)
	if err == nil {
		s.EmitChange("events")
	}
	return err
}

// FinishEIPEvent atomically updates title/level and marks the event done/error if still running.
func (s *Store) FinishEIPEvent(eventID int64, title, level, status, detail string) error {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	now := s.clk.Unix()
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`UPDATE events SET title = ?, level = ? WHERE id = ?`,
		title, level, eventID,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE events SET status = ?, detail = ?, finished_at = ? WHERE id = ? AND status = 'running'`,
		status, detail, now, eventID,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.EmitChange("events")
	return nil
}
