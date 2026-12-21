package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

// ---------------------------------------------------------------------------
// Shift Groups, Members & Runs
// ---------------------------------------------------------------------------

func (s *Store) ListShiftGroups() ([]ShiftGroup, error) {
	rows, err := s.readDB.Query(`SELECT id, name, enabled, failover_enabled, cycle, anchor_at, created_at FROM shift_groups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	groups := make([]ShiftGroup, 0, 8)
	for rows.Next() {
		var g ShiftGroup
		var en, fo int
		if err := rows.Scan(&g.ID, &g.Name, &en, &fo, &g.Cycle, &g.AnchorAt, &g.CreatedAt); err != nil {
			return nil, err
		}
		g.Enabled = en != 0
		g.FailoverEnabled = fo != 0
		if g.Cycle == "" {
			g.Cycle = "day"
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range groups {
		members, err := s.listShiftMembers(groups[i].ID)
		if err != nil {
			return nil, err
		}
		groups[i].Members = members
	}
	return groups, nil
}

func (s *Store) GetShiftGroup(id int64) (*ShiftGroup, error) {
	var g ShiftGroup
	var en, fo int
	err := s.readDB.QueryRow(
		`SELECT id, name, enabled, failover_enabled, cycle, anchor_at, created_at FROM shift_groups WHERE id=?`, id,
	).Scan(&g.ID, &g.Name, &en, &fo, &g.Cycle, &g.AnchorAt, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g.Enabled = en != 0
	g.FailoverEnabled = fo != 0
	if g.Cycle == "" {
		g.Cycle = "day"
	}
	members, err := s.listShiftMembers(id)
	if err != nil {
		return nil, err
	}
	g.Members = members
	return &g, nil
}

func (s *Store) listShiftMembers(groupID int64) ([]ShiftMember, error) {
	rows, err := s.readDB.Query(
		`SELECT m.id, m.group_id, m.server_id, m.position, m.hours, m.days, m.enabled,
		 m.slot_name, m.start_time, m.end_time,
		 COALESCE(s.label,''), COALESCE(s.instance_id,''), COALESCE(s.region_id,''), COALESCE(s.site,'china'),
		 COALESCE(s.instance_status,''), COALESCE(s.stop_mode,'StopCharging'), COALESCE(s.stopped_mode,''),
		 COALESCE(s.public_ip,''), s.traffic_used, COALESCE(s.quota_gb,0), COALESCE(s.threshold_gb,0), COALESCE(s.status_checked_at,0)
		 FROM shift_members m LEFT JOIN servers s ON s.id=m.server_id
		 WHERE m.group_id=? ORDER BY m.position`,
		groupID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ShiftMember, 0, 4)
	for rows.Next() {
		var m ShiftMember
		var en int
		var used sql.NullFloat64
		if err := rows.Scan(
			&m.ID, &m.GroupID, &m.ServerID, &m.Position, &m.Hours, &m.Days, &en,
			&m.SlotName, &m.StartTime, &m.EndTime,
			&m.Label, &m.InstanceID, &m.RegionID, &m.Site,
			&m.InstanceStatus, &m.StopMode, &m.StoppedMode,
			&m.PublicIP, &used, &m.QuotaGB, &m.ThresholdGB, &m.StatusCheckedAt,
		); err != nil {
			return nil, err
		}
		m.Enabled = en != 0
		m.Site = NormalizeSite(m.Site)
		m.StopMode = NormalizeStopMode(m.StopMode)
		if used.Valid {
			v := FiniteGB(used.Float64, 0)
			m.TrafficUsed = &v
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) checkShiftGroupConflict(members []ShiftMember, groupID int64) error {
	ids := make(map[int64]bool)
	for _, m := range members {
		if m.Enabled {
			ids[m.ServerID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := s.readDB.Query(
		`SELECT g.name, m.server_id, COALESCE(sv.label, '')
		 FROM shift_groups g
		 JOIN shift_members m ON m.group_id = g.id
		 LEFT JOIN servers sv ON sv.id = m.server_id
		 WHERE g.enabled=1 AND g.id<>? AND m.enabled=1`,
		groupID,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var gName, srvLabel string
		var sid int64
		if err := rows.Scan(&gName, &sid, &srvLabel); err != nil {
			return err
		}
		if !ids[sid] {
			continue
		}
		label := srvLabel
		if label == "" {
			label = fmt.Sprintf("#%d", sid)
		}
		return Validationf("「%s」已在换班组「%s」里，同一台服务器不能同时编进两个启用的换班组", label, gName)
	}
	return rows.Err()
}

func (s *Store) UpsertShiftGroup(in ShiftGroupInput) (int64, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "换班组"
	}
	cycle := "day"
	if in.Cycle != nil {
		if strings.TrimSpace(*in.Cycle) == "month" {
			cycle = "month"
		}
	} else if in.ID > 0 {
		var oldCycle string
		if err := s.readDB.QueryRow(`SELECT cycle FROM shift_groups WHERE id=?`, in.ID).Scan(&oldCycle); err == nil && oldCycle != "" {
			cycle = oldCycle
		}
	}
	monthCycle := cycle == "month"

	seen := make(map[int64]bool)
	members := make([]ShiftMember, 0, len(in.Members))
	for idx, item := range in.Members {
		if item.ServerID <= 0 {
			continue
		}
		if seen[item.ServerID] {
			return 0, Validationf("同一台服务器不能在组里出现两次")
		}
		seen[item.ServerID] = true

		if !monthCycle && (math.IsNaN(item.Hours) || math.IsInf(item.Hours, 0) || item.Hours <= 0 || item.Hours > 168) {
			return 0, Validationf("每台的运行时长应在 0–168 小时之间")
		}
		if monthCycle && item.Days < 0 {
			return 0, Validationf("每台的天数不能是负数")
		}
		slotName := strings.TrimSpace(item.SlotName)
		startTime := strings.TrimSpace(item.StartTime)
		endTime := strings.TrimSpace(item.EndTime)
		if monthCycle {
			startTime = ""
			endTime = ""
		}
		if (startTime != "" && endTime == "") || (endTime != "" && startTime == "") {
			return 0, Validationf("班次起止时刻要成对填写")
		}
		if startTime != "" && !IsHHMM(startTime) {
			return 0, Validationf("起始时刻「%s」格式应为 HH:MM", startTime)
		}
		if endTime != "" && !IsHHMM(endTime) {
			return 0, Validationf("结束时刻「%s」格式应为 HH:MM", endTime)
		}
		members = append(members, ShiftMember{
			ServerID:  item.ServerID,
			Position:  idx,
			Hours:     item.Hours,
			Days:      item.Days,
			Enabled:   item.Enabled,
			SlotName:  slotName,
			StartTime: startTime,
			EndTime:   endTime,
		})
	}

	if len(members) < 2 {
		return 0, Validationf("换班组至少需要两台服务器")
	}

	if monthCycle {
		var liveIdx []int
		for i := range members {
			if !members[i].Enabled {
				members[i].Days = 0
			} else {
				liveIdx = append(liveIdx, i)
			}
		}
		anyPos, anyZero := false, false
		for _, i := range liveIdx {
			if members[i].Days > 0 {
				anyPos = true
			} else {
				anyZero = true
			}
		}
		if anyPos && anyZero {
			return 0, Validationf("一月一轮的组，每台启用的成员都要填天数")
		}
		if len(liveIdx) > 0 && !anyPos {
			base := max(1, 31/len(liveIdx))
			for pos, idx := range liveIdx {
				if pos < len(liveIdx)-1 {
					members[idx].Days = base
				} else {
					members[idx].Days = max(1, 31-base*(len(liveIdx)-1))
				}
			}
		}
		totalDays := 0
		for _, i := range liveIdx {
			totalDays += members[i].Days
		}
		if totalDays > 31 {
			return 0, Validationf("合计 %d 天，超过一个月最多 31 天", totalDays)
		}
		if totalDays <= 0 {
			return 0, Validationf("至少需要一台启用的成员，且天数大于 0")
		}
	} else {
		totalHours := 0.0
		for _, m := range members {
			if m.Enabled {
				totalHours += m.Hours
			}
		}
		if totalHours <= 0 {
			return 0, Validationf("至少需要一台启用的成员，且时长大于 0")
		}
	}

	if in.Enabled {
		if err := s.checkShiftGroupConflict(members, in.ID); err != nil {
			return 0, err
		}
	}

	tx, err := s.writeDB.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	en := 0
	if in.Enabled {
		en = 1
	}
	fo := 0
	if in.FailoverEnabled {
		fo = 1
	}
	now := s.clk.Unix()
	groupID := in.ID

	type sig struct {
		sid   int64
		hours float64
		days  int
		slot  string
		start string
		end   string
	}

	if groupID > 0 {
		var oldCycle string
		if err := tx.QueryRow(`SELECT cycle FROM shift_groups WHERE id=?`, groupID).Scan(&oldCycle); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, Validationf("换班组不存在")
			}
			return 0, err
		}
		rows, err := tx.Query(`SELECT server_id, hours, days, slot_name, start_time, end_time FROM shift_members WHERE group_id=? ORDER BY position`, groupID)
		if err != nil {
			return 0, err
		}
		var oldSig []sig
		for rows.Next() {
			var item sig
			if err := rows.Scan(&item.sid, &item.hours, &item.days, &item.slot, &item.start, &item.end); err != nil {
				_ = rows.Close()
				return 0, err
			}
			oldSig = append(oldSig, item)
		}
		rowErr := rows.Err()
		_ = rows.Close()
		if rowErr != nil {
			return 0, rowErr
		}

		newSig := make([]sig, len(members))
		for i, m := range members {
			newSig[i] = sig{m.ServerID, m.Hours, m.Days, m.SlotName, m.StartTime, m.EndTime}
		}
		changed := oldCycle != cycle || len(oldSig) != len(newSig)
		if !changed {
			for i := range oldSig {
				if oldSig[i] != newSig[i] {
					changed = true
					break
				}
			}
		}
		if _, err := tx.Exec(`UPDATE shift_groups SET name=?, enabled=?, failover_enabled=?, cycle=? WHERE id=?`, name, en, fo, cycle, groupID); err != nil {
			return 0, err
		}
		if changed {
			if _, err := tx.Exec(`UPDATE shift_groups SET anchor_at=? WHERE id=?`, now, groupID); err != nil {
				return 0, err
			}
		}
		if _, err := tx.Exec(`DELETE FROM shift_members WHERE group_id=?`, groupID); err != nil {
			return 0, err
		}
	} else {
		res, err := tx.Exec(
			`INSERT INTO shift_groups(name, enabled, failover_enabled, cycle, anchor_at, created_at) VALUES(?,?,?,?,?,?)`,
			name, en, fo, cycle, now, now,
		)
		if err != nil {
			return 0, err
		}
		groupID, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
	}

	stmt, err := tx.Prepare(
		`INSERT INTO shift_members(group_id, server_id, position, hours, enabled, slot_name, start_time, end_time, days) VALUES(?,?,?,?,?,?,?,?,?)`,
	)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	for _, m := range members {
		mEn := 0
		if m.Enabled {
			mEn = 1
		}
		if _, err := stmt.Exec(groupID, m.ServerID, m.Position, m.Hours, mEn, m.SlotName, m.StartTime, m.EndTime, m.Days); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return groupID, nil
}

func (s *Store) SetShiftGroupAnchor(groupID int64, anchor int64) error {
	_, err := s.writeDB.Exec(`UPDATE shift_groups SET anchor_at=? WHERE id=?`, anchor, groupID)
	return err
}

func (s *Store) DeleteShiftGroup(groupID int64) error {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM shift_groups WHERE id=?`, groupID); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE dns_records SET target_kind='', target_id=0, last_ip='', last_ipv6='', last_status='', last_at=0, updated_at=? WHERE target_kind='group' AND target_id=?`,
		s.clk.Unix(), groupID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetShiftRun(groupID int64, slot string) (*ShiftRun, error) {
	var r ShiftRun
	err := s.readDB.QueryRow(
		`SELECT group_id, slot, phase, stage, event_id, duty_server_id, standby_ids_json,
		 failover, failover_reason, failover_from, duty_day, manual, origin, dns_before_json,
		 attempts, started_at, updated_at, note
		 FROM shift_runs WHERE group_id=? AND slot=?`,
		groupID, slot,
	).Scan(
		&r.GroupID, &r.Slot, &r.Phase, &r.Stage, &r.EventID, &r.DutyServerID, &r.StandbyIDsJSON,
		&r.Failover, &r.FailoverReason, &r.FailoverFrom, &r.DutyDay, &r.Manual, &r.Origin, &r.DNSBeforeJSON,
		&r.Attempts, &r.StartedAt, &r.UpdatedAt, &r.Note,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

var healthyRunPhases = map[string]bool{
	"pending":   true,
	"switching": true,
	"settled":   true,
	"failover":  true,
	"manual":    true,
}

func (s *Store) UpsertShiftRun(groupID int64, slot string, fields map[string]any) (*ShiftRun, error) {
	now := s.clk.Unix()
	updates := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		updates[k] = v
	}
	if p, ok := updates["phase"].(string); ok && healthyRunPhases[p] {
		if _, hasNote := updates["note"]; !hasNote {
			updates["note"] = ""
		}
	}

	startedAt := now
	resetStarted := false
	if rawStarted, ok := updates["started_at"]; ok {
		resetStarted = true
		switch v := rawStarted.(type) {
		case int64:
			startedAt = v
		case int:
			startedAt = int64(v)
		}
		delete(updates, "started_at")
	}

	// Map legacy Python column aliases if passed
	if v, ok := updates["standby_server_ids"]; ok {
		updates["standby_ids_json"] = v
		delete(updates, "standby_server_ids")
	}
	if v, ok := updates["dns_before"]; ok {
		updates["dns_before_json"] = v
		delete(updates, "dns_before")
	}

	cols := []string{"group_id", "slot", "started_at", "updated_at"}
	vals := []any{groupID, slot, startedAt, now}
	setClauses := make([]string, 0, len(updates)+2)
	if resetStarted {
		setClauses = append(setClauses, "started_at=excluded.started_at")
	}
	allowedShiftRunCols := map[string]bool{
		"phase":            true,
		"stage":            true,
		"event_id":         true,
		"duty_server_id":   true,
		"standby_ids_json": true,
		"failover":         true,
		"failover_reason":  true,
		"failover_from":    true,
		"duty_day":         true,
		"manual":           true,
		"origin":           true,
		"dns_before_json":  true,
		"attempts":         true,
		"note":             true,
	}
	for k, v := range updates {
		if !allowedShiftRunCols[k] {
			continue
		}
		cols = append(cols, k)
		vals = append(vals, v)
		setClauses = append(setClauses, k+"=excluded."+k)
	}
	setClauses = append(setClauses, "updated_at=excluded.updated_at")

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
	query := fmt.Sprintf(
		`INSERT INTO shift_runs(%s) VALUES(%s) ON CONFLICT(group_id, slot) DO UPDATE SET %s`,
		strings.Join(cols, ", "),
		placeholders,
		strings.Join(setClauses, ", "),
	)
	if _, err := s.writeDB.Exec(query, vals...); err != nil {
		return nil, err
	}
	return s.GetShiftRun(groupID, slot)
}

// ---------------------------------------------------------------------------
// Balance Groups & States
// ---------------------------------------------------------------------------

var allowedBalanceIntervals = map[int]bool{
	60: true, 180: true, 360: true, 720: true, 1440: true,
}

func (s *Store) ListBalanceGroups() ([]BalanceGroup, error) {
	rows, err := s.readDB.Query(
		`SELECT id, name, enabled, failover_enabled, interval_minutes, diff_gb, min_duty_minutes, created_at FROM balance_groups ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	groups := make([]BalanceGroup, 0, 8)
	for rows.Next() {
		var g BalanceGroup
		var en, fo int
		if err := rows.Scan(&g.ID, &g.Name, &en, &fo, &g.IntervalMinutes, &g.DiffGB, &g.MinDutyMinutes, &g.CreatedAt); err != nil {
			return nil, err
		}
		g.Enabled = en != 0
		g.FailoverEnabled = fo != 0
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range groups {
		members, err := s.listBalanceMembers(groups[i].ID)
		if err != nil {
			return nil, err
		}
		groups[i].Members = members
	}
	return groups, nil
}

func (s *Store) GetBalanceGroup(id int64) (*BalanceGroup, error) {
	var g BalanceGroup
	var en, fo int
	err := s.readDB.QueryRow(
		`SELECT id, name, enabled, failover_enabled, interval_minutes, diff_gb, min_duty_minutes, created_at FROM balance_groups WHERE id=?`, id,
	).Scan(&g.ID, &g.Name, &en, &fo, &g.IntervalMinutes, &g.DiffGB, &g.MinDutyMinutes, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g.Enabled = en != 0
	g.FailoverEnabled = fo != 0
	members, err := s.listBalanceMembers(id)
	if err != nil {
		return nil, err
	}
	g.Members = members
	return &g, nil
}

func (s *Store) listBalanceMembers(groupID int64) ([]BalanceMember, error) {
	rows, err := s.readDB.Query(
		`SELECT m.id, m.group_id, m.server_id, m.position, m.off_action, m.enabled,
		 COALESCE(s.label,''), COALESCE(s.instance_id,''), COALESCE(s.region_id,''), COALESCE(s.site,''),
		 COALESCE(s.instance_status,''), COALESCE(s.stop_mode,'StopCharging'), COALESCE(s.stopped_mode,''),
		 COALESCE(s.public_ip,''), s.traffic_used, COALESCE(s.quota_gb,0), COALESCE(s.threshold_gb,0), COALESCE(s.status_checked_at,0)
		 FROM balance_members m LEFT JOIN servers s ON s.id=m.server_id
		 WHERE m.group_id=? ORDER BY m.position`,
		groupID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BalanceMember, 0, 4)
	for rows.Next() {
		var m BalanceMember
		var en int
		var used sql.NullFloat64
		if err := rows.Scan(
			&m.ID, &m.GroupID, &m.ServerID, &m.Position, &m.OffAction, &en,
			&m.Label, &m.InstanceID, &m.RegionID, &m.Site,
			&m.InstanceStatus, &m.StopMode, &m.StoppedMode,
			&m.PublicIP, &used, &m.QuotaGB, &m.ThresholdGB, &m.StatusCheckedAt,
		); err != nil {
			return nil, err
		}
		m.Enabled = en != 0
		m.Site = NormalizeSite(m.Site)
		m.StopMode = NormalizeStopMode(m.StopMode)
		if m.OffAction != "stop" {
			m.OffAction = "keep"
		}
		if used.Valid {
			v := FiniteGB(used.Float64, 0)
			m.TrafficUsed = &v
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) UpsertBalanceGroup(in BalanceGroupInput) (int64, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "均衡组"
	}
	interval := in.IntervalMinutes
	if interval == 0 {
		interval = 60
	}
	if !allowedBalanceIntervals[interval] {
		return 0, Validationf("评估周期只能选 1、3、6、12、24 小时")
	}
	diffGB := in.DiffGB
	if diffGB == 0 {
		diffGB = 10
	}
	if math.IsNaN(diffGB) || math.IsInf(diffGB, 0) || diffGB < 1 || diffGB > 200 {
		return 0, Validationf("差值阈值应在 1–200 GB 之间")
	}
	minDuty := in.MinDutyMinutes
	if minDuty == 0 {
		minDuty = 30
	}
	if minDuty < 5 || minDuty > 1440 {
		return 0, Validationf("最短当班应在 5–1440 分钟之间")
	}

	seen := make(map[int64]bool)
	members := make([]BalanceMember, 0, len(in.Members))
	for idx, item := range in.Members {
		if item.ServerID <= 0 {
			continue
		}
		if seen[item.ServerID] {
			return 0, Validationf("同一台服务器不能在组里出现两次")
		}
		seen[item.ServerID] = true
		action := strings.TrimSpace(item.OffAction)
		if action == "" {
			action = "keep"
		}
		if action != "keep" && action != "stop" {
			return 0, Validationf("下班动作只能是「保持运行」或「停机」")
		}
		members = append(members, BalanceMember{
			ServerID:  item.ServerID,
			Position:  idx,
			OffAction: action,
			Enabled:   item.Enabled,
		})
	}
	if len(members) < 2 {
		return 0, Validationf("流量均衡组至少要有 2 台实例")
	}

	tx, err := s.writeDB.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	en := 0
	if in.Enabled {
		en = 1
	}
	fo := 0
	if in.FailoverEnabled {
		fo = 1
	}
	groupID := in.ID
	if groupID > 0 {
		var one int
		if err := tx.QueryRow(`SELECT 1 FROM balance_groups WHERE id=?`, groupID).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, Validationf("均衡组不存在")
			}
			return 0, err
		}
		if _, err := tx.Exec(
			`UPDATE balance_groups SET name=?, enabled=?, failover_enabled=?, interval_minutes=?, diff_gb=?, min_duty_minutes=? WHERE id=?`,
			name, en, fo, interval, diffGB, minDuty, groupID,
		); err != nil {
			return 0, err
		}
	} else {
		res, err := tx.Exec(
			`INSERT INTO balance_groups(name, enabled, failover_enabled, interval_minutes, diff_gb, min_duty_minutes, created_at) VALUES(?,?,?,?,?,?,?)`,
			name, en, fo, interval, diffGB, minDuty, s.clk.Unix(),
		)
		if err != nil {
			return 0, err
		}
		groupID, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
	}

	if _, err := tx.Exec(`DELETE FROM balance_members WHERE group_id=?`, groupID); err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(`INSERT INTO balance_members(group_id, server_id, position, off_action, enabled) VALUES(?,?,?,?,?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	for _, m := range members {
		mEn := 0
		if m.Enabled {
			mEn = 1
		}
		if _, err := stmt.Exec(groupID, m.ServerID, m.Position, m.OffAction, mEn); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return groupID, nil
}

func (s *Store) DeleteBalanceGroup(groupID int64) error {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM balance_groups WHERE id=?`, groupID); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`UPDATE dns_records SET target_kind='', target_id=0, last_ip='', last_ipv6='', last_status='', last_at=0, updated_at=? WHERE target_kind='balance' AND target_id=?`,
		s.clk.Unix(), groupID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetBalanceState(groupID int64) (*BalanceState, error) {
	var st BalanceState
	err := s.readDB.QueryRow(
		`SELECT group_id, duty_server_id, prev_duty_id, phase, stage, slot_base_gb, cycle_key,
		 event_id, last_switch_at, next_eval_at, attempts, note, settle_json, updated_at
		 FROM balance_states WHERE group_id=?`,
		groupID,
	).Scan(
		&st.GroupID, &st.DutyServerID, &st.PrevDutyID, &st.Phase, &st.Stage, &st.SlotBaseGB, &st.CycleKey,
		&st.EventID, &st.LastSwitchAt, &st.NextEvalAt, &st.Attempts, &st.Note, &st.SettleJSON, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Store) BalanceAwaitingIDs() ([]int64, error) {
	rows, err := s.readDB.Query(`SELECT group_id FROM balance_states WHERE phase IN ('starting','switching','settling')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) UpsertBalanceState(groupID int64, fields map[string]any) (*BalanceState, error) {
	tx, err := s.writeDB.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	cur := &BalanceState{GroupID: groupID, Phase: "idle"}
	err = tx.QueryRow(
		`SELECT group_id, duty_server_id, prev_duty_id, phase, stage, slot_base_gb,
		 cycle_key, event_id, last_switch_at, next_eval_at, attempts, note, settle_json, updated_at
		 FROM balance_states WHERE group_id=?`,
		groupID,
	).Scan(
		&cur.GroupID, &cur.DutyServerID, &cur.PrevDutyID, &cur.Phase, &cur.Stage, &cur.SlotBaseGB,
		&cur.CycleKey, &cur.EventID, &cur.LastSwitchAt, &cur.NextEvalAt, &cur.Attempts, &cur.Note, &cur.SettleJSON, &cur.UpdatedAt,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	for k, v := range fields {
		if v == nil {
			continue
		}
		switch k {
		case "duty_server_id":
			cur.DutyServerID = toInt64(v)
		case "prev_duty_id":
			cur.PrevDutyID = toInt64(v)
		case "phase":
			cur.Phase = fmt.Sprint(v)
		case "stage":
			cur.Stage = fmt.Sprint(v)
		case "slot_base_gb":
			cur.SlotBaseGB = toFloat64(v)
		case "cycle_key":
			cur.CycleKey = fmt.Sprint(v)
		case "event_id":
			cur.EventID = toInt64(v)
		case "last_switch_at":
			cur.LastSwitchAt = toInt64(v)
		case "next_eval_at":
			cur.NextEvalAt = toInt64(v)
		case "attempts":
			cur.Attempts = int(toInt64(v))
		case "note":
			cur.Note = fmt.Sprint(v)
		case "settle", "settle_json":
			cur.SettleJSON = fmt.Sprint(v)
		}
	}
	if cur.Phase == "" {
		cur.Phase = "idle"
	}
	cur.UpdatedAt = s.clk.Unix()
	_, err = tx.Exec(
		`INSERT INTO balance_states(group_id, duty_server_id, prev_duty_id, phase, stage,
		 slot_base_gb, cycle_key, event_id, last_switch_at, next_eval_at, attempts, note, settle_json, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(group_id) DO UPDATE SET
		 duty_server_id=excluded.duty_server_id, prev_duty_id=excluded.prev_duty_id,
		 phase=excluded.phase, stage=excluded.stage, slot_base_gb=excluded.slot_base_gb,
		 cycle_key=excluded.cycle_key, event_id=excluded.event_id,
		 last_switch_at=excluded.last_switch_at, next_eval_at=excluded.next_eval_at,
		 attempts=excluded.attempts, note=excluded.note, settle_json=excluded.settle_json,
		 updated_at=excluded.updated_at`,
		cur.GroupID, cur.DutyServerID, cur.PrevDutyID, cur.Phase, cur.Stage,
		cur.SlotBaseGB, cur.CycleKey, cur.EventID, cur.LastSwitchAt, cur.NextEvalAt,
		cur.Attempts, cur.Note, cur.SettleJSON, cur.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cur, nil
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const ProgressMaxSteps = 50

type AddEventOpts struct {
	Kind          string
	Title         string
	Detail        string
	Level         string
	GroupID       int64
	ServerID      int64
	Status        string
	PendingStatus string
	PendingKind   string
}

func (s *Store) AddEvent(opts AddEventOpts) int64 {
	now := s.clk.Unix()
	level := opts.Level
	if level == "" {
		level = "info"
	}
	status := opts.Status
	if status == "" {
		status = "done"
	}
	finishedAt := now
	pendingStatus := ""
	pendingKind := ""
	pendingTS := int64(0)
	if status == "running" {
		finishedAt = 0
		pendingStatus = opts.PendingStatus
		pendingKind = opts.PendingKind
		pendingTS = now
	}

	res, err := s.writeDB.Exec(
		`INSERT INTO events(ts, level, kind, group_id, server_id, title, detail, status, progress_json, finished_at, pending_status, pending_kind, pending_ts)
		 VALUES(?,?,?,?,?,?,?,?, '[]', ?,?,?,?)`,
		now, level, opts.Kind, opts.GroupID, opts.ServerID, opts.Title, opts.Detail, status,
		finishedAt, pendingStatus, pendingKind, pendingTS,
	)
	if err != nil {
		return 0
	}
	eid, _ := res.LastInsertId()
	if status != "running" && opts.Detail != "" {
		for _, line := range strings.Split(opts.Detail, "\n") {
			txt := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "·-"))
			if txt != "" {
				s.AddEventProgress(eid, txt, false)
			}
		}
	}
	s.EmitChange("events")
	return eid
}

func (s *Store) AddEventProgress(eventID int64, text string, once bool) {
	if eventID <= 0 || text == "" {
		return
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()

	var raw string
	if err := s.writeDB.QueryRow(`SELECT progress_json FROM events WHERE id=?`, eventID).Scan(&raw); err != nil {
		return
	}
	steps := parseProgress(raw)
	if len(steps) > 0 && steps[len(steps)-1].Text == text {
		return
	}
	if once {
		for _, st := range steps {
			if st.Text == text {
				return
			}
		}
	}
	steps = append(steps, ProgressStep{TS: s.clk.Unix(), Text: text})
	if len(steps) > ProgressMaxSteps {
		steps = steps[len(steps)-ProgressMaxSteps:]
	}
	encoded, _ := json.Marshal(steps)
	_, _ = s.writeDB.Exec(`UPDATE events SET progress_json=? WHERE id=?`, string(encoded), eventID)
	s.EmitChange("events")
}

func (s *Store) FinishEvent(eventID int64, status string, detail string) {
	if eventID <= 0 {
		return
	}
	if status == "" {
		status = "done"
	}
	now := s.clk.Unix()
	if detail != "" {
		_, _ = s.writeDB.Exec(
			`UPDATE events SET status=?, finished_at=?, detail=? WHERE id=? AND status='running'`,
			status, now, detail, eventID,
		)
	} else {
		_, _ = s.writeDB.Exec(
			`UPDATE events SET status=?, finished_at=? WHERE id=? AND status='running'`,
			status, now, eventID,
		)
	}
	s.EmitChange("events")
}

func (s *Store) UpdateEvent(eventID int64, title, detail, kind, level string) {
	if eventID <= 0 {
		return
	}
	var sets []string
	var args []any
	if title != "" {
		sets = append(sets, "title=?")
		args = append(args, title)
	}
	if detail != "" {
		sets = append(sets, "detail=?")
		args = append(args, detail)
	}
	if kind != "" {
		sets = append(sets, "kind=?")
		args = append(args, kind)
	}
	if level != "" {
		sets = append(sets, "level=?")
		args = append(args, level)
	}
	if len(sets) == 0 {
		return
	}
	args = append(args, eventID)
	_, _ = s.writeDB.Exec(`UPDATE events SET `+strings.Join(sets, ", ")+` WHERE id=?`, args...)
	s.EmitChange("events")
}

func (s *Store) RetargetEvent(eventID int64, pendingStatus, pendingKind string) {
	if eventID <= 0 {
		return
	}
	_, _ = s.writeDB.Exec(
		`UPDATE events SET pending_status=?, pending_kind=?, pending_ts=? WHERE id=?`,
		pendingStatus, pendingKind, s.clk.Unix(), eventID,
	)
}

func (s *Store) scanEvent(scanner interface{ Scan(...any) error }) (Event, error) {
	var ev Event
	var raw string
	err := scanner.Scan(
		&ev.ID, &ev.TS, &ev.Level, &ev.Kind, &ev.GroupID, &ev.ServerID,
		&ev.Title, &ev.Detail, &ev.Status, &raw, &ev.FinishedAt,
		&ev.PendingStatus, &ev.PendingKind, &ev.PendingTS,
	)
	if err != nil {
		return Event{}, err
	}
	ev.Progress = parseProgress(raw)
	return ev, nil
}

const eventColumns = `id, ts, level, kind, group_id, server_id, title, detail, status, progress_json, finished_at, pending_status, pending_kind, pending_ts`

func (s *Store) GetEvent(id int64) (*Event, error) {
	if id <= 0 {
		return nil, nil
	}
	ev, err := s.scanEvent(s.readDB.QueryRow(`SELECT `+eventColumns+` FROM events WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) ListPendingEvents() ([]Event, error) {
	rows, err := s.readDB.Query(`SELECT ` + eventColumns + ` FROM events WHERE status='running' AND pending_status<>'' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.collectEvents(rows)
}

func (s *Store) PendingManualExists(serverID int64, targetStatus string) bool {
	var one int
	err := s.readDB.QueryRow(
		`SELECT 1 FROM events WHERE server_id=? AND status='running' AND pending_kind='manual' AND pending_status=? LIMIT 1`,
		serverID, targetStatus,
	).Scan(&one)
	return err == nil
}

func (s *Store) PendingEvent(serverID int64, pendingKind string) (*Event, error) {
	ev, err := s.scanEvent(s.readDB.QueryRow(
		`SELECT `+eventColumns+` FROM events WHERE server_id=? AND status='running' AND pending_kind=? ORDER BY id DESC LIMIT 1`,
		serverID, pendingKind,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) RunningPendingEvents(pendingKind string) ([]Event, error) {
	rows, err := s.readDB.Query(
		`SELECT `+eventColumns+` FROM events WHERE status='running' AND pending_kind=? ORDER BY id`,
		pendingKind,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.collectEvents(rows)
}

func (s *Store) RunningGroupEvents(groupID int64, kinds []string) ([]Event, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")
	args := make([]any, 0, len(kinds)+1)
	args = append(args, groupID)
	for _, k := range kinds {
		args = append(args, k)
	}
	rows, err := s.readDB.Query(
		`SELECT `+eventColumns+` FROM events WHERE group_id=? AND status='running' AND kind IN (`+ph+`) ORDER BY id DESC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.collectEvents(rows)
}

func (s *Store) AllRunningEventsOfGroup(groupID int64) ([]Event, error) {
	rows, err := s.readDB.Query(
		`SELECT `+eventColumns+` FROM events WHERE group_id=? AND status='running' ORDER BY id`,
		groupID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.collectEvents(rows)
}

func (s *Store) ListEvents(limit int, kind, level string, groupID int64) ([]Event, error) {
	q := `SELECT ` + eventColumns + ` FROM events WHERE 1=1`
	var args []any
	if kind != "" {
		q += ` AND kind=?`
		args = append(args, kind)
	}
	if level != "" {
		q += ` AND level=?`
		args = append(args, level)
	}
	if groupID > 0 {
		q += ` AND group_id=?`
		args = append(args, groupID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.readDB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.collectEvents(rows)
}

func (s *Store) LatestEventID(kind string, groupID int64, maxAgeSec int64) int64 {
	q := `SELECT id FROM events WHERE kind=? AND ts>=?`
	args := []any{kind, s.clk.Unix() - maxAgeSec}
	if groupID > 0 {
		q += ` AND group_id=?`
		args = append(args, groupID)
	}
	q += ` ORDER BY id DESC LIMIT 1`
	var id int64
	if err := s.readDB.QueryRow(q, args...).Scan(&id); err != nil {
		return 0
	}
	return id
}

func (s *Store) LatestServerEvent(serverID int64, kinds []string, maxAgeSec int64) (*Event, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",")
	args := make([]any, 0, len(kinds)+2)
	args = append(args, serverID)
	for _, k := range kinds {
		args = append(args, k)
	}
	args = append(args, s.clk.Unix()-maxAgeSec)
	ev, err := s.scanEvent(s.readDB.QueryRow(
		`SELECT `+eventColumns+` FROM events WHERE server_id=? AND kind IN (`+ph+`) AND ts>=? ORDER BY id DESC LIMIT 1`,
		args...,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) PruneEvents(retainDays int) {
	now := s.clk.Unix()
	cutoff := now - int64(retainDays)*86400
	_, _ = s.writeDB.Exec(`DELETE FROM events WHERE ts<? AND status<>'running'`, cutoff)
	flagDays := max(retainDays, 90)
	_, _ = s.writeDB.Exec(`DELETE FROM runtime_flags WHERE created_at<?`, now-int64(flagDays)*86400)
	_, _ = s.writeDB.Exec(`DELETE FROM shift_runs WHERE updated_at<?`, now-30*86400)
	_, _ = s.writeDB.Exec(`DELETE FROM traffic_samples WHERE ts<?`, now-35*86400)
	_, _ = s.writeDB.Exec(`DELETE FROM revoked_sessions WHERE expires_at<=?`, now)
	s.CheckpointPassive()
}

func (s *Store) collectEvents(rows *sql.Rows) ([]Event, error) {
	out := make([]Event, 0, 20)
	for rows.Next() {
		ev, err := s.scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func parseProgress(raw string) []ProgressStep {
	if raw == "" {
		return []ProgressStep{}
	}
	var steps []ProgressStep
	if err := json.Unmarshal([]byte(raw), &steps); err != nil || steps == nil {
		return []ProgressStep{}
	}
	return steps
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	default:
		return 0
	}
}

func toFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	default:
		return 0
	}
}
