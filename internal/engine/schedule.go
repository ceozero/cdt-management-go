package engine

import (
	"fmt"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/store"
)

var fixedUTC8 = time.FixedZone("UTC+8", 8*3600)

func (c *Coordinator) ResolveTimezone(name string) *time.Location {
	tz := strings.TrimSpace(name)
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(tz)
	if err == nil {
		return loc
	}
	c.tzMu.Lock()
	warned := c.tzWarned
	c.tzWarned = true
	c.tzMu.Unlock()
	if !warned {
		log.Printf("WARN [engine] 时区 %s 不可用（缺 tzdata？），临时按 UTC+08:00 计算", tz)
	}
	return fixedUTC8
}

func (c *Coordinator) TimezoneName() string {
	now := c.Clk.UnixFloat()
	c.tzMu.Lock()
	if c.tzCacheName != "" && now-c.tzCacheAt < 5.0 {
		name := c.tzCacheName
		c.tzMu.Unlock()
		return name
	}
	c.tzMu.Unlock()

	name := strings.TrimSpace(c.Store.GetSetting("timezone", "Asia/Shanghai"))
	if name == "" {
		name = "Asia/Shanghai"
	}
	c.tzMu.Lock()
	c.tzCacheAt = now
	c.tzCacheName = name
	c.tzMu.Unlock()
	return name
}

func (c *Coordinator) GroupTimezone(g store.ShiftGroup) string {
	if tz := strings.TrimSpace(g.Timezone); tz != "" {
		return tz
	}
	return c.TimezoneName()
}

func (c *Coordinator) DayKey(g store.ShiftGroup, nowTS float64) string {
	loc := c.ResolveTimezone(c.GroupTimezone(g))
	return unixFloatToTime(nowTS, loc).Format("2006-01-02")
}

func BillingMonthKey(unixSec int64) string {
	return time.Unix(unixSec, 0).In(fixedUTC8).Format("2006-01")
}

func (c *Coordinator) FormatHMS(ts int64, tzName string) string {
	loc := c.ResolveTimezone(tzName)
	return time.Unix(ts, 0).In(loc).Format("15:04:05")
}

func unixFloatToTime(ts float64, loc *time.Location) time.Time {
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*1e9)).In(loc)
}

func DaysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func HHMMToMinutes(value string) int {
	parts := strings.Split(strings.TrimSpace(value), ":")
	if len(parts) != 2 {
		return -1
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return -1
	}
	return h*60 + m
}

func fmtMinuteOfDay(minute int) string {
	if minute >= 1440 {
		return "24:00"
	}
	return fmt.Sprintf("%02d:%02d", minute/60, minute%60)
}

func windowBracket(text string) string {
	if text == "" {
		return ""
	}
	return "（" + text + "）"
}

// KeepaliveWindow evaluates whether `now` falls inside the keepalive's (time window ∩ day window).
func KeepaliveWindow(item store.Keepalive, now time.Time) (bool, string) {
	startRaw := strings.TrimSpace(item.StartTime)
	endRaw := strings.TrimSpace(item.EndTime)
	start := -1
	if startRaw != "" {
		start = HHMMToMinutes(startRaw)
	}
	end := -1
	if endRaw != "" {
		end = HHMMToMinutes(endRaw)
	}
	timed := start >= 0 && end >= 0 && start != end

	dayStart := item.StartDay
	dayEnd := item.EndDay
	dated := dayStart >= 1 && dayStart <= dayEnd && dayEnd <= 31

	var parts []string
	if timed {
		var endLabel string
		if end > start {
			endLabel = endRaw
		} else if end == 0 {
			endLabel = "24:00"
		} else {
			endLabel = "次日 " + endRaw
		}
		parts = append(parts, fmt.Sprintf("每天 %s–%s", startRaw, endLabel))
	}
	if dated {
		parts = append(parts, fmt.Sprintf("%d–%d 日", dayStart, dayEnd))
	}
	summary := strings.Join(parts, " · ")

	if timed {
		minute := now.Hour()*60 + now.Minute()
		if end > start {
			if !(minute >= start && minute < end) {
				return false, summary
			}
		} else {
			if !(minute >= start || minute < end) {
				return false, summary
			}
		}
	}
	if dated {
		md := DaysInMonth(now.Year(), now.Month())
		lo := min(dayStart, md)
		hi := min(dayEnd, md)
		if now.Day() < lo || now.Day() > hi {
			return false, summary
		}
	}
	return true, summary
}

func ParseKeepaliveWindow(startRaw, endRaw string, startDay, endDay int) (string, string, int, int, error) {
	s := strings.TrimSpace(startRaw)
	e := strings.TrimSpace(endRaw)
	if (s != "") != (e != "") {
		return "", "", 0, 0, store.Validationf("运行时段的起止时刻要成对填写，或都留空（全天）")
	}
	if s != "" {
		if !store.IsHHMM(s) || !store.IsHHMM(e) {
			return "", "", 0, 0, store.Validationf("运行时段要用 HH:MM 格式，例如 08:00")
		}
	}
	if (startDay != 0) != (endDay != 0) {
		return "", "", 0, 0, store.Validationf("运行日期的起止日要成对填写，或都留空（全月）")
	}
	if startDay != 0 {
		if startDay < 1 || startDay > 31 || endDay < 1 || endDay > 31 {
			return "", "", 0, 0, store.Validationf("运行日期必须在 1–31 之间")
		}
		if endDay < startDay {
			return "", "", 0, 0, store.Validationf("运行日期的结束日不能早于开始日（不支持跨月）")
		}
	}
	return s, e, startDay, endDay, nil
}

func ValidateGroupTimetable(members []store.ShiftMemberInput, labels map[int64]string) error {
	for i := range members {
		if strings.TrimSpace(members[i].EndTime) == "24:00" {
			members[i].EndTime = "00:00"
		}
	}
	var enabled []store.ShiftMemberInput
	var filled []store.ShiftMemberInput
	for _, m := range members {
		if !m.Enabled {
			continue
		}
		enabled = append(enabled, m)
		if strings.TrimSpace(m.StartTime) != "" && strings.TrimSpace(m.EndTime) != "" {
			filled = append(filled, m)
		}
	}
	if len(filled) > 0 && len(filled) != len(enabled) {
		return store.Validationf("要么每台成员都填起止时刻，要么全部留空（按班次时长轮换）")
	}
	if len(filled) == 0 {
		return nil
	}

	type span struct {
		start, end int
		label      string
		sTxt, eTxt string
	}
	spans := make([]span, 0, len(enabled))
	for _, m := range enabled {
		st := HHMMToMinutes(m.StartTime)
		et := HHMMToMinutes(m.EndTime)
		if st < 0 || et < 0 {
			// Format errors are handled by UpsertShiftGroup
			return nil
		}
		lbl := labels[m.ServerID]
		if lbl == "" {
			lbl = fmt.Sprintf("#%d", m.ServerID)
		}
		spans = append(spans, span{st, et, lbl, strings.TrimSpace(m.StartTime), strings.TrimSpace(m.EndTime)})
	}

	owner := make([]int, 1440)
	for i := range owner {
		owner[i] = -1
	}
	for idx, sp := range spans {
		if sp.start == sp.end {
			return store.Validationf("「%s」的起止时刻不能相同", sp.label)
		}
		if sp.end < sp.start && sp.end != 0 {
			return store.Validationf("「%s」%s–%s 的结束时刻早于开始时刻；排班按一天 0–24 点分，到午夜请把结束填成 24:00",
				sp.label, sp.sTxt, sp.eTxt)
		}
		var ranges [][2]int
		if sp.end < sp.start {
			ranges = [][2]int{{sp.start, 1440}, {0, sp.end}}
		} else {
			ranges = [][2]int{{sp.start, sp.end}}
		}
		for _, rg := range ranges {
			for minute := rg[0]; minute < rg[1]; minute++ {
				if owner[minute] >= 0 {
					other := spans[owner[minute]]
					return store.Validationf("「%s」%s–%s 与「%s」%s–%s 在 %s 重叠，同一时刻只能有一台当班",
						sp.label, sp.sTxt, sp.eTxt, other.label, other.sTxt, other.eTxt, fmtMinuteOfDay(minute))
				}
				owner[minute] = idx
			}
		}
	}

	for minute := 0; minute < 1440; {
		if owner[minute] >= 0 {
			minute++
			continue
		}
		begin := minute
		for minute < 1440 && owner[minute] < 0 {
			minute++
		}
		return store.Validationf("排班表在 %s–%s 没有安排当班，一天 24 小时要刚好分完",
			fmtMinuteOfDay(begin), fmtMinuteOfDay(minute))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Shift Schedule Calculation (Hours / Timetable / Month Cycle)
// ---------------------------------------------------------------------------

func IsMonthCycle(g store.ShiftGroup) bool {
	return g.Cycle == "month"
}

func ActiveMembers(g store.ShiftGroup) []store.ShiftMember {
	month := IsMonthCycle(g)
	var out []store.ShiftMember
	for _, m := range g.Members {
		if !m.Enabled {
			continue
		}
		if month {
			if m.Days > 0 {
				out = append(out, m)
			}
		} else {
			if m.Hours > 0 {
				out = append(out, m)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Position < out[j].Position
	})
	return out
}

func IsTimetableGroup(g store.ShiftGroup) bool {
	var enabled []store.ShiftMember
	for _, m := range g.Members {
		if m.Enabled {
			enabled = append(enabled, m)
		}
	}
	if len(enabled) < 2 {
		return false
	}
	for _, m := range enabled {
		if HHMMToMinutes(m.StartTime) < 0 || HHMMToMinutes(m.EndTime) < 0 {
			return false
		}
	}
	return true
}

type MonthSpan struct {
	Member   store.ShiftMember
	StartDay int
	EndDay   int
}

func MonthLayout(g store.ShiftGroup, year int, month time.Month) []MonthSpan {
	members := ActiveMembers(g)
	daysInMonth := DaysInMonth(year, month)
	var layout []MonthSpan
	cursor := 1
	for idx, m := range members {
		remaining := daysInMonth - cursor + 1
		if remaining <= 0 {
			break
		}
		span := m.Days
		if idx == len(members)-1 {
			span = remaining
		}
		span = min(max(span, 0), remaining)
		if span <= 0 {
			continue
		}
		layout = append(layout, MonthSpan{
			Member:   m,
			StartDay: cursor,
			EndDay:   cursor + span - 1,
		})
		cursor += span
	}
	return layout
}

func shiftStartTS(now time.Time, startMinutes int) int64 {
	startMinutes = max(0, startMinutes)
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	candidate := todayStart.Add(time.Duration(startMinutes) * time.Minute)
	if candidate.After(now) {
		candidate = candidate.AddDate(0, 0, -1)
	}
	return candidate.Unix()
}

func (c *Coordinator) dutyAtTimetable(g store.ShiftGroup, nowTS float64) (*store.ShiftMember, int64, bool) {
	members := ActiveMembers(g)
	if len(members) < 2 {
		return nil, 0, false
	}
	loc := c.ResolveTimezone(c.GroupTimezone(g))
	now := unixFloatToTime(nowTS, loc)
	minuteOfDay := now.Hour()*60 + now.Minute()

	for i := range members {
		m := members[i]
		st := HHMMToMinutes(m.StartTime)
		et := HHMMToMinutes(m.EndTime)
		if st < 0 || et < 0 {
			continue
		}
		if et > st {
			if minuteOfDay >= st && minuteOfDay < et {
				return &m, shiftStartTS(now, st), true
			}
		} else {
			if minuteOfDay >= st || minuteOfDay < et {
				return &m, shiftStartTS(now, st), true
			}
		}
	}
	first := members[0]
	return &first, shiftStartTS(now, HHMMToMinutes(first.StartTime)), true
}

func (c *Coordinator) dutyAtMonth(g store.ShiftGroup, nowTS float64) (*store.ShiftMember, int64, bool) {
	members := ActiveMembers(g)
	if len(members) < 2 {
		return nil, 0, false
	}
	loc := c.ResolveTimezone(c.GroupTimezone(g))
	now := unixFloatToTime(nowTS, loc)
	layout := MonthLayout(g, now.Year(), now.Month())
	if len(layout) == 0 {
		return nil, 0, false
	}
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc)
	for _, sp := range layout {
		if now.Day() >= sp.StartDay && now.Day() <= sp.EndDay {
			m := sp.Member
			return &m, monthStart.AddDate(0, 0, sp.StartDay-1).Unix(), true
		}
	}
	m := layout[0].Member
	return &m, monthStart.AddDate(0, 0, layout[0].StartDay-1).Unix(), true
}

func (c *Coordinator) DutyAt(g store.ShiftGroup, nowTS float64) (*store.ShiftMember, int64, bool) {
	members := ActiveMembers(g)
	if len(members) < 2 {
		return nil, 0, false
	}
	if IsMonthCycle(g) {
		return c.dutyAtMonth(g, nowTS)
	}
	if IsTimetableGroup(g) {
		return c.dutyAtTimetable(g, nowTS)
	}

	total := 0.0
	for _, m := range members {
		total += m.Hours * 3600.0
	}
	anchor := float64(g.AnchorAt)
	if anchor == 0 {
		anchor = float64(g.CreatedAt)
	}
	if anchor == 0 {
		anchor = nowTS
	}
	elapsed := math.Max(0, nowTS-anchor)
	cycleIdx := math.Floor(elapsed / total)
	offset := elapsed - cycleIdx*total

	acc := 0.0
	for i := range members {
		span := members[i].Hours * 3600.0
		if offset < acc+span {
			m := members[i]
			return &m, int64(anchor + cycleIdx*total + acc), true
		}
		acc += span
	}
	last := members[len(members)-1]
	return &last, int64(anchor + cycleIdx*total + acc - last.Hours*3600.0), true
}

func (c *Coordinator) ActualDuty(g store.ShiftGroup, nowTS float64) (*store.ShiftMember, int64, bool) {
	m, shiftStart, ok := c.DutyAt(g, nowTS)
	if !ok {
		return nil, 0, false
	}
	slotKey := strconv.FormatInt(shiftStart, 10)
	run, _ := c.Store.GetShiftRun(g.ID, slotKey)
	if run == nil || (run.Failover == 0 && run.Manual == 0) || run.DutyServerID <= 0 {
		return m, shiftStart, true
	}
	for _, cand := range ActiveMembers(g) {
		if cand.ServerID == run.DutyServerID {
			cp := cand
			return &cp, shiftStart, true
		}
	}
	return m, shiftStart, true
}

func (c *Coordinator) NextSwitchAt(g store.ShiftGroup, nowTS float64) (int64, bool) {
	members := ActiveMembers(g)
	if len(members) < 2 {
		return 0, false
	}
	loc := c.ResolveTimezone(c.GroupTimezone(g))
	now := unixFloatToTime(nowTS, loc)

	if IsMonthCycle(g) {
		monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc)
		for _, sp := range MonthLayout(g, now.Year(), now.Month()) {
			if now.Day() >= sp.StartDay && now.Day() <= sp.EndDay {
				return monthStart.AddDate(0, 0, sp.EndDay).Unix(), true
			}
		}
		return monthStart.AddDate(0, 0, DaysInMonth(now.Year(), now.Month())).Unix(), true
	}

	if IsTimetableGroup(g) {
		minuteOfDay := now.Hour()*60 + now.Minute()
		todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
		for _, m := range members {
			st := HHMMToMinutes(m.StartTime)
			et := HHMMToMinutes(m.EndTime)
			if st < 0 || et < 0 {
				continue
			}
			if et > st && minuteOfDay >= st && minuteOfDay < et {
				return todayStart.Add(time.Duration(et) * time.Minute).Unix(), true
			}
			if et <= st && (minuteOfDay >= st || minuteOfDay < et) {
				cand := todayStart.Add(time.Duration(et) * time.Minute)
				if !cand.After(now) {
					cand = cand.AddDate(0, 0, 1)
				}
				return cand.Unix(), true
			}
		}
		return int64(nowTS + 3600), true
	}

	total := 0.0
	for _, m := range members {
		total += m.Hours * 3600.0
	}
	anchor := float64(g.AnchorAt)
	if anchor == 0 {
		anchor = float64(g.CreatedAt)
	}
	if anchor == 0 {
		anchor = nowTS
	}
	elapsed := math.Max(0, nowTS-anchor)
	cycleIdx := math.Floor(elapsed / total)
	offset := elapsed - cycleIdx*total

	acc := 0.0
	for _, m := range members {
		acc += m.Hours * 3600.0
		if offset < acc {
			return int64(anchor + cycleIdx*total + acc), true
		}
	}
	return int64(anchor + (cycleIdx+1)*total), true
}

func (c *Coordinator) CurrentMemberIndex(g store.ShiftGroup, nowTS float64) int {
	members := ActiveMembers(g)
	m, _, ok := c.ActualDuty(g, nowTS)
	if !ok || m == nil {
		return -1
	}
	for idx, item := range members {
		if item.ServerID == m.ServerID {
			return idx
		}
	}
	return -1
}

func (c *Coordinator) MemberSpanLabel(g store.ShiftGroup, m store.ShiftMember, nowTS float64) string {
	if IsMonthCycle(g) {
		loc := c.ResolveTimezone(c.GroupTimezone(g))
		now := unixFloatToTime(nowTS, loc)
		for _, sp := range MonthLayout(g, now.Year(), now.Month()) {
			if sp.Member.ServerID == m.ServerID {
				return fmt.Sprintf("%d–%d 日", sp.StartDay, sp.EndDay)
			}
		}
		return ""
	}
	if m.StartTime != "" && m.EndTime != "" {
		return messages.ShiftPeriod("", m.StartTime, m.EndTime)
	}
	return ""
}

func (c *Coordinator) ShiftSpan(g store.ShiftGroup, duty store.Server, nowTS float64) string {
	var member store.ShiftMember
	for _, m := range g.Members {
		if m.ServerID == duty.ID {
			member = m
			break
		}
	}
	if IsMonthCycle(g) {
		if nowTS <= 0 {
			nowTS = c.Clk.UnixFloat()
		}
		loc := c.ResolveTimezone(c.GroupTimezone(g))
		now := unixFloatToTime(nowTS, loc)
		for _, sp := range MonthLayout(g, now.Year(), now.Month()) {
			if now.Day() >= sp.StartDay && now.Day() <= sp.EndDay {
				name := strings.TrimSpace(sp.Member.SlotName)
				span := fmt.Sprintf("%d 月 %d–%d 日", int(now.Month()), sp.StartDay, sp.EndDay)
				if name != "" {
					return fmt.Sprintf("%s（%s）", name, span)
				}
				return span
			}
		}
		return member.SlotName
	}
	if member.SlotName != "" || member.StartTime != "" || member.EndTime != "" {
		return messages.ShiftPeriod(member.SlotName, member.StartTime, member.EndTime)
	}
	hours := member.Hours
	if hours <= 0 {
		hours = 12
	}
	return fmt.Sprintf("%s（%s 小时）", duty.Label, messages.FormatFloatClean(hours))
}
