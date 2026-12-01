package scheduler

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/store"
)

func TestNextTickGridAlignment(t *testing.T) {
	// Interval 300s, offset 15s: at t=300 -> next is 315; at t=315 -> strictly greater 615 (no double-fire!)
	if got := NextTick(300.0, 300, 15); got != 315.0 {
		t.Fatalf("NextTick(300, 300, 15) = %v, want 315", got)
	}
	if got := NextTick(315.0, 300, 15); got != 615.0 {
		t.Fatalf("NextTick(315, 300, 15) = %v, want 615", got)
	}
	// Execution took 7.4s (now=322.4) -> next is STILL 615.0 (zero cumulative drift!)
	if got := NextTick(322.4, 300, 15); got != 615.0 {
		t.Fatalf("NextTick(322.4, 300, 15) = %v, want 615", got)
	}
}

type okSender struct {
	count int
}

func (o *okSender) Send(_ map[string]string, _ string, _ messages.Message) error {
	o.count++
	return nil
}

func (o *okSender) SendAll(_ map[string]string, _ messages.Message) map[string]string {
	o.count++
	return map[string]string{"telegram": "ok"}
}

func (o *okSender) NoteNotify(st *store.Store, eid int64, results map[string]string) {
	txt := notify.ResultText(results, []string{"telegram"}, "通知")
	if txt != "" {
		st.AddEventProgress(eid, txt, false)
	}
}

func TestConfirmPendingEventsOrderAndDailyReport(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 10, 0, 0, 0, loc))
	dir := t.TempDir()
	kr := security.NewKeyring(filepath.Join(dir, "master.key"))
	st, err := store.Open(filepath.Join(dir, "test.db"), kr, clk, 60)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_ = st.SetSettings(map[string]string{
		"initialized":          "1",
		"timezone":             "Asia/Shanghai",
		"ddns_enabled":         "1",
		"ddns_cf_token":        "cf_tok",
		"ddns_records":         `["ka.example.com"]`,
		"notify_on_keepalive":  "1",
		"daily_report_enabled": "1",
		"daily_report_time":    "23:58",
	})

	cfg := config.Load(func(k string) string {
		if k == "CDT_DRY_RUN" {
			return "1"
		}
		if k == "CDT_MOCK_OP_DELAY" {
			return "0"
		}
		return ""
	})
	ali := aliyun.NewClient(5, true, 0, clk)
	ddns := cloudflare.NewClient(5, true, clk)
	ntf := &okSender{}
	coord := engine.NewCoordinator(cfg, st, ali, ddns, ntf, clk)
	sched := New(coord)

	sid, _ := st.UpsertServer(store.ServerUpsertInput{
		Label:           "KA-Node",
		AccessKeyID:     "LTAI_KA",
		AccessKeySecret: "SEC_KA",
		RegionID:        "cn-hongkong",
		InstanceID:      "i-ka001",
	})
	_, _ = st.AddKeepalive(sid, true, "", "", 0, 0)
	settingsMap, _ := st.GetSettings()
	coord.SyncDNSRegistry(settingsMap)
	_ = st.BindDNSRecord("ka.example.com", engine.DNSTargetServer, sid)

	// ReconcileKeepalives starts Stopped instance and creates a pending keepalive event
	_ = coord.ReconcileKeepalives(settingsMap, clk.Now().In(loc), map[int64]bool{})
	pending, _ := st.ListPendingEvents()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending keepalive event, got %d", len(pending))
	}
	eid := pending[0].ID

	// ConfirmPendingEvents sees Running and must append steps in order: 已确认 -> DDNS -> 通知
	sched.ConfirmPendingEvents(nil)
	ev, _ := st.GetEvent(eid)
	if ev == nil || ev.Status != "done" {
		t.Fatalf("expected event confirmed done, got %+v", ev)
	}
	var idxConfirm, idxDDNS, idxNotify = -1, -1, -1
	for i, step := range ev.Progress {
		if strings.HasPrefix(step.Text, "已确认") {
			idxConfirm = i
		}
		if strings.HasPrefix(step.Text, "DDNS：") {
			idxDDNS = i
		}
		if strings.HasPrefix(step.Text, "通知") {
			idxNotify = i
		}
	}
	if !(idxConfirm >= 0 && idxDDNS > idxConfirm && idxNotify > idxDDNS) {
		t.Fatalf("expected progress order 已确认(%d) < DDNS(%d) < 通知(%d), got %+v", idxConfirm, idxDDNS, idxNotify, ev.Progress)
	}

	// Daily report before 23:58 does not send; at 23:59 sends exactly once for the day!
	prevCount := ntf.count
	sched.MaybeDailyReport(settingsMap)
	if ntf.count != prevCount {
		t.Fatal("daily report should not fire at 10:00 before 23:58")
	}
	clk.Set(time.Date(2026, 4, 17, 23, 59, 0, 0, loc))
	sched.MaybeDailyReport(settingsMap)
	if ntf.count != prevCount+1 {
		t.Fatalf("expected daily report to fire once at 23:59, count=%d", ntf.count)
	}
	sched.MaybeDailyReport(settingsMap)
	if ntf.count != prevCount+1 {
		t.Fatal("daily report must not fire twice on the same day")
	}
}
