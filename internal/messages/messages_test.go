package messages

import (
	"strings"
	"testing"

	"github.com/ceozero/cdt-management-go/internal/store"
)

func TestEvAndFormattingInvariants(t *testing.T) {
	title := Ev("交接完成", ObjGroup("HK轮值"))
	if title != "交接完成（换班组：HK轮值）" {
		t.Fatalf("Ev mismatch: %q", title)
	}

	used := 12.5
	srv := store.Server{
		Label:          "HK-01 <prod>",
		InstanceID:     "i-hk001",
		RegionID:       "cn-hongkong",
		InstanceStatus: "Running",
		PublicIP:       "47.243.1.2",
		TrafficUsed:    &used,
		QuotaGB:        200,
		ThresholdGB:    190,
	}
	msg := Recovery(srv, "✅ 已同步", "", "keepalive", "", ScopeKeepalive)
	if !strings.Contains(msg.HTML, Sep) {
		t.Fatalf("missing 15-bar separator in HTML: %s", msg.HTML)
	}
	// Verify full-width IP label and escaped server name in HTML
	if !strings.Contains(msg.HTML, "ＩＰ") || !strings.Contains(msg.HTML, "&lt;prod&gt;") {
		t.Fatalf("missing fullwidth IP or HTML escaping: %s", msg.HTML)
	}
	if strings.Contains(msg.Text, "<b>") {
		t.Fatalf("StripHTML left tags in Text: %s", msg.Text)
	}
}
