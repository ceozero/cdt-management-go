package notify

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/messages"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSafeErrorRedactsSecretsAndBotURL(t *testing.T) {
	cfg := map[string]string{
		"notify_tg_token": "123456:ABCDEF_SECRET_TOKEN",
		"notify_wh_url":   "https://hooks.example.com/secret-hook-path",
	}
	raw := "Post https://api.telegram.org/bot123456:ABCDEF_SECRET_TOKEN/sendMessage failed; webhook https://hooks.example.com/secret-hook-path err"
	safe := SafeError(raw, cfg)
	if strings.Contains(safe, "ABCDEF_SECRET_TOKEN") || strings.Contains(safe, "secret-hook-path") {
		t.Fatalf("SafeError leaked secret: %s", safe)
	}
}

func TestTelegramHTML400FallbackToPlainText(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	d := NewDispatcher("CDT-Test", 5, clk)
	calls := 0
	var parseModes []string
	d.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		pm, _ := body["parse_mode"].(string)
		parseModes = append(parseModes, pm)
		if calls == 1 {
			return &http.Response{
				StatusCode: 400,
				Body:       io.NopCloser(bytes.NewBufferString(`{"ok":false,"description":"can't parse entities"}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBufferString(`{"ok":true}`)),
		}, nil
	})}

	cfg := map[string]string{
		"notify_tg_enabled": "1",
		"notify_tg_token":   "123456:BOT_SECRET",
		"notify_tg_chat_id": "998877",
	}
	msg := messages.Message{Kind: "test", Title: "CDT 测试", HTML: "<b>Hello</b>", Text: "Hello"}
	err := d.Send(cfg, "telegram", msg)
	if err != nil {
		t.Fatalf("Telegram fallback failed: %v", err)
	}
	if calls != 2 || parseModes[0] != "HTML" || parseModes[1] != "" {
		t.Fatalf("expected HTML then plain-text retry, got calls=%d parseModes=%v", calls, parseModes)
	}
}

func TestWebhookTemplateJSONEscaping(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	d := NewDispatcher("CDT-Test", 5, clk)
	var received map[string]any
	d.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Custom") != "yes" {
			t.Fatalf("missing custom header X-Custom")
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatalf("webhook payload is not valid JSON: %v", err)
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewBufferString(`{"ok":true}`)),
		}, nil
	})}

	cfg := map[string]string{
		"notify_wh_enabled": "1",
		"notify_wh_url":     "https://hooks.example.com/push",
		"notify_wh_headers": `{"X-Custom":"yes"}`,
		"notify_wh_body":    `{"msg_type":"text","title":"{title}","content":"{text}","kind":"{kind}"}`,
	}
	msg := messages.Message{
		Kind:  "test",
		Title: `Title with "quotes"`,
		Text:  "Line 1\nLine 2 with \"quotes\" and \\backslash",
		HTML:  "<b>Line 1</b>",
	}
	if err := d.Send(cfg, "webhook", msg); err != nil {
		t.Fatalf("webhook send failed: %v", err)
	}
	if received["title"] != msg.Title || received["content"] != msg.Text {
		t.Fatalf("escaped webhook JSON mismatch: %+v", received)
	}
}

func TestBarkNotificationAuthNoRedirectCFDiagnosticsAndRedaction(t *testing.T) {
	clk := clock.NewFakeClock(time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC))
	d := NewDispatcher("CDT-Test", 5, clk)

	var gotPath, gotUser, gotPass string
	var gotPayload map[string]string
	mode := "ok"
	d.HTTP = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		gotPath = r.URL.Path
		gotUser, gotPass, _ = r.BasicAuth()
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		switch mode {
		case "redirect":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.example.com/steal"}},
				Body:       io.NopCloser(bytes.NewBufferString("")),
			}, nil
		case "cf403":
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header: http.Header{
					"CF-Mitigated": []string{"challenge"},
					"CF-Ray":       []string{"8a1b2c3d4e5f6a7b-HKG"},
				},
				Body: io.NopCloser(bytes.NewBufferString("Just a moment...")),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(`{"code":200,"message":"success"}`)),
			}, nil
		}
	})}

	cfg := map[string]string{
		"notify_bark_enabled":        "1",
		"notify_bark_url":            "https://bark.example.com/prefix/",
		"notify_bark_device_key":     "BARK_DEV_KEY_SECRET_99",
		"notify_bark_group":          "CDT告警",
		"notify_bark_sound":          "alarm",
		"notify_bark_basic_username": "barkadmin",
		"notify_bark_basic_password": "BARK_BASIC_PASS_SECRET",
	}
	msg := messages.Message{Kind: "test", Title: "Bark 标题", Text: "Bark 正文"}
	if err := d.Send(cfg, "bark", msg); err != nil {
		t.Fatalf("Bark send failed: %v", err)
	}
	if gotPath != "/prefix/push" || gotUser != "barkadmin" || gotPass != "BARK_BASIC_PASS_SECRET" {
		t.Fatalf("unexpected Bark request: path=%q user=%q pass=%q", gotPath, gotUser, gotPass)
	}
	if gotPayload["device_key"] != "BARK_DEV_KEY_SECRET_99" || gotPayload["group"] != "CDT告警" || gotPayload["sound"] != "alarm" {
		t.Fatalf("unexpected Bark payload: %+v", gotPayload)
	}

	// Redirect must NOT be followed (returns HTTP 302 error without hitting Location)
	mode = "redirect"
	if err := d.Send(cfg, "bark", msg); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected Bark 302 redirect rejection, got %v", err)
	}

	// Cloudflare 403 challenge + Ray ID diagnostic
	mode = "cf403"
	err := d.Send(cfg, "bark", msg)
	if err == nil || !strings.Contains(err.Error(), "安全验证") || !strings.Contains(err.Error(), "8a1b2c3d4e5f6a7b-HKG") {
		t.Fatalf("expected Cloudflare challenge & Ray ID diagnostic, got %v", err)
	}

	// Inline userinfo in URL must be rejected
	badCfg := map[string]string{
		"notify_bark_url":        "https://user:pass@bark.example.com",
		"notify_bark_device_key": "BARK_DEV_KEY_SECRET_99",
	}
	if err := d.Send(badCfg, "bark", msg); err == nil {
		t.Fatal("expected inline user:pass@ Bark URL to fail validation")
	}

	// SafeError must redact Bark device key and Basic Auth password
	leaked := SafeError("error key=BARK_DEV_KEY_SECRET_99 pass=BARK_BASIC_PASS_SECRET", cfg)
	if strings.Contains(leaked, "BARK_DEV_KEY_SECRET_99") || strings.Contains(leaked, "BARK_BASIC_PASS_SECRET") {
		t.Fatalf("SafeError leaked Bark secret: %s", leaked)
	}
}
