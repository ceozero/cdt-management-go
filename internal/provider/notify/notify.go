package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/store"
	"golang.org/x/net/proxy"
)

const (
	tgMaxRunes     = 4000
	DefaultBarkURL = "https://api.day.app"
)

var (
	secretKeys = []string{
		"totp_secret",
		"notify_tg_token",
		"notify_tg_proxy",
		"notify_mail_password",
		"notify_mail_username",
		"notify_wh_url",
		"notify_wh_headers",
		"notify_bark_device_key",
		"notify_bark_basic_username",
		"notify_bark_basic_password",
		"ddns_cf_token",
		"ddns_cf_key",
	}
	botPathRe    = regexp.MustCompile(`(?i)(/bot)[^/\s]+`)
	akSigParamRe = regexp.MustCompile(`(?i)(AccessKeyId|Signature|AccessKeySecret)=[^&\s]+`)
	basicAuthRe  = regexp.MustCompile(`(?i)(Authorization:\s*Basic\s+|Basic\s+)[A-Za-z0-9+/=]{8,}`)
	cfRayRe      = regexp.MustCompile(`^[0-9a-f]{16,32}(?:-[A-Z]{3})?$`)
	metaCIDRs    = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("100.100.100.200/32"),
	}
)

func EnabledChannels(cfg map[string]string) []string {
	var ch []string
	if cfg["notify_tg_enabled"] == "1" && strings.TrimSpace(cfg["notify_tg_token"]) != "" && strings.TrimSpace(cfg["notify_tg_chat_id"]) != "" {
		ch = append(ch, "telegram")
	}
	if cfg["notify_mail_enabled"] == "1" && strings.TrimSpace(cfg["notify_mail_host"]) != "" && strings.TrimSpace(cfg["notify_mail_to"]) != "" {
		ch = append(ch, "email")
	}
	if cfg["notify_wh_enabled"] == "1" && strings.TrimSpace(cfg["notify_wh_url"]) != "" {
		ch = append(ch, "webhook")
	}
	if cfg["notify_bark_enabled"] == "1" && strings.TrimSpace(cfg["notify_bark_device_key"]) != "" {
		ch = append(ch, "bark")
	}
	return ch
}

// SafeError redacts configured secrets (>=4 runes), /bot<token>/ paths, and common auth tokens, capping at 300 runes.
func SafeError(errText string, cfg map[string]string) string {
	text := errText
	for _, k := range secretKeys {
		raw := cfg[k]
		if len([]rune(raw)) >= 4 {
			text = strings.ReplaceAll(text, raw, "***")
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed != raw && len([]rune(trimmed)) >= 4 {
			text = strings.ReplaceAll(text, trimmed, "***")
		}
	}
	text = botPathRe.ReplaceAllString(text, "${1}***")
	text = akSigParamRe.ReplaceAllString(text, "${1}=***")
	text = basicAuthRe.ReplaceAllString(text, "${1}***")
	r := []rune(text)
	if len(r) > 300 {
		return string(r[:300])
	}
	return text
}

func isBlockedMetadataIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range metaCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func safeDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip != nil {
			if isBlockedMetadataIP(ip) {
				return nil, errors.New("禁止访问链路本地或云元数据地址")
			}
			return dialer.DialContext(ctx, network, addr)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, ipAddr := range ips {
			if isBlockedMetadataIP(ipAddr.IP) {
				return nil, errors.New("目标地址解析到受限的链路本地或云元数据网段")
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("无法解析主机 %s", host)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

func ResultText(results map[string]string, order []string, what string) string {
	if what == "" {
		what = "通知"
	}
	if len(results) == 0 {
		return ""
	}
	var failed []string
	for _, ch := range order {
		if st, ok := results[ch]; ok && st != "ok" {
			failed = append(failed, ch)
		}
	}
	if len(failed) > 0 {
		return fmt.Sprintf("%s发送失败：%s", what, strings.Join(failed, "、"))
	}
	return what + "已发送"
}

type Sender interface {
	Send(cfg map[string]string, channel string, msg messages.Message) error
	SendAll(cfg map[string]string, msg messages.Message) map[string]string
	NoteNotify(st *store.Store, eventID int64, results map[string]string)
}

type Dispatcher struct {
	Brand        string
	TimeoutSec   float64
	TelegramBase string
	Clk          clock.Clock
	HTTP         *http.Client
	SMTPSendFunc func(cfg map[string]string, brand string, timeout time.Duration, msg messages.Message) error
}

func NewDispatcher(brand string, timeoutSec float64, clk clock.Clock) *Dispatcher {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if brand == "" {
		brand = "CDT-Management"
	}
	return &Dispatcher{
		Brand:        brand,
		TimeoutSec:   timeoutSec,
		TelegramBase: "https://api.telegram.org",
		Clk:          clk,
		HTTP: &http.Client{
			Timeout: time.Duration(timeoutSec * float64(time.Second)),
		},
	}
}

func (d *Dispatcher) SendAll(cfg map[string]string, msg messages.Message) map[string]string {
	channels := EnabledChannels(cfg)
	results := make(map[string]string, len(channels))
	for _, ch := range channels {
		if err := d.Send(cfg, ch, msg); err != nil {
			results[ch] = "failed: " + SafeError(err.Error(), cfg)
		} else {
			results[ch] = "ok"
		}
	}
	return results
}

func (d *Dispatcher) NoteNotify(st *store.Store, eventID int64, results map[string]string) {
	if st == nil || eventID <= 0 || len(results) == 0 {
		return
	}
	order := []string{"telegram", "email", "webhook", "bark"}
	for k := range results {
		found := false
		for _, o := range order {
			if o == k {
				found = true
				break
			}
		}
		if !found {
			order = append(order, k)
		}
	}
	txt := ResultText(results, order, "通知")
	if txt != "" {
		st.AddEventProgress(eventID, txt, false)
	}
}

func (d *Dispatcher) Send(cfg map[string]string, channel string, msg messages.Message) error {
	switch channel {
	case "telegram":
		return d.sendTelegram(cfg, msg)
	case "email":
		timeout := time.Duration(d.TimeoutSec * float64(time.Second))
		if d.SMTPSendFunc != nil {
			return d.SMTPSendFunc(cfg, d.Brand, timeout, msg)
		}
		return sendEmailSMTP(cfg, d.Brand, timeout, msg, d.Clk.Now())
	case "webhook":
		return d.sendWebhook(cfg, msg)
	case "bark":
		return d.sendBark(cfg, msg)
	default:
		return fmt.Errorf("未知通知渠道: %s", channel)
	}
}

// ---------------------------------------------------------------------------
// Telegram (HTML + 400 plain-text fallback + HTTP/SOCKS5 proxy)
// ---------------------------------------------------------------------------

func ClipTelegramText(text string, limit int) string {
	if len([]rune(text)) <= limit {
		return text
	}
	lines := strings.Split(text, "\n")
	var kept []string
	size := 0
	for _, line := range lines {
		lineLen := len([]rune(line))
		if size+lineLen+1 > limit-20 {
			break
		}
		kept = append(kept, line)
		size += lineLen + 1
	}
	return strings.Join(kept, "\n") + "\n…（内容过长已截断）"
}

func (d *Dispatcher) telegramHTTPClient(proxyRaw string) (*http.Client, error) {
	proxyStr := strings.TrimSpace(proxyRaw)
	if proxyStr == "" {
		return d.HTTP, nil
	}
	u, err := url.Parse(proxyStr)
	if err != nil {
		return nil, fmt.Errorf("代理地址格式错误: %w", err)
	}
	timeout := time.Duration(d.TimeoutSec * float64(time.Second))
	scheme := strings.ToLower(u.Scheme)
	if scheme == "socks5" || scheme == "socks5h" {
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		dialer, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, fmt.Errorf("初始化 SOCKS5 代理失败: %w", err)
		}
		tr := &http.Transport{
			DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			},
		}
		return &http.Client{Timeout: timeout, Transport: tr}, nil
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(u),
	}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

func (d *Dispatcher) sendTelegram(cfg map[string]string, msg messages.Message) error {
	token := strings.TrimSpace(cfg["notify_tg_token"])
	chatID := strings.TrimSpace(cfg["notify_tg_chat_id"])
	if token == "" || chatID == "" {
		return errors.New("Telegram Token 或 Chat ID 未配置")
	}
	client, err := d.telegramHTTPClient(cfg["notify_tg_proxy"])
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(d.TelegramBase, "/"), token)
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     ClipTelegramText(msg.HTML, tgMaxRunes),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if attempt < 2 {
				d.Clk.Sleep(2 * time.Second)
			}
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return nil
		}
		snippet := string(raw)
		if r := []rune(snippet); len(r) > 200 {
			snippet = string(r[:200])
		}
		lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)

		// HTML parse failure -> strip HTML tags and retry immediately without sleeping
		if resp.StatusCode == http.StatusBadRequest {
			if pm, ok := payload["parse_mode"].(string); ok && pm != "" {
				delete(payload, "parse_mode")
				payload["text"] = ClipTelegramText(messages.StripHTML(msg.HTML), tgMaxRunes)
				continue
			}
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			break
		}
		if attempt < 2 {
			d.Clk.Sleep(2 * time.Second)
		}
	}
	return fmt.Errorf("Telegram 推送失败：%w", lastErr)
}

// ---------------------------------------------------------------------------
// Email SMTP (465 SSL + 587 STARTTLS + Sender Fallback)
// ---------------------------------------------------------------------------

func BuildEmailMime(brand string, cfg map[string]string, msg messages.Message, now time.Time) (sender string, recipient string, raw []byte, err error) {
	rawTo := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(cfg["notify_mail_to"]))
	recipient = rawTo
	username := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(cfg["notify_mail_username"]))
	sender = username
	if sender == "" {
		for _, part := range strings.Split(recipient, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				sender = trimmed
				break
			}
		}
	}
	if sender == "" || recipient == "" {
		return "", "", nil, errors.New("收件人未配置")
	}

	subject := msg.Title
	if !strings.HasPrefix(subject, brand) {
		subject = brand + " · " + subject
	}
	fromAddr := (&mail.Address{Name: brand, Address: sender}).String()
	encodedSubj := mime.QEncoding.Encode("utf-8", subject)

	htmlBody := strings.ReplaceAll(strings.ReplaceAll(msg.HTML, "\r\n", "\n"), "\n", "<br>\n")
	wrapped := fmt.Sprintf(
		`<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;font-size:14px;line-height:1.8;color:#1f2328">%s</div>`,
		htmlBody,
	)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", fromAddr)
	fmt.Fprintf(&buf, "To: %s\r\n", recipient)
	fmt.Fprintf(&buf, "Subject: %s\r\n", encodedSubj)
	fmt.Fprintf(&buf, "Date: %s\r\n", now.Format(time.RFC1123Z))
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: text/html; charset=utf-8\r\n\r\n")
	buf.WriteString(wrapped)
	return sender, recipient, buf.Bytes(), nil
}

func sendEmailSMTP(cfg map[string]string, brand string, timeout time.Duration, msg messages.Message, now time.Time) error {
	host := strings.TrimSpace(cfg["notify_mail_host"])
	if host == "" {
		return errors.New("SMTP 主机未配置")
	}
	port, err := strconv.Atoi(strings.TrimSpace(cfg["notify_mail_port"]))
	if err != nil || port <= 0 {
		port = 465
	}
	secMode := strings.ToLower(strings.TrimSpace(cfg["notify_mail_security"]))
	if secMode == "" {
		secMode = "ssl"
	}
	username := strings.TrimSpace(cfg["notify_mail_username"])
	password := cfg["notify_mail_password"]

	sender, recipient, mimeBytes, err := BuildEmailMime(brand, cfg, msg, now)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}

	var conn net.Conn
	if secMode == "ssl" || port == 465 {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("连接 SMTP 失败: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	cli, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = cli.Close() }()

	if secMode != "ssl" && port != 465 && (secMode == "tls" || secMode == "starttls") {
		if err := cli.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return fmt.Errorf("STARTTLS 失败: %w", err)
		}
	}
	if password != "" {
		auth := smtp.PlainAuth("", username, password, host)
		if err := cli.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
	}
	if err := cli.Mail(sender); err != nil {
		return err
	}
	for _, rcpt := range strings.Split(recipient, ",") {
		r := strings.TrimSpace(rcpt)
		if r == "" {
			continue
		}
		if err := cli.Rcpt(r); err != nil {
			return err
		}
	}
	wc, err := cli.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write(mimeBytes); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return cli.Quit()
}

// ---------------------------------------------------------------------------
// Webhook (JSON template escaping + Custom headers)
// ---------------------------------------------------------------------------

func jsonInnerEscape(val string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(val)
	s := strings.TrimSuffix(buf.String(), "\n")
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func BuildWebhookBody(template string, msg messages.Message) ([]byte, error) {
	if strings.TrimSpace(template) == "" {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		err := enc.Encode(map[string]string{
			"title": msg.Title,
			"text":  msg.Text,
			"kind":  msg.Kind,
		})
		return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), err
	}
	r := strings.NewReplacer(
		"{title}", jsonInnerEscape(msg.Title),
		"{text}", jsonInnerEscape(msg.Text),
		"{kind}", jsonInnerEscape(msg.Kind),
	)
	return []byte(r.Replace(template)), nil
}

func (d *Dispatcher) sendWebhook(cfg map[string]string, msg messages.Message) error {
	whURL := strings.TrimSpace(cfg["notify_wh_url"])
	if whURL == "" {
		return errors.New("Webhook URL 未配置")
	}
	method := strings.ToUpper(strings.TrimSpace(cfg["notify_wh_method"]))
	if method == "" {
		method = http.MethodPost
	}

	headers := map[string]string{"Content-Type": "application/json"}
	if rawH := strings.TrimSpace(cfg["notify_wh_headers"]); rawH != "" {
		var extra map[string]any
		if json.Unmarshal([]byte(rawH), &extra) == nil {
			for k, v := range extra {
				headers[k] = fmt.Sprint(v)
			}
		}
	}

	var reqBody io.Reader
	if method != http.MethodGet {
		b, err := BuildWebhookBody(cfg["notify_wh_body"], msg)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, whURL, reqBody)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("Webhook 返回 HTTP %d", resp.StatusCode)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Bark (Official / Self-hosted + Optional Basic Auth + No Redirect Leak)
// ---------------------------------------------------------------------------

// ValidateBarkURL validates a Bark server base URL, rejecting credentials in URL, query/fragment, spaces, or non-HTTP(S) schemes.
func ValidateBarkURL(raw string) (*url.URL, error) {
	address := strings.TrimSpace(raw)
	if address == "" {
		address = DefaultBarkURL
	}
	for _, r := range address {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return nil, &store.ValidationError{Message: "请填写 Bark 服务器的 HTTP(S) 地址，Basic 认证请使用单独的字段"}
		}
	}
	parsed, parseErr := url.Parse(address)
	validURL := parseErr == nil &&
		(parsed.Scheme == "http" || parsed.Scheme == "https") &&
		parsed.Hostname() != "" &&
		parsed.User == nil &&
		parsed.RawQuery == "" &&
		parsed.Fragment == ""
	if !validURL {
		return nil, &store.ValidationError{Message: "请填写 Bark 服务器的 HTTP(S) 地址，Basic 认证请使用单独的字段"}
	}
	return parsed, nil
}

func (d *Dispatcher) sendBark(cfg map[string]string, msg messages.Message) error {
	deviceKey := strings.TrimSpace(cfg["notify_bark_device_key"])
	if deviceKey == "" {
		return &store.ValidationError{Message: "请填写 Bark 设备密钥"}
	}
	parsed, err := ValidateBarkURL(cfg["notify_bark_url"])
	if err != nil {
		return err
	}

	path := strings.TrimRight(parsed.Path, "/")
	if !strings.HasSuffix(path, "/push") {
		path += "/push"
	}
	endpoint := (&url.URL{
		Scheme: parsed.Scheme,
		Host:   parsed.Host,
		Path:   path,
	}).String()

	basicUser := cfg["notify_bark_basic_username"]
	basicPass := cfg["notify_bark_basic_password"]
	if strings.ContainsAny(basicUser, ":\r\n") {
		return &store.ValidationError{Message: "Bark Basic 认证用户名不能包含冒号或换行符"}
	}
	if basicUser != "" && basicPass == "" {
		return &store.ValidationError{Message: "启用 Bark Basic 认证时请填写密码"}
	}

	payload := map[string]string{
		"device_key": deviceKey,
		"title":      msg.Title,
		"body":       msg.Text,
	}
	if grp := strings.TrimSpace(cfg["notify_bark_group"]); grp != "" {
		payload["group"] = grp
	}
	if snd := strings.TrimSpace(cfg["notify_bark_sound"]); snd != "" {
		payload["sound"] = snd
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))))
	if err != nil {
		return fmt.Errorf("Bark 请求构造失败")
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}

	// Never follow redirects so Basic Auth credentials and device_key cannot leak cross-origin.
	timeout := time.Duration(d.TimeoutSec * float64(time.Second))
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	baseClient := d.HTTP
	if baseClient == nil {
		baseClient = &http.Client{Timeout: timeout}
	}
	noRedirectClient := *baseClient
	if noRedirectClient.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr := dt.Clone()
			tr.DialContext = safeDialContext(timeout)
			noRedirectClient.Transport = tr
		}
	}
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return fmt.Errorf("Bark 请求失败（%s）", SafeError(err.Error(), cfg))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := fmt.Sprintf("Bark 返回 HTTP %d", resp.StatusCode)
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			detail += "，请核对 Basic 认证账号和密码"
		case http.StatusForbidden:
			if strings.EqualFold(headerValue(resp.Header, "CF-Mitigated"), "challenge") {
				detail += "，Cloudflare 对此请求发起了安全验证"
			} else {
				detail += "，请检查 Bark 或反向代理的访问规则"
			}
			if ray := headerValue(resp.Header, "CF-Ray"); cfRayRe.MatchString(ray) {
				detail += fmt.Sprintf("（Cloudflare Ray ID %s）", ray)
			}
		}
		return errors.New(detail)
	}

	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return errors.New("Bark 返回了无法解析的响应")
	}
	codeNum, ok := result["code"].(float64)
	if !ok || codeNum != 200 {
		return errors.New("Bark 拒绝了推送请求")
	}
	return nil
}

func headerValue(h http.Header, name string) string {
	if v := h.Get(name); v != "" {
		return v
	}
	for k, vals := range h {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}
