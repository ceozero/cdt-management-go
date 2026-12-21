package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/store"
)

const (
	loginWindowSec    = 300.0
	loginMaxFailures  = 8
	loginBackupFactor = 8
	loginMaxBuckets   = 4096
)

type apiHTTPError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiHTTPError) Error() string { return e.Message }

func httpError(status int, message string) error {
	code := "request_failed"
	if status == http.StatusUnauthorized {
		code = "unauthorized"
	} else if status == http.StatusNotFound {
		code = "not_found"
	}
	return &apiHTTPError{Status: status, Code: code, Message: message}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func handleErr(w http.ResponseWriter, err error) {
	var ve *store.ValidationError
	if errors.As(err, &ve) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", ve.Message)
		return
	}
	var he *apiHTTPError
	if errors.As(err, &he) {
		writeAPIError(w, he.Status, he.Code, he.Message)
		return
	}
	log.Printf("ERROR [api] unhandled error: %v", err)
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误，请查看日志")
}

// Dual-bucket login rate limiter (peer IP strict bucket + X-Forwarded-For backup bucket)
type loginRateLimiter struct {
	mu       sync.Mutex
	failures map[string][]float64
	clk      clock.Clock
}

func newLoginRateLimiter(clk clock.Clock) *loginRateLimiter {
	return &loginRateLimiter{
		failures: make(map[string][]float64),
		clk:      clk,
	}
}

func peerHost(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		peer = host
	}
	if peer == "" {
		return "unknown"
	}
	return peer
}

func (s *Server) clientKeys(r *http.Request) []string {
	peer := peerHost(r)
	keys := []string{peer}
	if s.Cfg.IsTrustedProxy(peer) {
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if cand == "" || cand == peer {
				continue
			}
			if _, err := netip.ParseAddr(cand); err != nil {
				continue
			}
			if s.Cfg.IsTrustedProxy(cand) {
				continue
			}
			keys = append(keys, cand)
			break
		}
	}
	return keys
}

func sanitizeLoginUsername(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.Join(strings.Fields(b.String()), " ")
	if cleaned == "" {
		return "空"
	}
	runes := []rune(cleaned)
	if len(runes) > 64 {
		return string(runes[:64]) + "…"
	}
	return cleaned
}

func (l *loginRateLimiter) overLimitLocked(key string, limit int, now float64) bool {
	arr := l.failures[key]
	var kept []float64
	for _, ts := range arr {
		if now-ts < loginWindowSec {
			kept = append(kept, ts)
		}
	}
	if len(kept) > 0 {
		l.failures[key] = kept
	} else {
		delete(l.failures, key)
	}
	return len(kept) >= limit
}

func (l *loginRateLimiter) RateLimited(keys []string) bool {
	now := l.clk.UnixFloat()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.failures) > 256 {
		for k, v := range l.failures {
			if len(v) == 0 || now-v[len(v)-1] >= loginWindowSec {
				delete(l.failures, k)
			}
		}
	}
	if len(keys) == 0 {
		return false
	}
	if l.overLimitLocked(keys[0], loginMaxFailures, now) {
		return true
	}
	for _, k := range keys[1:] {
		if l.overLimitLocked(k, loginMaxFailures*loginBackupFactor, now) {
			return true
		}
	}
	return false
}

func (l *loginRateLimiter) RecordFailure(keys []string) int {
	now := l.clk.UnixFloat()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.failures) >= loginMaxBuckets {
		for k, v := range l.failures {
			if len(v) == 0 || now-v[len(v)-1] >= loginWindowSec {
				delete(l.failures, k)
			}
		}
		// Hard cap eviction if still full under distributed flood
		for k := range l.failures {
			if len(l.failures) < loginMaxBuckets {
				break
			}
			delete(l.failures, k)
		}
	}
	for _, k := range keys {
		var kept []float64
		for _, ts := range l.failures[k] {
			if now-ts < loginWindowSec {
				kept = append(kept, ts)
			}
		}
		l.failures[k] = append(kept, now)
	}
	if len(keys) == 0 {
		return 0
	}
	return len(l.failures[keys[len(keys)-1]])
}

func parseRecoveryHashes(raw string) []string {
	var arr []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &arr); err != nil {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) fireLoginAlert(cfg map[string]string, title, detail, level string) {
	if level == "" {
		level = "warning"
	}
	evID := s.Store.AddEvent(store.AddEventOpts{
		Kind:   "system",
		Title:  title,
		Detail: detail,
		Level:  level,
	})
	if cfg == nil || cfg["notify_on_login"] == "0" {
		return
	}
	if len(notify.EnabledChannels(cfg)) == 0 || s.Coord == nil || s.Coord.Notify == nil {
		return
	}
	icon := "⚠️"
	if level == "info" {
		icon = "🔐"
	}
	notifyTitle := "CDT " + title
	text := fmt.Sprintf("%s %s\n%s", icon, notifyTitle, detail)
	htmlBody := fmt.Sprintf("<b>%s %s</b>\n%s", icon, html.EscapeString(notifyTitle), html.EscapeString(detail))
	msg := messages.Message{
		Kind:  "security",
		Title: notifyTitle,
		HTML:  htmlBody,
		Text:  text,
	}
	cfgCopy := make(map[string]string, len(cfg))
	for k, v := range cfg {
		cfgCopy[k] = v
	}
	go func() {
		results := s.Coord.Notify.SendAll(cfgCopy, msg)
		s.Coord.Notify.NoteNotify(s.Store, evID, results)
	}()
}

func (l *loginRateLimiter) Reset(keys []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.failures, k)
	}
}

// Session & CSRF helpers on Server

func (s *Server) sessionEpoch() int64 {
	raw := s.Store.GetSetting("session_epoch", "0")
	val, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return val
}

func (s *Server) currentUser(r *http.Request) string {
	c, err := r.Cookie(config.SessionCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	user := s.Keyring.ReadSession(c.Value, s.sessionEpoch(), s.Clk.Unix())
	if user == "" {
		return ""
	}
	// Fail-closed: any DB error while checking revoked_sessions rejects the session
	revoked, rErr := s.Store.IsSessionRevoked(security.SessionID(c.Value))
	if rErr != nil {
		log.Printf("WARN [auth] 会话黑名单查询失败，按未登录处理: %v", rErr)
		return ""
	}
	if revoked {
		return ""
	}
	return user
}

func (s *Server) requireAdmin(r *http.Request) (string, error) {
	u := s.currentUser(r)
	if u == "" {
		return "", httpError(http.StatusUnauthorized, "未登录")
	}
	return u, nil
}

func requireCSRF(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	c, err := r.Cookie(config.CSRFCookie)
	if err != nil || c.Value == "" {
		return httpError(http.StatusForbidden, "CSRF 校验失败")
	}
	hdr := r.Header.Get("X-CDT-CSRF")
	if hdr == "" || subtle.ConstantTimeCompare([]byte(hdr), []byte(c.Value)) != 1 {
		return httpError(http.StatusForbidden, "CSRF 校验失败")
	}
	return nil
}

func (s *Server) isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if s.Cfg.IsTrustedProxy(peerHost(r)) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

func (s *Server) attachSessionCookies(w http.ResponseWriter, r *http.Request, username string, epochOverride *int64) error {
	ep := s.sessionEpoch()
	if epochOverride != nil {
		ep = *epochOverride
	}
	tok, err := s.Keyring.IssueSession(username, ep, s.Clk.Unix(), config.SessionTTLSec)
	if err != nil {
		return err
	}
	csrf, err := security.NewCSRFToken()
	if err != nil {
		return err
	}
	sec := s.isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     config.SessionCookie,
		Value:    tok,
		Path:     "/",
		MaxAge:   config.SessionTTLSec,
		HttpOnly: true,
		Secure:   sec,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     config.CSRFCookie,
		Value:    csrf,
		Path:     "/",
		MaxAge:   config.SessionTTLSec,
		HttpOnly: false,
		Secure:   sec,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func clearSessionCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     config.SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     config.CSRFCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	})
}
