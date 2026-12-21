package server

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/store"
	"github.com/ceozero/cdt-management-go/internal/version"
	"github.com/ceozero/cdt-management-go/internal/webui"
)

const overviewEventLimit = 20

type Server struct {
	Cfg     config.Config
	Store   *store.Store
	Keyring *security.Keyring
	Coord   *engine.Coordinator
	Clk     clock.Clock
	WebFS   fs.FS  // optional override for unit tests; nil uses embedded static FS
	OnWake  func() // optional callback to wake background scheduler immediately
	sse     *sseBroker
	limiter *loginRateLimiter
	mux     *http.ServeMux
}

func New(cfg config.Config, st *store.Store, kr *security.Keyring, coord *engine.Coordinator, clk clock.Clock) *Server {
	if clk == nil {
		clk = clock.RealClock{}
	}
	broker := newSSEBroker()
	if st != nil {
		st.SetOnChange(broker.Publish)
	}
	s := &Server{
		Cfg:     cfg,
		Store:   st,
		Keyring: kr,
		Coord:   coord,
		Clk:     clk,
		sse:     broker,
		limiter: newLoginRateLimiter(clk),
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) CloseStreams() {
	if s.sse != nil {
		s.sse.CloseAll()
	}
}

func (s *Server) WakeScheduler() {
	if s.OnWake != nil {
		s.OnWake()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("ERROR [http] panic recovered: %v", rec)
			writeAPIError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误，请查看日志")
		}
	}()
	setSecurityHeaders(w)
	if shouldGzipRequest(r) {
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(w)
		gw := &gzipResponseWriter{ResponseWriter: w, gz: gz}
		defer func() {
			if !gw.bypass && gw.wroteHeader {
				_ = gz.Close()
			}
			gzipPool.Put(gz)
		}()
		s.mux.ServeHTTP(gw, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) isInitialized() bool {
	return s.Store.GetSetting("initialized", "0") == "1"
}

func decodeJSONBodyLimit(r *http.Request, maxBodyBytes int64) (map[string]any, error) {
	if r.Body == nil {
		return map[string]any{}, nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, store.Validationf("读取请求体失败")
	}
	if int64(len(raw)) > maxBodyBytes {
		return nil, store.Validationf("请求体过大")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, store.Validationf("请求体不是合法的 JSON 对象")
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func decodeJSONBody(r *http.Request) (map[string]any, error) {
	return decodeJSONBodyLimit(r, 2<<20)
}

func (s *Server) adminGET(pattern string, fn func(w http.ResponseWriter, r *http.Request, user string) error) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		user, err := s.requireAdmin(r)
		if err != nil {
			handleErr(w, err)
			return
		}
		if err := fn(w, r, user); err != nil {
			handleErr(w, err)
		}
	})
}

func (s *Server) adminMutate(pattern string, fn func(w http.ResponseWriter, r *http.Request, user string) error) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		user, err := s.requireAdmin(r)
		if err != nil {
			handleErr(w, err)
			return
		}
		if err := requireCSRF(r); err != nil {
			handleErr(w, err)
			return
		}
		if err := fn(w, r, user); err != nil {
			handleErr(w, err)
		}
	})
}

func (s *Server) adminEIPGuardMutate(pattern string, fn func(w http.ResponseWriter, r *http.Request, user string) error) {
	s.adminMutate(pattern, func(w http.ResponseWriter, r *http.Request, user string) error {
		allowed, release := s.Coord.EnterEIPShared()
		if !allowed {
			return httpError(http.StatusConflict, "正在更换 IP，请稍后重试")
		}
		defer release()
		return fn(w, r, user)
	})
}

func (s *Server) checkEIPServer(serverID int64, includeCleanup bool) error {
	if serverID <= 0 {
		return nil
	}
	if s.Store.ListEIPPendingServerIDs(!includeCleanup)[serverID] {
		return httpError(http.StatusConflict, "此实例正在更换 IP 或清理 IP")
	}
	return nil
}

func (s *Server) checkEIPGroupMembers(memberIDs []int64) error {
	blocked := s.Store.ListEIPPendingServerIDs(true)
	for _, sid := range memberIDs {
		if blocked[sid] {
			return httpError(http.StatusConflict, "组内有实例正在更换 IP")
		}
	}
	return nil
}

func (s *Server) checkEIPDNS(row *store.DNSRecord, kind string, targetID int64) error {
	blocked := s.Store.ListEIPPendingServerIDs(true)
	if s.Coord.EIPTargetPending(kind, targetID, blocked) {
		return httpError(http.StatusConflict, "域名关联的实例正在更换 IP")
	}
	if row != nil && s.Coord.EIPTargetPending(row.TargetKind, row.TargetID, blocked) {
		return httpError(http.StatusConflict, "域名关联的实例正在更换 IP")
	}
	return nil
}

func (s *Server) registerRoutes() {
	// -- System & Setup -------------------------------------------------
	s.mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": version.Version,
		})
	})

	s.mux.HandleFunc("GET /api/v1/system/init-status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"initialized": s.isInitialized(),
			"brand":       s.Cfg.Brand,
			"version":     version.Version,
			"repo":        s.Cfg.Repo,
		})
	})

	s.mux.HandleFunc("POST /api/v1/setup", func(w http.ResponseWriter, r *http.Request) {
		if s.isInitialized() {
			handleErr(w, httpError(http.StatusConflict, "系统已初始化"))
			return
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			handleErr(w, err)
			return
		}
		username := strings.TrimSpace(asString(payload["username"]))
		password := asString(payload["password"])
		if len([]rune(username)) < 3 {
			handleErr(w, store.Validationf("用户名至少 3 个字符"))
			return
		}
		if len([]rune(password)) < 10 {
			handleErr(w, store.Validationf("密码至少 10 个字符"))
			return
		}
		pwHash, err := security.HashPassword(password)
		if err != nil {
			handleErr(w, err)
			return
		}
		created, err := s.Store.InitializeAdmin(username, pwHash)
		if err != nil {
			handleErr(w, err)
			return
		}
		if !created {
			handleErr(w, httpError(http.StatusConflict, "系统已初始化"))
			return
		}
		s.Store.AddEvent(store.AddEventOpts{
			Kind:   "system",
			Title:  messages.Ev("系统初始化完成"),
			Detail: "已初始化 / 管理员 " + username,
		})
		if err := s.attachSessionCookies(w, r, username, nil); err != nil {
			handleErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// -- Auth & TOTP 2FA ------------------------------------------------
	s.mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		keys := s.clientKeys(r)
		clientIP := "unknown"
		if len(keys) > 0 {
			clientIP = keys[len(keys)-1]
		}
		if s.limiter.RateLimited(keys) {
			w.Header().Set("Retry-After", "300")
			handleErr(w, httpError(http.StatusTooManyRequests, "尝试过于频繁，请 5 分钟后再试"))
			return
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			handleErr(w, err)
			return
		}
		username := strings.TrimSpace(asString(payload["username"]))
		password := asString(payload["password"])
		totpInput := strings.TrimSpace(asString(payload["totp_code"]))

		cfg, _ := s.Store.GetSettings()
		if cfg == nil {
			cfg = map[string]string{}
		}
		storedUser := cfg["admin_username"]
		storedHash := cfg["admin_password"]

		pwOK := security.VerifyPassword(password, storedHash)
		if username == "" || storedUser == "" || username != storedUser || !pwOK {
			failCount := s.limiter.RecordFailure(keys)
			if failCount == 3 || failCount == loginMaxFailures {
				s.fireLoginAlert(
					cfg,
					messages.Ev("登录异常警告"),
					fmt.Sprintf("来源 IP %s 连续登录失败 %d 次（尝试账号：%s）", clientIP, failCount, sanitizeLoginUsername(username)),
					"warning",
				)
			}
			handleErr(w, httpError(http.StatusUnauthorized, "用户名或密码不正确"))
			return
		}

		usedRecovery := false
		if cfg["totp_enabled"] == "1" {
			if totpInput == "" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "require_2fa": true})
				return
			}
			recUsed, ok2fa, err2fa := s.Store.VerifyAndConsume2FA(totpInput, s.Clk.Now())
			if err2fa != nil {
				handleErr(w, err2fa)
				return
			}
			if !ok2fa {
				failCount := s.limiter.RecordFailure(keys)
				if failCount == 3 || failCount == loginMaxFailures {
					s.fireLoginAlert(
						cfg,
						messages.Ev("登录异常警告"),
						fmt.Sprintf("来源 IP %s 连续二步验证失败 %d 次（账号：%s）", clientIP, failCount, sanitizeLoginUsername(username)),
						"warning",
					)
				}
				handleErr(w, httpError(http.StatusUnauthorized, "二步验证码或恢复码不正确"))
				return
			}
			usedRecovery = recUsed
		}

		s.limiter.Reset(keys)
		prevIP := strings.TrimSpace(cfg["last_login_ip"])
		if clientIP != "" && clientIP != "unknown" && clientIP != prevIP {
			_ = s.Store.SetSettings(map[string]string{"last_login_ip": clientIP})
			if prevIP != "" {
				s.fireLoginAlert(
					cfg,
					messages.Ev("新 IP 登录提醒"),
					fmt.Sprintf("管理员 %s 从新 IP %s 登录（上次 IP：%s）", username, clientIP, prevIP),
					"info",
				)
			}
		}
		if usedRecovery {
			s.fireLoginAlert(
				cfg,
				messages.Ev("二步验证恢复码已使用"),
				fmt.Sprintf("管理员 %s 从 %s 使用一次性恢复码完成登录", username, clientIP),
				"warning",
			)
		}

		if err := s.attachSessionCookies(w, r, username, nil); err != nil {
			handleErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username})
	})

	s.adminMutate("POST /api/v1/auth/2fa/setup", func(w http.ResponseWriter, _ *http.Request, user string) error {
		secret, err := security.GenerateTOTPSecret()
		if err != nil {
			return err
		}
		uri := security.TOTPURI(secret, user, s.Cfg.Brand)
		writeJSON(w, http.StatusOK, map[string]any{
			"secret": secret,
			"uri":    uri,
		})
		return nil
	})

	s.adminMutate("POST /api/v1/auth/2fa/enable", func(w http.ResponseWriter, r *http.Request, user string) error {
		keys := s.clientKeys(r)
		if s.limiter.RateLimited(keys) {
			w.Header().Set("Retry-After", "300")
			return httpError(http.StatusTooManyRequests, "尝试过于频繁，请 5 分钟后再试")
		}
		if s.Store.GetSetting("totp_enabled", "0") == "1" {
			return httpError(http.StatusConflict, "已开启二步验证，请先验证关闭后再重新绑定")
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		password := asString(payload["password"])
		secret := strings.ToUpper(strings.Join(strings.Fields(asString(payload["secret"])), ""))
		code := strings.TrimSpace(asString(payload["code"]))
		storedHash := s.Store.GetSetting("admin_password", "")
		if !security.VerifyPassword(password, storedHash) {
			s.limiter.RecordFailure(keys)
			return httpError(http.StatusUnauthorized, "当前登录密码不正确")
		}
		if err := security.ValidateTOTPSecret(secret); err != nil {
			return store.Validationf("%s", err.Error())
		}
		step, ok := security.VerifyTOTPStep(secret, code, 1, s.Clk.Now())
		if !ok {
			s.limiter.RecordFailure(keys)
			return store.Validationf("6 位动态验证码不正确，请确认验证器时间同步后重试")
		}
		recoveryCodes, err := security.GenerateRecoveryCodes(8)
		if err != nil {
			return err
		}
		hashed := make([]string, len(recoveryCodes))
		for i, c := range recoveryCodes {
			hashed[i] = security.HashRecoveryCode(c)
		}
		hashedJSON, _ := json.Marshal(hashed)
		if err := s.Store.SetSettings(map[string]string{
			"totp_enabled":        "1",
			"totp_secret":         secret,
			"totp_recovery_codes": string(hashedJSON),
			"totp_last_step":      strconv.FormatInt(step, 10),
		}); err != nil {
			return err
		}
		s.limiter.Reset(keys)
		cfg, _ := s.Store.GetSettings()
		s.fireLoginAlert(cfg, messages.Ev("已开启二步验证"), fmt.Sprintf("管理员 %s 已启用 TOTP 登录保护", user), "info")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"recovery_codes": recoveryCodes,
		})
		return nil
	})

	s.adminMutate("POST /api/v1/auth/2fa/disable", func(w http.ResponseWriter, r *http.Request, user string) error {
		keys := s.clientKeys(r)
		if s.limiter.RateLimited(keys) {
			w.Header().Set("Retry-After", "300")
			return httpError(http.StatusTooManyRequests, "尝试过于频繁，请 5 分钟后再试")
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		password := asString(payload["password"])
		code := strings.TrimSpace(asString(payload["code"]))
		cfg, _ := s.Store.GetSettings()
		if cfg == nil {
			cfg = map[string]string{}
		}
		if !security.VerifyPassword(password, cfg["admin_password"]) {
			s.limiter.RecordFailure(keys)
			return httpError(http.StatusUnauthorized, "当前登录密码不正确")
		}
		if cfg["totp_enabled"] == "1" {
			_, ok, err2fa := s.Store.VerifyAndConsume2FA(code, s.Clk.Now())
			if err2fa != nil {
				return err2fa
			}
			if !ok {
				s.limiter.RecordFailure(keys)
				return store.Validationf("请提供正确的 6 位验证码或恢复码以关闭二步验证")
			}
		}
		if err := s.Store.SetSettings(map[string]string{
			"totp_enabled":        "0",
			"totp_secret":         "",
			"totp_recovery_codes": "",
			"totp_last_step":      "",
		}); err != nil {
			return err
		}
		s.limiter.Reset(keys)
		s.fireLoginAlert(cfg, messages.Ev("已关闭二步验证"), fmt.Sprintf("管理员 %s 已停用 TOTP 登录保护", user), "warning")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminMutate("POST /api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request, _ string) error {
		if c, err := r.Cookie(config.SessionCookie); err == nil && c.Value != "" {
			if err := s.Store.RevokeSession(security.SessionID(c.Value), s.Clk.Unix()+config.SessionTTLSec); err != nil {
				return err
			}
		}
		clearSessionCookies(w)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminGET("GET /api/v1/auth/me", func(w http.ResponseWriter, _ *http.Request, user string) error {
		writeJSON(w, http.StatusOK, map[string]any{"username": user})
		return nil
	})

	// -- Overview & Reconcile -------------------------------------------
	s.adminGET("GET /api/v1/overview", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, err := s.Store.GetSettings()
		if err != nil {
			return err
		}
		tzName := cfg["timezone"]
		if tzName == "" {
			tzName = "Asia/Shanghai"
		}
		loc := s.Coord.ResolveTimezone(tzName)
		now := s.Clk.Now().In(loc)
		nowTS := float64(now.UnixNano()) / 1e9

		channels := notify.EnabledChannels(cfg)
		if channels == nil {
			channels = []string{}
		}
		hasCh := func(target string) bool {
			for _, ch := range channels {
				if ch == target {
					return true
				}
			}
			return false
		}

		managed, _ := s.Coord.ManagedMap()
		books := s.Coord.DNSRecordBooks()
		cards := s.Coord.DNSBooksForCards(nowTS, &books)
		eipStates := s.Store.ListEIPSummaries()

		srvList, _ := s.Store.ListServers(false)
		srvByID := make(map[int64]store.Server, len(srvList))
		srvSummaries := make([]map[string]any, 0, len(srvList))
		for _, srv := range srvList {
			srvByID[srv.ID] = srv
			srvSummaries = append(srvSummaries, s.serializeServerSummary(srv, managed, cards, cfg, eipStates))
		}

		keepList, _ := s.Store.ListKeepalives()
		keepSummaries := make([]map[string]any, 0, len(keepList))
		for _, k := range keepList {
			keepSummaries = append(keepSummaries, serializeKeepalive(k, now, books.Servers))
		}

		grpList, _ := s.Store.ListShiftGroups()
		grpSummaries := make([]map[string]any, 0, len(grpList))
		for _, g := range grpList {
			grpSummaries = append(grpSummaries, s.serializeShiftGroup(g, cfg, nowTS, managed, &books, srvByID, eipStates))
		}

		evs, _ := s.Store.ListEvents(overviewEventLimit, "", "", 0)
		if evs == nil {
			evs = []store.Event{}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"now":        now.Format(time.RFC3339),
			"now_ts":     now.Unix(),
			"now_label":  now.Format("2006-01-02 15:04"),
			"today":      now.Format("2006-01-02"),
			"month_days": engine.DaysInMonth(now.Year(), now.Month()),
			"timezone":   tzName,
			"version":    version.Version,
			"brand":      s.Cfg.Brand,
			"repo":       s.Cfg.Repo,
			"servers":    srvSummaries,
			"keepalives": keepSummaries,
			"groups":     grpSummaries,
			"balances":   s.Coord.BalanceSnapshot(),
			"dns":        s.Coord.DNSSnapshot(cfg, nowTS),
			"notifications": map[string]any{
				"channels": channels,
				"telegram": hasCh("telegram"),
				"email":    hasCh("email"),
				"webhook":  hasCh("webhook"),
				"bark":     hasCh("bark"),
			},
			"events": evs,
		})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/reconcile", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		results, busy := s.Coord.ReconcileAll()
		if busy {
			writeJSON(w, http.StatusOK, map[string]any{
				"results": []any{},
				"busy":    true,
				"dns":     []any{},
			})
			return nil
		}
		cfg, _ := s.Store.GetSettings()
		s.Coord.ReconcileBalanceAll(cfg)
		dnsRes := s.Coord.ReconcileDNS(cfg, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"results": results,
			"busy":    false,
			"dns":     dnsRes,
		})
		return nil
	})

	// -- Servers --------------------------------------------------------
	s.adminGET("GET /api/v1/servers", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, _ := s.Store.GetSettings()
		managed, _ := s.Coord.ManagedMap()
		cards := s.Coord.DNSBooksForCards(s.Clk.UnixFloat(), nil)
		eipStates := s.Store.ListEIPSummaries()
		list, err := s.Store.ListServers(false)
		if err != nil {
			return err
		}
		items := make([]map[string]any, 0, len(list))
		for _, srv := range list {
			items = append(items, s.serializeServerSummary(srv, managed, cards, cfg, eipStates))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/servers", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		var id int64
		if rawID, ok := payload["id"]; ok && rawID != nil && asString(rawID) != "" {
			parsedID, err := asIntStrict(rawID, "服务器 ID")
			if err != nil {
				return err
			}
			id = int64(parsedID)
		}
		if id > 0 && s.Store.ListEIPPendingServerIDs(false)[id] {
			if curSrv, _ := s.Store.GetServer(id, true); curSrv != nil {
				nextAK := strings.TrimSpace(asString(payload["access_key_id"]))
				if nextAK == "" {
					nextAK = curSrv.AccessKeyID
				}
				nextInst := strings.TrimSpace(asString(payload["instance_id"]))
				nextReg := strings.TrimSpace(asString(payload["region_id"]))
				if nextAK != curSrv.AccessKeyID || nextInst != curSrv.InstanceID || nextReg != curSrv.RegionID {
					return httpError(http.StatusConflict, "公网 IP 操作收尾前不能修改 AccessKey ID、实例 ID 或地域")
				}
			}
		}
		var quotaPtr, threshPtr *float64
		if qRaw, ok := payload["quota_gb"]; ok && qRaw != nil && asString(qRaw) != "" {
			q, err := asFloatStrict(qRaw, "配额")
			if err != nil {
				return err
			}
			quotaPtr = &q
		}
		if tRaw, ok := payload["threshold_gb"]; ok && tRaw != nil && asString(tRaw) != "" {
			th, err := asFloatStrict(tRaw, "阈值")
			if err != nil {
				return err
			}
			threshPtr = &th
		}
		var sitePtr, stopModePtr, hcModePtr, hcTargetPtr *string
		var maxCostPtr *float64
		if sRaw, ok := payload["site"]; ok && sRaw != nil {
			str := asString(sRaw)
			sitePtr = &str
		}
		if smRaw, ok := payload["stop_mode"]; ok && smRaw != nil {
			str := asString(smRaw)
			stopModePtr = &str
		}
		if mcRaw, ok := payload["max_monthly_cost"]; ok && mcRaw != nil {
			if strings.TrimSpace(asString(mcRaw)) == "" {
				z := 0.0
				maxCostPtr = &z
			} else {
				mc, err := asFloatStrict(mcRaw, "月度费用上限")
				if err != nil {
					return err
				}
				maxCostPtr = &mc
			}
		}
		if hmRaw, ok := payload["health_check_mode"]; ok && hmRaw != nil {
			str := asString(hmRaw)
			hcModePtr = &str
		}
		if htRaw, ok := payload["health_check_target"]; ok && htRaw != nil {
			str := asString(htRaw)
			hcTargetPtr = &str
		}

		akID := strings.TrimSpace(asString(payload["access_key_id"]))
		akSec := strings.TrimSpace(asString(payload["access_key_secret"]))
		if id == 0 && akSec == "" {
			if srcID, err := asIntStrict(payload["source_server_id"], "凭据来源实例"); err == nil && srcID > 0 {
				srcSrv, gErr := s.Store.GetServer(int64(srcID), true)
				if gErr != nil {
					return gErr
				}
				if srcSrv == nil || !srcSrv.SecretConfigured {
					return store.Validationf("选择的凭据来源服务器不存在或未配置密钥")
				}
				akID = srcSrv.AccessKeyID
				akSec = srcSrv.AccessKeySecret
				if sitePtr == nil {
					st := srcSrv.Site
					sitePtr = &st
				}
			}
		}

		savedID, err := s.Store.UpsertServer(store.ServerUpsertInput{
			ID:                id,
			Label:             asString(payload["label"]),
			AccessKeyID:       akID,
			AccessKeySecret:   akSec,
			RegionID:          asString(payload["region_id"]),
			Site:              sitePtr,
			InstanceID:        asString(payload["instance_id"]),
			QuotaGB:           quotaPtr,
			ThresholdGB:       threshPtr,
			Remark:            asString(payload["remark"]),
			StopMode:          stopModePtr,
			MaxMonthlyCost:    maxCostPtr,
			HealthCheckMode:   hcModePtr,
			HealthCheckTarget: hcTargetPtr,
		})
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": savedID})
		return nil
	})

	s.adminMutate("POST /api/v1/servers/discover", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		akID := strings.TrimSpace(asString(payload["access_key_id"]))
		akSec := strings.TrimSpace(asString(payload["access_key_secret"]))
		site := strings.TrimSpace(asString(payload["site"]))
		if srcRaw, ok := payload["source_server_id"]; ok && srcRaw != nil && asString(srcRaw) != "" {
			if srcID, sErr := asIntStrict(srcRaw, "凭据来源实例"); sErr == nil && srcID > 0 {
				srcSrv, gErr := s.Store.GetServer(int64(srcID), true)
				if gErr != nil {
					return gErr
				}
				if srcSrv == nil || !srcSrv.SecretConfigured {
					return store.Validationf("所选凭据来源实例不存在或密钥无效")
				}
				akID = srcSrv.AccessKeyID
				akSec = srcSrv.AccessKeySecret
				if site == "" {
					site = srcSrv.Site
				}
			}
		}
		var regions []string
		if rArr, ok := payload["regions"].([]any); ok {
			for _, v := range rArr {
				if rs := strings.TrimSpace(asString(v)); rs != "" {
					regions = append(regions, rs)
				}
			}
		}

		discovered, err := s.Coord.Aliyun.DiscoverInstances(akID, akSec, site, regions)
		if err != nil {
			return err
		}
		existing, _ := s.Store.ListServers(false)
		known := make(map[string]bool, len(existing))
		for _, ex := range existing {
			known[strings.ToLower(strings.TrimSpace(ex.RegionID)+":"+strings.TrimSpace(ex.InstanceID))] = true
		}

		items := make([]map[string]any, 0, len(discovered))
		for _, d := range discovered {
			key := strings.ToLower(d.RegionID + ":" + d.InstanceID)
			items = append(items, map[string]any{
				"instance_id":   d.InstanceID,
				"instance_name": d.InstanceName,
				"region_id":     d.RegionID,
				"public_ip":     d.PublicIP,
				"ipv6_addr":     d.IPv6Addr,
				"status":        d.Status,
				"stopped_mode":  d.StoppedMode,
				"charge_type":   d.ChargeType,
				"spot_strategy": d.SpotStrategy,
				"site":          d.Site,
				"quota_gb":      d.QuotaGB,
				"already_added": known[key],
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	s.adminMutate("POST /api/v1/servers/batch", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		akID := strings.TrimSpace(asString(payload["access_key_id"]))
		akSec := strings.TrimSpace(asString(payload["access_key_secret"]))
		site := store.NormalizeSite(asString(payload["site"]))
		stopMode := store.NormalizeStopMode(asString(payload["stop_mode"]))
		if srcRaw, ok := payload["source_server_id"]; ok && srcRaw != nil && asString(srcRaw) != "" {
			if srcID, sErr := asIntStrict(srcRaw, "凭据来源实例"); sErr == nil && srcID > 0 {
				srcSrv, gErr := s.Store.GetServer(int64(srcID), true)
				if gErr != nil {
					return gErr
				}
				if srcSrv == nil || !srcSrv.SecretConfigured {
					return store.Validationf("所选凭据来源实例不存在或密钥无效")
				}
				akID = srcSrv.AccessKeyID
				akSec = srcSrv.AccessKeySecret
				if asString(payload["site"]) == "" {
					site = srcSrv.Site
				}
			}
		}
		rawItems, ok := payload["items"].([]any)
		if !ok || len(rawItems) == 0 {
			return store.Validationf("请至少勾选一台要导入的实例")
		}
		existing, _ := s.Store.ListServers(false)
		known := make(map[string]bool, len(existing))
		for _, ex := range existing {
			known[strings.ToLower(strings.TrimSpace(ex.RegionID)+":"+strings.TrimSpace(ex.InstanceID))] = true
		}

		var createdIDs []int64
		for _, raw := range rawItems {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			reg := strings.TrimSpace(asString(m["region_id"]))
			iid := strings.TrimSpace(asString(m["instance_id"]))
			if reg == "" || iid == "" {
				continue
			}
			key := strings.ToLower(reg + ":" + iid)
			if known[key] {
				continue
			}
			lbl := strings.TrimSpace(asString(m["label"]))
			if lbl == "" {
				lbl = iid
			}
			var qPtr *float64
			if qRaw, hasQ := m["quota_gb"]; hasQ && qRaw != nil && asString(qRaw) != "" {
				if qv, qErr := asFloatStrict(qRaw, "配额"); qErr == nil && qv > 0 {
					qPtr = &qv
				}
			}
			sid, uErr := s.Store.UpsertServer(store.ServerUpsertInput{
				Label:           lbl,
				AccessKeyID:     akID,
				AccessKeySecret: akSec,
				RegionID:        reg,
				Site:            &site,
				InstanceID:      iid,
				QuotaGB:         qPtr,
				StopMode:        &stopMode,
			})
			if uErr != nil {
				return uErr
			}
			known[key] = true
			createdIDs = append(createdIDs, sid)
		}
		if len(createdIDs) > 0 {
			s.Store.AddEvent(store.AddEventOpts{
				Kind:   "system",
				Title:  messages.Ev("批量导入实例"),
				Detail: fmt.Sprintf("已扫描导入 %d 台 ECS 实例", len(createdIDs)),
			})
			s.WakeScheduler()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ids": createdIDs, "count": len(createdIDs)})
		return nil
	})

	s.adminMutate("POST /api/v1/servers/reorder", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		arr, ok := payload["ids"].([]any)
		if !ok || len(arr) == 0 {
			return httpError(http.StatusBadRequest, "ids 必须是非空的有序数组")
		}
		ordered := make([]int64, len(arr))
		for i, v := range arr {
			iv, err := asIntStrict(v, "ids 元素")
			if err != nil {
				return httpError(http.StatusBadRequest, "ids 里的元素必须是数字")
			}
			ordered[i] = int64(iv)
		}
		if err := s.Store.ReorderServers(ordered); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminEIPGuardMutate("DELETE /api/v1/servers/{server_id}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		if err := s.checkEIPServer(sid, true); err != nil {
			return err
		}
		if err := s.Store.DeleteServer(sid); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/servers/{server_id}/refresh", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		if err := s.checkEIPServer(sid, true); err != nil {
			return err
		}
		res, err := s.Coord.RefreshSingleServer(sid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	})

	s.adminMutate("POST /api/v1/servers/{server_id}/billing", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		snap, err := s.Coord.RefreshServerBilling(sid, true)
		if err != nil {
			return err
		}
		if snap == nil {
			return httpError(http.StatusBadRequest, "费用查询已关闭，或服务器不存在")
		}
		if snap.Error != "" && snap.MonthlyCost == nil {
			return httpError(http.StatusBadGateway, snap.Error)
		}
		writeJSON(w, http.StatusOK, snap)
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/servers/{server_id}/actions/{action}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		if err := s.checkEIPServer(sid, false); err != nil {
			return err
		}
		action := r.PathValue("action")
		res, err := s.Coord.ManualServerAction(sid, action)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	})

	// -- One-Click EIP Replacement / Rollback / Release -----------------
	s.adminGET("GET /api/v1/servers/{server_id}/replace-eip", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		var evID int64
		if rawEv := r.URL.Query().Get("event_id"); rawEv != "" {
			evID, _ = strconv.ParseInt(rawEv, 10, 64)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"operation": s.Coord.EIPStatus(sid, evID),
		})
		return nil
	})

	s.adminGET("GET /api/v1/servers/{server_id}/replace-eip/preview", func(w http.ResponseWriter, r *http.Request, _ string) error {
		allowed, release := s.Coord.EnterEIPShared()
		if !allowed {
			return httpError(http.StatusConflict, "正在更换 IP，请稍后重试")
		}
		defer release()
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		force := r.URL.Query().Get("force") == "1" || strings.EqualFold(r.URL.Query().Get("force"), "true")
		writeJSON(w, http.StatusOK, s.Coord.PreviewEIP(sid, force))
		return nil
	})

	s.adminMutate("POST /api/v1/servers/{server_id}/replace-eip", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		op, err := s.Coord.EnqueueEIP(
			sid,
			asString(payload["request_id"]),
			asString(payload["expected_ip"]),
			asString(payload["confirmation"]),
			asBool(payload["keep_old"], false),
		)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"operation": op})
		return nil
	})

	s.adminMutate("POST /api/v1/servers/{server_id}/replace-eip/rollback", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		op, err := s.Coord.RequestEIPRollback(sid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"operation": op})
		return nil
	})

	s.adminMutate("POST /api/v1/servers/{server_id}/replace-eip/release-old", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		op, err := s.Coord.RequestEIPReleaseOld(sid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"operation": op})
		return nil
	})

	s.adminGET("GET /api/v1/servers/{server_id}/samples", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		hours := 72
		if hRaw := r.URL.Query().Get("hours"); hRaw != "" {
			if hv, err := strconv.Atoi(hRaw); err == nil {
				hours = max(1, min(hv, 720))
			}
		}
		items, err := s.Store.ListSamples(sid, hours)
		if err != nil {
			return err
		}
		if items == nil {
			items = []store.TrafficSample{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	s.adminGET("GET /api/v1/servers/{server_id}/traffic-history", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		dto, err := s.Coord.ServerTrafficHistory(sid, r.URL.Query().Get("range"))
		if err != nil {
			return err
		}
		if dto == nil {
			return httpError(http.StatusNotFound, "服务器不存在")
		}
		writeJSON(w, http.StatusOK, dto)
		return nil
	})

	s.adminMutate("POST /api/v1/servers/{server_id}/probe", func(w http.ResponseWriter, r *http.Request, _ string) error {
		sid, err := strconv.ParseInt(r.PathValue("server_id"), 10, 64)
		if err != nil {
			return store.Validationf("服务器 ID 无效")
		}
		srv, err := s.Store.GetServer(sid, false)
		if err != nil {
			return err
		}
		if srv == nil {
			return httpError(http.StatusNotFound, "服务器不存在")
		}
		if store.NormalizeHealthMode(srv.HealthCheckMode) == "" {
			return store.Validationf("该实例尚未开启健康探针")
		}
		res := s.Coord.Probe.Check(*srv)
		st := "fail"
		streak := srv.HealthFailStreak + 1
		if res.OK {
			st = "ok"
			streak = 0
		}
		_ = s.Store.UpdateServerHealth(sid, st, streak, res.Detail)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     res.OK,
			"status": st,
			"detail": res.Detail,
		})
		return nil
	})

	// -- Keepalives -----------------------------------------------------
	s.adminGET("GET /api/v1/keepalives", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, _ := s.Store.GetSettings()
		tz := cfg["timezone"]
		if tz == "" {
			tz = "Asia/Shanghai"
		}
		now := s.Clk.Now().In(s.Coord.ResolveTimezone(tz))
		books := s.Coord.DNSRecordBooks()
		list, err := s.Store.ListKeepalives()
		if err != nil {
			return err
		}
		items := make([]map[string]any, 0, len(list))
		for _, k := range list {
			items = append(items, serializeKeepalive(k, now, books.Servers))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	parseKeepalivePayload := func(payload map[string]any) (string, string, int, int, error) {
		var sd, ed int
		if raw, ok := payload["start_day"]; ok && raw != nil && asString(raw) != "" {
			v, err := asIntStrict(raw, "运行日期")
			if err != nil {
				return "", "", 0, 0, store.Validationf("运行日期必须是 1–31 的数字")
			}
			sd = v
		}
		if raw, ok := payload["end_day"]; ok && raw != nil && asString(raw) != "" {
			v, err := asIntStrict(raw, "运行日期")
			if err != nil {
				return "", "", 0, 0, store.Validationf("运行日期必须是 1–31 的数字")
			}
			ed = v
		}
		return engine.ParseKeepaliveWindow(asString(payload["start_time"]), asString(payload["end_time"]), sd, ed)
	}

	s.adminEIPGuardMutate("POST /api/v1/keepalives", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		sidInt, _ := asIntStrict(payload["server_id"], "服务器")
		if sidInt <= 0 {
			return store.Validationf("请选择服务器")
		}
		sid := int64(sidInt)
		if err := s.checkEIPServer(sid, false); err != nil {
			return err
		}
		if err := s.Coord.EnsureFree([]int64{sid}, engine.OwnerKeepalive, 0, s.serverLabelsMap()); err != nil {
			return err
		}
		st, et, sd, ed, err := parseKeepalivePayload(payload)
		if err != nil {
			return err
		}
		id, err := s.Store.AddKeepalive(sid, asBool(payload["enabled"], true), st, et, sd, ed)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/keepalives/{keepalive_id}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		kid, err := strconv.ParseInt(r.PathValue("keepalive_id"), 10, 64)
		if err != nil {
			return store.Validationf("保活任务 ID 无效")
		}
		existing, _ := s.Store.GetKeepalive(kid)
		if existing == nil {
			return store.Validationf("保活任务不存在")
		}
		if err := s.checkEIPServer(existing.ServerID, false); err != nil {
			return err
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		st, et, sd, ed, err := parseKeepalivePayload(payload)
		if err != nil {
			return err
		}
		if err := s.Store.UpdateKeepalive(kid, asBool(payload["enabled"], true), st, et, sd, ed); err != nil {
			return err
		}
		if existing.ServerID > 0 {
			s.Store.SetFlag(fmt.Sprintf("keepalive_resume_pending:%d", existing.ServerID))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/keepalives/{keepalive_id}/toggle", func(w http.ResponseWriter, r *http.Request, _ string) error {
		kid, err := strconv.ParseInt(r.PathValue("keepalive_id"), 10, 64)
		if err != nil {
			return store.Validationf("保活任务 ID 无效")
		}
		existing, _ := s.Store.GetKeepalive(kid)
		if existing == nil {
			return httpError(http.StatusNotFound, "保活任务不存在")
		}
		if err := s.checkEIPServer(existing.ServerID, false); err != nil {
			return err
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		if err := s.Store.SetKeepaliveEnabled(kid, asBool(payload["enabled"], true)); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminEIPGuardMutate("DELETE /api/v1/keepalives/{keepalive_id}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		kid, err := strconv.ParseInt(r.PathValue("keepalive_id"), 10, 64)
		if err != nil {
			return store.Validationf("保活任务 ID 无效")
		}
		if existing, _ := s.Store.GetKeepalive(kid); existing != nil {
			if err := s.checkEIPServer(existing.ServerID, false); err != nil {
				return err
			}
		}
		if err := s.Store.DeleteKeepalive(kid); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	// -- Shift Groups ---------------------------------------------------
	s.adminGET("GET /api/v1/groups", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, _ := s.Store.GetSettings()
		nowTS := s.Clk.UnixFloat()
		books := s.Coord.DNSRecordBooks()
		eipStates := s.Store.ListEIPSummaries()
		srvList, _ := s.Store.ListServers(false)
		srvByID := make(map[int64]store.Server, len(srvList))
		for _, srv := range srvList {
			srvByID[srv.ID] = srv
		}
		groups, err := s.Store.ListShiftGroups()
		if err != nil {
			return err
		}
		items := make([]map[string]any, 0, len(groups))
		for _, g := range groups {
			items = append(items, s.serializeShiftGroup(g, cfg, nowTS, nil, &books, srvByID, eipStates))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/groups", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		gidInt, _ := asIntStrict(payload["id"], "换班组 ID")
		groupID := int64(max(0, gidInt))

		var cyclePtr *string
		cycleStr := "day"
		if rawC, ok := payload["cycle"]; ok && rawC != nil {
			cs := strings.TrimSpace(asString(rawC))
			cyclePtr = &cs
			if cs == "month" {
				cycleStr = "month"
			}
		} else if groupID > 0 {
			if oldG, _ := s.Store.GetShiftGroup(groupID); oldG != nil && oldG.Cycle != "" {
				cycleStr = oldG.Cycle
			}
		}

		var rawMembers []store.ShiftMemberInput
		var memberServerIDs []int64
		if arr, ok := payload["members"].([]any); ok {
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				sid, _ := asIntStrict(m["server_id"], "服务器 ID")
				hours := 0.0
				if hRaw, ok := m["hours"]; ok && hRaw != nil && asString(hRaw) != "" {
					hv, hErr := asFloatStrict(hRaw, "运行时长")
					if hErr != nil {
						return hErr
					}
					hours = hv
				}
				days := 0
				if dRaw, ok := m["days"]; ok && dRaw != nil && asString(dRaw) != "" {
					dv, dErr := asIntStrict(dRaw, "天数")
					if dErr != nil {
						return dErr
					}
					days = dv
				}
				rawMembers = append(rawMembers, store.ShiftMemberInput{
					ServerID:  int64(sid),
					Hours:     hours,
					Days:      days,
					Enabled:   asBool(m["enabled"], true),
					SlotName:  asString(m["slot_name"]),
					StartTime: asString(m["start_time"]),
					EndTime:   asString(m["end_time"]),
				})
				if sid > 0 {
					memberServerIDs = append(memberServerIDs, int64(sid))
				}
			}
		}

		labels := s.serverLabelsMap()
		if cycleStr != "month" {
			if err := engine.ValidateGroupTimetable(rawMembers, labels); err != nil {
				return err
			}
		}

		if err := s.Coord.EnsureFree(memberServerIDs, engine.OwnerShift, groupID, labels); err != nil {
			return err
		}
		if err := s.checkEIPGroupMembers(memberServerIDs); err != nil {
			return err
		}
		ddnsRec := strings.TrimSpace(asString(payload["ddns_record"]))
		if _, hasDDNSKey := payload["ddns_record"]; hasDDNSKey {
			if err := s.checkDDNSRecordFree(engine.DNSTargetGroup, groupID, ddnsRec); err != nil {
				return err
			}
		}

		isNew := groupID == 0
		savedID, err := s.Store.UpsertShiftGroup(store.ShiftGroupInput{
			ID:              groupID,
			Name:            asString(payload["name"]),
			Enabled:         asBool(payload["enabled"], true),
			FailoverEnabled: asBool(payload["failover_enabled"], true),
			Cycle:           cyclePtr,
			Members:         rawMembers,
		})
		if err != nil {
			return err
		}
		if _, hasDDNSKey := payload["ddns_record"]; hasDDNSKey {
			if err := s.bindGroupDDNSRecord(engine.DNSTargetGroup, savedID, ddnsRec); err != nil {
				return err
			}
		}

		if !isNew {
			writeJSON(w, http.StatusOK, map[string]any{"id": savedID})
			return nil
		}

		bootRes, bErr := s.Coord.BootstrapShiftGroup(savedID)
		if bErr != nil {
			bootRes = map[string]any{"error": bErr.Error()}
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": savedID, "bootstrap": bootRes})
		return nil
	})

	s.adminEIPGuardMutate("DELETE /api/v1/groups/{group_id}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		gid, err := strconv.ParseInt(r.PathValue("group_id"), 10, 64)
		if err != nil {
			return store.Validationf("换班组 ID 无效")
		}
		g, _ := s.Store.GetShiftGroup(gid)
		if g == nil {
			return httpError(http.StatusNotFound, "换班组不存在")
		}
		var mids []int64
		for _, m := range g.Members {
			mids = append(mids, m.ServerID)
		}
		if err := s.checkEIPGroupMembers(mids); err != nil {
			return err
		}
		res, err := s.Coord.DissolveShiftGroup(gid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/groups/{group_id}/switch", func(w http.ResponseWriter, r *http.Request, _ string) error {
		gid, err := strconv.ParseInt(r.PathValue("group_id"), 10, 64)
		if err != nil {
			return store.Validationf("换班组 ID 无效")
		}
		if g, _ := s.Store.GetShiftGroup(gid); g != nil {
			var mids []int64
			for _, m := range g.Members {
				mids = append(mids, m.ServerID)
			}
			if err := s.checkEIPGroupMembers(mids); err != nil {
				return err
			}
		}
		res, err := s.Coord.ManualSwitchShiftGroup(gid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"result": res})
		return nil
	})

	// -- Balance Groups -------------------------------------------------
	s.adminGET("GET /api/v1/balances", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		writeJSON(w, http.StatusOK, map[string]any{"items": s.Coord.BalanceSnapshot()})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/balances", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		gidInt, _ := asIntStrict(payload["id"], "均衡组 ID")
		groupID := int64(max(0, gidInt))

		interval := 60
		if raw, ok := payload["interval_minutes"]; ok && raw != nil && asString(raw) != "" {
			iv, iErr := asIntStrict(raw, "评估周期")
			if iErr != nil {
				return store.Validationf("评估周期必须是一个整数分钟")
			}
			interval = iv
		}
		diffGB := 10.0
		if raw, ok := payload["diff_gb"]; ok && raw != nil && asString(raw) != "" {
			dv, dErr := asFloatStrict(raw, "差值阈值")
			if dErr != nil {
				return store.Validationf("差值阈值必须是数字")
			}
			diffGB = dv
		}
		minDuty := 30
		if raw, ok := payload["min_duty_minutes"]; ok && raw != nil && asString(raw) != "" {
			mv, mErr := asIntStrict(raw, "最短当班")
			if mErr != nil {
				return store.Validationf("最短当班必须是整数分钟")
			}
			minDuty = mv
		}

		var rawMembers []store.BalanceMemberInput
		var memberServerIDs []int64
		if arr, ok := payload["members"].([]any); ok {
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				sid, _ := asIntStrict(m["server_id"], "服务器 ID")
				rawMembers = append(rawMembers, store.BalanceMemberInput{
					ServerID:  int64(sid),
					OffAction: asString(m["off_action"]),
					Enabled:   asBool(m["enabled"], true),
				})
				if sid > 0 {
					memberServerIDs = append(memberServerIDs, int64(sid))
				}
			}
		}

		if err := s.Coord.EnsureFree(memberServerIDs, engine.OwnerBalance, groupID, s.serverLabelsMap()); err != nil {
			return err
		}
		if err := s.checkEIPGroupMembers(memberServerIDs); err != nil {
			return err
		}
		ddnsRec := strings.TrimSpace(asString(payload["ddns_record"]))
		if _, hasDDNSKey := payload["ddns_record"]; hasDDNSKey {
			if err := s.checkDDNSRecordFree(engine.DNSTargetBalance, groupID, ddnsRec); err != nil {
				return err
			}
		}

		isNew := groupID == 0
		savedID, err := s.Store.UpsertBalanceGroup(store.BalanceGroupInput{
			ID:              groupID,
			Name:            asString(payload["name"]),
			Enabled:         asBool(payload["enabled"], true),
			FailoverEnabled: asBool(payload["failover_enabled"], true),
			IntervalMinutes: interval,
			DiffGB:          diffGB,
			MinDutyMinutes:  minDuty,
			Members:         rawMembers,
		})
		if err != nil {
			return err
		}
		if _, hasDDNSKey := payload["ddns_record"]; hasDDNSKey {
			if err := s.bindGroupDDNSRecord(engine.DNSTargetBalance, savedID, ddnsRec); err != nil {
				return err
			}
		}

		bootRes := map[string]any{}
		if isNew {
			cfg, _ := s.Store.GetSettings()
			if res, bErr := s.Coord.BootstrapBalanceGroup(savedID, cfg); bErr != nil {
				bootRes = map[string]any{"error": bErr.Error()}
			} else {
				bootRes = res
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": savedID, "bootstrap": bootRes})
		return nil
	})

	s.adminEIPGuardMutate("DELETE /api/v1/balances/{group_id}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		gid, err := strconv.ParseInt(r.PathValue("group_id"), 10, 64)
		if err != nil {
			return store.Validationf("均衡组 ID 无效")
		}
		g, _ := s.Store.GetBalanceGroup(gid)
		if g == nil {
			return httpError(http.StatusNotFound, "均衡组不存在")
		}
		var mids []int64
		for _, m := range g.Members {
			mids = append(mids, m.ServerID)
		}
		if err := s.checkEIPGroupMembers(mids); err != nil {
			return err
		}
		res, err := s.Coord.DissolveBalanceGroup(gid)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/balances/{group_id}/switch", func(w http.ResponseWriter, r *http.Request, _ string) error {
		gid, err := strconv.ParseInt(r.PathValue("group_id"), 10, 64)
		if err != nil {
			return store.Validationf("均衡组 ID 无效")
		}
		if g, _ := s.Store.GetBalanceGroup(gid); g != nil {
			var mids []int64
			for _, m := range g.Members {
				mids = append(mids, m.ServerID)
			}
			if err := s.checkEIPGroupMembers(mids); err != nil {
				return err
			}
		}
		cfg, _ := s.Store.GetSettings()
		res, err := s.Coord.ManualSwitchBalance(gid, cfg, "manual")
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"result": res})
		return nil
	})

	// -- DNS ------------------------------------------------------------
	s.adminGET("GET /api/v1/dns/options", func(w http.ResponseWriter, r *http.Request, _ string) error {
		kind := r.URL.Query().Get("kind")
		targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
		rows, err := s.Store.ListDNSRecords()
		if err != nil {
			return err
		}
		items := make([]string, 0, len(rows))
		for _, row := range rows {
			if row.TargetKind == "" || (row.TargetKind == kind && row.TargetID == targetID) {
				items = append(items, row.Record)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	s.adminGET("GET /api/v1/dns", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, _ := s.Store.GetSettings()
		writeJSON(w, http.StatusOK, s.Coord.DNSSnapshot(cfg, s.Clk.UnixFloat()))
		return nil
	})

	s.adminMutate("POST /api/v1/dns/reorder", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		arr, ok := payload["records"].([]any)
		if !ok || len(arr) == 0 {
			return httpError(http.StatusBadRequest, "records 必须是非空的有序数组")
		}
		records := make([]string, len(arr))
		for i, v := range arr {
			str, ok := v.(string)
			if !ok {
				return httpError(http.StatusBadRequest, "records 里的元素必须是记录名")
			}
			records[i] = str
		}
		if err := s.Store.ReorderDNSRecords(records); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminMutate("POST /api/v1/dns/records", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		cfg, _ := s.Store.GetSettings()
		recType := store.NormalizeDNSRecordType(asString(payload["record_type"]))
		name, err := s.Coord.AddDNSRecordWithType(asString(payload["record"]), recType, cfg)
		if err != nil {
			return err
		}
		s.Store.AddEvent(store.AddEventOpts{
			Kind:   "dns",
			Title:  messages.Ev("DNS 记录已添加", messages.ObjServer(name)),
			Detail: fmt.Sprintf("已添加 / %s（%s）", name, recType),
		})
		writeJSON(w, http.StatusOK, map[string]any{"record": name, "record_type": recType})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/dns/records/{record}/type", func(w http.ResponseWriter, r *http.Request, _ string) error {
		rec := r.PathValue("record")
		row, err := s.Store.GetDNSRecord(rec)
		if err != nil {
			return err
		}
		if row == nil {
			return httpError(http.StatusNotFound, "记录不存在")
		}
		if err := s.checkEIPDNS(row, "", 0); err != nil {
			return err
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		rt := store.NormalizeDNSRecordType(asString(payload["record_type"]))
		if err := s.Store.SetDNSRecordType(rec, rt); err != nil {
			return err
		}
		cfg, _ := s.Store.GetSettings()
		if cfg["ddns_enabled"] == "1" && row.TargetKind != "" {
			_ = s.Coord.SyncDNSRecord(rec, cfg, nil, true, false)
		}
		writeJSON(w, http.StatusOK, map[string]any{"record": rec, "record_type": rt})
		return nil
	})

	s.adminEIPGuardMutate("DELETE /api/v1/dns/records/{record}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		rec := r.PathValue("record")
		row, err := s.Store.GetDNSRecord(rec)
		if err != nil {
			return err
		}
		if row == nil {
			return httpError(http.StatusNotFound, "记录不存在")
		}
		if err := s.checkEIPDNS(row, "", 0); err != nil {
			return err
		}
		cfg, _ := s.Store.GetSettings()
		if err := s.Coord.RemoveDNSRecord(rec, cfg); err != nil {
			return err
		}
		detail := "已删除 / " + rec
		if row.TargetKind != "" {
			detail += "（绑定已一并解除）"
		}
		s.Store.AddEvent(store.AddEventOpts{
			Kind:   "dns",
			Title:  messages.Ev("DNS 记录已删除", messages.ObjServer(rec)),
			Detail: detail,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/dns/records/{record}/bind", func(w http.ResponseWriter, r *http.Request, _ string) error {
		rec := r.PathValue("record")
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		kind := strings.TrimSpace(asString(payload["kind"]))
		tid, _ := asIntStrict(payload["id"], "绑定目标 ID")
		if kind != "" && tid <= 0 {
			return store.Validationf("请选择绑定目标")
		}
		existingRow, _ := s.Store.GetDNSRecord(rec)
		if err := s.checkEIPDNS(existingRow, kind, int64(tid)); err != nil {
			return err
		}
		cfg, _ := s.Store.GetSettings()
		s.Coord.SyncDNSRegistry(cfg)
		res, err := s.Coord.BindDNS(rec, kind, int64(tid), cfg)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/dns/records/{record}/sync", func(w http.ResponseWriter, r *http.Request, _ string) error {
		rec := r.PathValue("record")
		existingRow, _ := s.Store.GetDNSRecord(rec)
		if err := s.checkEIPDNS(existingRow, "", 0); err != nil {
			return err
		}
		cfg, _ := s.Store.GetSettings()
		if cfg["ddns_enabled"] != "1" {
			return httpError(http.StatusBadRequest, "DDNS 未启用，请先在设置里打开")
		}
		res := s.Coord.SyncDNSRecord(rec, cfg, nil, true, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"record": rec,
			"status": res.Status,
			"detail": res.Detail,
			"ip":     res.IP,
		})
		return nil
	})

	s.adminEIPGuardMutate("POST /api/v1/dns/sync", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, _ := s.Store.GetSettings()
		if cfg["ddns_enabled"] != "1" {
			return httpError(http.StatusBadRequest, "DDNS 未启用，请先在设置里打开")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items": s.Coord.ReconcileDNS(cfg, true),
		})
		return nil
	})

	// -- Settings & Channel Test ----------------------------------------
	s.adminGET("GET /api/v1/settings", func(w http.ResponseWriter, _ *http.Request, _ string) error {
		cfg, err := s.Store.GetSettings()
		if err != nil {
			return err
		}
		theme := cfg["theme"]
		if theme == "" {
			theme = "system"
		}
		skin := cfg["skin"]
		if skin == "" {
			skin = "classic"
		}
		reconcileOffset := cfg["reconcile_offset"]
		if reconcileOffset == "" {
			reconcileOffset = "0"
		}
		billingInterval := cfg["billing_interval"]
		if billingInterval == "" {
			billingInterval = "600"
		}
		channels := notify.EnabledChannels(cfg)
		if channels == nil {
			channels = []string{}
		}
		recs := cloudflare.Records(cfg)
		if recs == nil {
			recs = []string{}
		}
		prov := cfg["ddns_provider"]
		if prov == "" {
			prov = "cloudflare"
		}
		cfMode := cfg["ddns_cf_auth_mode"]
		if cfMode == "" {
			cfMode = "token"
		}
		mailSec := cfg["notify_mail_security"]
		if mailSec == "" {
			mailSec = "ssl"
		}
		whMethod := cfg["notify_wh_method"]
		if whMethod == "" {
			whMethod = "POST"
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"admin_username":          cfg["admin_username"],
			"theme":                   theme,
			"skin":                    skin,
			"privacy_mask":            cfg["privacy_mask"] == "1",
			"timezone":                cfg["timezone"],
			"public_url":              cfg["public_url"],
			"traffic_threshold_pct":   cfg["traffic_threshold_pct"],
			"reconcile_interval":      cfg["reconcile_interval"],
			"reconcile_offset":        reconcileOffset,
			"billing_enabled":         engine.BillingEnabled(cfg),
			"billing_interval":        billingInterval,
			"daily_report_enabled":    cfg["daily_report_enabled"] == "1",
			"daily_report_time":       cfg["daily_report_time"],
			"notify_on_shift":         cfg["notify_on_shift"] == "1",
			"notify_on_balance":       cfg["notify_on_balance"] == "1",
			"notify_on_balance_error": cfg["notify_on_balance_error"] == "1",
			"notify_on_failover":      cfg["notify_on_failover"] == "1",
			"notify_on_recovery":      cfg["notify_on_recovery"] == "1",
			"notify_on_breaker":       cfg["notify_on_breaker"] == "1",
			"notify_on_limit_stop":    cfg["notify_on_limit_stop"] == "1",
			"notify_on_error":         cfg["notify_on_error"] == "1",
			"notify_on_keepalive":     cfg["notify_on_keepalive"] == "1",
			"notify_on_login":         cfg["notify_on_login"] != "0",
			"totp_enabled":            cfg["totp_enabled"] == "1",
			"totp_recovery_remaining": len(parseRecoveryHashes(cfg["totp_recovery_codes"])),
			"last_login_ip":           cfg["last_login_ip"],
			"notify_on_spike":         cfg["notify_on_spike"] != "0",
			"notify_on_billing_alert": cfg["notify_on_billing_alert"] != "0",
			"traffic_spike_gb_ph":     defaultIfEmpty(cfg["traffic_spike_gb_ph"], "0"),
			"preempt_advance_switch":  cfg["preempt_advance_switch"] != "0",
			"billing_low_balance_cny": defaultIfEmpty(cfg["billing_low_balance_cny"], "0"),
			"billing_low_balance_usd": defaultIfEmpty(cfg["billing_low_balance_usd"], "0"),
			"billing_cost_limit":      defaultIfEmpty(cfg["billing_cost_limit"], "0"),
			"ddns": map[string]any{
				"enabled":             cfg["ddns_enabled"] == "1",
				"provider":            prov,
				"cf_auth_mode":        cfMode,
				"cf_token_configured": cfg["ddns_cf_token"] != "",
				"cf_email":            cfg["ddns_cf_email"],
				"cf_key_configured":   cfg["ddns_cf_key"] != "",
				"zone_id":             cfg["ddns_zone_id"],
				"record":              cloudflare.DefaultRecord(cfg),
				"records":             recs,
				"ttl":                 cfg["ddns_ttl"],
				"proxied":             cfg["ddns_proxied"] == "1",
				"last_ip":             cfg["ddns_last_ip"],
				"last_status":         cfg["ddns_last_status"],
			},
			"telegram": map[string]any{
				"enabled":          cfg["notify_tg_enabled"] == "1",
				"token_configured": cfg["notify_tg_token"] != "",
				"chat_id":          cfg["notify_tg_chat_id"],
				"proxy":            cfg["notify_tg_proxy"],
			},
			"email": map[string]any{
				"enabled":             cfg["notify_mail_enabled"] == "1",
				"host":                cfg["notify_mail_host"],
				"port":                cfg["notify_mail_port"],
				"security":            mailSec,
				"username":            cfg["notify_mail_username"],
				"password_configured": cfg["notify_mail_password"] != "",
				"to":                  cfg["notify_mail_to"],
			},
			"webhook": map[string]any{
				"enabled":            cfg["notify_wh_enabled"] == "1",
				"url":                cfg["notify_wh_url"],
				"method":             whMethod,
				"headers_configured": cfg["notify_wh_headers"] != "",
				"body":               cfg["notify_wh_body"],
			},
			"bark": map[string]any{
				"enabled":                   cfg["notify_bark_enabled"] == "1",
				"url":                       cfg["notify_bark_url"],
				"device_key_configured":     cfg["notify_bark_device_key"] != "",
				"group":                     cfg["notify_bark_group"],
				"sound":                     cfg["notify_bark_sound"],
				"basic_username":            cfg["notify_bark_basic_username"],
				"basic_password_configured": cfg["notify_bark_basic_password"] != "",
			},
			"channels":  channels,
			"sdk_ready": s.Coord.Aliyun.SDKReady(),
			"dry_run":   s.Cfg.DryRun,
			"repo":      s.Cfg.Repo,
			"version":   version.Version,
		})
		return nil
	})

	s.adminMutate("POST /api/v1/settings", func(w http.ResponseWriter, r *http.Request, user string) error {
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		updates := make(map[string]string)
		putStr := func(key string, val any) {
			if val != nil {
				updates[key] = asString(val)
			}
		}
		putBool := func(key string, val any) {
			if val == nil {
				return
			}
			if asBool(val, false) {
				updates[key] = "1"
			} else {
				updates[key] = "0"
			}
		}

		putStr("timezone", payload["timezone"])
		if rawTheme, ok := payload["theme"]; ok && rawTheme != nil {
			th := strings.TrimSpace(asString(rawTheme))
			if th != "light" && th != "dark" && th != "system" {
				return store.Validationf("外观只能是 light / dark / system")
			}
			updates["theme"] = th
		}
		if rawSkin, ok := payload["skin"]; ok && rawSkin != nil {
			sk := strings.TrimSpace(asString(rawSkin))
			if sk != "classic" && sk != "glass" {
				return store.Validationf("皮肤只能是 classic / glass")
			}
			updates["skin"] = sk
		}
		putBool("privacy_mask", payload["privacy_mask"])
		if rawPub, ok := payload["public_url"]; ok && rawPub != nil {
			u := strings.TrimRight(strings.TrimSpace(asString(rawPub)), "/")
			if u != "" {
				if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
					return store.Validationf("对外访问地址要以 http:// 或 https:// 开头")
				}
				if len([]rune(u)) > 200 {
					return store.Validationf("对外访问地址过长")
				}
			}
			updates["public_url"] = u
		}
		if rawPct, ok := payload["traffic_threshold_pct"]; ok && rawPct != nil {
			pct, err := asIntStrict(rawPct, "流量阈值百分比")
			if err != nil {
				return err
			}
			if pct < 50 || pct > 100 {
				return store.Validationf("流量阈值百分比应在 50–100 之间")
			}
			updates["traffic_threshold_pct"] = strconv.Itoa(pct)
		}
		if rawInt, ok := payload["reconcile_interval"]; ok && rawInt != nil {
			iv, err := asIntStrict(rawInt, "同步间隔")
			if err != nil {
				return err
			}
			if iv < 30 || iv > 3600 {
				return store.Validationf("同步间隔应在 30–3600 秒之间")
			}
			updates["reconcile_interval"] = strconv.Itoa(iv)
		}
		if rawOff, ok := payload["reconcile_offset"]; ok && rawOff != nil {
			off, err := asIntStrict(rawOff, "巡检起始秒")
			if err != nil {
				return err
			}
			if off < 0 || off > 59 {
				return store.Validationf("巡检起始秒应在 0–59 之间")
			}
			updates["reconcile_offset"] = strconv.Itoa(off)
		}

		putBool("billing_enabled", payload["billing_enabled"])
		if rawBi, ok := payload["billing_interval"]; ok && rawBi != nil {
			bi, err := asIntStrict(rawBi, "费用查询间隔")
			if err != nil {
				return err
			}
			if bi < 60 || bi > 86400 {
				return store.Validationf("费用查询间隔应在 60–86400 秒之间")
			}
			updates["billing_interval"] = strconv.Itoa(bi)
		}

		putBool("daily_report_enabled", payload["daily_report_enabled"])
		if rawRT, ok := payload["daily_report_time"]; ok && rawRT != nil {
			txt := strings.TrimSpace(asString(rawRT))
			if txt != "" {
				if !store.IsHHMM(txt) {
					return store.Validationf("日报时间格式应为 HH:MM（00:00–23:59）")
				}
				parts := strings.Split(txt, ":")
				h, _ := strconv.Atoi(parts[0])
				m, _ := strconv.Atoi(parts[1])
				txt = fmt.Sprintf("%02d:%02d", h, m)
			}
			updates["daily_report_time"] = txt
		}

		for _, k := range []string{
			"notify_on_shift",
			"notify_on_balance",
			"notify_on_balance_error",
			"notify_on_failover",
			"notify_on_recovery",
			"notify_on_breaker",
			"notify_on_limit_stop",
			"notify_on_error",
			"notify_on_keepalive",
			"notify_on_login",
			"notify_on_spike",
			"notify_on_billing_alert",
			"preempt_advance_switch",
		} {
			putBool(k, payload[k])
		}

		for _, numField := range [][2]string{
			{"traffic_spike_gb_ph", "流速突增预警线"},
			{"billing_low_balance_cny", "国内站余额预警线"},
			{"billing_low_balance_usd", "国际站余额预警线"},
			{"billing_cost_limit", "全局单机月账单上限"},
		} {
			if rawVal, exists := payload[numField[0]]; exists && rawVal != nil {
				sVal := strings.TrimSpace(asString(rawVal))
				if sVal == "" {
					updates[numField[0]] = "0"
				} else {
					fv, fErr := asFloatStrict(rawVal, numField[1])
					if fErr != nil {
						return fErr
					}
					if fv < 0 {
						return store.Validationf("%s不能小于 0", numField[1])
					}
					updates[numField[0]] = messages.FormatFloatClean(fv)
				}
			}
		}

		if ddnsMap, ok := payload["ddns"].(map[string]any); ok {
			putBool("ddns_enabled", ddnsMap["enabled"])
			putStr("ddns_provider", ddnsMap["provider"])
			putStr("ddns_cf_auth_mode", ddnsMap["cf_auth_mode"])
			putStr("ddns_cf_email", ddnsMap["cf_email"])
			putStr("ddns_zone_id", ddnsMap["zone_id"])
			if rawRecs, hasRecs := ddnsMap["records"]; hasRecs && rawRecs != nil {
				arr, ok := rawRecs.([]any)
				if !ok {
					return store.Validationf("DDNS 记录名需要是列表")
				}
				var cleaned []string
				seen := make(map[string]bool)
				for _, item := range arr {
					name := strings.TrimSpace(asString(item))
					low := strings.ToLower(name)
					if name == "" || seen[low] {
						continue
					}
					if !cloudflare.IsValidRecord(name) {
						return store.Validationf("DDNS 记录名要是完整域名（至少一层点、不带空格）：%s", name)
					}
					seen[low] = true
					cleaned = append(cleaned, name)
				}
				if cleaned == nil {
					cleaned = []string{}
				}
				b, _ := json.Marshal(cleaned)
				updates["ddns_records"] = string(b)
				if len(cleaned) > 0 {
					updates["ddns_record"] = cleaned[0]
				} else {
					updates["ddns_record"] = ""
				}
			} else {
				putStr("ddns_record", ddnsMap["record"])
			}
			putStr("ddns_ttl", ddnsMap["ttl"])
			putBool("ddns_proxied", ddnsMap["proxied"])
			if tok := strings.TrimSpace(asString(ddnsMap["cf_token"])); tok != "" {
				updates["ddns_cf_token"] = tok
			}
			if key := strings.TrimSpace(asString(ddnsMap["cf_key"])); key != "" {
				updates["ddns_cf_key"] = key
			}
		}

		if tgMap, ok := payload["telegram"].(map[string]any); ok {
			putBool("notify_tg_enabled", tgMap["enabled"])
			putStr("notify_tg_chat_id", tgMap["chat_id"])
			putStr("notify_tg_proxy", tgMap["proxy"])
			if tok := strings.TrimSpace(asString(tgMap["token"])); tok != "" {
				updates["notify_tg_token"] = tok
			}
		}

		if mailMap, ok := payload["email"].(map[string]any); ok {
			putBool("notify_mail_enabled", mailMap["enabled"])
			putStr("notify_mail_host", mailMap["host"])
			putStr("notify_mail_port", mailMap["port"])
			putStr("notify_mail_security", mailMap["security"])
			putStr("notify_mail_username", mailMap["username"])
			putStr("notify_mail_to", mailMap["to"])
			if pw := asString(mailMap["password"]); pw != "" {
				updates["notify_mail_password"] = pw
			}
		}

		if whMap, ok := payload["webhook"].(map[string]any); ok {
			putBool("notify_wh_enabled", whMap["enabled"])
			putStr("notify_wh_url", whMap["url"])
			putStr("notify_wh_method", whMap["method"])
			putStr("notify_wh_body", whMap["body"])
			if hdr := strings.TrimSpace(asString(whMap["headers"])); hdr != "" {
				updates["notify_wh_headers"] = hdr
			}
		}

		if barkMap, ok := payload["bark"].(map[string]any); ok {
			putBool("notify_bark_enabled", barkMap["enabled"])
			if rawURL, hasURL := barkMap["url"]; hasURL && rawURL != nil {
				trimmedURL := strings.TrimSpace(asString(rawURL))
				if trimmedURL != "" {
					if _, uErr := notify.ValidateBarkURL(trimmedURL); uErr != nil {
						return uErr
					}
				}
				updates["notify_bark_url"] = trimmedURL
			}
			putStr("notify_bark_group", barkMap["group"])
			putStr("notify_bark_sound", barkMap["sound"])
			if rawUser, hasUser := barkMap["basic_username"]; hasUser && rawUser != nil {
				u := strings.TrimSpace(asString(rawUser))
				if strings.ContainsAny(u, ":\r\n") {
					return store.Validationf("Bark Basic 认证用户名不能包含冒号或换行符")
				}
				updates["notify_bark_basic_username"] = u
			}
			if dk := strings.TrimSpace(asString(barkMap["device_key"])); dk != "" {
				updates["notify_bark_device_key"] = dk
			}
			if bp := asString(barkMap["basic_password"]); bp != "" {
				updates["notify_bark_basic_password"] = bp
			}
		}

		var bumpedEpoch *int64
		var newSessionUser string
		newUsername := strings.TrimSpace(asString(payload["new_username"]))
		newPassword := asString(payload["new_password"])

		if newUsername != "" {
			if len([]rune(newUsername)) < 3 {
				return store.Validationf("用户名至少 3 个字符")
			}
			if newUsername != s.Store.GetSetting("admin_username", "") {
				updates["admin_username"] = newUsername
				ep := max(s.Clk.Unix(), s.sessionEpoch()+1)
				bumpedEpoch = &ep
				updates["session_epoch"] = strconv.FormatInt(ep, 10)
				newSessionUser = newUsername
			}
		}
		if newPassword != "" {
			if len([]rune(newPassword)) < 10 {
				return store.Validationf("新密码至少 10 个字符")
			}
			pwHash, err := security.HashPassword(newPassword)
			if err != nil {
				return err
			}
			updates["admin_password"] = pwHash
			ep := max(s.Clk.Unix(), s.sessionEpoch()+1)
			bumpedEpoch = &ep
			updates["session_epoch"] = strconv.FormatInt(ep, 10)
		}

		if len(updates) > 0 {
			before, _ := s.Store.GetSettings()
			var changed []string
			for k, v := range updates {
				if before[k] != v && !settingLabelsSkip[k] {
					changed = append(changed, k)
				}
			}
			if err := s.Store.SetSettings(updates); err != nil {
				return err
			}
			if _, hasRecs := updates["ddns_records"]; hasRecs {
				freshCfg, _ := s.Store.GetSettings()
				s.Coord.SyncDNSRegistry(freshCfg)
			}
			if len(changed) > 0 {
				s.Store.AddEvent(store.AddEventOpts{
					Kind:   "system",
					Title:  messages.Ev("配置已更新"),
					Detail: "已保存 / " + formatSettingLabels(changed),
				})
				s.WakeScheduler()
			}
		}

		if bumpedEpoch != nil {
			targetUser := user
			if newSessionUser != "" {
				targetUser = newSessionUser
			}
			if err := s.attachSessionCookies(w, r, targetUser, bumpedEpoch); err != nil {
				return err
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": targetUser})
			return nil
		}

		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	})

	s.adminMutate("POST /api/v1/settings/test/{channel}", func(w http.ResponseWriter, r *http.Request, _ string) error {
		channel := r.PathValue("channel")
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		saved, _ := s.Store.GetSettings()
		cfg := configFromDraft(saved, payload)

		if channel == "ddns" {
			res := s.Coord.DDNS.Test(cfg)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     strings.HasPrefix(res.Status, "✅"),
				"status": res.Status,
				"detail": notify.SafeError(res.Detail, cfg),
			})
			return nil
		}

		if channel != "telegram" && channel != "email" && channel != "webhook" && channel != "bark" {
			return store.Validationf("未知渠道")
		}
		tz := cfg["timezone"]
		if tz == "" {
			tz = "Asia/Shanghai"
		}
		tsStr := s.Clk.Now().In(s.Coord.ResolveTimezone(tz)).Format("2006-01-02 15:04:05")
		msg := messages.Message{
			Kind:  "test",
			Title: "通知通道测试",
			HTML:  fmt.Sprintf("✅ <b>%s 通知测试</b>\n\n配置工作正常。\n⏰ %s", s.Cfg.Brand, tsStr),
			Text:  "通知通道测试：配置工作正常。",
		}
		if err := s.Coord.Notify.Send(cfg, channel, msg); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     false,
				"detail": notify.SafeError(err.Error(), cfg),
			})
			return nil
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": "已发送"})
		return nil
	})

	// -- Encrypted Backup Export, Preview & Live Restore ----------------
	extractBackupRawBytes := func(payload map[string]any) ([]byte, error) {
		for _, field := range []string{"content", "backup"} {
			if content, ok := payload[field]; ok && content != nil {
				switch v := content.(type) {
				case string:
					if strings.TrimSpace(v) != "" {
						return []byte(v), nil
					}
				case map[string]any:
					b, err := json.Marshal(v)
					if err != nil {
						return nil, store.Validationf("备份文件格式无效")
					}
					return b, nil
				}
			}
		}
		if dataB64 := strings.TrimSpace(asString(payload["data_b64"])); dataB64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(dataB64)
			if err != nil {
				return nil, store.Validationf("备份文件编码格式无效")
			}
			return decoded, nil
		}
		return nil, store.Validationf("请选择备份文件")
	}

	s.adminMutate("POST /api/v1/backup/export", func(w http.ResponseWriter, r *http.Request, user string) error {
		keys := s.clientKeys(r)
		if s.limiter.RateLimited(keys) {
			w.Header().Set("Retry-After", "300")
			return httpError(http.StatusTooManyRequests, "尝试过于频繁，请 5 分钟后再试")
		}
		payload, err := decodeJSONBody(r)
		if err != nil {
			return err
		}
		curPw := asString(payload["current_password"])
		storedHash := s.Store.GetSetting("admin_password", "")
		if curPw == "" || !security.VerifyPassword(curPw, storedHash) {
			s.limiter.RecordFailure(keys)
			return httpError(http.StatusUnauthorized, "当前管理员登录密码不正确")
		}
		s.limiter.Reset(keys)
		passphrase := asString(payload["passphrase"])
		env, summary, envBytes, err := s.Store.ExportLogicalBackup(passphrase, version.Version)
		if err != nil {
			return err
		}
		fname := fmt.Sprintf("cdt-backup-%s.cdtbackup.json", s.Clk.Now().Format("20060102-150405"))
		c := summary.Counts
		s.Store.AddEvent(store.AddEventOpts{
			Kind:   "system",
			Title:  messages.Ev("配置已导出加密备份"),
			Detail: fmt.Sprintf("管理员 %s 导出：%d 台实例、%d 换班组、%d 均衡组、%d 条 DNS", user, c.Servers, c.ShiftGroups, c.BalanceGroups, c.DNSRecords),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"filename": fname,
			"summary":  summary,
			"backup":   env,
			"data_b64": base64.StdEncoding.EncodeToString(envBytes),
		})
		return nil
	})

	s.adminMutate("POST /api/v1/backup/preview", func(w http.ResponseWriter, r *http.Request, _ string) error {
		payload, err := decodeJSONBodyLimit(r, 32<<20)
		if err != nil {
			return err
		}
		rawBytes, err := extractBackupRawBytes(payload)
		if err != nil {
			return err
		}
		passphrase := asString(payload["passphrase"])
		summary, err := s.Store.PreviewEncryptedBackup(rawBytes, passphrase)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"summary": summary,
		})
		return nil
	})

	handleRestore := func(w http.ResponseWriter, r *http.Request, user string, alwaysReissueCookie bool) error {
		if len(s.Store.ListEIPPendingServerIDs(false)) > 0 {
			return httpError(http.StatusConflict, "当前存在未完成的公网 IP 操作，请等待收尾后再恢复备份")
		}
		payload, err := decodeJSONBodyLimit(r, 32<<20)
		if err != nil {
			return err
		}
		rawBytes, err := extractBackupRawBytes(payload)
		if err != nil {
			return err
		}
		passphrase := asString(payload["passphrase"])
		summary, adminUser, sessionSwapped, err := s.Store.RestoreAnyEncryptedBackup(rawBytes, passphrase, s.Cfg.ReconcileInterval)
		if err != nil {
			return err
		}
		s.Coord.ResetRuntimeCaches()
		if freshCfg, gErr := s.Store.GetSettings(); gErr == nil {
			s.Coord.SyncDNSRegistry(freshCfg)
		}
		c := summary.Counts
		s.Store.AddEvent(store.AddEventOpts{
			Kind:   "system",
			Title:  messages.Ev("已从加密备份恢复配置"),
			Detail: fmt.Sprintf("管理员 %s 恢复：%d 台实例、%d 换班组、%d 均衡组、%d 条 DNS", user, c.Servers, c.ShiftGroups, c.BalanceGroups, c.DNSRecords),
		})
		if sessionSwapped || alwaysReissueCookie {
			if err := s.attachSessionCookies(w, r, adminUser, nil); err != nil {
				return err
			}
		}
		s.WakeScheduler()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"username": adminUser,
			"summary":  summary,
		})
		return nil
	}

	s.adminEIPGuardMutate("POST /api/v1/backup/restore", func(w http.ResponseWriter, r *http.Request, user string) error {
		return handleRestore(w, r, user, false)
	})

	s.adminEIPGuardMutate("POST /api/v1/backup/import", func(w http.ResponseWriter, r *http.Request, user string) error {
		return handleRestore(w, r, user, true)
	})

	// -- Events & SSE Stream --------------------------------------------
	s.mux.HandleFunc("GET /api/v1/events/stream", s.handleSSE)

	s.adminGET("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request, _ string) error {
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if lv, err := strconv.Atoi(raw); err == nil {
				limit = max(1, min(lv, 500))
			}
		}
		kind := r.URL.Query().Get("kind")
		level := r.URL.Query().Get("level")
		items, err := s.Store.ListEvents(limit, kind, level, 0)
		if err != nil {
			return err
		}
		if items == nil {
			items = []store.Event{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})

	// -- Unmatched /api/* & Dual-Skin SPA Fallback ----------------------
	bootFn := func() (string, string) {
		th := s.Store.GetSetting("theme", "system")
		sk := s.Store.GetSetting("skin", "classic")
		return th, sk
	}
	defaultSPA := webui.Handler(bootFn)

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			writeAPIError(w, http.StatusNotFound, "not_found", "接口不存在")
			return
		}
		if s.WebFS != nil {
			webui.HandlerWithFS(s.WebFS, bootFn).ServeHTTP(w, r)
			return
		}
		defaultSPA.ServeHTTP(w, r)
	})
}

func defaultIfEmpty(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

func (s *Server) serverLabelsMap() map[int64]string {
	list, _ := s.Store.ListServers(false)
	m := make(map[int64]string, len(list))
	for _, srv := range list {
		if srv.Label != "" {
			m[srv.ID] = srv.Label
		} else {
			m[srv.ID] = fmt.Sprintf("#%d", srv.ID)
		}
	}
	return m
}

func (s *Server) checkDDNSRecordFree(kind string, targetID int64, record string) error {
	name := strings.TrimSpace(record)
	if name == "" {
		return nil
	}
	row, err := s.Store.GetDNSRecord(name)
	if err != nil {
		return err
	}
	if row == nil {
		return store.Validationf("%s 还没在 DNS 页登记，先去 DNS 页添加", name)
	}
	if row.TargetKind != "" && !(row.TargetKind == kind && row.TargetID == targetID) {
		return store.Validationf("%s 已被其他目标绑定，先解绑再选它", name)
	}
	return nil
}

func (s *Server) bindGroupDDNSRecord(kind string, targetID int64, record string) error {
	name := strings.TrimSpace(record)
	if err := s.checkDDNSRecordFree(kind, targetID, name); err != nil {
		return err
	}
	existing, _ := s.Store.DNSRecordsOf(kind, targetID)
	for _, cur := range existing {
		if cur != name {
			_ = s.Store.UnbindDNSRecord(cur)
		}
	}
	if name != "" {
		return s.Store.BindDNSRecord(name, kind, targetID)
	}
	return nil
}
