package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/ceozero/cdt-management-go/internal/clock"
	"github.com/ceozero/cdt-management-go/internal/config"
	"github.com/ceozero/cdt-management-go/internal/engine"
	"github.com/ceozero/cdt-management-go/internal/entrypoint"
	"github.com/ceozero/cdt-management-go/internal/messages"
	"github.com/ceozero/cdt-management-go/internal/provider/aliyun"
	"github.com/ceozero/cdt-management-go/internal/provider/cloudflare"
	"github.com/ceozero/cdt-management-go/internal/provider/notify"
	"github.com/ceozero/cdt-management-go/internal/scheduler"
	"github.com/ceozero/cdt-management-go/internal/security"
	"github.com/ceozero/cdt-management-go/internal/server"
	"github.com/ceozero/cdt-management-go/internal/store"
	"github.com/ceozero/cdt-management-go/internal/version"
)

func main() {
	cfg := config.LoadFromEnv()
	if len(os.Args) > 1 && (os.Args[1] == "healthcheck" || os.Args[1] == "--healthcheck") {
		os.Exit(runHealthcheck(cfg.ListenHost, cfg.ListenPort))
	}

	if err := entrypoint.PrepareAndDropPrivileges(cfg.DataDir, os.Getenv, os.Stdout); err != nil {
		log.Fatalf("FATAL [entrypoint] %v", err)
	}

	clk := clock.RealClock{}
	keyring := security.NewKeyring(cfg.MasterKeyPath)
	if _, err := keyring.MasterKey(); err != nil {
		log.Fatalf("FATAL [security] %v", err)
	}

	st, err := store.Open(cfg.DBPath, keyring, clk, cfg.ReconcileInterval)
	if err != nil {
		log.Fatalf("FATAL [store] %v", err)
	}
	defer func() { _ = st.Close() }()

	bootstrapAdmin(cfg, st)

	aliCli := aliyun.NewClient(cfg.HTTPTimeoutSec, cfg.DryRun, cfg.MockOpDelaySec, clk)
	cfCli := cloudflare.NewClient(cfg.HTTPTimeoutSec, cfg.DryRun, clk)
	ntfDisp := notify.NewDispatcher(cfg.Brand, cfg.HTTPTimeoutSec, clk)

	coord := engine.NewCoordinator(cfg, st, aliCli, cfCli, ntfDisp, clk)
	if savedCfg, err := st.GetSettings(); err == nil {
		coord.SyncDNSRegistry(savedCfg)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sched := scheduler.New(coord)
	sched.Start(ctx)

	apiServer := server.New(cfg, st, keyring, coord, clk)
	apiServer.OnWake = sched.TriggerWake
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           apiServer,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // 0 allows long-lived SSE /api/v1/events/stream connections
		IdleTimeout:       60 * time.Second,
	}

	srvErrCh := make(chan error, 1)
	go func() {
		log.Printf("INFO [main] %s v%s 已启动，监听 %s，数据目录 %s（dry_run=%v）",
			cfg.Brand, version.Version, cfg.ListenAddr(), cfg.DataDir, cfg.DryRun)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
		}
	}()

	select {
	case err := <-srvErrCh:
		log.Printf("ERROR [http] HTTP 监听异常退出: %v", err)
		apiServer.CloseStreams()
		sched.Stop()
	case <-ctx.Done():
		log.Printf("INFO [main] 收到退出信号，正在优雅关闭服务...")
		apiServer.CloseStreams()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		sched.Stop()
	}
}

func bootstrapAdmin(cfg config.Config, st *store.Store) {
	if st.GetSetting("initialized", "0") == "1" {
		return
	}
	if cfg.BootstrapUsername == "" || cfg.BootstrapPassword == "" {
		return
	}
	if len([]rune(cfg.BootstrapUsername)) < 3 {
		log.Printf("WARN [bootstrap] CDT_ADMIN_USERNAME 少于 3 个字符，忽略自动初始化")
		return
	}
	if len([]rune(cfg.BootstrapPassword)) < 10 {
		log.Printf("WARN [bootstrap] CDT_ADMIN_PASSWORD 少于 10 个字符，忽略自动初始化")
		return
	}
	pwHash, err := security.HashPassword(cfg.BootstrapPassword)
	if err != nil {
		log.Printf("ERROR [bootstrap] 哈希管理员密码失败: %v", err)
		return
	}
	created, err := st.InitializeAdmin(cfg.BootstrapUsername, pwHash)
	if err != nil {
		log.Printf("ERROR [bootstrap] 写入管理员账号失败: %v", err)
		return
	}
	if !created {
		return
	}
	st.AddEvent(store.AddEventOpts{
		Kind:   "system",
		Title:  messages.Ev("系统初始化完成"),
		Detail: "已自动初始化 / 管理员 " + cfg.BootstrapUsername,
	})
	log.Printf("INFO [bootstrap] 已根据环境变量创建管理员 %s", cfg.BootstrapUsername)
}

func runHealthcheck(host string, port int) int {
	probeHost := "127.0.0.1"
	if host != "" && host != "0.0.0.0" && host != "::" {
		probeHost = host
	}
	client := &http.Client{Timeout: 4 * time.Second}
	url := fmt.Sprintf("http://%s:%d/api/health", probeHost, port)
	if probeHost == "::1" {
		url = fmt.Sprintf("http://[::1]:%d/api/health", port)
	}
	resp, err := client.Get(url)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}
