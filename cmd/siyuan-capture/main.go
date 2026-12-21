package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lonely06/siyuan-capture/internal/channels/telegram"
	"github.com/lonely06/siyuan-capture/internal/channels/wechat"
	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/storage"
	"github.com/lonely06/siyuan-capture/internal/web"
)

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = strings.ToLower(strings.TrimSpace(os.Args[1]))
	}

	switch cmd {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "siyuan-capture fatal: %v\n", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := runHealthcheck(); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
	case "backup":
		if err := runBackupCLI(); err != nil {
			fmt.Fprintf(os.Stderr, "backup failed: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Printf("%s v%s\n", config.AppName, config.AppVersion)
	default:
		fmt.Fprintf(os.Stderr, "usage: %s [serve|healthcheck|backup|version]\n", config.AppName)
		os.Exit(2)
	}
}

func runHealthcheck() error {
	bindAddr := strings.TrimSpace(os.Getenv("SIYUAN_CAPTURE_BIND_ADDR"))
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8090"
	}
	host, port, err := net.SplitHostPort(bindAddr)
	if err != nil || port == "" {
		host = "127.0.0.1"
		port = "8090"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	probeURL := fmt.Sprintf("http://%s/health/live", net.JoinHostPort(host, port))
	// Explicitly disable Proxy so container HTTP_PROXY env vars never hijack local health probes.
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get(probeURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

func runBackupCLI() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.EnsureDirs(); err != nil {
		return err
	}
	secrets, err := security.NewSecretBox(cfg.MasterKey)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	store, err := storage.Open(ctx, cfg.DBPath(), secrets)
	if err != nil {
		return err
	}
	defer store.Close(context.Background())

	path, err := store.CreateConsistentBackup(ctx, cfg.StagingDir(), cfg.BackupsDir(), 10)
	if err != nil {
		return err
	}
	fmt.Printf("consistent backup created: %s\n", path)
	return nil
}

func runServe() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if err := cfg.EnsureDirs(); err != nil {
		return fmt.Errorf("ensure data dirs: %w", err)
	}

	logger := initLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	// Acquire single-instance exclusive file lock (/data/capture.lock)
	lock, err := security.AcquireFileLock(cfg.LockPath())
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	secrets, err := security.NewSecretBox(cfg.MasterKey)
	if err != nil {
		return fmt.Errorf("init secret box: %w", err)
	}

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	store, err := storage.Open(rootCtx, cfg.DBPath(), secrets)
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if closeErr := store.Close(shutdownCtx); closeErr != nil {
			logger.Error("close sqlite store error", "err", closeErr)
		}
	}()

	// Initialize administrator password (never uses a static default!)
	bootstrapPass, err := store.EnsureAdminUser(rootCtx, cfg.AdminPassword, cfg.AdminPasswordHash)
	if err != nil {
		return fmt.Errorf("ensure admin user: %w", err)
	}
	if bootstrapPass != "" {
		// Printed once directly to stderr/stdout for operator initial setup (not stored in plaintext!)
		fmt.Fprintf(os.Stderr, "\n==================================================================\n")
		fmt.Fprintf(os.Stderr, " siyuan-capture 首次启动一次性引导登录口令（仅展示一次）\n")
		fmt.Fprintf(os.Stderr, " 管理员账号: admin\n")
		fmt.Fprintf(os.Stderr, " 初始口令  : %s\n", bootstrapPass)
		fmt.Fprintf(os.Stderr, " 登录后请立即前往「队列与维护」修改为个人密码。\n")
		fmt.Fprintf(os.Stderr, "==================================================================\n\n")
	}

	// Initialize wazero SILK->WAV sandbox transcoder (verifies pinned SHA-256 of embedded silk.wasm)
	silkTranscoder, err := media.NewSilkTranscoder()
	if err != nil {
		return fmt.Errorf("init silk wasm transcoder: %w", err)
	}
	silkTranscoder.SetMaxInputBytes(int(cfg.MaxVoiceBytes))
	stager := media.NewStager(cfg.StagingDir(), cfg.MaxStagingBytes, silkTranscoder)

	// Initialize core worker
	worker := core.NewWorker(store, stager, cfg, nil, nil, logger)

	// Initialize WeChat ClawBot client, interactive QR/PIN binder, and long-polling monitor
	wxClient := wechat.NewClient()
	wxMonitor := wechat.NewMonitor(wxClient, store, stager, cfg, wechat.MonitorHooks{
		LoadSettings: func(ctx context.Context) (config.RuntimeSettings, error) {
			return store.LoadRuntimeSettings(ctx, cfg)
		},
		RouteText:     core.RouteText,
		FormatStatus:  worker.FormatStatusText,
		FormatHelp:    core.FormatHelpText,
		NotifyNewWork: worker.Wake,
	}, logger)
	worker.SetReplySender(wxMonitor)

	tgMonitor := telegram.NewMonitor(nil, store, stager, cfg, telegram.MonitorHooks{
		LoadSettings: func(ctx context.Context) (config.RuntimeSettings, error) {
			return store.LoadRuntimeSettings(ctx, cfg)
		},
		RouteText:     core.RouteText,
		FormatStatus:  worker.FormatStatusText,
		FormatHelp:    core.FormatHelpText,
		NotifyNewWork: worker.Wake,
	}, logger)
	worker.RegisterChannelReplySender("telegram", tgMonitor)

	wxBinder := wechat.NewBindingManager(wxClient, store, logger, func(acc storage.WeChatAccount) {
		wxMonitor.StartAccount(rootCtx, acc)
	})

	// Build SSR + HTMX web server
	webSrv, err := web.NewServer(web.Deps{
		Config:    cfg,
		Store:     store,
		Stager:    stager,
		Worker:    worker,
		WxBinder:  wxBinder,
		WxMonitor: wxMonitor,
		TgMonitor: tgMonitor,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("init web server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.BindAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Start background subsystems under rootCtx
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		worker.Run(rootCtx)
	}()

	if err := wxMonitor.StartIfBound(rootCtx); err != nil {
		logger.Warn("start persisted wechat monitor warning", "err", err)
	}
	if err := tgMonitor.StartIfEnabled(rootCtx); err != nil {
		logger.Warn("start persisted telegram monitor warning", "err", err)
	}

	// Start HTTP server
	httpErrCh := make(chan error, 1)
	go func() {
		logger.Info("siyuan-capture started",
			"version", config.AppVersion,
			"bind_addr", cfg.BindAddr,
			"data_dir", cfg.DataDir,
			"master_key_enabled", secrets.HasMasterKey())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErrCh <- err
		}
		close(httpErrCh)
	}()

	var serveErr error
	select {
	case <-rootCtx.Done():
		logger.Info("shutdown signal received, starting graceful shutdown")
	case err := <-httpErrCh:
		if err != nil {
			serveErr = fmt.Errorf("http server error: %w", err)
			logger.Error("http server stopped unexpectedly, shutting down subsystems", "err", err)
		}
		stopSignals()
	}

	// Graceful shutdown sequence (runs on BOTH signal and unexpected HTTP error before closing SQLite):
	// 1. Cancel WeChat binding + long-polling (with best-effort 2s notifyStop) and Telegram polling
	wxBinder.Cancel()
	wxMonitor.Stop()
	tgMonitor.Stop()

	// 2. Stop accepting new HTTP requests
	httpShutdownCtx, cancelHTTP := context.WithTimeout(context.Background(), 5*time.Second)
	_ = httpServer.Shutdown(httpShutdownCtx)
	cancelHTTP()

	// 3. Wait for in-flight single SiYuan write to settle cleanly before closing SQLite
	wg.Wait()

	// 4. SQLite WAL TRUNCATE checkpoint & lock release run via defers
	logger.Info("siyuan-capture stopped cleanly")
	return serveErr
}

func initLogger(levelStr string) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	jsonHandler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	return slog.New(security.NewRedactingHandler(jsonHandler))
}
