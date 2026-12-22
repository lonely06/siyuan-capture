package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/channels/telegram"
	"github.com/lonely06/siyuan-capture/internal/channels/wechat"
	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
	webassets "github.com/lonely06/siyuan-capture/web"
)

const (
	sessionTTL         = 7 * 24 * time.Hour
	sessionIdleTimeout = 12 * time.Hour
	cookieNamePlain    = "syc_session"
	cookieNameHost     = "__Host-syc_session"
)

// Server serves the SSR + HTMX Admin UI and health probes using stdlib net/http.ServeMux.
type Server struct {
	cfg       *config.Config
	store     *storage.Store
	stager    *media.Stager
	worker    *core.Worker
	wxBinder  *wechat.BindingManager
	wxMonitor *wechat.Monitor
	tgMonitor *telegram.Monitor
	newSiYuan core.SiYuanClientFactory
	limiter   *security.LoginRateLimiter
	logger    *slog.Logger

	pages     map[string]*template.Template
	partials  *template.Template
	loginTmpl *template.Template
	mux       *http.ServeMux
}

// Deps bundles dependencies required by the Web server.
type Deps struct {
	Config    *config.Config
	Store     *storage.Store
	Stager    *media.Stager
	Worker    *core.Worker
	WxBinder  *wechat.BindingManager
	WxMonitor *wechat.Monitor
	TgMonitor *telegram.Monitor
	NewSiYuan core.SiYuanClientFactory
	Logger    *slog.Logger
}

// NewServer constructs the configured HTTP handler with templates, embedded static assets, and security middleware.
func NewServer(d Deps) (*Server, error) {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.NewSiYuan == nil {
		d.NewSiYuan = func(rt config.RuntimeSettings) (*siyuan.Client, error) {
			ca := ""
			if d.Config != nil {
				ca = d.Config.SiYuanCACertFile
			}
			return siyuan.NewClient(rt.SiYuanURL, rt.SiYuanToken, ca)
		}
	}

	funcMap := template.FuncMap{
		"formatTime": func(t time.Time, tzName string) string {
			if t.IsZero() {
				return "-"
			}
			loc, err := time.LoadLocation(tzName)
			if err != nil {
				loc = time.UTC
			}
			return t.In(loc).Format("01-02 15:04:05")
		},
		"truncate": func(s string, maxRunes int) string {
			s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
			r := []rune(s)
			if len(r) <= maxRunes {
				return s
			}
			return string(r[:maxRunes]) + "…"
		},
		"statusClass": func(status string) string {
			switch status {
			case storage.StatusCompleted:
				return "badge-ok"
			case storage.StatusPending, storage.StatusProcessing, storage.StatusRetrying:
				return "badge-warn"
			case storage.StatusFailed, storage.StatusUncertain:
				return "badge-err"
			default:
				return "badge-muted"
			}
		},
		"statusLabel": func(status string) string {
			switch status {
			case storage.StatusCompleted:
				return "已归档"
			case storage.StatusPending:
				return "待处理"
			case storage.StatusProcessing:
				return "投递中"
			case storage.StatusRetrying:
				return "重试中"
			case storage.StatusUncertain:
				return "待核对"
			case storage.StatusFailed:
				return "失败"
			default:
				return status
			}
		},
		"channelLabel": func(ch string) string {
			switch ch {
			case "wechat":
				return "微信"
			case "telegram":
				return "Telegram"
			case "web":
				return "网页快记"
			case "siyuan":
				return "思源"
			case "system":
				return "系统"
			case "queue":
				return "队列"
			default:
				return ch
			}
		},
		"replyLabel": func(rs string) string {
			switch rs {
			case storage.ReplySent:
				return "已回执"
			case storage.ReplyPending:
				return "待回执"
			case storage.ReplySkipped:
				return "免回执"
			case storage.ReplyFailed:
				return "回执失败"
			default:
				return rs
			}
		},
		"msgTypeLabel": func(mt string) string {
			switch mt {
			case "text":
				return "文本"
			case "link":
				return "链接"
			case "image":
				return "图片"
			case "voice":
				return "语音"
			case "video":
				return "视频"
			case "file":
				return "文件"
			case "mixed":
				return "图文混合"
			default:
				return mt
			}
		},
		"previewMonthPath": func(rt config.RuntimeSettings) string {
			segs := core.BuildTargetSegments(rt, core.RouteDailyInbox, time.Now().UTC())
			return strings.Join(segs, " / ")
		},
		"todayHeading": func(tzName string) string {
			loc, err := time.LoadLocation(tzName)
			if err != nil {
				loc = time.UTC
			}
			return "## " + time.Now().In(loc).Format("2006-01-02")
		},
		"addInt": func(a, b int) int {
			return a + b
		},
		"formatBytes": func(n int64) string {
			switch {
			case n >= 1<<20:
				return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
			case n >= 1<<10:
				return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
			default:
				return fmt.Sprintf("%d B", n)
			}
		},
	}

	loginTmpl, err := template.New("login.html").Funcs(funcMap).ParseFS(webassets.TemplateFS, "templates/login.html")
	if err != nil {
		return nil, fmt.Errorf("parse login template: %w", err)
	}
	partials, err := template.New("partials").Funcs(funcMap).ParseFS(webassets.TemplateFS, "templates/wechat_qr_partial.html")
	if err != nil {
		return nil, fmt.Errorf("parse partial templates: %w", err)
	}

	pages := make(map[string]*template.Template)
	pageDefs := map[string][]string{
		"dashboard": {"templates/base.html", "templates/dashboard.html"},
		"channels":  {"templates/base.html", "templates/wechat_qr_partial.html", "templates/channels.html"},
		"siyuan":    {"templates/base.html", "templates/siyuan.html"},
		"queue":     {"templates/base.html", "templates/queue.html"},
	}
	for name, files := range pageDefs {
		t, err := template.New("base.html").Funcs(funcMap).ParseFS(webassets.TemplateFS, files...)
		if err != nil {
			return nil, fmt.Errorf("parse page %s templates: %w", name, err)
		}
		pages[name] = t
	}

	s := &Server{
		cfg:       d.Config,
		store:     d.Store,
		stager:    d.Stager,
		worker:    d.Worker,
		wxBinder:  d.WxBinder,
		wxMonitor: d.WxMonitor,
		tgMonitor: d.TgMonitor,
		newSiYuan: d.NewSiYuan,
		limiter:   security.NewLoginRateLimiter(5*time.Minute, 5, 20),
		logger:    d.Logger,
		pages:     pages,
		partials:  partials,
		loginTmpl: loginTmpl,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the root HTTP handler wrapped with security headers.
func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

func (s *Server) registerRoutes() {
	// Public health probes (no auth required for container HEALTHCHECK)
	s.mux.HandleFunc("GET /health/live", s.handleHealthLive)
	s.mux.HandleFunc("GET /health/ready", s.handleHealthReady)

	// Embedded static assets (block directory listing and silk.wasm from public web serving — internal only!)
	staticSub, _ := fs.Sub(webassets.StaticFS, "static")
	staticServer := http.FileServer(http.FS(staticSub))
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimSpace(r.URL.Path)
		if p == "" || p == "." || strings.HasSuffix(p, "/") || strings.HasSuffix(strings.ToLower(p), ".wasm") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		staticServer.ServeHTTP(w, r)
	})))

	// Auth routes
	s.mux.HandleFunc("GET /login", s.handleLoginGet)
	s.mux.HandleFunc("POST /login", s.handleLoginPost)
	s.mux.HandleFunc("POST /logout", s.requireAuth(s.handleLogoutPost))

	// 4 Core Admin Views + Actions (all protected by session + CSRF + Origin checks)
	s.mux.HandleFunc("GET /{$}", s.requireAuth(s.handleDashboard))
	s.mux.HandleFunc("POST /capture", s.requireAuth(s.handleQuickCapture))

	s.mux.HandleFunc("GET /channels", s.requireAuth(s.handleChannels))
	s.mux.HandleFunc("GET /channels/wechat/qr-panel", s.requireAuth(s.handleWeChatQRPanel))
	s.mux.HandleFunc("POST /channels/wechat/bind/start", s.requireAuth(s.handleWeChatBindStart))
	s.mux.HandleFunc("POST /channels/wechat/bind/pin", s.requireAuth(s.handleWeChatBindPIN))
	s.mux.HandleFunc("POST /channels/wechat/bind/cancel", s.requireAuth(s.handleWeChatBindCancel))
	s.mux.HandleFunc("POST /channels/wechat/unbind", s.requireAuth(s.handleWeChatUnbind))
	s.mux.HandleFunc("POST /channels/wechat/whitelist", s.requireAuth(s.handleWeChatWhitelist))

	s.mux.HandleFunc("POST /channels/telegram/save", s.requireAuth(s.handleTelegramSave))
	s.mux.HandleFunc("POST /channels/telegram/test", s.requireAuth(s.handleTelegramTest))
	s.mux.HandleFunc("POST /channels/telegram/toggle", s.requireAuth(s.handleTelegramToggle))

	s.mux.HandleFunc("GET /siyuan", s.requireAuth(s.handleSiYuanPage))
	s.mux.HandleFunc("POST /siyuan/save", s.requireAuth(s.handleSiYuanSave))
	s.mux.HandleFunc("POST /siyuan/test", s.requireAuth(s.handleSiYuanTest))
	s.mux.HandleFunc("POST /siyuan/init-inbox", s.requireAuth(s.handleSiYuanInitInbox))

	s.mux.HandleFunc("GET /queue", s.requireAuth(s.handleQueuePage))
	s.mux.HandleFunc("POST /queue/{id}/retry", s.requireAuth(s.handleQueueRetry))
	s.mux.HandleFunc("POST /queue/{id}/reconcile", s.requireAuth(s.handleQueueReconcile))
	s.mux.HandleFunc("POST /queue/{id}/confirm", s.requireAuth(s.handleQueueConfirm))
	s.mux.HandleFunc("POST /queue/{id}/abandon", s.requireAuth(s.handleQueueAbandon))

	s.mux.HandleFunc("POST /system/backup", s.requireAuth(s.handleSystemBackup))
	s.mux.HandleFunc("POST /system/password", s.requireAuth(s.handleSystemPassword))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess *storage.Session)

func (s *Server) requireAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.currentSession(r)
		if sess == nil {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		// Clean up any multipart temp files created under /tmp before the handler returns.
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		// Enforce CSRF + Origin/Sec-Fetch-Site validation on ALL state-changing methods!
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if err := s.validateOrigin(r); err != nil {
				http.Error(w, "Forbidden: "+err.Error(), http.StatusForbidden)
				return
			}
			ok, tooLarge := s.validateCSRF(w, r, sess)
			if tooLarge {
				http.Error(w, "Payload Too Large: uploaded file exceeds configured size limit", http.StatusRequestEntityTooLarge)
				return
			}
			if !ok {
				http.Error(w, "Forbidden: invalid or missing CSRF token", http.StatusForbidden)
				return
			}
		}

		next(w, r, sess)
	}
}

func (s *Server) useSecureCookie(r *http.Request) bool {
	if s.cfg != nil && s.cfg.SecureCookie {
		return true
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) cookieName(r *http.Request) string {
	if s.useSecureCookie(r) {
		return cookieNameHost
	}
	return cookieNamePlain
}

func (s *Server) currentSession(r *http.Request) *storage.Session {
	for _, name := range []string{cookieNameHost, cookieNamePlain} {
		c, err := r.Cookie(name)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			continue
		}
		sess, err := s.store.GetSession(r.Context(), c.Value, sessionIdleTimeout)
		if err == nil && sess != nil {
			return sess
		}
	}
	return nil
}

func (s *Server) validateOrigin(r *http.Request) error {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" && sfs != "none" {
		return fmt.Errorf("cross-site request blocked (Sec-Fetch-Site=%s)", sfs)
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.EqualFold(origin, "null") {
			// Browsers or privacy extensions may send Origin: null on form POSTs;
			// allow only when the browser explicitly attests Sec-Fetch-Site: same-origin.
			if sfs == "same-origin" {
				return nil
			}
			return fmt.Errorf("origin mismatch")
		}
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("origin mismatch")
		}
	}
	return nil
}

func (s *Server) validateCSRF(w http.ResponseWriter, r *http.Request, sess *storage.Session) (ok bool, tooLarge bool) {
	if hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token")); hdr != "" {
		return security.ConstantTimeEqual(hdr, sess.CSRFToken), false
	}
	// Limit request body before parsing form/multipart
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		maxUpload := int64(60 << 20)
		if s.cfg != nil && s.cfg.MaxVideoBytes > 0 {
			maxUpload = s.cfg.MaxVideoBytes + (10 << 20)
		}
		if rt, err := s.store.LoadRuntimeSettings(r.Context(), s.cfg); err == nil {
			if rtMax := maxInt64(rt.MaxVideoBytes, rt.MaxFileBytes) + (10 << 20); rtMax > maxUpload {
				maxUpload = rtMax
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return false, true
			}
			return false, false
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return false, true
			}
			return false, false
		}
	}
	tok := strings.TrimSpace(r.FormValue("csrf_token"))
	return tok != "" && security.ConstantTimeEqual(tok, sess.CSRFToken), false
}

func (s *Server) handleHealthLive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := s.store.Ping(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "unhealthy", "sqlite": "error"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "sqlite": "ok", "version": config.AppVersion})
}

func (s *Server) handleHealthReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	dbOK := s.store.Ping(r.Context()) == nil
	syOK, syVer, syDetail := s.worker.CheckSiYuanLive(r.Context())
	wxState := wechat.MonitorState{Status: "unbound"}
	if s.wxMonitor != nil {
		wxState = s.wxMonitor.State()
	}
	tgState := telegram.MonitorState{Status: "unconfigured"}
	if s.tgMonitor != nil {
		tgState = s.tgMonitor.State()
	}
	pending, _ := s.store.CountPendingQueue(r.Context())

	// HTTP 就绪表示手动快记可投递；微信与 Telegram 为独立采集入口，依据近期实际轮询应答判断。
	ready := dbOK && syOK
	now := time.Now()
	wxReady := wxState.IntakeReady(now)
	tgReady := tgState.IntakeReady(now)
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ready":                  ready,
		"wechat_capture_ready":   ready && wxReady,
		"telegram_capture_ready": ready && tgReady,
		"components": map[string]any{
			"sqlite":   map[string]any{"ok": dbOK},
			"siyuan":   map[string]any{"ok": syOK, "version": syVer, "detail": syDetail},
			"wechat":   map[string]any{"ok": wxReady, "status": wxState.Status, "running": wxState.Running},
			"telegram": map[string]any{"ok": tgReady, "status": tgState.Status, "running": tgState.Running},
		},
		"queue_pending": pending,
	})
}

func (s *Server) renderPage(w http.ResponseWriter, page string, data any) {
	tmpl, ok := s.pages[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.logger.Error("render page template failed", "page", page, "err", err)
		http.Error(w, "internal template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func redirectWithFlash(w http.ResponseWriter, r *http.Request, targetPath, okMsg, errMsg string) {
	u, err := url.Parse(targetPath)
	if err != nil {
		http.Redirect(w, r, targetPath, http.StatusSeeOther)
		return
	}
	q := u.Query()
	if okMsg != "" {
		q.Set("ok", okMsg)
	}
	if errMsg != "" {
		q.Set("err", errMsg)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
