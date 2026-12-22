package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/lonely06/siyuan-capture/internal/channels/telegram"
	"github.com/lonely06/siyuan-capture/internal/channels/wechat"
	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
	webassets "github.com/lonely06/siyuan-capture/web"
)

func TestWebSecurityAuthCSRFOneWayTokenAndHealth(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := &config.Config{
		BindAddr:          "127.0.0.1:0",
		DataDir:           tmp,
		Timezone:          "Asia/Shanghai",
		MaxFileBytes:      25 << 20,
		MaxVideoBytes:     50 << 20,
		MaxStagingBytes:   100 << 20,
		LongTextThreshold: 800,
	}
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	store, err := storage.Open(ctx, cfg.DBPath(), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	bootstrapPass, err := store.EnsureAdminUser(ctx, "", "")
	if err != nil || len(bootstrapPass) < 16 {
		t.Fatalf("EnsureAdminUser bootstrap failed: len=%d err=%v", len(bootstrapPass), err)
	}

	stager := media.NewTestStager(cfg.StagingDir(), cfg.MaxStagingBytes, nil, nil)
	worker := core.NewWorker(store, stager, cfg, nil, nil, nil)
	srv, err := NewServer(Deps{
		Config: cfg,
		Store:  store,
		Stager: stager,
		Worker: worker,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	h := srv.Handler()

	// 1. /health/live succeeds without auth and sets strict CSP + security headers
	req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sqlite":"ok"`) {
		t.Fatalf("/health/live failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing CSP header: %q", rec.Header().Get("Content-Security-Policy"))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("missing or unexpected security headers: %v", rec.Header())
	}

	// 2. Embedded silk.wasm and /static/ directory listing must return 404; htmx.min.js matches pinned SHA-256
	for _, blocked := range []string{"/static/silk.wasm", "/static/"} {
		req = httptest.NewRequest(http.MethodGet, blocked, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s should return 404, got %d", blocked, rec.Code)
		}
	}
	htmxBytes, err := fs.ReadFile(webassets.StaticFS, "static/htmx.min.js")
	if err != nil {
		t.Fatalf("read embedded htmx.min.js: %v", err)
	}
	htmxSum := sha256.Sum256(htmxBytes)
	if hex.EncodeToString(htmxSum[:]) != webassets.HtmxMinJSSHA256 {
		t.Fatalf("embedded htmx.min.js SHA-256 mismatch")
	}

	// 2b. Failed login 401 MUST set Content-Type: text/html before WriteHeader (for nosniff compatibility)
	badLoginForm := url.Values{"username": {"admin"}, "password": {"wrong-password-123"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(badLoginForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:12346"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("failed login should return 401 text/html, got code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// 3. Unauthenticated GET / redirects to /login
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login, got code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 4. Login with bootstrap password succeeds & sets HttpOnly SameSite=Strict cookie
	form := url.Values{"username": {"admin"}, "password": {bootstrapPass}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie missing HttpOnly/SameSite=Strict: %+v", cookies)
	}
	sessCookie := cookies[0]

	// 5. Authenticated GET / returns dashboard with CSRF token and must_change_password banner
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard failed: code=%d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "一次性引导口令") || !strings.Contains(body, "toast-viewport") {
		t.Fatalf("expected bootstrap password change warning toast")
	}
	req = httptest.NewRequest(http.MethodGet, "/static/ui.js", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /static/ui.js to return 200, got %d", rec.Code)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token"\s+value="([a-f0-9]+)"`).FindStringSubmatch(body)
	if len(csrfMatch) != 2 {
		t.Fatalf("could not extract csrf_token from dashboard HTML")
	}
	csrfToken := csrfMatch[1]

	// 未成功暂存的媒体没有重投条件，UI 和实际 POST 路由都不能将它重新入队。
	const intakeError = "模拟媒体下载未完成"
	_, err = store.EnqueueSingleMessage(ctx, storage.Message{
		ID: "failed-media", Channel: "wechat", AccountID: "mock-bot", ExternalMsgID: "failed-media",
		SenderID: "mock-user", MsgType: "file", RouteAlias: core.RouteDailyInbox,
		Status: storage.StatusFailed, LastError: intakeError,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/queue", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), intakeError) ||
		!strings.Contains(rec.Body.String(), "请在来源渠道重新发送") || strings.Contains(rec.Body.String(), "/queue/failed-media/retry") {
		t.Fatalf("失败媒体队列页面没有正确保留诊断或隐藏重试：code=%d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/queue/failed-media/retry", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	rejected, getErr := store.GetMessage(ctx, "failed-media")
	if rec.Code != http.StatusSeeOther || getErr != nil || rejected.Status != storage.StatusFailed ||
		rejected.LastError != intakeError || rejected.WriteStarted || worker.ProcessOnce(ctx) {
		t.Fatalf("实际重试端点不应重排无内容的媒体：code=%d err=%v", rec.Code, getErr)
	}

	// 6. POST /siyuan/save WITHOUT CSRF token MUST be rejected 403!
	saveForm := url.Values{"siyuan_url": {"http://siyuan:6806"}, "siyuan_token": {"super_secret_siyuan_token_9999"}}
	req = httptest.NewRequest(http.MethodPost, "/siyuan/save", strings.NewReader(saveForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF token, got %d", rec.Code)
	}

	// 7. POST /siyuan/save WITH valid CSRF saves token one-way, and GET /siyuan NEVER echoes plaintext!
	saveForm.Set("csrf_token", csrfToken)
	req = httptest.NewRequest(http.MethodPost, "/siyuan/save", strings.NewReader(saveForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 after valid save, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/siyuan", nil)
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /siyuan failed: %d", rec.Code)
	}
	syHTML := rec.Body.String()
	if strings.Contains(syHTML, "super_secret_siyuan_token_9999") {
		t.Fatalf("SECURITY VIOLATION: SiYuan API Token echoed back in /siyuan HTML!")
	}
	if !strings.Contains(syHTML, "****9999") {
		t.Fatalf("expected masked token hint ****9999 on /siyuan page")
	}

	// 8. Cross-site Origin header MUST be rejected 403 even with valid CSRF token
	req = httptest.NewRequest(http.MethodPost, "/system/backup", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example.com")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", rec.Code)
	}

	// 8b. Origin: null WITHOUT Sec-Fetch-Site: same-origin (e.g. sandboxed iframe) MUST be rejected 403
	req = httptest.NewRequest(http.MethodPost, "/system/backup", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Origin: null without Sec-Fetch-Site: same-origin, got %d", rec.Code)
	}

	// 8c. Origin: null WITH Sec-Fetch-Site: same-origin + valid CSRF MUST succeed (privacy-mode browser compatibility)
	req = httptest.NewRequest(http.MethodPost, "/siyuan/save", strings.NewReader(saveForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on Origin: null with Sec-Fetch-Site: same-origin, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 8d. Same-origin Origin matching Host + valid CSRF MUST succeed
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/siyuan/save", strings.NewReader(saveForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:8090")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on matching Origin, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 9. Valid backup request succeeds and writes .tar.gz in backups dir
	req = httptest.NewRequest(http.MethodPost, "/system/backup", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("backup failed: code=%d", rec.Code)
	}
	matches, _ := filepath.Glob(filepath.Join(cfg.BackupsDir(), "siyuan-capture-backup-*.tar.gz"))
	if len(matches) != 1 {
		t.Fatalf("expected 1 backup archive, found %v", matches)
	}

	// 10. PIN entry state must pause 2s HTMX outerHTML polling so user input is never wiped
	var pinBuf strings.Builder
	if err := srv.partials.ExecuteTemplate(&pinBuf, "wechat_qr_panel", map[string]any{
		"BindSnap": wechat.BindingSnapshot{
			State:    wechat.BindStateNeedPIN,
			Active:   true,
			NeedsPIN: true,
		},
		"CSRFToken": csrfToken,
	}); err != nil {
		t.Fatalf("render wechat_qr_panel need_pin: %v", err)
	}
	if strings.Contains(pinBuf.String(), `hx-trigger="every 2s"`) {
		t.Fatalf("QR partial MUST pause 2s polling while NeedsPIN=true to preserve PIN input: %s", pinBuf.String())
	}

	// 11. Logout MUST include Secure=true when clearing __Host-syc_session per RFC 6265bis
	req = httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("logout failed: code=%d", rec.Code)
	}
	var hostCookieClearedSecure bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieNameHost && c.MaxAge < 0 && c.Secure {
			hostCookieClearedSecure = true
		}
	}
	if !hostCookieClearedSecure {
		t.Fatalf("expected %s logout cookie to have MaxAge<0 and Secure=true, got %+v", cookieNameHost, rec.Result().Cookies())
	}
}

func TestHealthReadySeparatesNotebookAndWeChatFromLiveness(t *testing.T) {
	ctx := context.Background()
	cfg := &config.Config{DataDir: t.TempDir()}
	store, err := storage.Open(ctx, cfg.DBPath(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/api/system/version":
			data = "3.9.0"
		case "/api/system/bootProgress":
			data = map[string]int{"progress": 100}
		case "/api/notebook/lsNotebooks":
			data = map[string]any{"notebooks": []map[string]any{
				{"id": "open", "name": "测试笔记本", "closed": false},
				{"id": "closed", "name": "已关闭", "closed": true},
			}}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
	}))
	defer mock.Close()
	factory := func(rt config.RuntimeSettings) (*siyuan.Client, error) {
		return siyuan.NewClientWithHTTPClient(rt.SiYuanURL, rt.SiYuanToken, mock.Client()), nil
	}
	worker := core.NewWorker(store, nil, cfg, factory, nil, nil)
	srv, err := NewServer(Deps{Config: cfg, Store: store, Worker: worker, NewSiYuan: factory})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, notebookID string
		wantReady        bool
	}{
		{"未选择目标", "", false},
		{"笔记本不存在", "missing", false},
		{"笔记本已关闭", "closed", false},
		{"笔记本可写但微信未绑定", "open", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := config.DefaultRuntimeSettings(cfg)
			rt.SiYuanURL, rt.NotebookID = mock.URL, tc.notebookID
			if err := store.SaveRuntimeSettings(ctx, rt, false, false); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/live", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("外部组件状态不能影响活性检查：%d", rec.Code)
			}
			rec = httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
			var got struct {
				Ready              bool  `json:"ready"`
				WeChatCaptureReady *bool `json:"wechat_capture_ready"`
				Components         map[string]struct {
					OK     bool   `json:"ok"`
					Status string `json:"status"`
				} `json:"components"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			wantCode := http.StatusServiceUnavailable
			if tc.wantReady {
				wantCode = http.StatusOK
			}
			if rec.Code != wantCode || got.Ready != tc.wantReady || got.Components["siyuan"].OK != tc.wantReady ||
				got.WeChatCaptureReady == nil || *got.WeChatCaptureReady || got.Components["wechat"].Status != "unbound" {
				t.Fatalf("就绪探针没有区分笔记本、微信和本地活性：code=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRejectedDestinationSaveDoesNotContactCandidate(t *testing.T) {
	ctx := context.Background()
	cfg := &config.Config{DataDir: t.TempDir()}
	store, err := storage.Open(ctx, cfg.DBPath(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	rt := config.DefaultRuntimeSettings(cfg)
	rt.SiYuanURL, rt.NotebookID = "http://original.test", "notebook"
	if err := store.SaveRuntimeSettings(ctx, rt, false, false); err != nil {
		t.Fatal(err)
	}
	_, err = store.EnqueueSingleMessage(ctx, storage.Message{
		ID: "ambiguous", Channel: "web", ExternalMsgID: "ambiguous", ContentText: "模拟正文",
		Status: storage.StatusUncertain, WriteStarted: true, SiYuanBlockID: "20261218120000-block01",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var clientCalls int
	s := Server{cfg: cfg, store: store, newSiYuan: func(config.RuntimeSettings) (*siyuan.Client, error) {
		clientCalls++
		return nil, nil
	}}
	form := url.Values{"siyuan_url": {"http://candidate.test"}, "notebook_id": {"notebook"}}
	req := httptest.NewRequest(http.MethodPost, "/siyuan/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.handleSiYuanSave(rec, req, nil)
	got, err := store.LoadRuntimeSettings(ctx, cfg)
	if rec.Code != http.StatusSeeOther || err != nil || got.SiYuanURL != rt.SiYuanURL || clientCalls != 0 {
		t.Fatalf("拒绝切换时不得联系候选地址：code=%d clientCalls=%d err=%v", rec.Code, clientCalls, err)
	}
}

func TestTelegramChannelsUIProtectionAndHealthReady(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := &config.Config{DataDir: tmp, Timezone: "Asia/Shanghai"}
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(ctx, cfg.DBPath(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	bootstrapPass, err := store.EnsureAdminUser(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}

	const secretTGToken = "123456789:AAH_web_test_secret_token_8888"
	const secretProxyURL = "socks5://proxyuser:proxypass999@127.0.0.1:1080"

	tgMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/bot" + secretTGToken + "/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"id": 123456789, "is_bot": true, "username": "mock_tg_bot"}})
		case "/bot" + secretTGToken + "/getWebhookInfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"url": ""}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
		}
	}))
	defer tgMock.Close()

	tgMonitor := telegram.NewMonitor(func(proxyURL string) (*telegram.Client, error) {
		return telegram.NewTestClient(tgMock.URL, tgMock.Client()), nil
	}, store, nil, cfg, telegram.MonitorHooks{}, nil)

	stager := media.NewTestStager(cfg.StagingDir(), 50<<20, nil, nil)
	worker := core.NewWorker(store, stager, cfg, nil, nil, nil)
	srv, err := NewServer(Deps{Config: cfg, Store: store, Stager: stager, Worker: worker, TgMonitor: tgMonitor})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Login to obtain session cookie & CSRF token
	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {bootstrapPass}}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.RemoteAddr = "127.0.0.1:22222"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	sessCookie := loginRec.Result().Cookies()[0]

	dashReq := httptest.NewRequest(http.MethodGet, "/", nil)
	dashReq.AddCookie(sessCookie)
	dashRec := httptest.NewRecorder()
	h.ServeHTTP(dashRec, dashReq)
	csrfToken := regexp.MustCompile(`name="csrf_token"\s+value="([a-f0-9]+)"`).FindStringSubmatch(dashRec.Body.String())[1]

	// 1. 拒绝非数字 @username 白名单输入
	badForm := url.Values{
		"csrf_token":     {csrfToken},
		"telegram_token": {secretTGToken},
		"allowed_users":  {"@not_a_numeric_id"},
	}
	req := httptest.NewRequest(http.MethodPost, "/channels/telegram/save", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("expected flash error for non-numeric Telegram user ID, got code=%d loc=%s", rec.Code, rec.Header().Get("Location"))
	}

	// 2. 合法保存 Token + 带密码代理 + 数字白名单（暂不启动轮询）
	okForm := url.Values{
		"csrf_token":     {csrfToken},
		"telegram_token": {secretTGToken},
		"telegram_proxy": {secretProxyURL},
		"allowed_users":  {"10001"},
		"allowed_chats":  {"-100123456"},
	}
	req = httptest.NewRequest(http.MethodPost, "/channels/telegram/save", strings.NewReader(okForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "ok=") {
		t.Fatalf("expected ok flash on valid telegram save, got code=%d loc=%s", rec.Code, rec.Header().Get("Location"))
	}

	// 3. 测试连接 getMe
	testReq := httptest.NewRequest(http.MethodPost, "/channels/telegram/test", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
	testReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testReq.AddCookie(sessCookie)
	testRec := httptest.NewRecorder()
	h.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusSeeOther || !strings.Contains(testRec.Header().Get("Location"), "mock_tg_bot") {
		t.Fatalf("expected mock_tg_bot in test flash, got code=%d loc=%s", testRec.Code, testRec.Header().Get("Location"))
	}

	// 4. GET /channels 绝不能回显明文 Bot Token 或代理密码，且应展示掩码
	chReq := httptest.NewRequest(http.MethodGet, "/channels", nil)
	chReq.AddCookie(sessCookie)
	chRec := httptest.NewRecorder()
	h.ServeHTTP(chRec, chReq)
	html := chRec.Body.String()
	for _, leaked := range []string{secretTGToken, "AAH_web_test_secret_token", "proxypass999", "proxyuser:"} {
		if strings.Contains(html, leaked) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked in /channels HTML", leaked)
		}
	}
	if !strings.Contains(html, "****8888") || !strings.Contains(html, "socks5://****@127.0.0.1:1080") {
		t.Fatalf("expected masked Telegram token and proxy in /channels HTML")
	}

	// 5. /health/ready 包含 telegram_capture_ready 与 components.telegram
	hrRec := httptest.NewRecorder()
	h.ServeHTTP(hrRec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if !strings.Contains(hrRec.Body.String(), `"telegram_capture_ready":false`) || !strings.Contains(hrRec.Body.String(), `"telegram":{`) {
		t.Fatalf("unexpected /health/ready telegram fields: %s", hrRec.Body.String())
	}
}
