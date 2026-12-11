package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/storage"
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

	// 2. Embedded silk.wasm must NOT be exposed publicly via /static/silk.wasm
	req = httptest.NewRequest(http.MethodGet, "/static/silk.wasm", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("silk.wasm should return 404 on /static, got %d", rec.Code)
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
	if !strings.Contains(body, "一次性引导口令") {
		t.Fatalf("expected bootstrap password change warning banner")
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token"\s+value="([a-f0-9]+)"`).FindStringSubmatch(body)
	if len(csrfMatch) != 2 {
		t.Fatalf("could not extract csrf_token from dashboard HTML")
	}
	csrfToken := csrfMatch[1]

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
}
