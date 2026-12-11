package security

import (
	"bytes"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestArgon2idPasswordHashing(t *testing.T) {
	hash, err := HashPassword("SiyuanCapture#2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}
	ok, err := VerifyPassword("SiyuanCapture#2026", hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid failed: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong should be false: ok=%v err=%v", ok, err)
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatalf("expected error for <8 char password")
	}
	if err := ValidatePasswordHash(hash); err != nil {
		t.Fatalf("ValidatePasswordHash valid failed: %v", err)
	}
	if err := ValidatePasswordHash("truncated_from_unescaped_compose"); err == nil {
		t.Fatalf("ValidatePasswordHash should reject malformed PHC hash")
	}
}

func TestSecretBoxWithAndWithoutMasterKey(t *testing.T) {
	// Without external MASTER_KEY: honest plaintext storage
	plainBox, err := NewSecretBox("")
	if err != nil {
		t.Fatalf("NewSecretBox empty: %v", err)
	}
	if plainBox.HasMasterKey() {
		t.Fatalf("expected HasMasterKey=false")
	}
	sealedPlain, err := plainBox.Seal("aad1", "secret-val")
	if err != nil || !strings.HasPrefix(sealedPlain, "plain:") {
		t.Fatalf("unexpected plain seal: %q err=%v", sealedPlain, err)
	}
	openedPlain, err := plainBox.Open("aad1", sealedPlain)
	if err != nil || openedPlain != "secret-val" {
		t.Fatalf("plain open failed: %q err=%v", openedPlain, err)
	}

	// With external MASTER_KEY: AES-256-GCM + AAD binding
	encBox, err := NewSecretBox("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewSecretBox key: %v", err)
	}
	if !encBox.HasMasterKey() {
		t.Fatalf("expected HasMasterKey=true")
	}
	sealed, err := encBox.Seal("setting:siyuan_token", "tok_live_12345")
	if err != nil || !strings.HasPrefix(sealed, "enc:v1:") || strings.Contains(sealed, "tok_live_12345") {
		t.Fatalf("unexpected encrypted seal: %q err=%v", sealed, err)
	}
	opened, err := encBox.Open("setting:siyuan_token", sealed)
	if err != nil || opened != "tok_live_12345" {
		t.Fatalf("decrypt valid failed: %q err=%v", opened, err)
	}
	// Wrong AAD must fail
	if _, err := encBox.Open("setting:other_key", sealed); err == nil {
		t.Fatalf("expected AAD mismatch failure")
	}
	// Opening encrypted value without MASTER_KEY must fail
	if _, err := plainBox.Open("setting:siyuan_token", sealed); err == nil {
		t.Fatalf("expected failure opening encrypted value without master key")
	}
	// Malformed nonce length MUST return an error instead of panicking inside cipher.GCM
	if _, err := encBox.Open("setting:siyuan_token", "enc:v1:AAAA:AAAA"); err == nil {
		t.Fatalf("expected error on invalid GCM nonce length")
	}
}

func TestSSRFValidation(t *testing.T) {
	validURLs := []string{
		"https://ilinkai.weixin.qq.com/ilink/bot/getupdates",
		"https://novac2c.cdn.weixin.qq.com/c2c/download?encrypted_query_param=abc",
		"https://sz.ilinkai.weixin.qq.com/path",
	}
	for _, u := range validURLs {
		if _, err := ValidateWeChatURL(u); err != nil {
			t.Fatalf("expected valid WeChat URL %q, got err: %v", u, err)
		}
	}

	blockedURLs := []string{
		"http://ilinkai.weixin.qq.com/path",
		"https://127.0.0.1/c2c/download",
		"https://192.168.1.1/admin",
		"https://evil-weixin.qq.com/x",
		"https://weixin.qq.com.evil.com/x",
		"https://user:pass@ilinkai.weixin.qq.com/x",
		"https://ilinkai.weixin.qq.com:8443/x",
		"file:///etc/passwd",
	}
	for _, u := range blockedURLs {
		if _, err := ValidateWeChatURL(u); err == nil {
			t.Fatalf("expected SSRF block on %q, but succeeded", u)
		}
	}

	blockedIPs := []string{"127.0.0.1", "10.0.0.1", "172.16.5.1", "192.168.1.10", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"}
	for _, ipStr := range blockedIPs {
		if !IsBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected IP %s to be blocked", ipStr)
		}
	}
	if IsBlockedIP(net.ParseIP("1.1.1.1")) {
		t.Fatalf("public IP 1.1.1.1 should not be blocked")
	}

	if got, err := ValidateRedirectHost("sz.ilinkai.weixin.qq.com"); err != nil || got != "https://sz.ilinkai.weixin.qq.com" {
		t.Fatalf("expected valid redirect host, got %q err=%v", got, err)
	}
	for _, badRedir := range []string{
		"http://ilinkai.weixin.qq.com",
		"ilinkai.weixin.qq.com:8443",
		"https://ilinkai.weixin.qq.com/evil",
		"127.0.0.1",
	} {
		if _, err := ValidateRedirectHost(badRedir); err == nil {
			t.Fatalf("expected ValidateRedirectHost to reject %q", badRedir)
		}
	}
}

type secretLogValuer string

func (v secretLogValuer) LogValue() slog.Value {
	return slog.StringValue("Bearer " + string(v))
}

func TestLogRedaction(t *testing.T) {
	var buf bytes.Buffer
	base := slog.NewJSONHandler(&buf, nil)
	logger := slog.New(NewRedactingHandler(base))

	secretURL, _ := url.Parse("https://novac2c.cdn.weixin.qq.com/c2c/download?encrypted_query_param=eqp_secret_888")
	logger.Info("request failed with Bearer super_secret_token and https://api.telegram.org/file/bot123456:ABCDEF_xyz/img.jpg and ?verify_code=654321&qrcode=qrc999",
		"bot_token", "wx_tok_very_secret",
		"local_token_list", `["tokA","tokB"]`,
		"context_token", "ctx_secret_123",
		"Authorization", "Token siyuan_admin_secret",
		"body", `{"local_token_list":["t1","t2"],"context_token":"ctx_inline"}`,
		"lazy", secretLogValuer("lazy_valuer_secret_777"),
		"cdn_url", secretURL,
	)

	out := buf.String()
	for _, leaked := range []string{
		"super_secret_token",
		"123456:ABCDEF_xyz",
		"654321",
		"qrc999",
		"wx_tok_very_secret",
		"tokA",
		"ctx_secret_123",
		"siyuan_admin_secret",
		"ctx_inline",
		`"t1"`,
		"lazy_valuer_secret_777",
		"eqp_secret_888",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("sensitive string %q leaked in log output: %s", leaked, out)
		}
	}
}

func TestLoginRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rl := NewLoginRateLimiter(5*time.Minute, 3, 5)
	rl.nowFn = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !rl.Allow("10.0.0.2") {
			t.Fatalf("attempt %d should be allowed", i)
		}
		rl.RecordFailure("10.0.0.2")
	}
	if rl.Allow("10.0.0.2") {
		t.Fatalf("4th attempt from same IP should be blocked")
	}
	if !rl.Allow("10.0.0.3") {
		t.Fatalf("different IP should still be allowed under global limit")
	}
	rl.RecordFailure("10.0.0.3")
	rl.RecordFailure("10.0.0.4")
	if rl.Allow("10.0.0.5") {
		t.Fatalf("global limit of 5 should block new IP")
	}
	// Advance past window
	now = now.Add(6 * time.Minute)
	if !rl.Allow("10.0.0.2") {
		t.Fatalf("window expiry should restore access")
	}
}
