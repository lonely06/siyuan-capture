package security

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestTelegramSSRFProxyAndRedaction(t *testing.T) {
	if _, err := ValidateTelegramURL("https://api.telegram.org/bot123456:ABCDEF_xyz/getMe"); err != nil {
		t.Fatalf("expected valid Telegram URL, got %v", err)
	}
	for _, bad := range []string{
		"http://api.telegram.org/bot123:abc/getMe",
		"https://api.telegram.org:8443/bot123:abc/getMe",
		"https://user:pass@api.telegram.org/bot123:abc/getMe",
		"https://api.telegram.org.evil.com/bot123:abc/getMe",
		"https://127.0.0.1/bot123:abc/getMe",
	} {
		if _, err := ValidateTelegramURL(bad); err == nil {
			t.Fatalf("expected ValidateTelegramURL to block %q", bad)
		}
	}

	if got := MaskProxyURL("socks5://alice:s3cr3t@127.0.0.1:1080"); got != "socks5://****@127.0.0.1:1080" {
		t.Fatalf("unexpected MaskProxyURL: %q", got)
	}
	if got := MaskProxyURL("http://192.168.1.2:7890"); got != "http://192.168.1.2:7890" {
		t.Fatalf("unexpected MaskProxyURL without auth: %q", got)
	}
	for _, badProxy := range []string{"ftp://127.0.0.1:21", "socks5://127.0.0.1:99999", "http://127.0.0.1:7890/path"} {
		if _, err := ValidateProxyURL(badProxy); err == nil {
			t.Fatalf("expected ValidateProxyURL to reject %q", badProxy)
		}
	}

	redacted := RedactString("failed https://api.telegram.org/bot99999:SECRET_NO_SLASH via socks5://alice:proxy_pw_99@127.0.0.1:1080")
	for _, secret := range []string{"99999:SECRET_NO_SLASH", "proxy_pw_99", "alice:"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q leaked in RedactString: %s", secret, redacted)
		}
	}

	// 启动本地 HTTP 后端，验证纯标准库 SOCKS5（含 RFC 1929 用户名密码与 ATYP=0x03 域名透传）
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer ln.Close()

	seenDomainCh := make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02})
				var ahdr [2]byte
				if _, err := io.ReadFull(conn, ahdr[:]); err != nil || ahdr[0] != 0x01 {
					return
				}
				uBuf := make([]byte, ahdr[1])
				if _, err := io.ReadFull(conn, uBuf); err != nil {
					return
				}
				var pLen [1]byte
				if _, err := io.ReadFull(conn, pLen[:]); err != nil {
					return
				}
				pBuf := make([]byte, pLen[0])
				if _, err := io.ReadFull(conn, pBuf); err != nil {
					return
				}
				if string(uBuf) != "u1" || string(pBuf) != "p1" {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[1] != 0x01 {
					return
				}
				if reqHdr[3] == 0x03 {
					var dLen [1]byte
					_, _ = io.ReadFull(conn, dLen[:])
					dom := make([]byte, dLen[0])
					_, _ = io.ReadFull(conn, dom)
					var port [2]byte
					_, _ = io.ReadFull(conn, port[:])
					select {
					case seenDomainCh <- string(dom):
					default:
					}
				} else if reqHdr[3] == 0x01 {
					var rest [6]byte
					_, _ = io.ReadFull(conn, rest[:])
				}
				reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:10], 0)
				_, _ = conn.Write(reply)

				up, err := net.Dial("tcp", backendAddr)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}(c)
		}
	}()

	cli, err := NewSafeProxiedExternalHTTPClient("socks5://u1:p1@"+ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("NewSafeProxiedExternalHTTPClient socks5: %v", err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://api.telegram.org/ping", nil)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("socks5 request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "proxied-ok" {
		t.Fatalf("unexpected socks5 response: %q", string(body))
	}
	select {
	case dom := <-seenDomainCh:
		if dom != "api.telegram.org" {
			t.Fatalf("expected ATYP=0x03 domain api.telegram.org, got %q", dom)
		}
	case <-time.After(time.Second):
		t.Fatalf("mock socks5 did not observe ATYP=0x03 domain request")
	}

	badCli, err := NewSafeProxiedExternalHTTPClient("socks5://u1:wrong_pass_secret@"+ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("NewSafeProxiedExternalHTTPClient bad socks5: %v", err)
	}
	reqBad, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://api.telegram.org/ping", nil)
	if _, err := badCli.Do(reqBad); err == nil {
		t.Fatalf("expected socks5 auth failure")
	} else if strings.Contains(err.Error(), "wrong_pass_secret") {
		t.Fatalf("socks5 password leaked in error: %v", err)
	}

	// Fake-IP (198.18.0.0/15) 判定与直连边界：通用 IsBlockedIP 与默认 SafeDialContext 仍严格拦截，
	// 仅在 allowFakeIP=true 时放行 198.18.0.0/15，同时继续拦截私网/环回/元数据段。
	if !IsBlockedIP(net.ParseIP("198.18.0.194")) {
		t.Fatalf("generic IsBlockedIP must still block 198.18.0.194")
	}
	if !IsFakeIP(net.ParseIP("198.18.0.194")) || !IsFakeIP(net.ParseIP("198.19.255.254")) {
		t.Fatalf("expected 198.18.0.0/15 to match IsFakeIP")
	}
	for _, nonFake := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1"} {
		if IsFakeIP(net.ParseIP(nonFake)) {
			t.Fatalf("private/reserved IP %s must NOT match IsFakeIP", nonFake)
		}
	}
	strictDial := SafeDialContext(nil)
	if _, err := strictDial(context.Background(), "tcp", "198.18.0.194:443"); err == nil || !strings.Contains(err.Error(), "SSRF blocked") {
		t.Fatalf("default SafeDialContext must block 198.18.0.194, got %v", err)
	}
	fakeIPDial := SafeDialContextWithOptions(&net.Dialer{Timeout: 50 * time.Millisecond}, true)
	for _, denied := range []string{"127.0.0.1:443", "192.168.1.1:443", "169.254.169.254:80", "[::1]:443"} {
		if _, err := fakeIPDial(context.Background(), "tcp", denied); err == nil || !strings.Contains(err.Error(), "SSRF blocked") {
			t.Fatalf("allowFakeIP dialer must still SSRF-block %s, got %v", denied, err)
		}
	}
}
