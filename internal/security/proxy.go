package security

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ValidateProxyURL 校验 Telegram 独立代理地址（支持 http/https/socks5/socks5h），空字符串表示直连。
func ValidateProxyURL(rawProxy string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawProxy)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("代理地址格式无效")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	var defaultPort string
	switch scheme {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	case "socks5", "socks5h":
		defaultPort = "1080"
	default:
		return nil, fmt.Errorf("不支持的代理协议 %q（仅支持 http、https、socks5、socks5h）", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("代理地址缺少主机名")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("代理地址不能包含路径、查询参数或锚点")
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
	} else {
		pNum, err := strconv.Atoi(port)
		if err != nil || pNum < 1 || pNum > 65535 {
			return nil, fmt.Errorf("代理端口 %q 无效", port)
		}
	}
	if u.User != nil && (scheme == "socks5" || scheme == "socks5h") {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return nil, errors.New("SOCKS5 代理用户名或密码长度超过 255 字节上限")
		}
	}
	normalized := &url.URL{
		Scheme: scheme,
		User:   u.User,
		Host:   net.JoinHostPort(host, port),
	}
	return normalized, nil
}

// MaskProxyURL 返回适合管理后台展示的代理摘要，绝不回显代理用户名与密码。
func MaskProxyURL(rawProxy string) string {
	trimmed := strings.TrimSpace(rawProxy)
	if trimmed == "" {
		return ""
	}
	u, err := ValidateProxyURL(trimmed)
	if err != nil {
		return "[格式无效的代理地址]"
	}
	if u.User != nil {
		return fmt.Sprintf("%s://****@%s", u.Scheme, u.Host)
	}
	return fmt.Sprintf("%s://%s", u.Scheme, u.Host)
}

// NewSafeProxiedExternalHTTPClient 为独立渠道构造隔离连接池（默认不放行 198.18.0.0/15 Fake-IP）。
func NewSafeProxiedExternalHTTPClient(rawProxy string, timeout time.Duration) (*http.Client, error) {
	return NewSafeProxiedExternalHTTPClientWithOptions(rawProxy, timeout, false)
}

// NewSafeProxiedExternalHTTPClientWithOptions 为独立渠道构造隔离连接池：
// - 直连模式：显式禁用环境代理（Proxy: nil），走 SafeDialContextWithOptions 阻断私网/环回 IP（可按需放行透明代理 Fake-IP 198.18.0.0/15）；
// - 代理模式：仅拨号管理员显式配置的代理端点（允许本机/内网代理），目标域名仍由调用方白名单与 TLS 1.2+ 严格约束；
// - 所有模式均强制 TLS 1.2+ 且禁用 HTTP 重定向。
func NewSafeProxiedExternalHTTPClientWithOptions(rawProxy string, timeout time.Duration, allowFakeIP bool) (*http.Client, error) {
	proxyURL, err := ValidateProxyURL(rawProxy)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	if proxyURL == nil {
		transport.DialContext = SafeDialContextWithOptions(nil, allowFakeIP)
	} else {
		switch proxyURL.Scheme {
		case "http", "https":
			transport.Proxy = http.ProxyURL(proxyURL)
			transport.DialContext = (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext
		case "socks5", "socks5h":
			var user, pass string
			hasAuth := false
			if proxyURL.User != nil {
				user = proxyURL.User.Username()
				pass, _ = proxyURL.User.Password()
				hasAuth = true
			}
			transport.DialContext = socks5DialContext(proxyURL.Host, user, pass, hasAuth)
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("HTTP redirects are disabled for security")
		},
	}, nil
}

// socks5DialContext 基于标准库 net 实现 RFC 1928 / RFC 1929 SOCKS5 客户端握手。
// 对域名目标一律使用 ATYP=0x03 交由代理远端解析，避免本地 DNS 污染或 Fake-IP 干扰。
func socks5DialContext(proxyAddr, username, password string, hasAuth bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("socks5 unsupported network %q", network)
		}
		targetHost, targetPortStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("socks5 invalid target %q: %w", addr, err)
		}
		targetPort, err := strconv.Atoi(targetPortStr)
		if err != nil || targetPort < 1 || targetPort > 65535 {
			return nil, fmt.Errorf("socks5 invalid target port %q", targetPortStr)
		}

		conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("socks5 dial proxy failed: %w", err)
		}

		// 握手阶段受 ctx 与 15s 双重截止约束，建连成功后清除期限交由上层请求超时管控。
		deadline := time.Now().Add(15 * time.Second)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetDeadline(deadline)

		stopCancel := context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		handshakeDone := false
		defer func() {
			stopCancel()
			if !handshakeDone {
				_ = conn.Close()
			}
		}()

		// 1. 方法协商（RFC 1928）
		var greeting []byte
		if hasAuth {
			greeting = []byte{0x05, 0x02, 0x00, 0x02}
		} else {
			greeting = []byte{0x05, 0x01, 0x00}
		}
		if _, err := conn.Write(greeting); err != nil {
			return nil, fmt.Errorf("socks5 write greeting: %w", err)
		}
		var methodResp [2]byte
		if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
			return nil, fmt.Errorf("socks5 read method selection: %w", err)
		}
		if methodResp[0] != 0x05 {
			return nil, fmt.Errorf("socks5 unexpected server version %d", methodResp[0])
		}
		switch methodResp[1] {
		case 0x00:
			// 无需认证
		case 0x02:
			if !hasAuth {
				return nil, errors.New("socks5 proxy requires username/password authentication")
			}
			// 2. 用户名密码子协商（RFC 1929），严禁在错误信息中暴露凭据
			authReq := make([]byte, 0, 3+len(username)+len(password))
			authReq = append(authReq, 0x01, byte(len(username)))
			authReq = append(authReq, username...)
			authReq = append(authReq, byte(len(password)))
			authReq = append(authReq, password...)
			if _, err := conn.Write(authReq); err != nil {
				return nil, fmt.Errorf("socks5 write auth: %w", err)
			}
			var authResp [2]byte
			if _, err := io.ReadFull(conn, authResp[:]); err != nil {
				return nil, fmt.Errorf("socks5 read auth response: %w", err)
			}
			if authResp[0] != 0x01 || authResp[1] != 0x00 {
				return nil, errors.New("socks5 proxy authentication failed")
			}
		case 0xFF:
			return nil, errors.New("socks5 proxy rejected all authentication methods")
		default:
			return nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", methodResp[1])
		}

		// 3. 发送 CONNECT 请求
		req := make([]byte, 0, 7+len(targetHost))
		req = append(req, 0x05, 0x01, 0x00)
		if ip := net.ParseIP(targetHost); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				req = append(req, 0x01)
				req = append(req, ip4...)
			} else if ip16 := ip.To16(); ip16 != nil {
				req = append(req, 0x04)
				req = append(req, ip16...)
			} else {
				return nil, errors.New("socks5 invalid target IP")
			}
		} else {
			if len(targetHost) == 0 || len(targetHost) > 255 {
				return nil, errors.New("socks5 invalid target hostname length")
			}
			req = append(req, 0x03, byte(len(targetHost)))
			req = append(req, targetHost...)
		}
		var portBuf [2]byte
		binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
		req = append(req, portBuf[:]...)

		if _, err := conn.Write(req); err != nil {
			return nil, fmt.Errorf("socks5 write connect request: %w", err)
		}

		// 4. 读取响应头并完整排空 BND.ADDR + BND.PORT，避免残留字节污染后续 TLS 握手
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, fmt.Errorf("socks5 read connect reply: %w", err)
		}
		if hdr[0] != 0x05 {
			return nil, fmt.Errorf("socks5 unexpected reply version %d", hdr[0])
		}
		if hdr[1] != 0x00 {
			return nil, fmt.Errorf("socks5 connect failed (reply code 0x%02x)", hdr[1])
		}
		var drainLen int
		switch hdr[3] {
		case 0x01:
			drainLen = 4 + 2
		case 0x04:
			drainLen = 16 + 2
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				return nil, fmt.Errorf("socks5 read bound domain length: %w", err)
			}
			drainLen = int(l[0]) + 2
		default:
			return nil, fmt.Errorf("socks5 invalid reply atyp 0x%02x", hdr[3])
		}
		drainBuf := make([]byte, drainLen)
		if _, err := io.ReadFull(conn, drainBuf); err != nil {
			return nil, fmt.Errorf("socks5 read bound address: %w", err)
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		handshakeDone = true
		return conn, nil
	}
}
