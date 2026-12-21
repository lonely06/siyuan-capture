package security

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// WeChatAllowedHostSuffixes defines the strict HTTPS host allowlist for WeChat iLink & CDN.
	WeChatAllowedHostSuffixes = []string{".weixin.qq.com"}
	WeChatAllowedExactHosts   = []string{"ilinkai.weixin.qq.com", "novac2c.cdn.weixin.qq.com"}
	// TelegramAllowedExactHosts 将 Telegram 官方 API 与文件下载严格锁定至 api.telegram.org。
	TelegramAllowedExactHosts = []string{"api.telegram.org"}
)

var (
	blockedPrefixes []netip.Prefix
	// fakeIPPrefix 为 RFC 2544 基准测试网段，国内透明代理（Clash/Mihomo/Surge/sing-box TUN）常用于 Fake-IP 分配。
	fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

func init() {
	cidrs := []string{
		"0.0.0.0/8",       // Current network
		"10.0.0.0/8",      // RFC 1918 private
		"100.64.0.0/10",   // CGNAT / Tailscale
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local / cloud metadata
		"172.16.0.0/12",   // RFC 1918 private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.168.0.0/16",  // RFC 1918 private
		"198.18.0.0/15",   // Benchmark
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved / broadcast
		"::/128",          // Unspecified IPv6
		"::1/128",         // Loopback IPv6
		"fc00::/7",        // Unique local IPv6
		"fe80::/10",       // Link-local IPv6
		"ff00::/8",        // Multicast IPv6
		"2001:db8::/32",   // Documentation
		"::ffff:0:0/96",   // IPv4-mapped IPv6 (unwrapped separately too)
	}
	for _, c := range cidrs {
		blockedPrefixes = append(blockedPrefixes, netip.MustParsePrefix(c))
	}
}

// IsBlockedIP returns true if ip is loopback, private, link-local, CGNAT, multicast, or unspecified.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsAllowedHost checks if host matches any exact domain or wildcard suffix (e.g. ".weixin.qq.com").
func IsAllowedHost(host string, exactHosts, suffixes []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	// Strip port if accidentally included
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	// Reject IP literals directly
	if net.ParseIP(h) != nil {
		return false
	}
	for _, exact := range exactHosts {
		if h == strings.ToLower(exact) {
			return true
		}
	}
	for _, suffix := range suffixes {
		s := strings.ToLower(suffix)
		if strings.HasPrefix(s, ".") && strings.HasSuffix(h, s) && len(h) > len(s) {
			return true
		}
	}
	return false
}

// ValidateWeChatURL ensures rawURL is a valid HTTPS URL targeting *.weixin.qq.com without userinfo.
func ValidateWeChatURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("blocked non-HTTPS scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("userinfo in URL is forbidden")
	}
	host := u.Hostname()
	if !IsAllowedHost(host, WeChatAllowedExactHosts, WeChatAllowedHostSuffixes) {
		return nil, fmt.Errorf("host %q is not in *.weixin.qq.com allowlist", host)
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, fmt.Errorf("non-443 port %q is forbidden for WeChat endpoints", port)
	}
	return u, nil
}

// ValidateTelegramURL 校验目标请求严格锁定至 https://api.telegram.org:443 且不含 userinfo。
func ValidateTelegramURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid telegram url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("blocked non-HTTPS scheme %q for Telegram endpoint", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("userinfo in Telegram URL is forbidden")
	}
	host := u.Hostname()
	if !IsAllowedHost(host, TelegramAllowedExactHosts, nil) {
		return nil, fmt.Errorf("host %q is not in api.telegram.org allowlist", host)
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, fmt.Errorf("non-443 port %q is forbidden for Telegram endpoints", port)
	}
	return u, nil
}

// ValidateRedirectHost validates a WeChat scaned_but_redirect host before switching endpoints.
// Rejects non-HTTPS schemes, non-443 ports, paths/queries/userinfo, IP literals, and non-*.weixin.qq.com hosts.
func ValidateRedirectHost(redirectHost string) (string, error) {
	raw := strings.TrimSpace(redirectHost)
	if raw == "" {
		return "", fmt.Errorf("empty redirect host")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") {
		return "", fmt.Errorf("blocked non-HTTPS redirect host %q", redirectHost)
	}
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := ValidateWeChatURL(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid redirect host %q: %w", redirectHost, err)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("redirect host %q must not contain path, query, or fragment", redirectHost)
	}
	return "https://" + strings.ToLower(u.Hostname()), nil
}

// IsFakeIP 判断地址是否属于透明代理常用的 198.18.0.0/15（RFC 2544）Fake-IP 网段。
func IsFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return fakeIPPrefix.Contains(addr.Unmap())
}

// SafeDialContext resolves hostnames via DNS, rejects any private/loopback/link-local IP,
// and connects directly to the validated IP to prevent SSRF and DNS rebinding.
func SafeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SafeDialContextWithOptions(dialer, false)
}

// SafeDialContextWithOptions 在保持所有私网/环回/链路本地/CGNAT 严格拦截的前提下，
// 允许调用方对锁定官方 HTTPS 域名与严格 TLS 证书校验的渠道按需放行 198.18.0.0/15 透明代理 Fake-IP。
func SafeDialContextWithOptions(dialer *net.Dialer, allowFakeIP bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	isDenied := func(ip net.IP) bool {
		if allowFakeIP && IsFakeIP(ip) {
			return false
		}
		return IsBlockedIP(ip)
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			if isDenied(ip) {
				return nil, fmt.Errorf("SSRF blocked connection to private/reserved IP %s", ip.String())
			}
			return dialer.DialContext(ctx, network, addr)
		}

		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("dns lookup %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("dns lookup %q returned no addresses", host)
		}

		// Reject if ANY resolved IP falls into a blocked range (prevents split-horizon / rebinding).
		for _, ipAddr := range ips {
			if isDenied(ipAddr.IP) {
				return nil, fmt.Errorf("SSRF blocked host %q resolving to private/reserved IP %s", host, ipAddr.IP.String())
			}
		}

		var lastErr error
		for _, ipAddr := range ips {
			target := net.JoinHostPort(ipAddr.IP.String(), port)
			conn, dialErr := dialer.DialContext(ctx, network, target)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewSafeExternalHTTPClient builds an http.Client for untrusted external/CDN endpoints:
// enforces TLS 1.2+, blocks private/loopback IPs at dial time, and disables all HTTP redirects.
func NewSafeExternalHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DialContext:           SafeDialContext(nil),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("HTTP redirects are disabled for security")
		},
	}
}
