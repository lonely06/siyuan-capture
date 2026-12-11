package wechat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/security"
)

var (
	// ErrStaleToken indicates ret=-14 / errcode=-14 (token revoked/expired, must circuit-break!).
	ErrStaleToken = errors.New("wechat bot_token expired or revoked (-14)")
	// ErrReplyWindowExpired indicates ret=-2 (24h passive reply window expired).
	ErrReplyWindowExpired = errors.New("wechat 24h passive reply window expired (-2)")
)

// Client is a self-contained WeChat ClawBot / iLink v3.0.1 HTTPS JSON client.
type Client struct {
	defaultBaseURL string
	cdnBaseURL     string
	httpClient     *http.Client
	validateHost   func(rawURL string) error
	validateRedir  func(redirectHost string) (string, error)
}

// NewClient constructs a production WeChat iLink client with TLS 1.2+, SSRF-safe dialer,
// no HTTP redirects, and strict *.weixin.qq.com host allowlist enforcement.
func NewClient() *Client {
	return &Client{
		defaultBaseURL: DefaultBaseURL,
		cdnBaseURL:     DefaultCDNBaseURL,
		httpClient:     security.NewSafeExternalHTTPClient(0), // per-request context timeouts govern long polling
		validateHost: func(rawURL string) error {
			_, err := security.ValidateWeChatURL(rawURL)
			return err
		},
		validateRedir: security.ValidateRedirectHost,
	}
}

// NewTestClient builds a Client pointing at a local httptest server for unit/integration tests.
func NewTestClient(baseURL, cdnBaseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{}
	}
	if cdnBaseURL == "" {
		cdnBaseURL = strings.TrimRight(baseURL, "/") + "/c2c"
	}
	return &Client{
		defaultBaseURL: strings.TrimRight(baseURL, "/"),
		cdnBaseURL:     strings.TrimRight(cdnBaseURL, "/"),
		httpClient:     hc,
		validateHost:   func(string) error { return nil },
		validateRedir: func(redirectHost string) (string, error) {
			if strings.HasPrefix(redirectHost, "http://") || strings.HasPrefix(redirectHost, "https://") {
				return strings.TrimRight(redirectHost, "/"), nil
			}
			return "http://" + strings.TrimRight(redirectHost, "/"), nil
		},
	}
}

// GenerateWeChatUIN creates a fresh per-request X-WECHAT-UIN header:
// random uint32 -> decimal ASCII string -> Base64.
func GenerateWeChatUIN() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint32(b[:])
	dec := strconv.FormatUint(uint64(v), 10)
	return base64.StdEncoding.EncodeToString([]byte(dec))
}

func (c *Client) setCommonHeaders(req *http.Request) {
	req.Header.Set("iLink-App-Id", ILinkAppID)
	req.Header.Set("iLink-App-ClientVersion", EncodeClientVersion(UpstreamProtocolVer))
}

func (c *Client) setPostHeaders(req *http.Request, botToken string) {
	c.setCommonHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("AuthorizationType", "ilink_bot_token")
	req.Header.Set("X-WECHAT-UIN", GenerateWeChatUIN())
	if strings.TrimSpace(botToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(botToken))
	}
}

// GetBotQRCode initiates interactive binding via POST /ilink/bot/get_bot_qrcode?bot_type=3.
func (c *Client) GetBotQRCode(ctx context.Context, localTokenList []string) (*GetBotQRCodeResponse, error) {
	if localTokenList == nil {
		localTokenList = []string{}
	}
	endpoint := c.defaultBaseURL + "/ilink/bot/get_bot_qrcode?bot_type=3"
	if err := c.validateHost(endpoint); err != nil {
		return nil, err
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"local_token_list": localTokenList,
	})
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.setPostHeaders(req, "")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get_bot_qrcode request: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("get_bot_qrcode HTTP %d", resp.StatusCode)
	}
	var out GetBotQRCodeResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode get_bot_qrcode: %w", err)
	}
	if out.QRCode == "" || out.QRCodeImgContent == "" {
		return nil, fmt.Errorf("get_bot_qrcode returned empty qrcode (ret=%d errcode=%d errmsg=%s)", out.Ret, out.ErrCode, out.ErrMsg)
	}
	return &out, nil
}

// GetQRCodeStatus long-polls GET /ilink/bot/get_qrcode_status?qrcode=... [&verify_code=...] (35s+ timeout).
func (c *Client) GetQRCodeStatus(ctx context.Context, baseURL, qrcodeVal, verifyCode string) (*QRCodeStatusResponse, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = c.defaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	q := url.Values{}
	q.Set("qrcode", qrcodeVal)
	if strings.TrimSpace(verifyCode) != "" {
		q.Set("verify_code", strings.TrimSpace(verifyCode))
	}
	endpoint := baseURL + "/ilink/bot/get_qrcode_status?" + q.Encode()
	if err := c.validateHost(endpoint); err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	// GET get_qrcode_status carries ONLY common headers (NO AuthorizationType / Authorization!)
	c.setCommonHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("get_qrcode_status HTTP %d", resp.StatusCode)
	}
	var out QRCodeStatusResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode get_qrcode_status: %w", err)
	}
	if out.Ret != 0 || out.ErrCode != 0 {
		return nil, fmt.Errorf("get_qrcode_status error: ret=%d errcode=%d errmsg=%s", out.Ret, out.ErrCode, security.RedactString(out.ErrMsg))
	}
	return &out, nil
}

// GetUpdates performs one long-poll call to POST <baseURL>/ilink/bot/getupdates.
func (c *Client) GetUpdates(ctx context.Context, baseURL, botToken, cursor string, pollTimeout time.Duration) (*GetUpdatesResponse, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = c.defaultBaseURL
	}
	if pollTimeout <= 0 {
		pollTimeout = 45 * time.Second
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/ilink/bot/getupdates"
	if err := c.validateHost(endpoint); err != nil {
		return nil, err
	}

	payload := map[string]any{
		"get_updates_buf": cursor,
		"base_info":       defaultBaseInfo(),
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.setPostHeaders(req, botToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("getupdates HTTP %d", resp.StatusCode)
	}

	var out GetUpdatesResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode getupdates: %w", err)
	}
	if out.IsStaleToken() {
		return &out, ErrStaleToken
	}
	if out.Ret != 0 || out.ErrCode != 0 {
		return &out, fmt.Errorf("getupdates API error ret=%d errcode=%d errmsg=%s", out.Ret, out.ErrCode, out.ErrMsg)
	}
	return &out, nil
}

// SendTextReply sends a plain text receipt via POST <baseURL>/ilink/bot/sendmessage carrying context_token.
func (c *Client) SendTextReply(ctx context.Context, baseURL, botToken, toUserID, contextToken, clientID, text string) error {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = c.defaultBaseURL
	}
	if strings.TrimSpace(contextToken) == "" {
		return errors.New("missing wechat context_token for reply")
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/ilink/bot/sendmessage"
	if err := c.validateHost(endpoint); err != nil {
		return err
	}
	if clientID == "" {
		var err error
		clientID, err = security.NewUUID()
		if err != nil {
			clientID = fmt.Sprintf("syc-%d", time.Now().UnixNano())
		}
	}

	payload := map[string]any{
		"msg": map[string]any{
			"from_user_id":  "",
			"to_user_id":    toUserID,
			"client_id":     clientID,
			"message_type":  2,
			"message_state": 2,
			"context_token": contextToken,
			"item_list": []map[string]any{
				{
					"type":      ItemTypeText,
					"text_item": map[string]string{"text": text},
				},
			},
		},
		"base_info": defaultBaseInfo(),
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	c.setPostHeaders(req, botToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sendmessage request: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sendmessage HTTP %d", resp.StatusCode)
	}

	var out SendMessageResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("decode sendmessage: %w", err)
	}
	if out.Ret == StaleTokenErrCode || out.ErrCode == StaleTokenErrCode {
		return ErrStaleToken
	}
	if out.Ret == ReplyWindowExpiredCode || out.ErrCode == ReplyWindowExpiredCode {
		return ErrReplyWindowExpired
	}
	if out.Ret != 0 || out.ErrCode != 0 {
		return fmt.Errorf("sendmessage error ret=%d errcode=%d errmsg=%s", out.Ret, out.ErrCode, out.ErrMsg)
	}
	return nil
}

// NotifyLifecycle calls optional best-effort /ilink/bot/msg/notifystart or notifystop.
func (c *Client) NotifyLifecycle(ctx context.Context, baseURL, botToken, action string) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = c.defaultBaseURL
	}
	if action != "notifystart" && action != "notifystop" {
		return
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/ilink/bot/msg/" + action
	if err := c.validateHost(endpoint); err != nil {
		return
	}
	bodyBytes, err := json.Marshal(map[string]any{"base_info": defaultBaseInfo()})
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return
	}
	c.setPostHeaders(req, botToken)
	resp, err := c.httpClient.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

// ResolveMediaDownloadURL chooses media.full_url (validated against *.weixin.qq.com)
// or falls back to CDN base URL + encrypted_query_param.
func (c *Client) ResolveMediaDownloadURL(m *CDNMedia) (string, error) {
	if m == nil {
		return "", errors.New("missing CDN media descriptor")
	}
	if u := strings.TrimSpace(m.FullURL); u != "" {
		if err := c.validateHost(u); err != nil {
			return "", fmt.Errorf("media full_url rejected by allowlist: %w", err)
		}
		return u, nil
	}
	if eqp := strings.TrimSpace(m.EncryptQueryParam); eqp != "" {
		raw := strings.TrimRight(c.cdnBaseURL, "/") + "/download?encrypted_query_param=" + url.QueryEscape(eqp)
		if err := c.validateHost(raw); err != nil {
			return "", err
		}
		return raw, nil
	}
	return "", errors.New("CDN media has neither full_url nor encrypt_query_param")
}
