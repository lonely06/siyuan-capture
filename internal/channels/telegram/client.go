package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/security"
)

// Client 是轻量强类型的 Telegram Bot API 客户端，具备独立代理连接池、域名白名单与强制 Token 脱敏。
type Client struct {
	baseURL     string
	proxyURL    string
	httpClient  *http.Client
	validateURL func(string) error
}

// NewClient 构造生产 Telegram 客户端：强制 https://api.telegram.org 白名单、TLS 1.2+ 与禁重定向，
// 独立支持直连（兼容透明代理 TUN/OpenClash 的 198.18.0.0/15 Fake-IP，同时仍封禁全部私网/环回/元数据段）
// 或 http/https/socks5/socks5h 代理，不影响同进程微信与思源连接池。
func NewClient(proxyURL string) (*Client, error) {
	hc, err := security.NewSafeProxiedExternalHTTPClientWithOptions(proxyURL, 0, true)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL:    DefaultBaseURL,
		proxyURL:   strings.TrimSpace(proxyURL),
		httpClient: hc,
		validateURL: func(raw string) error {
			_, err := security.ValidateTelegramURL(raw)
			return err
		},
	}, nil
}

// NewTestClient 构造指向本地 httptest 服务器的测试客户端。
func NewTestClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{
		baseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient:  hc,
		validateURL: func(string) error { return nil },
	}
}

// HTTPClient 返回该客户端绑定的隔离 *http.Client（供共享 Stager 下载 Telegram 媒体时复用独立代理）。
func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

// ValidateURL 返回该客户端的 URL 白名单校验函数。
func (c *Client) ValidateURL() func(string) error {
	return c.validateURL
}

// GetMe 调用 POST /bot<token>/getMe 验证 Token 与代理连通性。
func (c *Client) GetMe(ctx context.Context, botToken string) (*User, error) {
	var user User
	if err := c.callJSON(ctx, botToken, "getMe", nil, 15*time.Second, &user); err != nil {
		return nil, err
	}
	return &user, nil
}

// GetWebhookInfo 调用 POST /bot<token>/getWebhookInfo 检查是否残留 Webhook。
func (c *Client) GetWebhookInfo(ctx context.Context, botToken string) (*WebhookInfo, error) {
	var info WebhookInfo
	if err := c.callJSON(ctx, botToken, "getWebhookInfo", nil, 15*time.Second, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// DeleteWebhook 调用 POST /bot<token>/deleteWebhook；长轮询启动时固定传 dropPendingUpdates=false 保留离线积压消息。
func (c *Client) DeleteWebhook(ctx context.Context, botToken string, dropPendingUpdates bool) error {
	var ok bool
	payload := map[string]any{
		"drop_pending_updates": dropPendingUpdates,
	}
	return c.callJSON(ctx, botToken, "deleteWebhook", payload, 15*time.Second, &ok)
}

// GetUpdates 执行一次长轮询（或 timeoutSec=0 非阻塞补拉），仅订阅新消息 ["message"]。
func (c *Client) GetUpdates(ctx context.Context, botToken string, offset int64, timeoutSec int) ([]Update, error) {
	if timeoutSec < 0 {
		timeoutSec = 0
	}
	payload := map[string]any{
		"limit":           100,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"message"},
	}
	if offset > 0 {
		payload["offset"] = offset
	}
	reqTimeout := time.Duration(timeoutSec)*time.Second + 15*time.Second
	if timeoutSec == 0 {
		reqTimeout = 10 * time.Second
	}
	var updates []Update
	if err := c.callJSON(ctx, botToken, "getUpdates", payload, reqTimeout, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}

// GetFile 调用 POST /bot<token>/getFile 获取临时 file_path；超 20 MiB 时返回 ErrFileTooBig。
func (c *Client) GetFile(ctx context.Context, botToken, fileID string) (*File, error) {
	var f File
	err := c.callJSON(ctx, botToken, "getFile", map[string]any{"file_id": fileID}, 15*time.Second, &f)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode == http.StatusBadRequest &&
			strings.Contains(strings.ToLower(apiErr.Description), "file is too big") {
			return nil, ErrFileTooBig
		}
		return nil, err
	}
	return &f, nil
}

// BuildFileDownloadURL 构造经白名单校验的 Telegram 媒体下载地址（调用方严禁将返回值写入日志或笔记）。
func (c *Client) BuildFileDownloadURL(botToken, filePath string) (string, error) {
	token := strings.TrimSpace(botToken)
	if token == "" {
		return "", errors.New("missing telegram bot token")
	}
	fp := strings.TrimLeft(strings.TrimSpace(filePath), "/")
	if fp == "" {
		return "", errors.New("telegram getFile returned empty file_path")
	}
	cleaned := path.Clean("/" + fp)
	if cleaned == "/" || strings.Contains(cleaned, "..") {
		return "", errors.New("invalid telegram file_path")
	}
	rawURL := c.baseURL + "/file/bot" + token + cleaned
	if err := c.validateURL(rawURL); err != nil {
		return "", errors.New(security.RedactString(err.Error()))
	}
	return rawURL, nil
}

// SendTextReply 调用 POST /bot<token>/sendMessage 发送文本回执，附带 reply_parameters 指向原消息。
// 遇到 429 且 retry_after <= 15s 时按服务端要求等待并自动重试 1 次。
func (c *Client) SendTextReply(ctx context.Context, botToken string, chatID, replyToMsgID int64, text string) error {
	payload := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if replyToMsgID > 0 {
		payload["reply_parameters"] = map[string]any{
			"message_id":                  replyToMsgID,
			"allow_sending_without_reply": true,
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		var sent TGMessage
		err := c.callJSON(ctx, botToken, "sendMessage", payload, 15*time.Second, &sent)
		if err == nil {
			return nil
		}
		var rlErr *RateLimitError
		if attempt == 0 && errors.As(err, &rlErr) && rlErr.RetryAfter > 0 && rlErr.RetryAfter <= 15 {
			timer := time.NewTimer(time.Duration(rlErr.RetryAfter) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return err
	}
	return nil
}

func (c *Client) callJSON(ctx context.Context, botToken, method string, payload any, timeout time.Duration, out any) error {
	token := strings.TrimSpace(botToken)
	if token == "" {
		return errors.New("missing telegram bot token")
	}
	endpoint := c.baseURL + "/bot" + token + "/" + method
	if err := c.validateURL(endpoint); err != nil {
		return errors.New(security.RedactString(err.Error()))
	}

	var body io.Reader
	if payload != nil {
		rawBody, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal telegram %s: %w", method, err)
		}
		body = bytes.NewReader(rawBody)
	} else {
		body = bytes.NewReader([]byte("{}"))
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, body)
	if err != nil {
		return errors.New(security.RedactString(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Go net/http 的 *url.Error 默认包含含 /bot<token>/ 的完整 URL，此处强制脱敏后返回，
		// 同时保留 context.DeadlineExceeded / context.Canceled 以便上层区分超时。
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("telegram %s timeout: %w", method, context.DeadlineExceeded)
		}
		if errors.Is(err, context.Canceled) {
			return fmt.Errorf("telegram %s canceled: %w", method, context.Canceled)
		}
		return fmt.Errorf("telegram %s request failed: %s", method, security.RedactString(err.Error()))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("read telegram %s response: %s", method, security.RedactString(err.Error()))
	}

	var env APIResponse[json.RawMessage]
	if decErr := json.Unmarshal(raw, &env); decErr != nil {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return ErrUnauthorized
		case http.StatusConflict:
			return ErrPollingConflict
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("telegram %s HTTP %d", method, resp.StatusCode)
		}
		return fmt.Errorf("decode telegram %s envelope: %w", method, decErr)
	}

	if resp.StatusCode == http.StatusUnauthorized || env.ErrorCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode == http.StatusConflict || env.ErrorCode == http.StatusConflict {
		return ErrPollingConflict
	}
	if resp.StatusCode == http.StatusTooManyRequests || env.ErrorCode == http.StatusTooManyRequests {
		retryAfter := 5
		if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
			retryAfter = env.Parameters.RetryAfter
		}
		return &RateLimitError{
			Method:      method,
			RetryAfter:  retryAfter,
			Description: env.Description,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !env.OK {
		code := env.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &APIError{
			Method:      method,
			HTTPStatus:  resp.StatusCode,
			ErrorCode:   code,
			Description: env.Description,
		}
	}

	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("decode telegram %s result: %w", method, err)
		}
	}
	return nil
}
