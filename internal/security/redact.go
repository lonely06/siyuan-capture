package security

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

var sensitiveKeyNames = map[string]bool{
	"authorization":       true,
	"bot_token":           true,
	"local_token_list":    true,
	"context_token":       true,
	"token":               true,
	"api_token":           true,
	"siyuan_token":        true,
	"password":            true,
	"password_hash":       true,
	"aes_key":             true,
	"aeskey":              true,
	"master_key":          true,
	"secret":              true,
	"cookie":              true,
	"csrf_token":          true,
	"verify_code":         true,
	"qrcode":              true,
	"qrcode_img_content":  true,
	"encrypted_query_param": true,
	"encrypt_query_param": true,
	"x-wechat-uin":        true,
	"telegram_token":      true,
	"telegram_proxy":      true,
	"proxy_url":           true,
}

var redactionPatterns = []*regexp.Regexp{
	// Authorization Bearer / Token headers inside log messages
	regexp.MustCompile(`(?i)(Bearer|Token)\s+[A-Za-z0-9._\-+/=]{4,}`),
	// JSON secret fields
	regexp.MustCompile(`"(bot_token|context_token|aes_key|aeskey|password|siyuan_token|api_token|telegram_token|telegram_proxy|proxy_url|verify_code|qrcode|qrcode_img_content|encrypt_query_param|encrypted_query_param)"\s*:\s*"[^"]*"`),
	// local_token_list JSON array
	regexp.MustCompile(`"local_token_list"\s*:\s*\[[^\]]*\]`),
	// Telegram bot token URL paths（同时覆盖带尾斜杠与无尾斜杠形态）
	regexp.MustCompile(`/bot[0-9]+:[A-Za-z0-9_\-]+`),
	// Sensitive URL query params
	regexp.MustCompile(`(?i)([?&](?:verify_code|qrcode|encrypted_query_param|encrypt_query_param|token|bot_token|access_token)=)[^&\s"']+`),
	// Proxy or HTTP URL embedded credentials (scheme://user:pass@host)
	regexp.MustCompile(`(?i)\b(https?|socks5h?)://[^/\s"'@]+@`),
}

// RedactString scrubs credentials, tokens, and sensitive query parameters from any log string.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	out := s
	out = redactionPatterns[0].ReplaceAllString(out, "$1 [REDACTED]")
	out = redactionPatterns[1].ReplaceAllString(out, `"$1":"[REDACTED]"`)
	out = redactionPatterns[2].ReplaceAllString(out, `"local_token_list":["[REDACTED]"]`)
	out = redactionPatterns[3].ReplaceAllString(out, `/bot[REDACTED]`)
	out = redactionPatterns[4].ReplaceAllString(out, `${1}[REDACTED]`)
	out = redactionPatterns[5].ReplaceAllString(out, `$1://[REDACTED]@`)
	return out
}

// RedactingHandler wraps any slog.Handler to automatically scrub sensitive keys and values.
type RedactingHandler struct {
	next slog.Handler
}

// NewRedactingHandler creates a slog.Handler that enforces secret redaction across all log output.
func NewRedactingHandler(next slog.Handler) *RedactingHandler {
	return &RedactingHandler{next: next}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cleaned := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		cleaned[i] = redactAttr(a)
	}
	return &RedactingHandler{next: h.next.WithAttrs(cleaned)}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{next: h.next.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	keyLower := strings.ToLower(strings.TrimSpace(a.Key))
	if sensitiveKeyNames[keyLower] || strings.Contains(keyLower, "token") ||
		strings.Contains(keyLower, "secret") || strings.Contains(keyLower, "password") {
		return slog.String(a.Key, "[REDACTED]")
	}
	// Resolve slog.LogValuer before inspecting kind so lazy/custom values cannot bypass redaction.
	val := a.Value.Resolve()
	switch val.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactString(val.String()))
	case slog.KindGroup:
		group := val.Group()
		cleaned := make([]slog.Attr, len(group))
		for i, ga := range group {
			cleaned[i] = redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(cleaned...)}
	case slog.KindAny:
		switch v := val.Any().(type) {
		case error:
			if v != nil {
				return slog.String(a.Key, RedactString(v.Error()))
			}
		case fmt.Stringer:
			if v != nil {
				return slog.String(a.Key, RedactString(v.String()))
			}
		}
	}
	return slog.Attr{Key: a.Key, Value: val}
}
