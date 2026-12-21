package telegram

import (
	"net/url"
	"sort"
	"strings"
	"unicode/utf16"
)

// RestoreTextLinks 按 Telegram Bot API 规范的 UTF-16 代码单元偏移将 text_link 实体还原为 Markdown 链接。
// 仅还原 http/https 安全协议链接；遇到 Emoji 代理对、越界或重叠实体时安全跳过，绝不 panic。
func RestoreTextLinks(text string, entities []MessageEntity) string {
	if text == "" || len(entities) == 0 {
		return text
	}

	u16 := utf16.Encode([]rune(text))
	if len(u16) == 0 {
		return text
	}

	type linkSpan struct {
		start int
		end   int
		url   string
	}
	spans := make([]linkSpan, 0, len(entities))
	for _, e := range entities {
		if e.Type != "text_link" || e.Length <= 0 || e.Offset < 0 {
			continue
		}
		end := e.Offset + e.Length
		if end > len(u16) {
			continue
		}
		// 跳过落在 UTF-16 代理对中间的异常边界，防止切碎 Emoji
		if isLowSurrogate(u16[e.Offset]) || (end < len(u16) && isLowSurrogate(u16[end])) {
			continue
		}
		cleanURL, ok := sanitizeHTTPURL(e.URL)
		if !ok {
			continue
		}
		spans = append(spans, linkSpan{start: e.Offset, end: end, url: cleanURL})
	}
	if len(spans) == 0 {
		return text
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})

	var b strings.Builder
	cursor := 0
	for _, sp := range spans {
		if sp.start < cursor {
			continue
		}
		if sp.start > cursor {
			b.WriteString(string(utf16.Decode(u16[cursor:sp.start])))
		}
		label := string(utf16.Decode(u16[sp.start:sp.end]))
		if strings.TrimSpace(label) == "" {
			b.WriteString(sp.url)
		} else if strings.TrimSpace(label) == sp.url {
			// 可见文本本身即是 URL 时保持原样，避免破坏纯链接路由识别
			b.WriteString(label)
		} else {
			escLabel := strings.NewReplacer("[", `\[`, "]", `\]`, "\n", " ", "\r", "").Replace(label)
			escURL := strings.NewReplacer("(", "%28", ")", "%29", " ", "%20").Replace(sp.url)
			b.WriteString("[")
			b.WriteString(escLabel)
			b.WriteString("](")
			b.WriteString(escURL)
			b.WriteString(")")
		}
		cursor = sp.end
	}
	if cursor < len(u16) {
		b.WriteString(string(utf16.Decode(u16[cursor:])))
	}
	return b.String()
}

// NormalizeCommandForBot 剥离群聊斜杠命令后的 @bot_username（如 /todo@my_bot -> /todo）。
// 若命令明确 @ 了群内其他机器人，则 addressedToOtherBot 为 true，避免误收其他机器人指令。
func NormalizeCommandForBot(raw, botUsername string) (normalized string, addressedToOtherBot bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "/") {
		return raw, false
	}
	splitIdx := strings.IndexAny(trimmed, " \t\r\n")
	firstTok := trimmed
	rest := ""
	if splitIdx >= 0 {
		firstTok = trimmed[:splitIdx]
		rest = trimmed[splitIdx:]
	}
	atIdx := strings.IndexByte(firstTok, '@')
	if atIdx <= 1 {
		return raw, false
	}
	cmd := firstTok[:atIdx]
	target := strings.TrimSpace(firstTok[atIdx+1:])
	if target == "" {
		return raw, false
	}
	cleanBot := strings.TrimPrefix(strings.TrimSpace(botUsername), "@")
	if cleanBot != "" && !strings.EqualFold(target, cleanBot) {
		return raw, true
	}
	return cmd + rest, false
}

func isLowSurrogate(v uint16) bool {
	return v >= 0xDC00 && v <= 0xDFFF
}

func sanitizeHTTPURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	if (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || u.Host == "" {
		return "", false
	}
	return s, true
}
