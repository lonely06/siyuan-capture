package core

import (
	"net/url"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
)

// Route aliases supported by the capture router.
const (
	RouteDailyInbox  = "daily_inbox"
	RouteBookmarks   = "bookmarks"
	RouteTodos       = "todos"
	RouteAttachments = "attachments"
	RouteArticles    = "articles"
)

// RouteText classifies normalized inbound text and optional slash commands into a route alias.
// Never executes system commands and never fetches external URLs!
// 除显式 /doc 创建当月子文档外，其余消息均统一归入当月页面当日二级标题下（/todo 保留任务列表渲染样式）。
func RouteText(raw string, hasMedia bool, _ int) (routeAlias, command, title, cleanText string) {
	trimmed := strings.TrimSpace(raw)

	// Parse lightweight slash command prefix
	if strings.HasPrefix(trimmed, "/") {
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			cmd := strings.ToLower(fields[0])
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, fields[0]))
			switch cmd {
			case "/note", "/diary":
				return RouteDailyInbox, cmd, "", rest
			case "/todo":
				return RouteTodos, cmd, "", rest
			case "/link":
				return RouteBookmarks, cmd, "", rest
			case "/doc":
				t, body := splitDocTitleAndBody(rest)
				return RouteArticles, cmd, t, body
			}
		}
	}

	// Pure URL without spaces (saved as bookmark without crawling!)
	if !hasMedia && isPureURL(trimmed) {
		return RouteBookmarks, "", "", trimmed
	}

	// Pure media without accompanying text
	if hasMedia && trimmed == "" {
		return RouteAttachments, "", "", ""
	}

	return RouteDailyInbox, "", "", trimmed
}

// BuildTargetSegments 构建目标笔记本内的按月归档文档路径段（默认直接为 YYYY-MM；配置可选父目录时为父目录/YYYY-MM）。
func BuildTargetSegments(rt config.RuntimeSettings, _ string, ts time.Time) []string {
	loc, err := time.LoadLocation(rt.Timezone)
	if err != nil {
		loc = time.UTC
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	monthDoc := ts.In(loc).Format("2006-01")

	var segs []string
	if root := strings.TrimSpace(rt.InboxRoot); root != "" {
		for _, part := range strings.Split(root, "/") {
			if clean := strings.TrimSpace(part); clean != "" {
				segs = append(segs, clean)
			}
		}
	}
	segs = append(segs, monthDoc)
	return segs
}

// FormatHelpText returns the read-only /help guide for WeChat and Telegram users.
func FormatHelpText() string {
	return strings.Join([]string{
		"📌 思源快记 (siyuan-capture) 使用说明",
		"• 直接发送文字、链接、图片、语音、视频或文件即可自动按月归档至 YYYY-MM 文档，页内以 ## YYYY-MM-DD 二级标题最新置顶",
		"• /todo 事项 — 以思源任务列表 (* [ ]) 置顶写入当日标题下",
		"• /doc 标题（换行）正文 — 在当月文档下创建独立子文档",
		"• /status — 查看思源连通性与队列状态",
		"• /help — 查看本帮助",
	}, "\n")
}

func isPureURL(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Host != ""
}

func splitDocTitleAndBody(rest string) (title, body string) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "长文记录", ""
	}
	idx := strings.IndexByte(rest, '\n')
	if idx == -1 {
		return extractShortTitle(rest), rest
	}
	firstLine := strings.TrimSpace(rest[:idx])
	remaining := strings.TrimSpace(rest[idx+1:])
	if firstLine == "" {
		return extractShortTitle(remaining), remaining
	}
	runes := []rune(firstLine)
	if len(runes) > 48 {
		firstLine = string(runes[:48])
	}
	if remaining == "" {
		remaining = firstLine
	}
	return firstLine, remaining
}

func extractShortTitle(text string) string {
	firstLine := strings.TrimSpace(strings.SplitN(text, "\n", 2)[0])
	firstLine = strings.TrimLeft(firstLine, "#-* >")
	firstLine = strings.TrimSpace(firstLine)
	if firstLine == "" {
		return "长文记录"
	}
	runes := []rune(firstLine)
	if len(runes) > 32 {
		return string(runes[:32])
	}
	return firstLine
}

func fallbackStr(v, def string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	return v
}
