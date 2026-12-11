package core

import (
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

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
func RouteText(raw string, hasMedia bool, longTextThreshold int) (routeAlias, command, title, cleanText string) {
	if longTextThreshold <= 0 {
		longTextThreshold = 800
	}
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

	// Long text threshold -> standalone article document
	if utf8.RuneCountInString(trimmed) >= longTextThreshold {
		t := extractShortTitle(trimmed)
		return RouteArticles, "", t, trimmed
	}

	// Pure media without accompanying text
	if hasMedia && trimmed == "" {
		return RouteAttachments, "", "", ""
	}

	return RouteDailyInbox, "", "", trimmed
}

// BuildTargetSegments builds the SiYuan title-segment array for routeAlias in the configured timezone.
func BuildTargetSegments(rt config.RuntimeSettings, routeAlias string, ts time.Time) []string {
	loc, err := time.LoadLocation(rt.Timezone)
	if err != nil {
		loc = time.UTC
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	local := ts.In(loc)

	root := fallbackStr(rt.InboxRoot, "收集箱")
	daily := fallbackStr(rt.DailySubPath, "随手记录")
	bookmarks := fallbackStr(rt.BookmarksSubPath, "网页收藏")
	todos := fallbackStr(rt.TodosSubPath, "待办事项")
	attachments := fallbackStr(rt.AttachmentsSubPath, "附件收集")
	articles := fallbackStr(rt.ArticlesSubPath, "长文记录")

	dailySegs := []string{
		root,
		daily,
		local.Format("2006"),
		local.Format("01"),
		local.Format("2006-01-02"),
	}

	switch routeAlias {
	case RouteBookmarks:
		return []string{root, bookmarks}
	case RouteTodos:
		return []string{root, todos}
	case RouteAttachments:
		if rt.RouteMediaToDaily {
			return dailySegs
		}
		return []string{root, attachments}
	case RouteArticles:
		return []string{root, articles}
	default:
		return dailySegs
	}
}

// FormatHelpText returns the read-only /help guide for WeChat users.
func FormatHelpText() string {
	return strings.Join([]string{
		"📌 思源快记 (siyuan-capture) 使用说明",
		"• 直接发送文字、链接、图片、语音、视频或文件即可自动归档，无需指令前缀",
		"• /note 或 /diary 内容 — 归档至当日随手记录",
		"• /todo 事项 — 生成思源任务列表 (* [ ])",
		"• /link 链接 [备注] — 归档至网页收藏（不抓取外部网页）",
		"• /doc 标题（换行）正文 — 创建独立长文子文档",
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
