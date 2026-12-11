package siyuan

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const idAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

var (
	nodeIDRegex      = regexp.MustCompile(`^\d{14}-[a-z0-9]{7}$`)
	dangerousHTMLRe  = regexp.MustCompile(`(?i)<\s*/?\s*(script|iframe|object|embed|style|form|meta|link|base|svg|math)\b`)
	inlineEventRe    = regexp.MustCompile(`(?i)\bon[a-z]{2,20}\s*=`)
	dangerousProtoRe = regexp.MustCompile(`(?i)\b(?:(?:javascript|vbscript|siyuan)\s*:|data\s*:\s*text/html)`)
)

// GenerateNodeID creates a SiYuan-compliant deterministic block/document ID (YYYYMMDDhhmmss-xxxxxxx).
func GenerateNodeID(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	ts := t.UTC().Format("20060102150405")
	max := big.NewInt(int64(len(idAlphabet)))
	suffix := make([]byte, 7)
	for i := 0; i < 7; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			suffix[i] = idAlphabet[i%len(idAlphabet)]
		} else {
			suffix[i] = idAlphabet[n.Int64()]
		}
	}
	return ts + "-" + string(suffix)
}

// IsValidNodeID checks whether id conforms to SiYuan's YYYYMMDDhhmmss-xxxxxxx rule.
func IsValidNodeID(id string) bool {
	return nodeIDRegex.MatchString(id)
}

// SanitizeUserMarkdown neutralizes Kramdown IAL forgery (`{: ...}`), dangerous HTML tags,
// inline event handlers, and dangerous URL schemes outside fenced code blocks while preserving
// normal Markdown text, code snippets, and http/https URLs.
func SanitizeUserMarkdown(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")

	inFence := false
	fenceChar := byte(0)
	fenceLen := 0

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if ch, n, ok := parseFenceOpen(trimmed); ok {
				inFence = true
				fenceChar = ch
				fenceLen = n
				continue
			}
		} else {
			if isFenceClose(trimmed, fenceChar, fenceLen) {
				inFence = false
				fenceChar = 0
				fenceLen = 0
			}
			continue
		}

		// 1. Prevent Kramdown IAL injection ({: id="..." custom-capture-id="..."})
		s := strings.ReplaceAll(line, "{:", `\{:`)
		// 2. Neutralize dangerous HTML tags
		s = dangerousHTMLRe.ReplaceAllStringFunc(s, func(m string) string {
			return strings.Replace(m, "<", "&lt;", 1)
		})
		// 3. Neutralize inline event handlers (onload=, onerror=, etc.)
		s = inlineEventRe.ReplaceAllStringFunc(s, func(m string) string {
			return strings.Replace(m, "=", "&#61;", 1)
		})
		// 4. Neutralize dangerous URI protocols (javascript:, vbscript:, data:text/html, siyuan://)
		s = dangerousProtoRe.ReplaceAllStringFunc(s, func(m string) string {
			return strings.Replace(m, ":", "&#58;", 1)
		})
		lines[i] = s
	}

	// Auto-close any unterminated user code fence so trailing controlled Kramdown IAL is never swallowed.
	if inFence && fenceLen > 0 {
		lines = append(lines, strings.Repeat(string(fenceChar), fenceLen))
	}

	return strings.Join(lines, "\n")
}

// parseFenceOpen matches a CommonMark opening code fence (3+ backticks with no backticks in info string, or 3+ tildes).
func parseFenceOpen(trimmed string) (byte, int, bool) {
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	info := trimmed[n:]
	// Single-line inline code like ```foo``` contains backticks after the opening ticks and is NOT a fenced block.
	if ch == '`' && strings.IndexByte(info, '`') != -1 {
		return 0, 0, false
	}
	return ch, n, true
}

// isFenceClose matches a CommonMark closing code fence of the same char with at least minLen repetitions.
func isFenceClose(trimmed string, fenceChar byte, minLen int) bool {
	if len(trimmed) < minLen || trimmed[0] != fenceChar {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == fenceChar {
		n++
	}
	return n >= minLen && strings.TrimSpace(trimmed[n:]) == ""
}

// BuildInlineIAL constructs a controlled SiYuan Kramdown Inline Attribute List.
func BuildInlineIAL(blockID, captureID, channel string) string {
	esc := func(v string) string {
		return strings.NewReplacer(`"`, "", "\n", "", "\r", "", "{", "", "}", "").Replace(v)
	}
	return fmt.Sprintf(`{: id="%s" custom-capture-id="%s" custom-capture-source="%s"}`,
		esc(blockID), esc(captureID), esc(channel))
}

// RenderAttachment describes a single uploaded SiYuan asset to embed in the capture block.
type RenderAttachment struct {
	Kind            string // image, file, voice, video
	OriginalName    string
	AssetPath       string // e.g. assets/file-20261210-xxxxxxx.png
	DurationMS      int
	Transcript      string
	TranscodeStatus string // none, converted_wav, passthrough, fallback_silk
}

// RenderParams carries all normalized fields to produce a safe SiYuan Markdown block.
type RenderParams struct {
	BlockID      string
	CaptureID    string
	Channel      string
	SourceLabel  string // e.g. "微信", "快记"
	RouteAlias   string // daily_inbox, todos, bookmarks, attachments, articles
	Timestamp    time.Time
	Timezone     string
	Text         string
	RefSummary   string
	RefBlockID   string
	RefBlockText string
	Attachments  []RenderAttachment
}

// RenderCaptureBlock generates safe, deterministic SiYuan Markdown with inline Kramdown IAL.
// Note: SiYuan's appendBlock parses top-level blocks; wrapping the capture in a single top-level
// paragraph or list item ensures the trailing inline IAL attaches directly to our pre-generated BlockID.
func RenderCaptureBlock(p RenderParams) string {
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		loc = time.UTC
	}
	ts := p.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	timeStr := ts.In(loc).Format("15:04")

	label := p.SourceLabel
	if label == "" {
		label = p.Channel
	}

	cleanText := strings.TrimSpace(SanitizeUserMarkdown(p.Text))

	var parts []string

	// Quote / Reference context
	if p.RefBlockID != "" {
		refLabel := strings.TrimSpace(SanitizeUserMarkdown(p.RefBlockText))
		if refLabel == "" {
			refLabel = "原记录"
		}
		refLabel = strings.ReplaceAll(refLabel, `"`, `'`)
		parts = append(parts, fmt.Sprintf(`引用 ((%s "%s"))`, p.RefBlockID, refLabel))
	} else if strings.TrimSpace(p.RefSummary) != "" {
		safeRef := strings.ReplaceAll(strings.TrimSpace(SanitizeUserMarkdown(p.RefSummary)), "\n", " ")
		parts = append(parts, fmt.Sprintf("引用「%s」", safeRef))
	}

	if cleanText != "" {
		parts = append(parts, cleanText)
	}

	// Media attachments
	for _, att := range p.Attachments {
		if att.AssetPath == "" {
			continue
		}
		safePath := strings.NewReplacer(`"`, "", `'`, "", `<`, "", `>`, "", "\n", "", "\r", "").Replace(att.AssetPath)
		safeName := strings.NewReplacer(`[`, "(", `]`, ")", `(`, "", `)`, "", "\n", " ", "\r", "").Replace(att.OriginalName)
		if safeName == "" {
			safeName = "附件"
		}

		switch att.Kind {
		case "image":
			parts = append(parts, fmt.Sprintf("![%s](%s)", safeName, safePath))
		case "voice":
			durLabel := formatDurationSec(att.DurationMS)
			var voiceBlock strings.Builder
			if att.TranscodeStatus == "converted_wav" || att.TranscodeStatus == "passthrough" {
				fmt.Fprintf(&voiceBlock, `<audio controls="controls" src="%s" data-src="%s"></audio>%s`, safePath, safePath, durLabel)
			} else {
				// Fallback .silk attachment preserved with zero data loss
				fmt.Fprintf(&voiceBlock, `[语音附件 %s](%s)%s *(原始 SILK 保留)*`, safeName, safePath, durLabel)
			}
			if tr := strings.TrimSpace(SanitizeUserMarkdown(att.Transcript)); tr != "" {
				fmt.Fprintf(&voiceBlock, " 转写：%s", tr)
			}
			parts = append(parts, voiceBlock.String())
		case "video":
			durLabel := formatDurationSec(att.DurationMS)
			parts = append(parts, fmt.Sprintf(`<video controls="controls" src="%s" data-src="%s"></video>%s`, safePath, safePath, durLabel))
		default:
			parts = append(parts, fmt.Sprintf("[%s](%s)", safeName, safePath))
		}
	}

	body := strings.Join(parts, "\n")
	if body == "" {
		body = "(空内容)"
	}

	// For todos route, format as SiYuan GFM task list item with IAL attached cleanly.
	if p.RouteAlias == "todos" {
		singleLine := strings.ReplaceAll(body, "\n", " ")
		return fmt.Sprintf("* [ ] %s — **%s** `[%s]`\n%s",
			singleLine, timeStr, label, BuildInlineIAL(p.BlockID, p.CaptureID, p.Channel))
	}

	// Standard single-paragraph block (collapse blank lines to soft breaks so the entire capture stays in ONE block with the deterministic BlockID!)
	collapsed := collapseBlankLines(body)
	return fmt.Sprintf("**%s** `[%s]` %s\n%s",
		timeStr, label, collapsed, BuildInlineIAL(p.BlockID, p.CaptureID, p.Channel))
}

func formatDurationSec(durationMS int) string {
	if durationMS <= 0 {
		return ""
	}
	sec := (durationMS + 500) / 1000
	if sec < 1 {
		sec = 1
	}
	return fmt.Sprintf(" (%ds)", sec)
}

func collapseBlankLines(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "  \n")
}
