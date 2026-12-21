package telegram

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lonely06/siyuan-capture/internal/security"
)

const (
	DefaultBaseURL = "https://api.telegram.org"
	// TelegramMaxFileBytes 为 Telegram 官方云端 Bot API getFile 强制 20 MiB 下载硬上限。
	TelegramMaxFileBytes  = int64(20 << 20)
	DefaultPollTimeoutSec = 30
)

var (
	// ErrUnauthorized 表示 Telegram 返回 401（Bot Token 无效或被吊销），必须立即熔断停机。
	ErrUnauthorized = errors.New("telegram bot token unauthorized (401)")
	// ErrPollingConflict 表示 Telegram 返回 409（同 Token 存在另一轮询实例或残留 Webhook）。
	ErrPollingConflict = errors.New("telegram getUpdates conflict (409)")
	// ErrFileTooBig 表示文件超过 Telegram 官方 Bot API 20 MiB 下载硬上限。
	ErrFileTooBig = errors.New("telegram file exceeds 20 MiB official Bot API download limit")

	botTokenRe = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_\-]{16,128}$`)
)

// RateLimitError 表示 Telegram 返回 429 Too Many Requests，携带服务端要求的退避秒数。
type RateLimitError struct {
	Method      string
	RetryAfter  int
	Description string
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("telegram %s rate limited (429, retry_after=%ds): %s",
		e.Method, e.RetryAfter, security.RedactString(e.Description))
}

// APIError 表示 Telegram Bot API 返回的非 2xx 或 ok=false 错误（绝不携带明文 Token）。
type APIError struct {
	Method      string
	HTTPStatus  int
	ErrorCode   int
	Description string
	RetryAfter  int
}

func (e *APIError) Error() string {
	return fmt.Sprintf("telegram %s error (http=%d code=%d): %s",
		e.Method, e.HTTPStatus, e.ErrorCode, security.RedactString(e.Description))
}

// ValidateBotTokenFormat 校验 Bot Token 基本格式（<数字ID>:<密钥>），报错绝不回显原始值。
func ValidateBotTokenFormat(token string) error {
	t := strings.TrimSpace(token)
	if t == "" {
		return errors.New("Telegram Bot Token 不能为空")
	}
	if !botTokenRe.MatchString(t) {
		return errors.New("Telegram Bot Token 格式无效（应为类似 123456789:AAH... 的标准格式）")
	}
	return nil
}

// ExtractBotIDFromToken 提取 Bot Token 冒号前的数字 Bot ID。
func ExtractBotIDFromToken(token string) string {
	t := strings.TrimSpace(token)
	idx := strings.IndexByte(t, ':')
	if idx <= 0 {
		return ""
	}
	id, err := strconv.ParseInt(t[:idx], 10, 64)
	if err != nil || id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// ParseExternalMsgID 从 "<chat_id>:<message_id>" 解析会话 ID 与消息 ID。
func ParseExternalMsgID(extID string) (chatID int64, messageID int64, ok bool) {
	parts := strings.Split(strings.TrimSpace(extID), ":")
	if len(parts) < 2 {
		return 0, 0, false
	}
	cid, err1 := strconv.ParseInt(parts[0], 10, 64)
	mid, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || cid == 0 || mid <= 0 {
		return 0, 0, false
	}
	return cid, mid, true
}

// ResponseParameters 对应 Telegram 错误响应中的 parameters 字段。
type ResponseParameters struct {
	RetryAfter int `json:"retry_after,omitempty"`
}

// APIResponse 对应 Telegram Bot API 统一 JSON 响应外层结构。
type APIResponse[T any] struct {
	OK          bool                `json:"ok"`
	Result      T                   `json:"result"`
	ErrorCode   int                 `json:"error_code,omitempty"`
	Description string              `json:"description,omitempty"`
	Parameters  *ResponseParameters `json:"parameters,omitempty"`
}

type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

func (u *User) DisplayName() string {
	if u == nil {
		return ""
	}
	name := strings.TrimSpace(strings.TrimSpace(u.FirstName) + " " + strings.TrimSpace(u.LastName))
	if name != "" {
		return name
	}
	if u.Username != "" {
		return "@" + u.Username
	}
	return strconv.FormatInt(u.ID, 10)
}

type Chat struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"` // private, group, supergroup, channel
	Title    string `json:"title,omitempty"`
	Username string `json:"username,omitempty"`
}

type WebhookInfo struct {
	URL                string `json:"url"`
	PendingUpdateCount int    `json:"pending_update_count"`
}

type Update struct {
	UpdateID      int64      `json:"update_id"`
	Message       *TGMessage `json:"message,omitempty"`
	EditedMessage *TGMessage `json:"edited_message,omitempty"`
}

type TGMessage struct {
	MessageID         int64           `json:"message_id"`
	From              *User           `json:"from,omitempty"`
	SenderChat        *Chat           `json:"sender_chat,omitempty"`
	Date              int64           `json:"date"`
	Chat              Chat            `json:"chat"`
	MediaGroupID      string          `json:"media_group_id,omitempty"`
	ForwardOrigin     *MessageOrigin  `json:"forward_origin,omitempty"`
	ForwardFrom       *User           `json:"forward_from,omitempty"`
	ForwardFromChat   *Chat           `json:"forward_from_chat,omitempty"`
	ForwardSenderName string          `json:"forward_sender_name,omitempty"`
	ReplyToMessage    *TGMessage      `json:"reply_to_message,omitempty"`
	Text              string          `json:"text,omitempty"`
	Entities          []MessageEntity `json:"entities,omitempty"`
	Caption           string          `json:"caption,omitempty"`
	CaptionEntities   []MessageEntity `json:"caption_entities,omitempty"`
	Photo             []PhotoSize     `json:"photo,omitempty"`
	Document          *Document       `json:"document,omitempty"`
	Audio             *Audio          `json:"audio,omitempty"`
	Voice             *Voice          `json:"voice,omitempty"`
	Video             *Video          `json:"video,omitempty"`
	VideoNote         *VideoNote      `json:"video_note,omitempty"`
	Animation         *Animation      `json:"animation,omitempty"`
	Sticker           *Sticker        `json:"sticker,omitempty"`
	Location          *Location       `json:"location,omitempty"`
	Contact           *Contact        `json:"contact,omitempty"`
	Poll              *Poll           `json:"poll,omitempty"`
}

type MessageEntity struct {
	Type   string `json:"type"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	URL    string `json:"url,omitempty"`
}

type PhotoSize struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	Width        int    `json:"width"`
	Height       int    `json:"height"`
	FileSize     int64  `json:"file_size,omitempty"`
}

type Document struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type Audio struct {
	FileID    string `json:"file_id"`
	Duration  int    `json:"duration"`
	Performer string `json:"performer,omitempty"`
	Title     string `json:"title,omitempty"`
	FileName  string `json:"file_name,omitempty"`
	MimeType  string `json:"mime_type,omitempty"`
	FileSize  int64  `json:"file_size,omitempty"`
}

type Voice struct {
	FileID   string `json:"file_id"`
	Duration int    `json:"duration"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type Video struct {
	FileID   string `json:"file_id"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Duration int    `json:"duration"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type VideoNote struct {
	FileID   string `json:"file_id"`
	Length   int    `json:"length"`
	Duration int    `json:"duration"`
	FileSize int64  `json:"file_size,omitempty"`
}

type Animation struct {
	FileID   string `json:"file_id"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Duration int    `json:"duration"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type Sticker struct {
	FileID     string `json:"file_id"`
	Emoji      string `json:"emoji,omitempty"`
	IsAnimated bool   `json:"is_animated,omitempty"`
	IsVideo    bool   `json:"is_video,omitempty"`
}

type Location struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

type Contact struct {
	PhoneNumber string `json:"phone_number"`
	FirstName   string `json:"first_name"`
}

type Poll struct {
	Question string `json:"question"`
}

type MessageOrigin struct {
	Type            string `json:"type"` // user, hidden_user, chat, channel
	Date            int64  `json:"date"`
	SenderUser      *User  `json:"sender_user,omitempty"`
	SenderUserName  string `json:"sender_user_name,omitempty"`
	SenderChat      *Chat  `json:"sender_chat,omitempty"`
	Chat            *Chat  `json:"chat,omitempty"`
	MessageID       int64  `json:"message_id,omitempty"`
	AuthorSignature string `json:"author_signature,omitempty"`
}

type File struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	FileSize     int64  `json:"file_size,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
}
