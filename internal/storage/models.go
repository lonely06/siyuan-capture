package storage

import (
	"strings"
	"time"
)

// Message processing statuses (strict state machine).
const (
	StatusPending    = "pending"
	StatusProcessing = "processing"
	StatusRetrying   = "retrying"
	StatusCompleted  = "completed"
	StatusFailed     = "failed"
	StatusUncertain  = "uncertain"
)

// Decoupled channel reply statuses.
const (
	ReplyPending = "pending"
	ReplySent    = "sent"
	ReplySkipped = "skipped"
	ReplyFailed  = "failed"
)

// Attachment media kinds.
const (
	MediaImage = "image"
	MediaFile  = "file"
	MediaVoice = "voice"
	MediaVideo = "video"
)

// Voice transcode statuses.
const (
	TranscodeNone         = "none"
	TranscodeConvertedWAV = "converted_wav"
	TranscodePassthrough  = "passthrough"
	TranscodeFallbackSilk = "fallback_silk"
)

// Message represents a persisted capture queue item.
type Message struct {
	ID               string
	Channel          string
	AccountID        string
	ExternalMsgID    string
	SenderID         string
	SenderHash       string
	MsgType          string
	RouteAlias       string
	Command          string
	Title            string
	ContentText      string
	RenderedMarkdown string
	RefSummary       string
	RefSvrID         string
	ContextToken     string // Decrypted on read, sealed on write
	PayloadSHA256    string
	Status           string
	ReplyStatus      string
	ReplyText        string
	ReplyError       string
	WriteStarted     bool
	SiYuanNotebookID string
	SiYuanDocID      string
	SiYuanDocPath    string
	SiYuanBlockID    string
	RetryCount       int
	NextRetryAt      time.Time
	LastError        string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Attachments      []Attachment
}

// CanRetryDelivery 判断队列保留了可投递的内容，或此前发起过需要对账的写入。
func (m Message) CanRetryDelivery() bool {
	return strings.TrimSpace(m.ContentText) != "" ||
		strings.TrimSpace(m.RefSummary) != "" ||
		strings.TrimSpace(m.RefSvrID) != "" ||
		len(m.Attachments) > 0 ||
		(m.WriteStarted && m.SiYuanBlockID != "")
}

// Attachment represents a staged or uploaded media file linked to a Message.
type Attachment struct {
	ID              string
	MessageID       string
	Kind            string
	OriginalName    string
	StoredFilename  string
	MimeType        string
	SizeBytes       int64
	SHA256          string
	DurationMS      int
	Transcript      string
	TranscodeStatus string
	SiYuanAssetPath string
	CreatedAt       time.Time
}

// AdminUser represents the singleton administrator account.
type AdminUser struct {
	Username           string
	PasswordHash       string
	MustChangePassword bool
	UpdatedAt          time.Time
}

// Session represents a server-side authenticated web session with bound CSRF token.
type Session struct {
	ID         string
	CSRFToken  string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// WeChatAccount holds persisted WeChat ClawBot / iLink account state.
type WeChatAccount struct {
	AccountID      string   // ilink_bot_id
	BotToken       string   // Decrypted in memory, sealed in DB
	BaseURL        string   // Assigned IDC baseurl
	OwnerUserID    string   // Scanning owner's ilink_user_id
	AllowedSenders []string // Fail-closed sender whitelist
	Status         string   // active, auth_expired, unbound
	LastError      string
	UpdatedAt      time.Time
}

// AuditEvent represents a sanitized security/operational audit record.
type AuditEvent struct {
	ID        int64
	EventType string
	Channel   string
	ActorHash string
	Detail    string
	CreatedAt time.Time
}

// DashboardStats summarizes message counts for the overview page and /status command.
type DashboardStats struct {
	TodayTotal     int
	TodayCompleted int
	TodayFailed    int
	PendingCount   int
	RetryingCount  int
	UncertainCount int
	FailedCount    int
	CompletedTotal int
}

// IngestItem describes one incoming item inside an atomic channel poll batch.
type IngestItem struct {
	Message     Message
	Attachments []Attachment
	Authorized  bool
	ContextTok  string
}

// IngestResult reports the exact outcome of an atomic batch transaction.
type IngestResult struct {
	Inserted         int
	Duplicates       int
	Rejected         int
	DuplicateIndices []int
}

// RecoveryReport summarizes startup crash-recovery transitions.
type RecoveryReport struct {
	RequeuedPending int
	MarkedUncertain int
}

// RefBlockMatch represents a recently archived block found by external message ID.
type RefBlockMatch struct {
	BlockID string
	Summary string
}
