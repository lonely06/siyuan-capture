package wechat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	DefaultBaseURL         = "https://ilinkai.weixin.qq.com"
	DefaultCDNBaseURL      = "https://novac2c.cdn.weixin.qq.com/c2c"
	UpstreamProtocolVer    = "3.0.1"
	ChannelVersionString   = "3.0.1/siyuan-capture-0.1.0"
	BotAgentString         = "siyuan-capture/0.1.0"
	ILinkAppID             = "bot"
	StaleTokenErrCode      = -14
	ReplyWindowExpiredCode = -2
)

// Message item types documented in Tencent/openclaw-weixin v3.0.0.
const (
	ItemTypeText  = 1
	ItemTypeImage = 2
	ItemTypeVoice = 3
	ItemTypeFile  = 4
	ItemTypeVideo = 5
)

// EncodeClientVersion encodes a semver "M.N.P" into 0x00MMNNPP decimal string (e.g. "3.0.1" -> "196609").
func EncodeClientVersion(version string) string {
	parts := strings.Split(version, ".")
	var nums [3]uint32
	for i := 0; i < 3 && i < len(parts); i++ {
		v, _ := strconv.ParseUint(strings.TrimSpace(parts[i]), 10, 8)
		nums[i] = uint32(v & 0xFF)
	}
	encoded := (nums[0] << 16) | (nums[1] << 8) | nums[2]
	return strconv.FormatUint(uint64(encoded), 10)
}

// FlexID losslessly decodes both unquoted uint64 JSON numbers (> 2^53-1) and quoted JSON strings.
type FlexID string

func (f *FlexID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = FlexID(strings.TrimSpace(s))
		return nil
	}
	// Preserve exact uint64 decimal digits without float64 conversion!
	u, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		// Fallback for signed negative or non-uint numeric representation
		n, err2 := strconv.ParseInt(string(trimmed), 10, 64)
		if err2 != nil {
			return fmt.Errorf("invalid FlexID %q: %w", string(trimmed), err)
		}
		*f = FlexID(strconv.FormatInt(n, 10))
		return nil
	}
	*f = FlexID(strconv.FormatUint(u, 10))
	return nil
}

func (f FlexID) String() string {
	return string(f)
}

// BaseInfo is sent at top level of all authenticated iLink POST JSON requests.
type BaseInfo struct {
	ChannelVersion string `json:"channel_version"`
	BotAgent       string `json:"bot_agent,omitempty"`
}

func defaultBaseInfo() BaseInfo {
	return BaseInfo{
		ChannelVersion: ChannelVersionString,
		BotAgent:       BotAgentString,
	}
}

// GetBotQRCodeResponse models POST /ilink/bot/get_bot_qrcode?bot_type=3 response.
type GetBotQRCodeResponse struct {
	Ret              int    `json:"ret"`
	ErrCode          int    `json:"errcode"`
	ErrMsg           string `json:"errmsg"`
	QRCode           string `json:"qrcode"`
	QRCodeImgContent string `json:"qrcode_img_content"`
}

// QRCodeStatusResponse models GET /ilink/bot/get_qrcode_status response.
type QRCodeStatusResponse struct {
	Ret          int    `json:"ret"`
	ErrCode      int    `json:"errcode"`
	ErrMsg       string `json:"errmsg"`
	Status       string `json:"status"`
	RedirectHost string `json:"redirect_host"`
	BotToken     string `json:"bot_token"`
	ILinkBotID   string `json:"ilink_bot_id"`
	BaseURL      string `json:"baseurl"`
	ILinkUserID  string `json:"ilink_user_id"`
}

// GetUpdatesResponse models POST /ilink/bot/getupdates response.
type GetUpdatesResponse struct {
	Ret                  int             `json:"ret"`
	ErrCode              int             `json:"errcode"`
	ErrMsg               string          `json:"errmsg"`
	GetUpdatesBuf        string          `json:"get_updates_buf"`
	LongPollingTimeoutMS int             `json:"longpolling_timeout_ms"`
	Msgs                 []WeixinMessage `json:"msgs"`
}

// IsStaleToken reports whether the iLink server returned ret=-14 or errcode=-14.
func (r *GetUpdatesResponse) IsStaleToken() bool {
	return r.Ret == StaleTokenErrCode || r.ErrCode == StaleTokenErrCode
}

// WeixinMessage represents an inbound message from iLink getupdates.
type WeixinMessage struct {
	MessageID    FlexID        `json:"message_id"`
	FromUserID   string        `json:"from_user_id"`
	ToUserID     string        `json:"to_user_id"`
	GroupID      string        `json:"group_id"`
	MessageType  int           `json:"message_type"`
	CreateTimeMS int64         `json:"create_time_ms"`
	ContextToken string        `json:"context_token"`
	ItemList     []MessageItem `json:"item_list"`
}

// MessageItem represents one typed payload entry inside WeixinMessage.ItemList.
type MessageItem struct {
	Type      int         `json:"type"`
	MsgID     FlexID      `json:"msg_id"`
	TextItem  *TextItem   `json:"text_item,omitempty"`
	ImageItem *ImageItem  `json:"image_item,omitempty"`
	VoiceItem *VoiceItem  `json:"voice_item,omitempty"`
	FileItem  *FileItem   `json:"file_item,omitempty"`
	VideoItem *VideoItem  `json:"video_item,omitempty"`
	RefMsg    *RefMessage `json:"ref_msg,omitempty"`
}

type TextItem struct {
	Text string `json:"text"`
}

type CDNMedia struct {
	EncryptQueryParam string `json:"encrypt_query_param"`
	AESKey            string `json:"aes_key"`
	FullURL           string `json:"full_url"`
	EncryptType       int    `json:"encrypt_type"`
}

type ImageItem struct {
	Media   *CDNMedia `json:"media,omitempty"`
	AESKey  string    `json:"aeskey,omitempty"` // 32-char hex optional override
	MidSize int64     `json:"mid_size,omitempty"`
	HDSize  int64     `json:"hd_size,omitempty"`
	MD5     string    `json:"md5,omitempty"`
}

type VoiceItem struct {
	Media      *CDNMedia `json:"media,omitempty"`
	EncodeType int       `json:"encode_type,omitempty"`
	BitsPerSec int       `json:"bits_per_sample,omitempty"`
	SampleRate int       `json:"sample_rate,omitempty"`
	Playtime   int       `json:"playtime,omitempty"` // milliseconds or seconds depending on client
	Text       string    `json:"text,omitempty"`     // native WeChat speech-to-text transcription!
}

type FileItem struct {
	Media    *CDNMedia `json:"media,omitempty"`
	FileName string    `json:"file_name,omitempty"`
	MD5      string    `json:"md5,omitempty"`
	Len      FlexID    `json:"len,omitempty"` // decimal byte size string or integer
}

type VideoItem struct {
	Media      *CDNMedia `json:"media,omitempty"`
	ThumbMedia *CDNMedia `json:"thumb_media,omitempty"`
	VideoSize  int64     `json:"video_size,omitempty"`
	PlayLength int       `json:"play_length,omitempty"` // seconds
	VideoMD5   string    `json:"video_md5,omitempty"`
}

type RefMessage struct {
	Title       string       `json:"title,omitempty"`
	SvrID       FlexID       `json:"svr_id,omitempty"`
	MessageItem *MessageItem `json:"message_item,omitempty"`
}

// SendMessageResponse models POST /ilink/bot/sendmessage response.
type SendMessageResponse struct {
	Ret       int    `json:"ret"`
	ErrCode   int    `json:"errcode"`
	ErrMsg    string `json:"errmsg"`
	MessageID FlexID `json:"message_id"`
}
