package wechat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

// MonitorHooks connects the WeChat poller with the core router, worker wakeup, and /status helper.
type MonitorHooks struct {
	LoadSettings  func(ctx context.Context) (config.RuntimeSettings, error)
	RouteText     func(text string, hasMedia bool, longThreshold int) (routeAlias, command, title, cleanText string)
	FormatStatus  func(ctx context.Context) string
	FormatHelp    func() string
	NotifyNewWork func()
}

// MonitorState summarizes live WeChat channel health for /health/ready and the Admin UI.
type MonitorState struct {
	Running     bool
	AccountID   string
	OwnerUserID string
	Status      string // unbound, active, auth_expired, error
	LastPollAt  time.Time
	LastError   string
}

// IntakeReady 只依据近期已收到的轮询应答；本机等待超时不证明上游可达。
func (s MonitorState) IntakeReady(now time.Time) bool {
	// 服务端建议的长轮询时限上限为 120 秒，给正常等待留出余量。
	age := now.Sub(s.LastPollAt)
	return s.Running && s.Status == "active" && s.LastError == "" &&
		!s.LastPollAt.IsZero() && age >= 0 && age <= 3*time.Minute
}

// Monitor maintains the sole long-polling goroutine for the bound WeChat ClawBot account.
type Monitor struct {
	mu      sync.Mutex
	client  *Client
	store   *storage.Store
	stager  *media.Stager
	baseCfg *config.Config
	hooks   MonitorHooks
	logger  *slog.Logger

	parentCtx context.Context
	cancelFn  context.CancelFunc
	doneCh    chan struct{}
	state     MonitorState
}

// NewMonitor constructs a WeChat long-polling monitor.
func NewMonitor(
	client *Client,
	store *storage.Store,
	stager *media.Stager,
	baseCfg *config.Config,
	hooks MonitorHooks,
	logger *slog.Logger,
) *Monitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Monitor{
		client:  client,
		store:   store,
		stager:  stager,
		baseCfg: baseCfg,
		hooks:   hooks,
		logger:  logger,
		state:   MonitorState{Status: "unbound"},
	}
}

// StartIfBound loads any persisted active WeChat account and starts polling automatically.
func (m *Monitor) StartIfBound(ctx context.Context) error {
	m.mu.Lock()
	m.parentCtx = ctx
	m.mu.Unlock()

	acc, err := m.store.GetActiveWeChatAccount(ctx)
	if err != nil {
		return err
	}
	if acc == nil {
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.Status = "unbound"
		})
		return nil
	}
	if acc.Status == "auth_expired" {
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.AccountID = acc.AccountID
			s.OwnerUserID = acc.OwnerUserID
			s.Status = "auth_expired"
			s.LastError = acc.LastError
		})
		return nil
	}
	m.StartAccount(ctx, *acc)
	return nil
}

// StartAccount starts (or restarts) the sole long-polling loop for acc.
func (m *Monitor) StartAccount(parentCtx context.Context, acc storage.WeChatAccount) {
	if parentCtx == nil {
		m.mu.Lock()
		parentCtx = m.parentCtx
		m.mu.Unlock()
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	m.Stop()

	ctx, cancel := context.WithCancel(parentCtx)
	doneCh := make(chan struct{})

	m.mu.Lock()
	m.parentCtx = parentCtx
	m.cancelFn = cancel
	m.doneCh = doneCh
	m.state = MonitorState{
		Running:     true,
		AccountID:   acc.AccountID,
		OwnerUserID: acc.OwnerUserID,
		Status:      "active",
	}
	m.mu.Unlock()

	go m.runLoop(ctx, cancel, acc, doneCh)
}

// Stop cancels the active polling goroutine and sends a best-effort 2s notifystop.
func (m *Monitor) Stop() {
	m.mu.Lock()
	cancel := m.cancelFn
	done := m.doneCh
	m.cancelFn = nil
	m.doneCh = nil
	m.state.Running = false
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
}

// State returns a thread-safe snapshot of monitor health.
func (m *Monitor) State() MonitorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// SendReply sends a text reply using the active bound WeChat account.
func (m *Monitor) SendReply(ctx context.Context, accountID, toUserID, contextToken, text string) error {
	acc, err := m.store.GetActiveWeChatAccount(ctx)
	if err != nil {
		return err
	}
	if acc == nil || acc.Status != "active" {
		return errors.New("wechat account is not active")
	}
	if accountID != "" && acc.AccountID != accountID {
		return fmt.Errorf("wechat account mismatch: active=%s msg=%s", acc.AccountID, accountID)
	}
	if strings.TrimSpace(contextToken) == "" {
		// Fallback to latest persisted context_token for this sender
		contextToken, _ = m.store.GetLatestWeChatContextToken(ctx, acc.AccountID, toUserID)
	}
	err = m.client.SendTextReply(ctx, acc.BaseURL, acc.BotToken, toUserID, contextToken, "", text)
	if errors.Is(err, ErrStaleToken) {
		m.tripCircuitBreaker(acc.AccountID, "sendmessage returned -14 (token revoked/expired)")
	}
	return err
}

func (m *Monitor) runLoop(ctx context.Context, cancel context.CancelFunc, initialAcc storage.WeChatAccount, doneCh chan struct{}) {
	defer close(doneCh)
	defer cancel()

	m.client.NotifyLifecycle(ctx, initialAcc.BaseURL, initialAcc.BotToken, "notifystart")
	defer func() {
		// Best-effort 2s notifyStop on graceful shutdown
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		m.client.NotifyLifecycle(stopCtx, initialAcc.BaseURL, initialAcc.BotToken, "notifystop")
		cancel()
	}()

	pollTimeout := 45 * time.Second
	backoff := 2 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		// Reload latest account record (picks up live whitelist updates or unbind!)
		acc, err := m.store.GetActiveWeChatAccount(ctx)
		if err != nil || acc == nil || acc.AccountID != initialAcc.AccountID || acc.Status != "active" {
			m.setState(func(s *MonitorState) {
				s.Running = false
				if acc != nil {
					s.Status = acc.Status
				} else {
					s.Status = "unbound"
				}
			})
			return
		}

		cursor, err := m.store.GetCursor(ctx, "wechat", acc.AccountID)
		if err != nil {
			m.logger.Error("load wechat cursor failed", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}

		resp, err := m.client.GetUpdates(ctx, acc.BaseURL, acc.BotToken, cursor, pollTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// CRITICAL: Immediate circuit breaker on ret=-14 / errcode=-14!
			if errors.Is(err, ErrStaleToken) {
				m.tripCircuitBreaker(acc.AccountID, "微信会话凭据已失效（errcode=-14），已立即熔断停止轮询，请重新扫码绑定")
				return
			}
			// 本机等待超时可以重新轮询，但不能刷新上游已经应答的时间或消除上一轮错误。
			if errors.Is(err, context.DeadlineExceeded) {
				backoff = 2 * time.Second
				continue
			}

			m.logger.Warn("wechat getupdates error, backing off", "err", err, "backoff", backoff.String())
			m.setState(func(s *MonitorState) {
				s.LastError = security.RedactString(err.Error())
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > 60*time.Second {
				backoff = 60 * time.Second
			}
			continue
		}

		// Healthy response
		backoff = 2 * time.Second
		if resp.LongPollingTimeoutMS > 0 {
			suggested := time.Duration(resp.LongPollingTimeoutMS)*time.Millisecond + 10*time.Second
			if suggested >= 15*time.Second && suggested <= 120*time.Second {
				pollTimeout = suggested
			}
		}
		m.setState(func(s *MonitorState) {
			s.LastPollAt = time.Now()
			s.LastError = ""
		})

		if len(resp.Msgs) == 0 && resp.GetUpdatesBuf == "" {
			continue
		}

		if err := m.processBatch(ctx, *acc, resp.Msgs, resp.GetUpdatesBuf); err != nil {
			m.logger.Error("wechat process batch failed (cursor NOT advanced)", "err", err)
			m.setState(func(s *MonitorState) {
				s.LastError = security.RedactString(err.Error())
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}
}

// ProcessBatchForTest exposes single-batch ingestion + cursor commit for deterministic unit tests.
func (m *Monitor) ProcessBatchForTest(ctx context.Context, acc storage.WeChatAccount, msgs []WeixinMessage, nextCursor string) error {
	return m.processBatch(ctx, acc, msgs, nextCursor)
}

func (m *Monitor) processBatch(ctx context.Context, acc storage.WeChatAccount, msgs []WeixinMessage, nextCursor string) error {
	allowed := make(map[string]bool, len(acc.AllowedSenders))
	for _, s := range acc.AllowedSenders {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			allowed[trimmed] = true
		}
	}

	rtCfg := config.DefaultRuntimeSettings(m.baseCfg)
	if m.hooks.LoadSettings != nil {
		if loaded, err := m.hooks.LoadSettings(ctx); err == nil {
			rtCfg = loaded
		} else {
			m.logger.Warn("wechat load runtime settings failed, using defaults", "err", err)
		}
	}

	items := make([]storage.IngestItem, 0, len(msgs))
	var immediateReplies []struct {
		toUser   string
		ctxToken string
		text     string
	}

	for _, wxMsg := range msgs {
		extID := extractExternalMsgID(wxMsg)
		sender := strings.TrimSpace(wxMsg.FromUserID)

		// Strict Fail-Closed sender whitelist check!
		if len(allowed) == 0 || !allowed[sender] {
			items = append(items, storage.IngestItem{
				Authorized: false,
				Message: storage.Message{
					ExternalMsgID: extID,
					SenderID:      sender,
				},
			})
			continue
		}

		// Handle read-only commands (/help, /status) immediately without polluting SiYuan notes.
		if len(wxMsg.ItemList) == 1 && wxMsg.ItemList[0].Type == ItemTypeText && wxMsg.ItemList[0].TextItem != nil {
			rawCmd := strings.TrimSpace(wxMsg.ItemList[0].TextItem.Text)
			lowerCmd := strings.ToLower(rawCmd)
			if lowerCmd == "/help" || lowerCmd == "/status" {
				replyText := ""
				if lowerCmd == "/help" && m.hooks.FormatHelp != nil {
					replyText = m.hooks.FormatHelp()
				} else if lowerCmd == "/status" && m.hooks.FormatStatus != nil {
					replyText = m.hooks.FormatStatus(ctx)
				}
				if replyText != "" {
					immediateReplies = append(immediateReplies, struct {
						toUser   string
						ctxToken string
						text     string
					}{toUser: sender, ctxToken: wxMsg.ContextToken, text: replyText})
				}
				continue
			}
		}

		item := m.normalizeAndStageMessage(ctx, acc, wxMsg, extID, rtCfg)
		items = append(items, item)
	}

	// Single ACID transaction: enqueue messages + attachments + unauthorized audits + persist context_token + advance cursor!
	res, err := m.store.IngestBatchAndAdvanceCursor(ctx, "wechat", acc.AccountID, items, nextCursor, nil)
	if err != nil {
		// Clean up newly staged files from rolled-back batch so staging quota is never leaked.
		if m.stager != nil {
			for _, it := range items {
				for _, att := range it.Attachments {
					m.stager.RemoveStagedFile(att.StoredFilename)
				}
			}
		}
		return err
	}
	// Clean up staged files belonging to deduplicated items so orphan files never accumulate.
	if m.stager != nil {
		for _, dupIdx := range res.DuplicateIndices {
			if dupIdx >= 0 && dupIdx < len(items) {
				for _, att := range items[dupIdx].Attachments {
					m.stager.RemoveStagedFile(att.StoredFilename)
				}
			}
		}
	}

	if res.Inserted > 0 || res.Rejected > 0 {
		m.logger.Info("wechat batch ingested",
			"inserted", res.Inserted,
			"duplicates", res.Duplicates,
			"rejected", res.Rejected)
	}

	for _, r := range immediateReplies {
		if sendErr := m.client.SendTextReply(ctx, acc.BaseURL, acc.BotToken, r.toUser, r.ctxToken, "", r.text); sendErr != nil {
			if errors.Is(sendErr, ErrStaleToken) {
				m.tripCircuitBreaker(acc.AccountID, "command sendmessage returned -14 (token revoked/expired)")
				break
			}
			m.logger.Warn("wechat command reply failed", "err", sendErr)
		}
	}

	if res.Inserted > 0 && m.hooks.NotifyNewWork != nil {
		m.hooks.NotifyNewWork()
	}
	return nil
}

func (m *Monitor) normalizeAndStageMessage(
	ctx context.Context,
	acc storage.WeChatAccount,
	wxMsg WeixinMessage,
	extID string,
	rtCfg config.RuntimeSettings,
) storage.IngestItem {
	msgID, _ := security.NewUUID()
	createdAt := time.Now().UTC()
	if wxMsg.CreateTimeMS > 0 {
		createdAt = time.UnixMilli(wxMsg.CreateTimeMS).UTC()
	}

	var textParts []string
	var refSummary string
	var refSvrID string
	var attachments []storage.Attachment
	var unsupportedTypes []int
	var mediaErrors []string
	var kindsSeen []string

	maxFile := rtCfg.MaxFileBytes
	if maxFile <= 0 {
		maxFile = 25 << 20
	}
	// Align image quota with UI "单文件/图片上限 (MiB)" (rtCfg.MaxFileBytes) while respecting static fallback.
	maxImage := maxFile
	maxVoice := int64(5 << 20)
	maxVideo := rtCfg.MaxVideoBytes
	if m.baseCfg != nil {
		if m.baseCfg.MaxImageBytes > 0 && rtCfg.MaxFileBytes <= 0 {
			maxImage = m.baseCfg.MaxImageBytes
		}
		if m.baseCfg.MaxVoiceBytes > 0 {
			maxVoice = m.baseCfg.MaxVoiceBytes
		}
	}
	if maxVideo <= 0 {
		maxVideo = 50 << 20
	}

	for _, item := range wxMsg.ItemList {
		// Extract quote/reference context from any item carrying ref_msg
		if item.RefMsg != nil {
			if item.RefMsg.SvrID.String() != "" && refSvrID == "" {
				refSvrID = item.RefMsg.SvrID.String()
			}
			if s := summarizeRefMsg(item.RefMsg); s != "" && refSummary == "" {
				refSummary = s
			}
		}

		switch item.Type {
		case ItemTypeText:
			if item.TextItem != nil && strings.TrimSpace(item.TextItem.Text) != "" {
				textParts = append(textParts, strings.TrimSpace(item.TextItem.Text))
				kindsSeen = append(kindsSeen, "text")
			}

		case ItemTypeImage:
			if item.ImageItem == nil || item.ImageItem.Media == nil {
				mediaErrors = append(mediaErrors, "图片消息缺少 CDN 媒体信息")
				continue
			}
			kindsSeen = append(kindsSeen, "image")
			att, err := m.stageWeChatMedia(ctx, media.StageRequest{
				Kind:         storage.MediaImage,
				OriginalName: "image",
				ExpectedMD5:  item.ImageItem.MD5,
				MaxBytes:     maxImage,
			}, item.ImageItem.Media, item.ImageItem.AESKey)
			if err != nil {
				mediaErrors = append(mediaErrors, "图片下载/解密失败: "+security.RedactString(err.Error()))
			} else {
				attachments = append(attachments, *att)
			}

		case ItemTypeVoice:
			if item.VoiceItem == nil {
				mediaErrors = append(mediaErrors, "语音消息缺少内容")
				continue
			}
			kindsSeen = append(kindsSeen, "voice")
			durMS := normalizePlaytimeMS(item.VoiceItem.Playtime)
			transcript := strings.TrimSpace(item.VoiceItem.Text)
			if item.VoiceItem.Media != nil {
				att, err := m.stageWeChatMedia(ctx, media.StageRequest{
					Kind:         storage.MediaVoice,
					OriginalName: "voice",
					MaxBytes:     maxVoice,
					DurationMS:   durMS,
					Transcript:   transcript,
				}, item.VoiceItem.Media, "")
				if err != nil {
					// If media download failed but we have native WeChat text transcript, keep transcript and record error!
					safeErr := security.RedactString(err.Error())
					if transcript != "" {
						textParts = append(textParts, fmt.Sprintf("[语音转写] %s", transcript))
						mediaErrors = append(mediaErrors, "语音音频下载失败（已保留微信转写文字）: "+safeErr)
					} else {
						mediaErrors = append(mediaErrors, "语音下载/转码失败: "+safeErr)
					}
				} else {
					attachments = append(attachments, *att)
				}
			} else if transcript != "" {
				textParts = append(textParts, fmt.Sprintf("[语音转写] %s", transcript))
			}

		case ItemTypeFile:
			if item.FileItem == nil || item.FileItem.Media == nil {
				mediaErrors = append(mediaErrors, "文件消息缺少 CDN 媒体信息")
				continue
			}
			kindsSeen = append(kindsSeen, "file")
			// Early declared size check before downloading
			if declaredLen, err := strconv.ParseInt(item.FileItem.Len.String(), 10, 64); err == nil && declaredLen > maxFile {
				mediaErrors = append(mediaErrors, fmt.Sprintf("文件 %q 大小（%.1f MiB）超过配额上限（%.1f MiB）",
					media.SanitizeFilename(item.FileItem.FileName, ""),
					float64(declaredLen)/(1024*1024),
					float64(maxFile)/(1024*1024)))
				continue
			}
			att, err := m.stageWeChatMedia(ctx, media.StageRequest{
				Kind:         storage.MediaFile,
				OriginalName: item.FileItem.FileName,
				ExpectedMD5:  item.FileItem.MD5,
				MaxBytes:     maxFile,
			}, item.FileItem.Media, "")
			if err != nil {
				mediaErrors = append(mediaErrors, "文件下载/解密失败: "+security.RedactString(err.Error()))
			} else {
				attachments = append(attachments, *att)
			}

		case ItemTypeVideo:
			if item.VideoItem == nil || item.VideoItem.Media == nil {
				mediaErrors = append(mediaErrors, "视频消息缺少 CDN 媒体信息")
				continue
			}
			kindsSeen = append(kindsSeen, "video")
			if item.VideoItem.VideoSize > maxVideo {
				mediaErrors = append(mediaErrors, fmt.Sprintf("视频大小（%.1f MiB）超过单视频配额上限（%.1f MiB）",
					float64(item.VideoItem.VideoSize)/(1024*1024),
					float64(maxVideo)/(1024*1024)))
				continue
			}
			att, err := m.stageWeChatMedia(ctx, media.StageRequest{
				Kind:         storage.MediaVideo,
				OriginalName: "video.mp4",
				ExpectedMD5:  item.VideoItem.VideoMD5,
				MaxBytes:     maxVideo,
				DurationMS:   item.VideoItem.PlayLength * 1000,
			}, item.VideoItem.Media, "")
			if err != nil {
				mediaErrors = append(mediaErrors, "视频下载/解密失败: "+security.RedactString(err.Error()))
			} else {
				attachments = append(attachments, *att)
			}

		default:
			unsupportedTypes = append(unsupportedTypes, item.Type)
		}
	}

	combinedText := strings.Join(textParts, "\n")

	// Unsupported / unknown format (never fake success!)
	if combinedText == "" && len(attachments) == 0 && (len(unsupportedTypes) > 0 || len(wxMsg.ItemList) == 0) && len(mediaErrors) == 0 {
		typeSummary := fmt.Sprintf("%v", unsupportedTypes)
		return storage.IngestItem{
			Authorized: true,
			ContextTok: wxMsg.ContextToken,
			Message: storage.Message{
				ID:            msgID,
				Channel:       "wechat",
				AccountID:     acc.AccountID,
				ExternalMsgID: extID,
				SenderID:      wxMsg.FromUserID,
				MsgType:       "unsupported",
				RouteAlias:    "daily_inbox",
				PayloadSHA256: security.SHA256Hex("unsupported:" + extID),
				Status:        storage.StatusFailed,
				ReplyStatus:   storage.ReplyPending,
				ReplyText:     "⚠️ 暂不支持该微信消息格式（如公众号卡片、合并聊天记录、表情包或位置），建议复制链接或转为文字/文件发送。",
				LastError:     fmt.Sprintf("unsupported wechat item_types=%s", typeSummary),
				CreatedAt:     createdAt,
			},
		}
	}

	// Complete media staging failure (e.g., oversized video/file quota exceeded) -> fail honestly and reply!
	if combinedText == "" && len(attachments) == 0 && len(mediaErrors) > 0 {
		errSummary := strings.Join(mediaErrors, "；")
		return storage.IngestItem{
			Authorized: true,
			ContextTok: wxMsg.ContextToken,
			Message: storage.Message{
				ID:            msgID,
				Channel:       "wechat",
				AccountID:     acc.AccountID,
				ExternalMsgID: extID,
				SenderID:      wxMsg.FromUserID,
				MsgType:       classifyMsgType(kindsSeen),
				RouteAlias:    "daily_inbox",
				PayloadSHA256: security.SHA256Hex("media_err:" + extID),
				Status:        storage.StatusFailed,
				ReplyStatus:   storage.ReplyPending,
				ReplyText:     "❌ 附件保存失败：" + errSummary,
				LastError:     errSummary,
				CreatedAt:     createdAt,
			},
		}
	}

	routeAlias := "daily_inbox"
	command := ""
	title := ""
	cleanText := combinedText
	if m.hooks.RouteText != nil {
		routeAlias, command, title, cleanText = m.hooks.RouteText(combinedText, len(attachments) > 0, rtCfg.LongTextThreshold)
	}

	msgType := classifyMsgType(kindsSeen)
	if routeAlias == "bookmarks" && msgType == "text" {
		msgType = "link"
	}

	hashInput := fmt.Sprintf("%s|%s|%d", cleanText, refSummary, len(attachments))
	for _, a := range attachments {
		hashInput += "|" + a.SHA256
	}

	return storage.IngestItem{
		Authorized: true,
		ContextTok: wxMsg.ContextToken,
		Message: storage.Message{
			ID:            msgID,
			Channel:       "wechat",
			AccountID:     acc.AccountID,
			ExternalMsgID: extID,
			SenderID:      wxMsg.FromUserID,
			MsgType:       msgType,
			RouteAlias:    routeAlias,
			Command:       command,
			Title:         title,
			ContentText:   cleanText,
			RefSummary:    refSummary,
			RefSvrID:      refSvrID,
			PayloadSHA256: security.SHA256Hex(hashInput),
			Status:        storage.StatusPending,
			ReplyStatus:   storage.ReplyPending,
			LastError:     strings.Join(mediaErrors, "；"),
			CreatedAt:     createdAt,
		},
		Attachments: attachments,
	}
}

func (m *Monitor) stageWeChatMedia(ctx context.Context, req media.StageRequest, cdn *CDNMedia, imageHexKey string) (*storage.Attachment, error) {
	if m.stager == nil {
		return nil, errors.New("media stager not configured")
	}
	dlURL, err := m.client.ResolveMediaDownloadURL(cdn)
	if err != nil {
		return nil, err
	}
	aesKey, err := media.ParseCDNAESKey(imageHexKey, cdn.AESKey)
	if err != nil {
		return nil, fmt.Errorf("parse AES key: %w", err)
	}
	req.URL = dlURL
	req.AESKey = aesKey

	staged, err := m.stager.StageFromURL(ctx, req)
	if err != nil {
		return nil, err
	}
	if staged.FallbackReason != "" {
		m.logger.Warn("voice transcode fell back to raw silk", "reason", staged.FallbackReason)
	}
	return &storage.Attachment{
		Kind:            req.Kind,
		OriginalName:    staged.OriginalName,
		StoredFilename:  staged.StoredFilename,
		MimeType:        staged.MimeType,
		SizeBytes:       staged.SizeBytes,
		SHA256:          staged.SHA256,
		DurationMS:      staged.DurationMS,
		Transcript:      staged.Transcript,
		TranscodeStatus: staged.TranscodeStatus,
	}, nil
}

func (m *Monitor) tripCircuitBreaker(accountID, reason string) {
	m.logger.Error("wechat circuit breaker tripped (-14)", "account_id", accountID)
	_ = m.store.UpdateWeChatAccountStatus(context.Background(), accountID, "auth_expired", reason)
	_ = m.store.AddAuditEvent(context.Background(), "wechat_token_expired", "wechat", "system", "circuit breaker tripped on errcode=-14")
	m.mu.Lock()
	cancel := m.cancelFn
	m.cancelFn = nil
	m.state.Running = false
	m.state.Status = "auth_expired"
	m.state.LastError = security.RedactString(reason)
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *Monitor) setState(fn func(*MonitorState)) {
	m.mu.Lock()
	fn(&m.state)
	m.mu.Unlock()
}

func extractExternalMsgID(msg WeixinMessage) string {
	if s := msg.MessageID.String(); s != "" && s != "0" {
		return s
	}
	for _, it := range msg.ItemList {
		if s := it.MsgID.String(); s != "" && s != "0" {
			return s
		}
	}
	// Deterministic fallback fingerprint so batch replay still deduplicates cleanly via UNIQUE index.
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s|%d|%d", strings.TrimSpace(msg.FromUserID), msg.CreateTimeMS, len(msg.ItemList))
	for _, it := range msg.ItemList {
		fmt.Fprintf(&sb, "|%d", it.Type)
		if it.TextItem != nil {
			sb.WriteString(":" + it.TextItem.Text)
		}
		if it.FileItem != nil {
			sb.WriteString(":" + it.FileItem.FileName + ":" + it.FileItem.MD5)
		}
		if it.ImageItem != nil {
			sb.WriteString(":" + it.ImageItem.MD5)
		}
		if it.VideoItem != nil {
			sb.WriteString(":" + it.VideoItem.VideoMD5)
		}
	}
	return "fallback-" + security.SHA256Hex(sb.String())[:16]
}

func summarizeRefMsg(ref *RefMessage) string {
	if ref == nil {
		return ""
	}
	if strings.TrimSpace(ref.Title) != "" {
		return strings.TrimSpace(ref.Title)
	}
	if ref.MessageItem != nil {
		switch ref.MessageItem.Type {
		case ItemTypeText:
			if ref.MessageItem.TextItem != nil {
				return strings.TrimSpace(ref.MessageItem.TextItem.Text)
			}
		case ItemTypeImage:
			return "[引用图片]"
		case ItemTypeVoice:
			if ref.MessageItem.VoiceItem != nil && strings.TrimSpace(ref.MessageItem.VoiceItem.Text) != "" {
				return "[引用语音] " + strings.TrimSpace(ref.MessageItem.VoiceItem.Text)
			}
			return "[引用语音]"
		case ItemTypeFile:
			if ref.MessageItem.FileItem != nil && ref.MessageItem.FileItem.FileName != "" {
				return "[引用文件] " + ref.MessageItem.FileItem.FileName
			}
			return "[引用文件]"
		case ItemTypeVideo:
			return "[引用视频]"
		}
	}
	return ""
}

func normalizePlaytimeMS(v int) int {
	if v <= 0 {
		return 0
	}
	// WeChat voice messages are capped at 60s; values <= 60 are seconds while larger values are milliseconds.
	if v <= 60 {
		return v * 1000
	}
	return v
}

func classifyMsgType(kinds []string) string {
	uniq := make(map[string]bool)
	for _, k := range kinds {
		uniq[k] = true
	}
	if len(uniq) == 0 {
		return "text"
	}
	if len(uniq) == 1 {
		for k := range uniq {
			return k
		}
	}
	return "mixed"
}
