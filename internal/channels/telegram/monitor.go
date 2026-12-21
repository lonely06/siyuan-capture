package telegram

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

const oversizedTelegramNotice = "⚠️ 文件超过 Telegram 官方 Bot API 20 MiB 下载上限，请压缩后发送或改用 Web 快记页直接上传。"

// MonitorHooks 将 Telegram 长轮询器与核心路由器、Worker 唤醒及状态文本解耦。
type MonitorHooks struct {
	LoadSettings  func(ctx context.Context) (config.RuntimeSettings, error)
	RouteText     func(text string, hasMedia bool, longThreshold int) (routeAlias, command, title, cleanText string)
	FormatStatus  func(ctx context.Context) string
	FormatHelp    func() string
	NotifyNewWork func()
}

// MonitorState 汇总 Telegram 渠道实时健康状态，供 /health/ready 与管理后台展示。
type MonitorState struct {
	Running     bool
	Enabled     bool
	BotID       string
	BotUsername string
	ProxyMasked string
	Status      string // unconfigured, disabled, active, auth_failed, conflict, error
	LastPollAt  time.Time
	LastError   string
}

// IntakeReady 仅在近期实际收到上游 getUpdates 应答且无错误时返回 true。
func (s MonitorState) IntakeReady(now time.Time) bool {
	age := now.Sub(s.LastPollAt)
	return s.Running && s.Enabled && s.Status == "active" && s.LastError == "" &&
		!s.LastPollAt.IsZero() && age >= 0 && age <= 3*time.Minute
}

// Monitor 维护 Telegram Bot 的唯一长轮询协程，确保单实例互斥拉取与单事务 offset 推进。
type Monitor struct {
	mu                sync.Mutex
	clientFactory     func(proxyURL string) (*Client, error)
	store             *storage.Store
	stager            *media.Stager
	baseCfg           *config.Config
	hooks             MonitorHooks
	logger            *slog.Logger
	pollTimeoutSec    int
	albumCoalesceWait time.Duration

	parentCtx context.Context
	cancelFn  context.CancelFunc
	doneCh    chan struct{}
	activeCli *Client
	state     MonitorState
}

// NewMonitor 构造 Telegram 长轮询监控器。clientFactory 为 nil 时默认使用安全隔离代理客户端 NewClient。
func NewMonitor(
	clientFactory func(proxyURL string) (*Client, error),
	store *storage.Store,
	stager *media.Stager,
	baseCfg *config.Config,
	hooks MonitorHooks,
	logger *slog.Logger,
) *Monitor {
	if logger == nil {
		logger = slog.Default()
	}
	if clientFactory == nil {
		clientFactory = NewClient
	}
	return &Monitor{
		clientFactory:     clientFactory,
		store:             store,
		stager:            stager,
		baseCfg:           baseCfg,
		hooks:             hooks,
		logger:            logger,
		pollTimeoutSec:    DefaultPollTimeoutSec,
		albumCoalesceWait: 300 * time.Millisecond,
		state:             MonitorState{Status: "unconfigured"},
	}
}

// SetPollingOptionsForTest 供单测缩短长轮询与相册补拉等待时长。
func (m *Monitor) SetPollingOptionsForTest(pollTimeoutSec int, albumWait time.Duration) {
	m.mu.Lock()
	m.pollTimeoutSec = pollTimeoutSec
	m.albumCoalesceWait = albumWait
	m.mu.Unlock()
}

// StartIfEnabled 加载持久化的 Telegram 配置，若已启用且非 401 熔断状态则自动启动长轮询。
func (m *Monitor) StartIfEnabled(ctx context.Context) error {
	m.mu.Lock()
	m.parentCtx = ctx
	m.mu.Unlock()

	acc, err := m.store.LoadTelegramAccount(ctx, m.baseCfg)
	if err != nil {
		return err
	}
	if acc == nil || strings.TrimSpace(acc.BotToken) == "" {
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.Enabled = false
			s.BotID = ""
			s.BotUsername = ""
			s.ProxyMasked = ""
			s.Status = "unconfigured"
			s.LastError = ""
		})
		return nil
	}
	if !acc.Enabled {
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.Enabled = false
			s.BotID = acc.BotID
			s.BotUsername = acc.BotUsername
			s.ProxyMasked = security.MaskProxyURL(acc.ProxyURL)
			s.Status = "disabled"
			s.LastError = ""
		})
		return nil
	}
	if acc.Status == "auth_failed" {
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.Enabled = true
			s.BotID = acc.BotID
			s.BotUsername = acc.BotUsername
			s.ProxyMasked = security.MaskProxyURL(acc.ProxyURL)
			s.Status = "auth_failed"
			s.LastError = acc.LastError
		})
		return nil
	}
	return m.StartAccount(ctx, *acc)
}

// Reload 重新读取数据库与环境变量配置并平滑重启或停止轮询协程。
func (m *Monitor) Reload(ctx context.Context) error {
	m.Stop()
	m.mu.Lock()
	parent := m.parentCtx
	m.mu.Unlock()
	if parent == nil {
		parent = ctx
	}
	if parent == nil {
		parent = context.Background()
	}
	return m.StartIfEnabled(parent)
}

// StartAccount 为指定账号配置启动（或重启）唯一长轮询协程。
func (m *Monitor) StartAccount(parentCtx context.Context, acc storage.TelegramAccount) error {
	if parentCtx == nil {
		m.mu.Lock()
		parentCtx = m.parentCtx
		m.mu.Unlock()
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	m.Stop()

	cli, err := m.clientFactory(acc.ProxyURL)
	if err != nil {
		safeErr := security.RedactString(err.Error())
		_ = m.store.UpdateTelegramRuntimeState(context.Background(), "error", safeErr, acc.BotID, acc.BotUsername)
		m.setState(func(s *MonitorState) {
			s.Running = false
			s.Enabled = acc.Enabled
			s.BotID = acc.BotID
			s.BotUsername = acc.BotUsername
			s.ProxyMasked = security.MaskProxyURL(acc.ProxyURL)
			s.Status = "error"
			s.LastError = safeErr
		})
		return err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	doneCh := make(chan struct{})

	m.mu.Lock()
	m.parentCtx = parentCtx
	m.cancelFn = cancel
	m.doneCh = doneCh
	m.activeCli = cli
	m.state = MonitorState{
		Running:     true,
		Enabled:     true,
		BotID:       acc.BotID,
		BotUsername: acc.BotUsername,
		ProxyMasked: security.MaskProxyURL(acc.ProxyURL),
		Status:      "active",
	}
	m.mu.Unlock()

	go m.runLoop(ctx, cancel, cli, acc, doneCh)
	return nil
}

// Stop 取消当前长轮询协程并等待其安全退出。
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

// State 返回线程安全的监控状态快照。
func (m *Monitor) State() MonitorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// TestConnection 使用独立隔离客户端探测 Bot Token 与代理连通性（不干扰运行中的轮询协程）。
func (m *Monitor) TestConnection(ctx context.Context, token, proxyURL string) (*User, *WebhookInfo, error) {
	if err := ValidateBotTokenFormat(token); err != nil {
		return nil, nil, err
	}
	cli, err := m.clientFactory(proxyURL)
	if err != nil {
		return nil, nil, err
	}
	user, err := cli.GetMe(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	wh, _ := cli.GetWebhookInfo(ctx, token)
	return user, wh, nil
}

// SendMessageReply 实现 core.ChannelReplySender，用于 Worker 异步发送解耦回执。
func (m *Monitor) SendMessageReply(ctx context.Context, msg storage.Message, text string) error {
	chatID, replyMsgID, ok := ParseExternalMsgID(msg.ExternalMsgID)
	if !ok {
		return fmt.Errorf("invalid telegram external_msg_id %q", msg.ExternalMsgID)
	}
	acc, err := m.store.LoadTelegramAccount(ctx, m.baseCfg)
	if err != nil {
		return err
	}
	if acc == nil || strings.TrimSpace(acc.BotToken) == "" {
		return errors.New("telegram bot token is not configured")
	}
	if msg.AccountID != "" && acc.BotID != "" && acc.BotID != msg.AccountID {
		return fmt.Errorf("telegram bot mismatch: active=%s msg=%s", acc.BotID, msg.AccountID)
	}

	m.mu.Lock()
	cli := m.activeCli
	m.mu.Unlock()
	if cli == nil {
		cli, err = m.clientFactory(acc.ProxyURL)
		if err != nil {
			return err
		}
	}

	err = cli.SendTextReply(ctx, acc.BotToken, chatID, replyMsgID, text)
	if errors.Is(err, ErrUnauthorized) {
		m.tripAuthCircuitBreaker(acc.BotID, acc.BotUsername, "Telegram Bot Token 无效或已被吊销（401），已立即停止轮询")
	}
	return err
}

func (m *Monitor) runLoop(ctx context.Context, cancel context.CancelFunc, cli *Client, initialAcc storage.TelegramAccount, doneCh chan struct{}) {
	defer close(doneCh)
	defer cancel()

	botID := initialAcc.BotID
	if botID == "" {
		botID = ExtractBotIDFromToken(initialAcc.BotToken)
	}
	botUsername := initialAcc.BotUsername

	// 启动初始化：探测 getMe 锁定规范 BotID/Username，并安全解除残留 Webhook（不丢离线积压消息）
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		me, err := cli.GetMe(ctx, initialAcc.BotToken)
		if err == nil {
			botID = strconv.FormatInt(me.ID, 10)
			botUsername = me.Username
			_ = m.store.UpdateTelegramRuntimeState(ctx, "active", "", botID, botUsername)
			m.setState(func(s *MonitorState) {
				s.BotID = botID
				s.BotUsername = botUsername
				s.Status = "active"
				s.LastError = ""
			})
			if wh, whErr := cli.GetWebhookInfo(ctx, initialAcc.BotToken); whErr == nil && wh != nil && strings.TrimSpace(wh.URL) != "" {
				if delErr := cli.DeleteWebhook(ctx, initialAcc.BotToken, false); delErr != nil {
					m.logger.Warn("telegram delete residual webhook failed", "err", delErr)
				} else {
					m.logger.Info("telegram residual webhook cleared for long polling (pending updates preserved)")
					_ = m.store.AddAuditEvent(ctx, "telegram_webhook_cleared", "telegram", "system", "cleared residual webhook with drop_pending_updates=false")
				}
			}
			break
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrUnauthorized) {
			m.tripAuthCircuitBreaker(botID, botUsername, "Telegram Bot Token 无效或已被吊销（401），已立即熔断停止轮询")
			return
		}
		safeErr := security.RedactString(err.Error())
		m.logger.Warn("telegram startup getMe failed, retrying", "err", safeErr, "backoff", backoff.String())
		_ = m.store.UpdateTelegramRuntimeState(ctx, "error", safeErr, botID, botUsername)
		m.setState(func(s *MonitorState) {
			s.Status = "error"
			s.LastError = safeErr
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = nextBackoff(backoff)
	}

	backoff = 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}

		// 每轮重新加载账号配置，实时感知白名单变更或后台停用
		acc, err := m.store.LoadTelegramAccount(ctx, m.baseCfg)
		if err != nil || acc == nil || !acc.Enabled || strings.TrimSpace(acc.BotToken) == "" {
			m.setState(func(s *MonitorState) {
				s.Running = false
				if acc == nil || strings.TrimSpace(acc.BotToken) == "" {
					s.Status = "unconfigured"
				} else {
					s.Status = "disabled"
				}
			})
			return
		}

		cursorStr, err := m.store.GetCursor(ctx, "telegram", botID)
		if err != nil {
			m.logger.Error("load telegram cursor failed", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}
		var offset int64
		if cursorStr != "" {
			offset, _ = strconv.ParseInt(cursorStr, 10, 64)
		}

		m.mu.Lock()
		pollSec := m.pollTimeoutSec
		coalesceWait := m.albumCoalesceWait
		m.mu.Unlock()

		updates, err := cli.GetUpdates(ctx, acc.BotToken, offset, pollSec)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrUnauthorized) {
				m.tripAuthCircuitBreaker(botID, botUsername, "Telegram Bot Token 无效或已被吊销（401），已立即熔断停止轮询")
				return
			}
			if errors.Is(err, ErrPollingConflict) {
				conflictMsg := "检测到多实例冲突轮询（409 Conflict）：同一 Telegram Bot Token 正在被其他客户端调用 getUpdates"
				m.logger.Warn("telegram getUpdates 409 conflict", "backoff", backoff.String())
				_ = m.store.UpdateTelegramRuntimeState(ctx, "conflict", conflictMsg, botID, botUsername)
				m.setState(func(s *MonitorState) {
					s.Status = "conflict"
					s.LastError = conflictMsg
				})
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = nextBackoff(backoff)
				continue
			}
			var rlErr *RateLimitError
			if errors.As(err, &rlErr) {
				wait := time.Duration(rlErr.RetryAfter) * time.Second
				if wait < time.Second {
					wait = time.Second
				}
				if wait > 120*time.Second {
					wait = 120 * time.Second
				}
				m.logger.Warn("telegram getUpdates 429 rate limited", "retry_after", wait.String())
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				continue
			}
			if errors.Is(err, context.DeadlineExceeded) {
				backoff = 2 * time.Second
				continue
			}

			safeErr := security.RedactString(err.Error())
			m.logger.Warn("telegram getUpdates error, backing off", "err", safeErr, "backoff", backoff.String())
			_ = m.store.UpdateTelegramRuntimeState(ctx, "error", safeErr, botID, botUsername)
			m.setState(func(s *MonitorState) {
				s.Status = "error"
				s.LastError = safeErr
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = nextBackoff(backoff)
			continue
		}

		// 上游应答健康：恢复 active 状态并刷新最近成功轮询时间
		backoff = 2 * time.Second
		prevStatus := m.State().Status
		m.setState(func(s *MonitorState) {
			s.Status = "active"
			s.LastPollAt = time.Now()
			s.LastError = ""
		})
		if prevStatus != "active" {
			_ = m.store.UpdateTelegramRuntimeState(ctx, "active", "", botID, botUsername)
		}

		if len(updates) == 0 {
			continue
		}

		// 相册分片安全补齐：若当前批次含授权用户的 media_group_id，短暂等待后以首条 update_id（绝不提前确认当前批次！）
		// 做一次非阻塞补拉，尽量将同一相册的连续 Update 合并至单条思源记录。
		if coalesceWait > 0 && len(updates) < 100 && hasAuthorizedMediaGroup(*acc, updates) {
			timer := time.NewTimer(coalesceWait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			firstID := updates[0].UpdateID
			if extra, extraErr := cli.GetUpdates(ctx, acc.BotToken, firstID, 0); extraErr == nil && len(extra) > 0 {
				updates = mergeUpdatesByID(updates, extra)
			}
		}

		if err := m.processBatch(ctx, cli, *acc, botID, botUsername, updates); err != nil {
			m.logger.Error("telegram process batch failed (offset NOT advanced)", "err", err)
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

// ProcessUpdatesForTest 暴露单批次归一化、相册合并与原子入队接口，供单元与端到端测试确定性调用。
func (m *Monitor) ProcessUpdatesForTest(ctx context.Context, cli *Client, acc storage.TelegramAccount, botID, botUsername string, updates []Update) error {
	return m.processBatch(ctx, cli, acc, botID, botUsername, updates)
}

func (m *Monitor) processBatch(ctx context.Context, cli *Client, acc storage.TelegramAccount, botID, botUsername string, updates []Update) error {
	if len(updates) == 0 {
		return nil
	}

	var maxUpdateID int64
	for _, u := range updates {
		if u.UpdateID > maxUpdateID {
			maxUpdateID = u.UpdateID
		}
	}
	nextCursor := ""
	if maxUpdateID > 0 {
		nextCursor = strconv.FormatInt(maxUpdateID+1, 10)
	}

	rtCfg := config.DefaultRuntimeSettings(m.baseCfg)
	if m.hooks.LoadSettings != nil {
		if loaded, err := m.hooks.LoadSettings(ctx); err == nil {
			rtCfg = loaded
		} else {
			m.logger.Warn("telegram load runtime settings failed, using defaults", "err", err)
		}
	}

	allowedUsers := makeIDSet(acc.AllowedUsers)
	allowedChats := makeIDSet(acc.AllowedChats)

	type pendingEntry struct {
		unauthorized *storage.IngestItem
		group        []*TGMessage
	}
	var entries []pendingEntry
	albumIdx := make(map[string]int)

	var immediateReplies []struct {
		chatID  int64
		replyTo int64
		text    string
	}

	for _, u := range updates {
		msg := u.Message
		if msg == nil {
			continue
		}
		extID := fmt.Sprintf("%d:%d", msg.Chat.ID, msg.MessageID)

		if !isAuthorizedMessage(allowedUsers, allowedChats, msg) {
			actor := fmt.Sprintf("chat:%d", msg.Chat.ID)
			if msg.From != nil {
				actor = strconv.FormatInt(msg.From.ID, 10)
			}
			unauth := storage.IngestItem{
				Authorized: false,
				Message: storage.Message{
					ExternalMsgID: extID,
					SenderID:      actor,
				},
			}
			entries = append(entries, pendingEntry{unauthorized: &unauth})
			continue
		}

		// 群聊中明确 @其他机器人的指令直接忽略，避免误归档或冲突回复
		if msg.Text != "" && !hasAnyMedia(msg) {
			normCmd, otherBot := NormalizeCommandForBot(msg.Text, botUsername)
			if otherBot && msg.Chat.Type != "private" {
				continue
			}
			lowerCmd := strings.ToLower(strings.TrimSpace(normCmd))
			if lowerCmd == "/help" || lowerCmd == "/status" {
				replyText := ""
				if lowerCmd == "/help" && m.hooks.FormatHelp != nil {
					replyText = m.hooks.FormatHelp()
				} else if lowerCmd == "/status" && m.hooks.FormatStatus != nil {
					replyText = m.hooks.FormatStatus(ctx)
				}
				if replyText != "" {
					immediateReplies = append(immediateReplies, struct {
						chatID  int64
						replyTo int64
						text    string
					}{chatID: msg.Chat.ID, replyTo: msg.MessageID, text: replyText})
				}
				continue
			}
		}

		// 同批次内按 (chat_id, media_group_id) 合并多图/媒体相册
		if mgID := strings.TrimSpace(msg.MediaGroupID); mgID != "" {
			key := fmt.Sprintf("%d:%s", msg.Chat.ID, mgID)
			if idx, ok := albumIdx[key]; ok {
				entries[idx].group = append(entries[idx].group, msg)
				continue
			}
			albumIdx[key] = len(entries)
		}
		entries = append(entries, pendingEntry{group: []*TGMessage{msg}})
	}

	items := make([]storage.IngestItem, 0, len(entries))
	for _, entry := range entries {
		if entry.unauthorized != nil {
			items = append(items, *entry.unauthorized)
			continue
		}
		item := m.normalizeAndStageGroup(ctx, cli, acc, botID, botUsername, entry.group, rtCfg)
		items = append(items, item)
	}

	res, err := m.store.IngestBatchAndAdvanceCursor(ctx, "telegram", botID, items, nextCursor, nil)
	if err != nil {
		if m.stager != nil {
			for _, it := range items {
				for _, att := range it.Attachments {
					m.stager.RemoveStagedFile(att.StoredFilename)
				}
			}
		}
		return err
	}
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
		m.logger.Info("telegram batch ingested",
			"inserted", res.Inserted,
			"duplicates", res.Duplicates,
			"rejected", res.Rejected)
	}

	for _, r := range immediateReplies {
		if sendErr := cli.SendTextReply(ctx, acc.BotToken, r.chatID, r.replyTo, r.text); sendErr != nil {
			if errors.Is(sendErr, ErrUnauthorized) {
				m.tripAuthCircuitBreaker(botID, botUsername, "Telegram Bot Token 无效或已被吊销（401），已立即熔断停止轮询")
				break
			}
			m.logger.Warn("telegram command reply failed", "err", sendErr)
		}
	}

	if res.Inserted > 0 && m.hooks.NotifyNewWork != nil {
		m.hooks.NotifyNewWork()
	}
	return nil
}

func (m *Monitor) normalizeAndStageGroup(
	ctx context.Context,
	cli *Client,
	acc storage.TelegramAccount,
	botID, botUsername string,
	group []*TGMessage,
	rtCfg config.RuntimeSettings,
) storage.IngestItem {
	first := group[0]
	msgID, _ := security.NewUUID()
	extID := fmt.Sprintf("%d:%d", first.Chat.ID, first.MessageID)
	senderID := strconv.FormatInt(first.From.ID, 10)
	createdAt := time.Now().UTC()
	if first.Date > 0 {
		createdAt = time.Unix(first.Date, 0).UTC()
	}

	maxFile := rtCfg.MaxFileBytes
	if maxFile <= 0 {
		maxFile = 25 << 20
	}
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

	var (
		textParts    []string
		refParts     []string
		refSvrID     string
		attachments  []storage.Attachment
		mediaErrors  []string
		kindsSeen    []string
		unsupported  bool
		firstTextSet bool
	)

	for _, tgMsg := range group {
		if fwd := summarizeForwardOrigin(tgMsg); fwd != "" && len(refParts) == 0 {
			refParts = append(refParts, fwd)
		}
		if tgMsg.ReplyToMessage != nil {
			if refSvrID == "" {
				refSvrID = fmt.Sprintf("%d:%d", tgMsg.Chat.ID, tgMsg.ReplyToMessage.MessageID)
			}
			if rep := summarizeReplyMessage(tgMsg.ReplyToMessage); rep != "" {
				refParts = append(refParts, rep)
			}
		}

		rawText := ""
		if tgMsg.Text != "" {
			rawText = RestoreTextLinks(tgMsg.Text, tgMsg.Entities)
		} else if tgMsg.Caption != "" {
			rawText = RestoreTextLinks(tgMsg.Caption, tgMsg.CaptionEntities)
		}
		if strings.TrimSpace(rawText) != "" {
			if !firstTextSet {
				rawText, _ = NormalizeCommandForBot(rawText, botUsername)
				firstTextSet = true
			}
			textParts = append(textParts, strings.TrimSpace(rawText))
			kindsSeen = append(kindsSeen, "text")
		}

		// 提取媒体（Animation 优先于 Document，规避 Telegram GIF 同时携带两个字段导致的重复下载）
		switch {
		case len(tgMsg.Photo) > 0:
			best := tgMsg.Photo[len(tgMsg.Photo)-1]
			kindsSeen = append(kindsSeen, "image")
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, best.FileID, best.FileSize, media.StageRequest{
				Kind:         storage.MediaImage,
				OriginalName: "photo.jpg",
				MaxBytes:     maxImage,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("图片", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Animation != nil:
			anim := tgMsg.Animation
			kind := storage.MediaVideo
			defName := "animation.mp4"
			limit := maxVideo
			if strings.EqualFold(anim.MimeType, "image/gif") {
				kind = storage.MediaImage
				defName = "animation.gif"
				limit = maxImage
			}
			kindsSeen = append(kindsSeen, kind)
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, anim.FileID, anim.FileSize, media.StageRequest{
				Kind:         kind,
				OriginalName: fallbackName(anim.FileName, defName),
				MaxBytes:     limit,
				DurationMS:   anim.Duration * 1000,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("动图", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Document != nil:
			doc := tgMsg.Document
			kindsSeen = append(kindsSeen, "file")
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, doc.FileID, doc.FileSize, media.StageRequest{
				Kind:         storage.MediaFile,
				OriginalName: fallbackName(doc.FileName, "document.bin"),
				MaxBytes:     maxFile,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("文件", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Voice != nil:
			v := tgMsg.Voice
			kindsSeen = append(kindsSeen, "voice")
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, v.FileID, v.FileSize, media.StageRequest{
				Kind:         storage.MediaVoice,
				OriginalName: "voice.ogg",
				MaxBytes:     maxVoice,
				DurationMS:   v.Duration * 1000,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("语音", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Audio != nil:
			a := tgMsg.Audio
			kindsSeen = append(kindsSeen, "voice")
			// 音频文件（如 MP3/M4A 播客或音乐）按普通文件配额受限于 20 MiB，通过 MediaVoice 直通在思源渲染可播放 <audio>
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, a.FileID, a.FileSize, media.StageRequest{
				Kind:         storage.MediaVoice,
				OriginalName: audioDisplayName(a),
				MaxBytes:     maxFile,
				DurationMS:   a.Duration * 1000,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("音频", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Video != nil:
			v := tgMsg.Video
			kindsSeen = append(kindsSeen, "video")
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, v.FileID, v.FileSize, media.StageRequest{
				Kind:         storage.MediaVideo,
				OriginalName: fallbackName(v.FileName, "video.mp4"),
				MaxBytes:     maxVideo,
				DurationMS:   v.Duration * 1000,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("视频", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.VideoNote != nil:
			vn := tgMsg.VideoNote
			kindsSeen = append(kindsSeen, "video")
			att, err := m.stageTelegramFile(ctx, cli, acc.BotToken, vn.FileID, vn.FileSize, media.StageRequest{
				Kind:         storage.MediaVideo,
				OriginalName: "video_note.mp4",
				MaxBytes:     maxVideo,
				DurationMS:   vn.Duration * 1000,
			})
			if err != nil {
				mediaErrors = append(mediaErrors, formatTelegramMediaError("圆视频", err))
			} else {
				attachments = append(attachments, *att)
			}

		case tgMsg.Sticker != nil || tgMsg.Location != nil || tgMsg.Contact != nil || tgMsg.Poll != nil:
			unsupported = true
		}
	}

	combinedText := strings.Join(textParts, "\n")
	refSummary := strings.Join(refParts, "；")

	if combinedText == "" && len(attachments) == 0 && len(mediaErrors) == 0 {
		reason := "empty or unsupported telegram message"
		if unsupported {
			reason = "unsupported telegram message type (sticker/location/contact/poll)"
		}
		return storage.IngestItem{
			Authorized: true,
			Message: storage.Message{
				ID:            msgID,
				Channel:       "telegram",
				AccountID:     botID,
				ExternalMsgID: extID,
				SenderID:      senderID,
				MsgType:       "unsupported",
				RouteAlias:    "daily_inbox",
				PayloadSHA256: security.SHA256Hex("tg_unsupported:" + extID),
				Status:        storage.StatusFailed,
				ReplyStatus:   storage.ReplyPending,
				ReplyText:     "⚠️ 暂不支持该 Telegram 消息格式（如贴纸、位置、名片或投票），建议转为文字、图片或文件发送。",
				LastError:     reason,
				CreatedAt:     createdAt,
			},
		}
	}

	if combinedText == "" && len(attachments) == 0 && len(mediaErrors) > 0 {
		errSummary := strings.Join(mediaErrors, "；")
		replyText := "❌ 附件保存失败：" + errSummary
		if strings.Contains(errSummary, "20 MiB") {
			replyText = oversizedTelegramNotice
		}
		return storage.IngestItem{
			Authorized: true,
			Message: storage.Message{
				ID:            msgID,
				Channel:       "telegram",
				AccountID:     botID,
				ExternalMsgID: extID,
				SenderID:      senderID,
				MsgType:       classifyMsgType(kindsSeen),
				RouteAlias:    "daily_inbox",
				PayloadSHA256: security.SHA256Hex("tg_media_err:" + extID),
				Status:        storage.StatusFailed,
				ReplyStatus:   storage.ReplyPending,
				ReplyText:     replyText,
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
		Message: storage.Message{
			ID:            msgID,
			Channel:       "telegram",
			AccountID:     botID,
			ExternalMsgID: extID,
			SenderID:      senderID,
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

func (m *Monitor) stageTelegramFile(
	ctx context.Context,
	cli *Client,
	botToken, fileID string,
	declaredSize int64,
	req media.StageRequest,
) (*storage.Attachment, error) {
	if m.stager == nil {
		return nil, errors.New("media stager not configured")
	}
	if declaredSize > TelegramMaxFileBytes {
		return nil, ErrFileTooBig
	}
	if req.MaxBytes <= 0 || req.MaxBytes > TelegramMaxFileBytes {
		req.MaxBytes = TelegramMaxFileBytes
	}
	if declaredSize > 0 && declaredSize > req.MaxBytes {
		return nil, fmt.Errorf("文件大小（%.1f MiB）超过配置上限（%.1f MiB）",
			float64(declaredSize)/(1<<20), float64(req.MaxBytes)/(1<<20))
	}

	fInfo, err := cli.GetFile(ctx, botToken, fileID)
	if err != nil {
		return nil, err
	}
	if fInfo.FileSize > TelegramMaxFileBytes {
		return nil, ErrFileTooBig
	}
	if fInfo.FileSize > 0 && fInfo.FileSize > req.MaxBytes {
		return nil, fmt.Errorf("文件大小（%.1f MiB）超过配置上限（%.1f MiB）",
			float64(fInfo.FileSize)/(1<<20), float64(req.MaxBytes)/(1<<20))
	}

	dlURL, err := cli.BuildFileDownloadURL(botToken, fInfo.FilePath)
	if err != nil {
		return nil, err
	}
	if req.OriginalName == "" || req.OriginalName == "document.bin" {
		if base := filepath.Base(fInfo.FilePath); base != "" && base != "." && base != "/" {
			req.OriginalName = base
		}
	}

	dlCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	req.URL = dlURL
	req.HTTPClient = cli.HTTPClient()
	req.ValidateURL = cli.ValidateURL()

	staged, err := m.stager.StageFromURL(dlCtx, req)
	if err != nil {
		return nil, errors.New(security.RedactString(err.Error()))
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

func (m *Monitor) tripAuthCircuitBreaker(botID, botUsername, reason string) {
	m.logger.Error("telegram circuit breaker tripped (401)", "bot_id", botID)
	_ = m.store.UpdateTelegramRuntimeState(context.Background(), "auth_failed", reason, botID, botUsername)
	_ = m.store.AddAuditEvent(context.Background(), "telegram_token_unauthorized", "telegram", "system", "circuit breaker tripped on HTTP 401")
	m.mu.Lock()
	cancel := m.cancelFn
	m.cancelFn = nil
	m.state.Running = false
	m.state.Status = "auth_failed"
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

func makeIDSet(list []string) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, s := range list {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out[trimmed] = true
		}
	}
	return out
}

func isAuthorizedMessage(allowedUsers, allowedChats map[string]bool, msg *TGMessage) bool {
	if msg == nil || msg.From == nil {
		return false
	}
	if len(allowedUsers) == 0 {
		return false
	}
	uid := strconv.FormatInt(msg.From.ID, 10)
	if !allowedUsers[uid] {
		return false
	}
	if msg.Chat.Type != "private" {
		if len(allowedChats) == 0 {
			return false
		}
		cid := strconv.FormatInt(msg.Chat.ID, 10)
		if !allowedChats[cid] {
			return false
		}
	}
	return true
}

func hasAuthorizedMediaGroup(acc storage.TelegramAccount, updates []Update) bool {
	allowedUsers := makeIDSet(acc.AllowedUsers)
	allowedChats := makeIDSet(acc.AllowedChats)
	for _, u := range updates {
		if u.Message != nil && strings.TrimSpace(u.Message.MediaGroupID) != "" &&
			isAuthorizedMessage(allowedUsers, allowedChats, u.Message) {
			return true
		}
	}
	return false
}

func mergeUpdatesByID(base, extra []Update) []Update {
	seen := make(map[int64]bool, len(base)+len(extra))
	merged := make([]Update, 0, len(base)+len(extra))
	for _, u := range base {
		if !seen[u.UpdateID] {
			seen[u.UpdateID] = true
			merged = append(merged, u)
		}
	}
	for _, u := range extra {
		if !seen[u.UpdateID] {
			seen[u.UpdateID] = true
			merged = append(merged, u)
		}
	}
	return merged
}

func hasAnyMedia(m *TGMessage) bool {
	return len(m.Photo) > 0 || m.Document != nil || m.Voice != nil || m.Audio != nil ||
		m.Video != nil || m.VideoNote != nil || m.Animation != nil
}

func summarizeForwardOrigin(m *TGMessage) string {
	if m == nil {
		return ""
	}
	if fo := m.ForwardOrigin; fo != nil {
		switch fo.Type {
		case "channel":
			if fo.Chat != nil && strings.TrimSpace(fo.Chat.Title) != "" {
				return "转发自频道「" + strings.TrimSpace(fo.Chat.Title) + "」"
			}
		case "chat":
			if fo.SenderChat != nil && strings.TrimSpace(fo.SenderChat.Title) != "" {
				return "转发自群组「" + strings.TrimSpace(fo.SenderChat.Title) + "」"
			}
		case "user":
			if fo.SenderUser != nil {
				return "转发自用户「" + fo.SenderUser.DisplayName() + "」"
			}
		case "hidden_user":
			if strings.TrimSpace(fo.SenderUserName) != "" {
				return "转发自「" + strings.TrimSpace(fo.SenderUserName) + "」"
			}
		}
	}
	if m.ForwardFromChat != nil && strings.TrimSpace(m.ForwardFromChat.Title) != "" {
		return "转发自「" + strings.TrimSpace(m.ForwardFromChat.Title) + "」"
	}
	if m.ForwardFrom != nil {
		return "转发自用户「" + m.ForwardFrom.DisplayName() + "」"
	}
	if strings.TrimSpace(m.ForwardSenderName) != "" {
		return "转发自「" + strings.TrimSpace(m.ForwardSenderName) + "」"
	}
	return ""
}

func summarizeReplyMessage(rep *TGMessage) string {
	if rep == nil {
		return ""
	}
	if s := strings.TrimSpace(rep.Text); s != "" {
		return truncateSummary(s, 80)
	}
	if s := strings.TrimSpace(rep.Caption); s != "" {
		return truncateSummary(s, 80)
	}
	switch {
	case len(rep.Photo) > 0:
		return "[引用图片]"
	case rep.Voice != nil:
		return "[引用语音]"
	case rep.Audio != nil:
		return "[引用音频]"
	case rep.Video != nil || rep.VideoNote != nil:
		return "[引用视频]"
	case rep.Document != nil:
		if rep.Document.FileName != "" {
			return "[引用文件] " + rep.Document.FileName
		}
		return "[引用文件]"
	}
	return ""
}

func truncateSummary(s string, maxRunes int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func audioDisplayName(a *Audio) string {
	if a == nil {
		return "audio.mp3"
	}
	if strings.TrimSpace(a.FileName) != "" {
		return strings.TrimSpace(a.FileName)
	}
	parts := make([]string, 0, 2)
	if strings.TrimSpace(a.Performer) != "" {
		parts = append(parts, strings.TrimSpace(a.Performer))
	}
	if strings.TrimSpace(a.Title) != "" {
		parts = append(parts, strings.TrimSpace(a.Title))
	}
	if len(parts) > 0 {
		return strings.Join(parts, " - ")
	}
	return "audio.mp3"
}

func fallbackName(name, def string) string {
	if strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	return def
}

func formatTelegramMediaError(label string, err error) string {
	if errors.Is(err, ErrFileTooBig) {
		return oversizedTelegramNotice
	}
	return fmt.Sprintf("%s下载失败: %s", label, security.RedactString(err.Error()))
}

func classifyMsgType(kinds []string) string {
	if len(kinds) == 0 {
		return "text"
	}
	uniq := make(map[string]bool)
	for _, k := range kinds {
		uniq[k] = true
	}
	if len(uniq) == 1 {
		for k := range uniq {
			return k
		}
	}
	return "mixed"
}

func nextBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > 60*time.Second {
		return 60 * time.Second
	}
	return next
}
