package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

const (
	maxRetryAttempts   = 12
	sessionIdleTimeout = 12 * time.Hour
)

// ReplySender decouples the core worker from concrete channel transports (e.g. WeChat).
type ReplySender interface {
	SendReply(ctx context.Context, accountID, toUserID, contextToken, text string) error
}

// SiYuanClientFactory creates a SiYuan client for the active runtime settings.
type SiYuanClientFactory func(rt config.RuntimeSettings) (*siyuan.Client, error)

// Worker processes queued messages reliably into SiYuan with deterministic block IDs,
// getBlockAttrs reconciliation, exponential backoff retries, and decoupled replies.
type Worker struct {
	store         *storage.Store
	stager        *media.Stager
	baseCfg       *config.Config
	newSiYuan     SiYuanClientFactory
	customFactory bool
	replySend     ReplySender
	logger        *slog.Logger

	wakeCh chan struct{}

	mu              sync.Mutex
	cachedSiYuanKey string
	cachedSiYuan    *siyuan.Client
}

// NewWorker initializes the reliable delivery & reconciliation worker.
func NewWorker(
	store *storage.Store,
	stager *media.Stager,
	baseCfg *config.Config,
	newSiYuan SiYuanClientFactory,
	replySend ReplySender,
	logger *slog.Logger,
) *Worker {
	if logger == nil {
		logger = slog.Default()
	}
	customFactory := newSiYuan != nil
	if newSiYuan == nil {
		newSiYuan = func(rt config.RuntimeSettings) (*siyuan.Client, error) {
			caFile := ""
			if baseCfg != nil {
				caFile = baseCfg.SiYuanCACertFile
			}
			return siyuan.NewClient(rt.SiYuanURL, rt.SiYuanToken, caFile)
		}
	}
	return &Worker{
		store:         store,
		stager:        stager,
		baseCfg:       baseCfg,
		newSiYuan:     newSiYuan,
		customFactory: customFactory,
		replySend:     replySend,
		logger:        logger,
		wakeCh:        make(chan struct{}, 1),
	}
}

// getSiYuanClient returns a reused SiYuan client when using the default production factory so
// HTTP keep-alive connections and per-doc mutexes (docLocks) remain effective across calls.
func (w *Worker) getSiYuanClient(rt config.RuntimeSettings) (*siyuan.Client, error) {
	if w.customFactory {
		return w.newSiYuan(rt)
	}
	caFile := ""
	if w.baseCfg != nil {
		caFile = w.baseCfg.SiYuanCACertFile
	}
	key := rt.SiYuanURL + "\x00" + rt.SiYuanToken + "\x00" + caFile

	w.mu.Lock()
	if w.cachedSiYuan != nil && w.cachedSiYuanKey == key {
		c := w.cachedSiYuan
		w.mu.Unlock()
		return c, nil
	}
	w.mu.Unlock()

	client, err := w.newSiYuan(rt)
	if err != nil {
		return nil, err
	}

	w.mu.Lock()
	w.cachedSiYuanKey = key
	w.cachedSiYuan = client
	w.mu.Unlock()
	return client, nil
}

// SetReplySender wires the channel reply sender after both components are constructed.
func (w *Worker) SetReplySender(rs ReplySender) {
	w.mu.Lock()
	w.replySend = rs
	w.mu.Unlock()
}

// Wake notifies the worker immediately that new pending work or replies arrived.
func (w *Worker) Wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

// Run runs startup crash recovery, then processes queue, reconciliations, replies, and periodic cleanup
// until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	if rec, err := w.store.RecoverOnStartup(ctx); err != nil {
		w.logger.Error("startup crash recovery failed", "err", err)
	} else if rec.RequeuedPending > 0 || rec.MarkedUncertain > 0 {
		w.logger.Warn("startup crash recovery completed",
			"requeued_pending", rec.RequeuedPending,
			"marked_uncertain", rec.MarkedUncertain)
	}

	pollTicker := time.NewTicker(2 * time.Second)
	defer pollTicker.Stop()

	reconcileTicker := time.NewTicker(15 * time.Second)
	defer reconcileTicker.Stop()

	cleanupTicker := time.NewTicker(1 * time.Hour)
	defer cleanupTicker.Stop()

	// Immediate pass on startup
	w.runMaintenance(ctx)
	w.ProcessOnce(ctx)
	w.ReconcileUncertain(ctx)
	w.DispatchReplies(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wakeCh:
			w.drainPending(ctx)
			w.DispatchReplies(ctx)
		case <-pollTicker.C:
			w.drainPending(ctx)
			w.DispatchReplies(ctx)
		case <-reconcileTicker.C:
			w.ReconcileUncertain(ctx)
		case <-cleanupTicker.C:
			w.runMaintenance(ctx)
		}
	}
}

func (w *Worker) runMaintenance(ctx context.Context) {
	if pruned, err := w.store.PruneExpiredSessions(ctx, sessionIdleTimeout); err == nil && pruned > 0 {
		w.logger.Info("pruned expired web sessions", "removed", pruned)
	}
	if w.baseCfg != nil {
		if n, err := w.store.CleanupCompletedStaging(ctx, w.baseCfg.StagingDir(), w.baseCfg.StagingRetention); err == nil && n > 0 {
			w.logger.Info("cleaned expired completed staging files", "removed", n)
		}
	}
}

func (w *Worker) drainPending(ctx context.Context) {
	for ctx.Err() == nil {
		processed := w.ProcessOnce(ctx)
		if !processed {
			return
		}
	}
}

// ProcessOnce claims and processes at most one due pending/retrying message.
// Returns true if a message was claimed and processed.
func (w *Worker) ProcessOnce(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	msg, err := w.store.ClaimNextPending(ctx)
	if err != nil {
		w.logger.Error("claim next pending message failed", "err", err)
		return false
	}
	if msg == nil {
		return false
	}

	// Dedicated bounded context detached from sudden SIGTERM so an in-flight write settles cleanly within stop_grace_period.
	opCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	w.deliverMessage(opCtx, msg)
	return true
}

func (w *Worker) deliverMessage(ctx context.Context, msg *storage.Message) {
	rt, err := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	if err != nil {
		w.scheduleRetry(ctx, msg, fmt.Errorf("load settings: %w", err), false)
		return
	}
	if strings.TrimSpace(rt.SiYuanURL) == "" || strings.TrimSpace(rt.NotebookID) == "" {
		w.scheduleRetry(ctx, msg, errors.New("思源地址或目标笔记本尚未配置，请在管理后台「思源与路由」完成配置"), false)
		return
	}

	syClient, err := w.getSiYuanClient(rt)
	if err != nil {
		w.scheduleRetry(ctx, msg, fmt.Errorf("init siyuan client: %w", err), false)
		return
	}

	// If message already has a pre-generated block ID from an earlier ambiguous attempt, reconcile FIRST!
	// NEVER fall through to AppendBlock when SiYuan is unreachable during pre-write reconciliation.
	if msg.SiYuanBlockID != "" && msg.WriteStarted {
		reconciled, handled := w.tryReconcileWithClient(ctx, syClient, msg)
		if reconciled || handled {
			return
		}
		_ = w.store.MarkUncertain(ctx, msg.ID, "思源暂不可达，无法完成前置幂等对账，保持待核对状态以避免重复写入")
		return
	}

	// Verify SiYuan bootProgress == 100 and target notebook is open
	if _, err := syClient.CheckNotebookReady(ctx, rt.NotebookID); err != nil {
		w.scheduleRetry(ctx, msg, err, false)
		return
	}

	// Step 1: Upload any staged attachments that don't yet have a SiYuan asset path
	renderAtts := make([]siyuan.RenderAttachment, 0, len(msg.Attachments))
	for i := range msg.Attachments {
		att := &msg.Attachments[i]
		if att.SiYuanAssetPath == "" {
			stagedPath, pathErr := w.stager.ResolveStagedPath(att.StoredFilename)
			if pathErr != nil {
				_ = w.store.MarkFailed(ctx, msg.ID, "暂存附件路径异常: "+pathErr.Error(), "❌ 附件读取失败，请在管理后台检查队列详情")
				return
			}
			assetPath, upErr := syClient.UploadAsset(ctx, stagedPath, att.OriginalName, att.MimeType)
			if upErr != nil {
				w.scheduleRetry(ctx, msg, fmt.Errorf("上传附件 %s 失败: %w", att.OriginalName, upErr), false)
				return
			}
			att.SiYuanAssetPath = assetPath
			if err := w.store.UpdateAttachmentAssetPath(ctx, att.ID, assetPath); err != nil {
				w.logger.Warn("persist uploaded asset path failed", "attachment_id", att.ID, "err", err)
			}
		}
		renderAtts = append(renderAtts, siyuan.RenderAttachment{
			Kind:            att.Kind,
			OriginalName:    att.OriginalName,
			AssetPath:       att.SiYuanAssetPath,
			DurationMS:      att.DurationMS,
			Transcript:      att.Transcript,
			TranscodeStatus: att.TranscodeStatus,
		})
	}

	// Step 2: Resolve or create target SiYuan document
	loc, locErr := time.LoadLocation(rt.Timezone)
	if locErr != nil {
		loc = time.UTC
	}
	segments := BuildTargetSegments(rt, msg.RouteAlias, msg.CreatedAt)
	var docID, docPath string

	if msg.RouteAlias == RouteArticles {
		docTitle := msg.Title
		if docTitle == "" {
			docTitle = extractShortTitle(msg.ContentText)
		}
		datedTitle := msg.CreatedAt.In(loc).Format("2006-01-02") + " " + docTitle
		if msg.SiYuanDocID != "" {
			docID = msg.SiYuanDocID
			docPath = msg.SiYuanDocPath
		} else {
			createdDocID, fullPath, cErr := syClient.CreateStandaloneDoc(ctx, rt.NotebookID, segments, datedTitle, "", "", rt.AutoCreateDocs)
			if cErr != nil {
				if errors.Is(cErr, siyuan.ErrAmbiguousDocPath) {
					_ = w.store.MarkFailed(ctx, msg.ID, fmt.Sprintf("创建长文文档冲突: %v", cErr), "❌ 思源目录存在同名歧义文档，请整理后在管理后台手动重试。")
					return
				}
				w.scheduleRetry(ctx, msg, fmt.Errorf("创建长文文档失败: %w", cErr), false)
				return
			}
			docID = createdDocID
			docPath = fullPath
		}
	} else {
		resolvedDocID, rErr := syClient.EnsureDocPath(ctx, rt.NotebookID, segments, rt.AutoCreateDocs)
		if rErr != nil {
			if errors.Is(rErr, siyuan.ErrAmbiguousDocPath) {
				_ = w.store.MarkFailed(ctx, msg.ID, fmt.Sprintf("目标文档路径存在同名歧义: %v", rErr), "❌ 思源目标路径存在多个同名文档，请合并或重命名后在后台重试。")
				return
			}
			w.scheduleRetry(ctx, msg, fmt.Errorf("解析/创建目标文档失败: %w", rErr), false)
			return
		}
		docID = resolvedDocID
		docPath = strings.Join(segments, "/")
	}

	// Step 3: Lookup recent local block mapping if ref_msg carried only svr_id
	refBlockID := ""
	refBlockText := ""
	if msg.RefSvrID != "" {
		if match, mErr := w.store.LookupRecentBlockByExternalID(ctx, msg.Channel, msg.AccountID, msg.RefSvrID); mErr == nil && match != nil {
			refBlockID = match.BlockID
			refBlockText = match.Summary
		}
	}

	// Step 4: Pre-generate deterministic SiYuan block ID and persist write_started=1 BEFORE appendBlock!
	blockID := msg.SiYuanBlockID
	if !siyuan.IsValidNodeID(blockID) {
		blockID = siyuan.GenerateNodeID(msg.CreatedAt)
	}
	sourceLabel := "快记"
	if msg.Channel == "wechat" {
		sourceLabel = "微信"
	}
	renderedMD := siyuan.RenderCaptureBlock(siyuan.RenderParams{
		BlockID:      blockID,
		CaptureID:    msg.ID,
		Channel:      msg.Channel,
		SourceLabel:  sourceLabel,
		RouteAlias:   msg.RouteAlias,
		Timestamp:    msg.CreatedAt,
		Timezone:     rt.Timezone,
		Text:         msg.ContentText,
		RefSummary:   msg.RefSummary,
		RefBlockID:   refBlockID,
		RefBlockText: refBlockText,
		Attachments:  renderAtts,
	})

	if err := w.store.MarkWriteStarted(ctx, msg.ID, rt.NotebookID, docID, docPath, blockID, renderedMD); err != nil {
		w.logger.Error("persist write_started failed", "msg_id", msg.ID, "err", err)
		w.scheduleRetry(ctx, msg, err, false)
		return
	}

	// Step 5: Atomic single-call appendBlock with inline Kramdown IAL
	returnedID, appendErr := syClient.AppendBlock(ctx, docID, renderedMD)
	if appendErr == nil {
		if returnedID != "" && returnedID != blockID {
			w.logger.Warn("siyuan appendBlock returned different block ID than deterministic IAL",
				"msg_id", msg.ID, "expected_block_id", blockID, "returned_block_id", returnedID)
		}
		replyText := buildSuccessReply(docPath, msg)
		if err := w.store.MarkCompleted(ctx, msg.ID, docID, docPath, blockID, replyText); err != nil {
			w.logger.Error("mark completed failed", "msg_id", msg.ID, "err", err)
		}
		w.logger.Info("capture archived to siyuan", "msg_id", msg.ID, "doc_path", docPath, "block_id", blockID)
		return
	}

	// Step 6: Write call failed or timed out AFTER write_started=1 -> reconcile via getBlockAttrs!
	w.logger.Warn("siyuan appendBlock error after write_started=1, reconciling via getBlockAttrs",
		"msg_id", msg.ID, "block_id", blockID, "err", appendErr)

	msg.SiYuanBlockID = blockID
	msg.SiYuanDocID = docID
	msg.SiYuanDocPath = docPath
	msg.WriteStarted = true

	if reconciled, stop := w.tryReconcileWithClient(ctx, syClient, msg); reconciled || stop {
		return
	}

	// If still ambiguous (e.g. SiYuan timed out / went offline during write), move to 'uncertain'!
	_ = w.store.MarkUncertain(ctx, msg.ID, fmt.Sprintf("写入后响应异常待对账: %v", appendErr))
}

// ReconcileUncertain checks all 'uncertain' messages against SiYuan /api/attr/getBlockAttrs.
func (w *Worker) ReconcileUncertain(ctx context.Context) {
	items, err := w.store.ListUncertainMessages(ctx, 20)
	if err != nil || len(items) == 0 {
		return
	}
	rt, err := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	if err != nil || rt.SiYuanURL == "" {
		return
	}
	syClient, err := w.getSiYuanClient(rt)
	if err != nil {
		return
	}
	for i := range items {
		if ctx.Err() != nil {
			return
		}
		_, _ = w.tryReconcileWithClient(ctx, syClient, &items[i])
	}
}

// ReconcileMessageNow allows the admin UI to trigger immediate getBlockAttrs reconciliation on one message.
func (w *Worker) ReconcileMessageNow(ctx context.Context, msgID string) (string, error) {
	msg, err := w.store.GetMessage(ctx, msgID)
	if err != nil {
		return "", err
	}
	if msg.Status == storage.StatusCompleted {
		return "该消息已处于已完成状态，无需重复对账", nil
	}
	if msg.SiYuanBlockID == "" {
		ok, err := w.store.ManualRetryMessage(ctx, msgID)
		if err != nil {
			return "", err
		}
		if !ok {
			return "当前状态不可重新入队（可能正在处理或已完成）", nil
		}
		w.Wake()
		return "该消息尚未分配确定性块 ID，已重新加入待投递队列", nil
	}
	rt, err := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	if err != nil {
		return "", err
	}
	syClient, err := w.getSiYuanClient(rt)
	if err != nil {
		return "", err
	}

	attrs, gErr := syClient.GetBlockAttrs(ctx, msg.SiYuanBlockID)
	if gErr == nil {
		if blockAttrsMatch(attrs, msg) {
			replyText := buildSuccessReply(msg.SiYuanDocPath, msg)
			if err := w.store.MarkCompleted(ctx, msg.ID, msg.SiYuanDocID, msg.SiYuanDocPath, msg.SiYuanBlockID, replyText); err != nil {
				return "", err
			}
			w.Wake()
			return fmt.Sprintf("对账成功：思源块 %s 已存在，已标记为已完成（跳过重复写入）", msg.SiYuanBlockID), nil
		}
		_ = w.store.MarkUncertain(ctx, msg.ID, "块 ID 存在但 custom-capture-id 不匹配，请人工核对")
		return "", fmt.Errorf("思源中存在块 %s，但 custom-capture-id 不匹配，请人工核对后再确认", msg.SiYuanBlockID)
	}
	if errors.Is(gErr, siyuan.ErrBlockNotFound) {
		ok, err := w.store.ResetForImmediateRetry(ctx, msg.ID, "对账确认远端块未落盘，自动重新写入")
		if err != nil {
			return "", err
		}
		if !ok {
			return "当前状态已变化，请刷新页面查看最新状态", nil
		}
		w.Wake()
		return fmt.Sprintf("对账确认思源中不存在块 %s，已安全重新入队写入", msg.SiYuanBlockID), nil
	}
	return "", fmt.Errorf("无法连接思源完成对账: %w", gErr)
}

func (w *Worker) tryReconcileWithClient(ctx context.Context, syClient *siyuan.Client, msg *storage.Message) (reconciled bool, handled bool) {
	if msg.SiYuanBlockID == "" {
		return false, false
	}
	attrs, err := syClient.GetBlockAttrs(ctx, msg.SiYuanBlockID)
	if err == nil {
		if blockAttrsMatch(attrs, msg) {
			replyText := buildSuccessReply(msg.SiYuanDocPath, msg)
			_ = w.store.MarkCompleted(ctx, msg.ID, msg.SiYuanDocID, msg.SiYuanDocPath, msg.SiYuanBlockID, replyText)
			w.logger.Info("reconciled uncertain block via getBlockAttrs (no duplicate written)",
				"msg_id", msg.ID, "block_id", msg.SiYuanBlockID)
			return true, true
		}
		// Block ID exists with a different capture ID -> mark uncertain for manual inspection
		_ = w.store.MarkUncertain(ctx, msg.ID, "块 ID 存在但 custom-capture-id 不匹配，请人工核对")
		return false, true
	}
	if errors.Is(err, siyuan.ErrBlockNotFound) {
		// SiYuan confirmed online that the block does NOT exist -> safe to retry!
		w.scheduleRetry(ctx, msg, errors.New("对账确认远端块未落盘，安排安全重试"), true)
		return false, true
	}
	// SiYuan unreachable -> leave uncertain until next reconciliation cycle
	return false, false
}

// blockAttrsMatch verifies that the remote SiYuan block belongs to msg.
// If custom-capture-id is present on the block, it MUST equal msg.ID; otherwise falls back to exact block ID match.
func blockAttrsMatch(attrs map[string]string, msg *storage.Message) bool {
	if cid := strings.TrimSpace(attrs["custom-capture-id"]); cid != "" {
		return cid == msg.ID
	}
	return attrs["id"] == msg.SiYuanBlockID
}

// DispatchReplies sends decoupled WeChat receipts for completed/failed messages without ever affecting note write status!
func (w *Worker) DispatchReplies(ctx context.Context) {
	w.mu.Lock()
	rs := w.replySend
	w.mu.Unlock()
	if rs == nil {
		return
	}
	pending, err := w.store.ListPendingReplies(ctx, 20)
	if err != nil || len(pending) == 0 {
		return
	}
	for _, msg := range pending {
		if ctx.Err() != nil {
			return
		}
		replyText := strings.TrimSpace(msg.ReplyText)
		if replyText == "" {
			if msg.Status == storage.StatusCompleted {
				replyText = buildSuccessReply(msg.SiYuanDocPath, &msg)
			} else {
				_ = w.store.UpdateReplyStatus(ctx, msg.ID, storage.ReplySkipped, "")
				continue
			}
		}

		sendErr := rs.SendReply(ctx, msg.AccountID, msg.SenderID, msg.ContextToken, replyText)
		if sendErr == nil {
			_ = w.store.UpdateReplyStatus(ctx, msg.ID, storage.ReplySent, "")
		} else {
			// Strictly decoupled: NEVER roll back or re-trigger SiYuan note write!
			w.logger.Warn("decoupled channel reply failed (note write state preserved)",
				"msg_id", msg.ID, "status", msg.Status, "err", sendErr)
			_ = w.store.UpdateReplyStatus(ctx, msg.ID, storage.ReplyFailed, sendErr.Error())
		}
	}
}

// InitializeInboxStructure creates the base inbox folder hierarchy in the selected SiYuan notebook.
func (w *Worker) InitializeInboxStructure(ctx context.Context) error {
	rt, err := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	if err != nil {
		return err
	}
	if rt.SiYuanURL == "" || rt.NotebookID == "" {
		return errors.New("请先填写思源地址并选择目标笔记本")
	}
	syClient, err := w.getSiYuanClient(rt)
	if err != nil {
		return err
	}
	if _, err := syClient.CheckNotebookReady(ctx, rt.NotebookID); err != nil {
		return err
	}

	root := fallbackStr(rt.InboxRoot, "收集箱")
	paths := [][]string{
		{root, fallbackStr(rt.DailySubPath, "随手记录")},
		{root, fallbackStr(rt.BookmarksSubPath, "网页收藏")},
		{root, fallbackStr(rt.TodosSubPath, "待办事项")},
		{root, fallbackStr(rt.AttachmentsSubPath, "附件收集")},
		{root, fallbackStr(rt.ArticlesSubPath, "长文记录")},
	}
	for _, segs := range paths {
		if _, err := syClient.EnsureDocPath(ctx, rt.NotebookID, segs, true); err != nil {
			return fmt.Errorf("初始化目录 %s 失败: %w", strings.Join(segs, "/"), err)
		}
	}
	rt.InboxInitialized = true
	if err := w.store.SaveRuntimeSettings(ctx, rt, false, rt.SiYuanTokenFromEnv); err != nil {
		return err
	}
	_ = w.store.AddAuditEvent(ctx, "inbox_initialized", "siyuan", "admin",
		fmt.Sprintf("initialized inbox under notebook=%s root=%s", rt.NotebookID, root))
	return nil
}

// FormatStatusText formats live queue + SiYuan connectivity status for /status command.
func (w *Worker) FormatStatusText(ctx context.Context) string {
	rt, _ := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	stats, _ := w.store.GetStats(ctx, rt.Timezone)
	syStatus := "未配置"
	if rt.SiYuanURL != "" {
		if syClient, err := w.getSiYuanClient(rt); err == nil {
			if ver, vErr := syClient.Version(ctx); vErr == nil {
				syStatus = fmt.Sprintf("在线 (v%s)", ver)
			} else {
				syStatus = "离线/不可达"
			}
		}
	}
	return fmt.Sprintf(
		"📊 思源快记运行状态\n• 思源连接：%s\n• 今日归档：%d 成功 / %d 总计\n• 待投递队列：%d（重试中 %d）\n• 异常/待核对：%d 失败 / %d 待核对",
		syStatus,
		stats.TodayCompleted,
		stats.TodayTotal,
		stats.PendingCount,
		stats.RetryingCount,
		stats.FailedCount,
		stats.UncertainCount,
	)
}

// CheckSiYuanLive actively probes SiYuan version + bootProgress + notebook readiness for /health/ready.
func (w *Worker) CheckSiYuanLive(ctx context.Context) (ok bool, version string, detail string) {
	rt, err := w.store.LoadRuntimeSettings(ctx, w.baseCfg)
	if err != nil {
		return false, "", err.Error()
	}
	if rt.SiYuanURL == "" {
		return false, "", "not configured"
	}
	syClient, err := w.getSiYuanClient(rt)
	if err != nil {
		return false, "", err.Error()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ver, err := syClient.Version(probeCtx)
	if err != nil {
		return false, "", security.RedactString(err.Error())
	}
	bp, err := syClient.BootProgress(probeCtx)
	if err != nil {
		return false, ver, security.RedactString(err.Error())
	}
	if bp.Progress < 100 {
		return false, ver, fmt.Sprintf("booting %d%%", bp.Progress)
	}
	if rt.NotebookID == "" {
		return true, ver, "connected (notebook not selected)"
	}
	return true, ver, "ready"
}

func (w *Worker) scheduleRetry(ctx context.Context, msg *storage.Message, cause error, resetWriteStarted bool) {
	nextAttempt := msg.RetryCount + 1
	if nextAttempt > maxRetryAttempts {
		w.logger.Error("message exceeded max retries", "msg_id", msg.ID, "err", cause)
		_ = w.store.MarkFailed(ctx, msg.ID, cause.Error(), "❌ 写入思源多次失败，记录仍安全保留在本地队列，请在管理后台排查后重试。")
		return
	}
	delay := backoffDelay(nextAttempt)
	nextAt := time.Now().UTC().Add(delay)
	w.logger.Warn("scheduling message retry",
		"msg_id", msg.ID, "attempt", nextAttempt, "delay", delay.String(), "err", cause)
	_ = w.store.MarkRetrying(ctx, msg.ID, nextAttempt, nextAt, cause.Error(), resetWriteStarted)
}

func backoffDelay(attempt int) time.Duration {
	schedule := []time.Duration{
		5 * time.Second,
		15 * time.Second,
		45 * time.Second,
		2 * time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
	}
	idx := attempt - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(schedule) {
		idx = len(schedule) - 1
	}
	base := schedule[idx]
	// +/- 20% jitter
	jitterRange := int64(base / 5)
	if jitterRange <= 0 {
		return base
	}
	offset := rand.Int64N(jitterRange*2) - jitterRange
	return base + time.Duration(offset)
}

func buildSuccessReply(docPath string, msg *storage.Message) string {
	path := strings.TrimSpace(docPath)
	if path == "" {
		path = "收集箱"
	}
	var extras []string
	for _, att := range msg.Attachments {
		if att.Kind == storage.MediaVoice && att.TranscodeStatus == storage.TranscodeFallbackSilk {
			extras = append(extras, "语音转码降级，已完整保留原始 .silk 附件")
			break
		}
	}
	if strings.TrimSpace(msg.LastError) != "" {
		extras = append(extras, "⚠️ 部分附件下载失败，请在后台查看详情")
	}
	if len(extras) > 0 {
		return fmt.Sprintf("✅ 已归档至思源：%s（%s）", path, strings.Join(extras, "；"))
	}
	return fmt.Sprintf("✅ 已归档至思源：%s", path)
}
