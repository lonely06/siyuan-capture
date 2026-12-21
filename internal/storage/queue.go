package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/security"
)

// IngestBatchAndAdvanceCursor atomically inserts authorized messages (+ attachments),
// logs sanitized audit events (zero body stored!) for unauthorized senders, persists
// latest WeChat context tokens, and advances the channel cursor in ONE SQLite transaction.
// Optional injectErrHook is strictly for rollback unit testing (pass nil in production).
func (s *Store) IngestBatchAndAdvanceCursor(
	ctx context.Context,
	channel, accountID string,
	items []IngestItem,
	nextCursor string,
	injectErrHook func(index int) error,
) (IngestResult, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var res IngestResult
	now := formatTime(time.Now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin ingest tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for idx, item := range items {
		if injectErrHook != nil {
			if hookErr := injectErrHook(idx); hookErr != nil {
				return res, hookErr
			}
		}

		if !item.Authorized {
			// Fail-closed: NEVER store unauthorized message body or raw sender ID in audit!
			actorHash := security.ShortHash(item.Message.SenderID)
			detail := fmt.Sprintf("ext_id=%s", item.Message.ExternalMsgID)
			if _, err := tx.ExecContext(ctx, `
INSERT INTO audit_events(event_type, channel, actor_hash, detail, created_at)
VALUES ('unauthorized_sender_dropped', ?, ?, ?, ?)`,
				channel, actorHash, detail, now); err != nil {
				return res, fmt.Errorf("insert unauthorized audit: %w", err)
			}
			res.Rejected++
			continue
		}

		msg := item.Message
		if msg.ID == "" {
			var idErr error
			msg.ID, idErr = security.NewUUID()
			if idErr != nil {
				return res, idErr
			}
		}
		if msg.Status == "" {
			msg.Status = StatusPending
		}
		if msg.ReplyStatus == "" {
			msg.ReplyStatus = ReplyPending
		}
		if msg.SenderHash == "" {
			msg.SenderHash = security.ShortHash(msg.SenderID)
		}
		createdStr := now
		if !msg.CreatedAt.IsZero() {
			createdStr = formatTime(msg.CreatedAt)
		}

		sealedCtxTok, err := s.secrets.Seal("msg_ctx:"+msg.ID, item.ContextTok)
		if err != nil {
			return res, fmt.Errorf("seal context token: %w", err)
		}

		execRes, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO messages(
    id, channel, account_id, external_msg_id, sender_id, sender_hash,
    msg_type, route_alias, command, title, content_text, rendered_markdown,
    ref_summary, ref_svr_id, context_token, payload_sha256,
    status, reply_status, reply_text, reply_error, write_started,
    siyuan_notebook_id, siyuan_doc_id, siyuan_doc_path, siyuan_block_id,
    retry_count, next_retry_at, last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			msg.ID, channel, accountID, msg.ExternalMsgID, msg.SenderID, msg.SenderHash,
			msg.MsgType, msg.RouteAlias, msg.Command, msg.Title, msg.ContentText, msg.RenderedMarkdown,
			msg.RefSummary, msg.RefSvrID, sealedCtxTok, msg.PayloadSHA256,
			msg.Status, msg.ReplyStatus, security.RedactString(msg.ReplyText), security.RedactString(msg.ReplyError), boolToInt(msg.WriteStarted),
			msg.SiYuanNotebookID, msg.SiYuanDocID, msg.SiYuanDocPath, msg.SiYuanBlockID,
			msg.RetryCount, formatOptionalTime(msg.NextRetryAt), security.RedactString(msg.LastError), createdStr, now)
		if err != nil {
			return res, fmt.Errorf("insert message: %w", err)
		}
		affected, _ := execRes.RowsAffected()
		if affected == 0 {
			res.Duplicates++
			res.DuplicateIndices = append(res.DuplicateIndices, idx)
		} else {
			res.Inserted++
			for _, att := range item.Attachments {
				if att.ID == "" {
					att.ID, err = security.NewUUID()
					if err != nil {
						return res, err
					}
				}
				if att.TranscodeStatus == "" {
					att.TranscodeStatus = TranscodeNone
				}
				_, err = tx.ExecContext(ctx, `
INSERT INTO attachments(
    id, message_id, kind, original_name, stored_filename, mime_type,
    size_bytes, sha256, duration_ms, transcript, transcode_status,
    siyuan_asset_path, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					att.ID, msg.ID, att.Kind, att.OriginalName, att.StoredFilename, att.MimeType,
					att.SizeBytes, att.SHA256, att.DurationMS, att.Transcript, att.TranscodeStatus,
					att.SiYuanAssetPath, now)
				if err != nil {
					return res, fmt.Errorf("insert attachment: %w", err)
				}
			}
		}

		// Persist latest context_token per sender for reply durability across restarts.
		if channel == "wechat" && strings.TrimSpace(item.ContextTok) != "" && msg.SenderID != "" {
			sealedUserCtx, sealErr := s.secrets.Seal("wx_ctx:"+accountID+":"+msg.SenderID, item.ContextTok)
			if sealErr != nil {
				return res, fmt.Errorf("seal user context token: %w", sealErr)
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO wechat_contexts(account_id, user_id, context_token, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(account_id, user_id) DO UPDATE SET
    context_token = excluded.context_token,
    updated_at = excluded.updated_at`, accountID, msg.SenderID, sealedUserCtx, now); err != nil {
				return res, fmt.Errorf("upsert wechat context: %w", err)
			}
		}
	}

	if nextCursor != "" {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO channel_cursors(channel, account_id, cursor_value, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(channel, account_id) DO UPDATE SET
    cursor_value = excluded.cursor_value,
    updated_at = excluded.updated_at`, channel, accountID, nextCursor, now); err != nil {
			return res, fmt.Errorf("upsert cursor: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit ingest tx: %w", err)
	}
	return res, nil
}

// EnqueueSingleMessage inserts a single authorized capture message (e.g. from Dashboard Quick Capture).
func (s *Store) EnqueueSingleMessage(ctx context.Context, msg Message, attachments []Attachment) (string, error) {
	if msg.ID == "" {
		var err error
		msg.ID, err = security.NewUUID()
		if err != nil {
			return "", err
		}
	}
	_, err := s.IngestBatchAndAdvanceCursor(ctx, msg.Channel, msg.AccountID, []IngestItem{
		{
			Message:     msg,
			Attachments: attachments,
			Authorized:  true,
			ContextTok:  msg.ContextToken,
		},
	}, "", nil)
	if err != nil {
		return "", err
	}
	return msg.ID, nil
}

// GetCursor returns the persisted cursor value for (channel, accountID), or empty string if unset.
func (s *Store) GetCursor(ctx context.Context, channel, accountID string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `
SELECT cursor_value FROM channel_cursors WHERE channel = ? AND account_id = ?`, channel, accountID).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

// RecoverOnStartup transitions interrupted 'processing' tasks safely:
// - write_started=0 -> 'pending'
// - write_started=1 -> 'uncertain' (must reconcile via SiYuan getBlockAttrs!)
func (s *Store) RecoverOnStartup(ctx context.Context) (RecoveryReport, error) {
	return s.RecoverProcessingBefore(ctx, time.Time{})
}

// RecoverProcessingBefore 恢复超过操作和收尾期限的任务；零值用于启动时恢复全部中断任务。
func (s *Store) RecoverProcessingBefore(ctx context.Context, before time.Time) (RecoveryReport, error) {
	cutoff := formatOptionalTime(before)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var report RecoveryReport
	now := formatTime(time.Now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return report, err
	}
	defer func() { _ = tx.Rollback() }()

	r1, err := tx.ExecContext(ctx, `
UPDATE messages SET status = 'pending', updated_at = ?
WHERE status = 'processing' AND write_started = 0 AND (? = '' OR updated_at < ?)`, now, cutoff, cutoff)
	if err != nil {
		return report, err
	}
	n1, _ := r1.RowsAffected()
	report.RequeuedPending = int(n1)

	r2, err := tx.ExecContext(ctx, `
UPDATE messages SET status = 'uncertain', updated_at = ?
WHERE status = 'processing' AND write_started = 1 AND (? = '' OR updated_at < ?)`, now, cutoff, cutoff)
	if err != nil {
		return report, err
	}
	n2, _ := r2.RowsAffected()
	report.MarkedUncertain = int(n2)

	if err := tx.Commit(); err != nil {
		return report, err
	}
	return report, nil
}

// ClaimNextPending claims the oldest due 'pending' or 'retrying' message and moves it to 'processing'.
func (s *Store) ClaimNextPending(ctx context.Context) (*Message, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := formatTime(time.Now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var id string
	err = tx.QueryRowContext(ctx, `
SELECT id FROM messages
WHERE status = 'pending' OR (status = 'retrying' AND (next_retry_at = '' OR next_retry_at <= ?))
ORDER BY created_at ASC LIMIT 1`, now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE messages SET status = 'processing', updated_at = ? WHERE id = ?`, now, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetMessage(ctx, id)
}

// ListUncertainMessages returns messages currently in 'uncertain' state that have a pre-generated block ID.
func (s *Store) ListUncertainMessages(ctx context.Context, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 20
	}
	return s.queryMessagesBySQL(ctx, `SELECT id FROM messages WHERE status = 'uncertain' ORDER BY updated_at ASC, id ASC LIMIT ?`, limit)
}

// DeferUncertainReconcile 将仍无法确定的任务排到下一轮，保留原始诊断。
func (s *Store) DeferUncertainReconcile(ctx context.Context, msgID string, checkedVersion time.Time) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
UPDATE messages SET updated_at = ?
WHERE id = ? AND status = 'uncertain' AND updated_at = ?`, formatTime(time.Now()), msgID, formatTime(checkedVersion))
	return err
}

// ListPendingReplies returns messages whose SiYuan write completed (or failed permanently with user-facing notice)
// and still need a decoupled channel reply.
func (s *Store) ListPendingReplies(ctx context.Context, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 20
	}
	return s.queryMessagesBySQL(ctx, `
SELECT id FROM messages
WHERE channel IN ('wechat', 'telegram')
  AND reply_status = 'pending'
  AND (status = 'completed' OR (status = 'failed' AND reply_text <> ''))
ORDER BY updated_at ASC LIMIT ?`, limit)
}

func (s *Store) queryMessagesBySQL(ctx context.Context, query string, args ...any) ([]Message, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]Message, 0, len(ids))
	for _, id := range ids {
		m, err := s.GetMessage(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, nil
}

// MarkWriteStarted persists the deterministic SiYuan block/doc IDs and sets write_started=1 BEFORE calling appendBlock.
func (s *Store) MarkWriteStarted(ctx context.Context, msgID, notebookID, docID, docPath, blockID, renderedMD string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET write_started = 1,
    siyuan_notebook_id = ?,
    siyuan_doc_id = ?,
    siyuan_doc_path = ?,
    siyuan_block_id = ?,
    rendered_markdown = ?,
    updated_at = ?
WHERE id = ?`, notebookID, docID, docPath, blockID, renderedMD, now, msgID)
	return err
}

// MarkCompleted transitions a message to 'completed' and stores the user reply summary without altering reply_status if already sent.
func (s *Store) MarkCompleted(ctx context.Context, msgID, docID, docPath, blockID, replyText string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'completed',
    siyuan_doc_id = CASE WHEN ? <> '' THEN ? ELSE siyuan_doc_id END,
    siyuan_doc_path = CASE WHEN ? <> '' THEN ? ELSE siyuan_doc_path END,
    siyuan_block_id = CASE WHEN ? <> '' THEN ? ELSE siyuan_block_id END,
    reply_text = CASE WHEN ? <> '' THEN ? ELSE reply_text END,
    last_error = '',
    updated_at = ?
WHERE id = ?`, docID, docID, docPath, docPath, blockID, blockID, security.RedactString(replyText), security.RedactString(replyText), now, msgID)
	return err
}

// ManualConfirmCompleted marks an uncertain/failed/retrying message as completed after operator verification.
// Guarded by a status precondition so stale UI actions can never overwrite already-completed or in-flight items.
func (s *Store) ManualConfirmCompleted(ctx context.Context, msgID, replyText string) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	safeReply := security.RedactString(replyText)
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'completed',
    reply_text = CASE WHEN ? <> '' THEN ? ELSE reply_text END,
    last_error = '',
    updated_at = ?
WHERE id = ? AND status IN ('uncertain', 'failed', 'retrying')`, safeReply, safeReply, now, msgID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ManualAbandonMessage marks an uncertain/retrying/pending message as failed after operator confirmation.
// Guarded by a status precondition so it can never revert an already-completed message back to failed.
func (s *Store) ManualAbandonMessage(ctx context.Context, msgID, lastErr, replyText string) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	safeReply := security.RedactString(replyText)
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'failed',
    last_error = ?,
    reply_text = CASE WHEN ? <> '' THEN ? ELSE reply_text END,
    updated_at = ?
WHERE id = ? AND status IN ('uncertain', 'retrying', 'pending')`, security.RedactString(lastErr), safeReply, safeReply, now, msgID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MarkRetrying schedules exponential backoff retry for a message.
func (s *Store) MarkRetrying(ctx context.Context, msgID string, retryCount int, nextRetry time.Time, lastErr string, resetWriteStarted bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	nextStr := formatTime(nextRetry)
	if resetWriteStarted {
		_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'retrying',
    write_started = 0,
    retry_count = ?,
    next_retry_at = ?,
    last_error = ?,
    updated_at = ?
WHERE id = ?`, retryCount, nextStr, security.RedactString(lastErr), now, msgID)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'retrying',
    retry_count = ?,
    next_retry_at = ?,
    last_error = ?,
    updated_at = ?
WHERE id = ?`, retryCount, nextStr, security.RedactString(lastErr), now, msgID)
	return err
}

// ResetForImmediateRetry atomically clears write_started and re-queues an uncertain/failed message for immediate write
// after getBlockAttrs confirmed the deterministic block does not exist on SiYuan.
func (s *Store) ResetForImmediateRetry(ctx context.Context, msgID, reason string) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'retrying',
    write_started = 0,
    retry_count = 0,
    next_retry_at = ?,
    last_error = ?,
    updated_at = ?
WHERE id = ? AND status IN ('uncertain', 'failed', 'retrying')`, now, security.RedactString(reason), now, msgID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// MarkUncertain moves a message into 'uncertain' for automatic/manual reconciliation via getBlockAttrs.
func (s *Store) MarkUncertain(ctx context.Context, msgID, lastErr string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'uncertain',
    last_error = ?,
    updated_at = ?
WHERE id = ?`, security.RedactString(lastErr), now, msgID)
	return err
}

// MarkFailed marks a message permanently failed (can still be manually retried in Admin UI).
func (s *Store) MarkFailed(ctx context.Context, msgID, lastErr, replyText string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	safeReply := security.RedactString(replyText)
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'failed',
    last_error = ?,
    reply_text = CASE WHEN ? <> '' THEN ? ELSE reply_text END,
    updated_at = ?
WHERE id = ?`, security.RedactString(lastErr), safeReply, safeReply, now, msgID)
	return err
}

// UpdateReplyStatus updates ONLY reply_status/reply_error, strictly decoupled from note write status!
func (s *Store) UpdateReplyStatus(ctx context.Context, msgID, replyStatus, replyErr string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE messages
SET reply_status = ?,
    reply_error = ?,
    updated_at = ?
WHERE id = ?`, replyStatus, security.RedactString(replyErr), now, msgID)
	return err
}

// ErrNoRetryPayload 表示原始采集已失败、没有可投递的正文或附件。
var ErrNoRetryPayload = errors.New("没有可重新投递的内容，请在来源渠道重新发送；原失败记录已保留")

// ManualRetryMessage resets a failed, uncertain, or retrying message to pending so the worker processes it again.
func (s *Store) ManualRetryMessage(ctx context.Context, msgID string) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	msg, err := s.GetMessage(ctx, msgID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch msg.Status {
	case StatusFailed, StatusUncertain, StatusRetrying:
		if !msg.CanRetryDelivery() {
			return false, ErrNoRetryPayload
		}
	default:
		return false, nil
	}
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
UPDATE messages
SET status = 'pending',
    retry_count = 0,
    next_retry_at = '',
    last_error = '',
    updated_at = ?
WHERE id = ? AND status IN ('failed', 'uncertain', 'retrying')`, now, msgID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// UpdateAttachmentAssetPath records a successfully uploaded SiYuan asset path immediately to prevent duplicate uploads on retry.
func (s *Store) UpdateAttachmentAssetPath(ctx context.Context, attachmentID, assetPath string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `
UPDATE attachments SET siyuan_asset_path = ? WHERE id = ?`, assetPath, attachmentID)
	return err
}

// GetMessage loads a message and all its attachments.
func (s *Store) GetMessage(ctx context.Context, id string) (*Message, error) {
	var m Message
	var writeStarted int
	var sealedCtx, nextRetryStr, createdStr, updatedStr string

	err := s.db.QueryRowContext(ctx, `
SELECT id, channel, account_id, external_msg_id, sender_id, sender_hash,
       msg_type, route_alias, command, title, content_text, rendered_markdown,
       ref_summary, ref_svr_id, context_token, payload_sha256,
       status, reply_status, reply_text, reply_error, write_started,
       siyuan_notebook_id, siyuan_doc_id, siyuan_doc_path, siyuan_block_id,
       retry_count, next_retry_at, last_error, created_at, updated_at
FROM messages WHERE id = ?`, id).Scan(
		&m.ID, &m.Channel, &m.AccountID, &m.ExternalMsgID, &m.SenderID, &m.SenderHash,
		&m.MsgType, &m.RouteAlias, &m.Command, &m.Title, &m.ContentText, &m.RenderedMarkdown,
		&m.RefSummary, &m.RefSvrID, &sealedCtx, &m.PayloadSHA256,
		&m.Status, &m.ReplyStatus, &m.ReplyText, &m.ReplyError, &writeStarted,
		&m.SiYuanNotebookID, &m.SiYuanDocID, &m.SiYuanDocPath, &m.SiYuanBlockID,
		&m.RetryCount, &nextRetryStr, &m.LastError, &createdStr, &updatedStr,
	)
	if err != nil {
		return nil, err
	}
	m.WriteStarted = writeStarted == 1
	m.NextRetryAt = parseTime(nextRetryStr)
	m.CreatedAt = parseTime(createdStr)
	m.UpdatedAt = parseTime(updatedStr)
	if sealedCtx != "" {
		opened, err := s.secrets.Open("msg_ctx:"+m.ID, sealedCtx)
		if err == nil {
			m.ContextToken = opened
		}
	}

	atts, err := s.GetAttachmentsByMessage(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	m.Attachments = atts
	return &m, nil
}

// GetAttachmentsByMessage fetches all attachments linked to messageID.
func (s *Store) GetAttachmentsByMessage(ctx context.Context, messageID string) ([]Attachment, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, message_id, kind, original_name, stored_filename, mime_type,
       size_bytes, sha256, duration_ms, transcript, transcode_status,
       siyuan_asset_path, created_at
FROM attachments WHERE message_id = ? ORDER BY created_at ASC`, messageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Attachment
	for rows.Next() {
		var a Attachment
		var ts string
		if err := rows.Scan(
			&a.ID, &a.MessageID, &a.Kind, &a.OriginalName, &a.StoredFilename, &a.MimeType,
			&a.SizeBytes, &a.SHA256, &a.DurationMS, &a.Transcript, &a.TranscodeStatus,
			&a.SiYuanAssetPath, &ts,
		); err != nil {
			return nil, err
		}
		a.CreatedAt = parseTime(ts)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListMessages queries recent messages with optional status and channel filters.
// Status filter "pending" matches both 'pending' and 'processing' to align with DashboardStats.PendingCount.
func (s *Store) ListMessages(ctx context.Context, statusFilter, channelFilter string, limit int) ([]Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id FROM messages WHERE 1=1`
	var args []any
	if statusFilter == StatusPending {
		query += ` AND status IN ('pending', 'processing')`
	} else if statusFilter != "" && statusFilter != "all" {
		query += ` AND status = ?`
		args = append(args, statusFilter)
	}
	if channelFilter != "" && channelFilter != "all" {
		query += ` AND channel = ?`
		args = append(args, channelFilter)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	return s.queryMessagesBySQL(ctx, query, args...)
}

// GetStats returns a single-query consistent snapshot of queue and today's capture metrics using tzName.
func (s *Store) GetStats(ctx context.Context, tzName string) (DashboardStats, error) {
	var st DashboardStats
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		loc = time.UTC
	}
	nowLocal := time.Now().In(loc)
	startOfDayUTC := formatTime(time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, loc))

	err = s.db.QueryRowContext(ctx, `
SELECT
    COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN created_at >= ? AND status = 'completed' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN created_at >= ? AND status IN ('failed', 'uncertain') THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN status IN ('pending', 'processing') THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN status = 'retrying' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN status = 'uncertain' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0)
FROM messages`, startOfDayUTC, startOfDayUTC, startOfDayUTC).Scan(
		&st.TodayTotal,
		&st.TodayCompleted,
		&st.TodayFailed,
		&st.PendingCount,
		&st.RetryingCount,
		&st.UncertainCount,
		&st.FailedCount,
		&st.CompletedTotal,
	)
	if err != nil {
		return st, fmt.Errorf("query dashboard stats: %w", err)
	}
	return st, nil
}

// CountPendingQueue returns total non-terminal messages (for queue backpressure quota).
func (s *Store) CountPendingQueue(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE status IN ('pending', 'processing', 'retrying', 'uncertain')`).Scan(&n)
	return n, err
}

// LookupRecentBlockByExternalID finds an archived SiYuan block matching a referenced svr_id / message_id.
func (s *Store) LookupRecentBlockByExternalID(ctx context.Context, channel, accountID, externalID string) (*RefBlockMatch, error) {
	if externalID == "" {
		return nil, nil
	}
	var blockID, text, title string
	err := s.db.QueryRowContext(ctx, `
SELECT siyuan_block_id, content_text, title
FROM messages
WHERE channel = ? AND account_id = ? AND external_msg_id = ?
  AND status = 'completed' AND siyuan_block_id <> ''
ORDER BY created_at DESC LIMIT 1`, channel, accountID, externalID).Scan(&blockID, &text, &title)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	summary := strings.TrimSpace(title)
	if summary == "" {
		summary = strings.TrimSpace(text)
	}
	runes := []rune(strings.ReplaceAll(summary, "\n", " "))
	if len(runes) > 24 {
		summary = string(runes[:24]) + "…"
	} else {
		summary = string(runes)
	}
	if summary == "" {
		summary = "原记录"
	}
	return &RefBlockMatch{BlockID: blockID, Summary: summary}, nil
}

// SaveWeChatAccount atomically persists a bound WeChat ClawBot account with sealed bot_token.
func (s *Store) SaveWeChatAccount(ctx context.Context, acc WeChatAccount) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	sealedToken, err := s.secrets.Seal("wx_bot_token:"+acc.AccountID, acc.BotToken)
	if err != nil {
		return fmt.Errorf("seal bot_token: %w", err)
	}
	sendersJSON, err := json.Marshal(dedupeStrings(acc.AllowedSenders))
	if err != nil {
		return err
	}
	if acc.Status == "" {
		acc.Status = "active"
	}
	now := formatTime(time.Now())
	_, err = s.db.ExecContext(ctx, `
INSERT INTO wechat_accounts(account_id, bot_token, base_url, owner_user_id, allowed_senders_json, status, last_error, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(account_id) DO UPDATE SET
    bot_token = excluded.bot_token,
    base_url = excluded.base_url,
    owner_user_id = excluded.owner_user_id,
    allowed_senders_json = excluded.allowed_senders_json,
    status = excluded.status,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at`,
		acc.AccountID, sealedToken, strings.TrimRight(acc.BaseURL, "/"), acc.OwnerUserID,
		string(sendersJSON), acc.Status, security.RedactString(acc.LastError), now)
	return err
}

// GetActiveWeChatAccount returns the latest persisted non-unbound WeChat account, if any.
func (s *Store) GetActiveWeChatAccount(ctx context.Context) (*WeChatAccount, error) {
	var acc WeChatAccount
	var sealedToken, sendersJSON, updatedStr string
	err := s.db.QueryRowContext(ctx, `
SELECT account_id, bot_token, base_url, owner_user_id, allowed_senders_json, status, last_error, updated_at
FROM wechat_accounts
WHERE status <> 'unbound'
ORDER BY updated_at DESC LIMIT 1`).Scan(
		&acc.AccountID, &sealedToken, &acc.BaseURL, &acc.OwnerUserID,
		&sendersJSON, &acc.Status, &acc.LastError, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	acc.BotToken, err = s.secrets.Open("wx_bot_token:"+acc.AccountID, sealedToken)
	if err != nil {
		return nil, fmt.Errorf("decrypt wechat bot_token: %w", err)
	}
	_ = json.Unmarshal([]byte(sendersJSON), &acc.AllowedSenders)
	acc.UpdatedAt = parseTime(updatedStr)
	return &acc, nil
}

// ListKnownWeChatTokens returns all non-empty stored WeChat tokens for get_bot_qrcode local_token_list.
func (s *Store) ListKnownWeChatTokens(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT account_id, bot_token FROM wechat_accounts WHERE status = 'active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []string
	for rows.Next() {
		var id, sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			return nil, err
		}
		tok, err := s.secrets.Open("wx_bot_token:"+id, sealed)
		if err == nil && tok != "" {
			tokens = append(tokens, tok)
		}
	}
	return tokens, rows.Err()
}

// UpdateWeChatAccountStatus updates account status (e.g. 'auth_expired' on -14 circuit breaker or 'unbound').
func (s *Store) UpdateWeChatAccountStatus(ctx context.Context, accountID, status, lastErr string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE wechat_accounts SET status = ?, last_error = ?, updated_at = ? WHERE account_id = ?`,
		status, security.RedactString(lastErr), now, accountID)
	return err
}

// UpdateWeChatWhitelist updates the explicit Fail-Closed sender whitelist for an account.
func (s *Store) UpdateWeChatWhitelist(ctx context.Context, accountID string, senders []string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	cleaned := dedupeStrings(senders)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return err
	}
	now := formatTime(time.Now())
	_, err = s.db.ExecContext(ctx, `
UPDATE wechat_accounts SET allowed_senders_json = ?, updated_at = ? WHERE account_id = ?`,
		string(raw), now, accountID)
	return err
}

// GetLatestWeChatContextToken returns the last persisted context_token for (accountID, userID).
func (s *Store) GetLatestWeChatContextToken(ctx context.Context, accountID, userID string) (string, error) {
	var sealed string
	err := s.db.QueryRowContext(ctx, `
SELECT context_token FROM wechat_contexts WHERE account_id = ? AND user_id = ?`, accountID, userID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return s.secrets.Open("wx_ctx:"+accountID+":"+userID, sealed)
}

// LoadTelegramAccount 合并数据库持久化配置与环境变量/Secret 注入的 Telegram Bot 凭据。
func (s *Store) LoadTelegramAccount(ctx context.Context, baseCfg *config.Config) (*TelegramAccount, error) {
	acc := &TelegramAccount{
		Status: "disabled",
	}
	var (
		sealedToken, sealedProxy string
		enabledInt               int
		usersJSON, chatsJSON     string
		updatedStr               string
	)
	err := s.db.QueryRowContext(ctx, `
SELECT bot_id, bot_username, bot_token, proxy_url, enabled,
       allowed_users_json, allowed_chats_json, status, last_error, updated_at
FROM telegram_accounts WHERE id = 1`).Scan(
		&acc.BotID, &acc.BotUsername, &sealedToken, &sealedProxy, &enabledInt,
		&usersJSON, &chatsJSON, &acc.Status, &acc.LastError, &updatedStr,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("query telegram account: %w", err)
	}
	if err == nil {
		acc.Enabled = enabledInt == 1
		acc.UpdatedAt = parseTime(updatedStr)
		if sealedToken != "" {
			opened, openErr := s.secrets.Open("tg_bot_token", sealedToken)
			if openErr != nil {
				return nil, fmt.Errorf("decrypt telegram bot_token: %w", openErr)
			}
			acc.BotToken = opened
		}
		if sealedProxy != "" {
			opened, openErr := s.secrets.Open("tg_proxy_url", sealedProxy)
			if openErr != nil {
				return nil, fmt.Errorf("decrypt telegram proxy_url: %w", openErr)
			}
			acc.ProxyURL = opened
		}
		_ = json.Unmarshal([]byte(usersJSON), &acc.AllowedUsers)
		_ = json.Unmarshal([]byte(chatsJSON), &acc.AllowedChats)
	}

	if baseCfg != nil && baseCfg.TelegramTokenFromEnv {
		acc.BotToken = baseCfg.TelegramToken
		acc.TokenFromEnv = true
		// 环境变量更换为另一个 Bot Token 时同步切换 bot_id，避免沿用旧 Bot 的游标与用户名。
		if envBotID := parseTelegramTokenBotID(acc.BotToken); envBotID != "" && envBotID != acc.BotID {
			acc.BotID = envBotID
			acc.BotUsername = ""
		}
	}
	if baseCfg != nil && baseCfg.TelegramProxyFromEnv {
		acc.ProxyURL = baseCfg.TelegramProxy
		acc.ProxyFromEnv = true
	}
	if acc.BotID == "" && acc.BotToken != "" {
		acc.BotID = parseTelegramTokenBotID(acc.BotToken)
	}
	return acc, nil
}

// SaveTelegramAccount 在单事务内保存 Telegram 渠道配置；由环境变量注入的凭据绝不写入 SQLite。
func (s *Store) SaveTelegramAccount(ctx context.Context, acc TelegramAccount, updateToken, updateProxy bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingToken, existingProxy string
	_ = tx.QueryRowContext(ctx, `SELECT bot_token, proxy_url FROM telegram_accounts WHERE id = 1`).Scan(&existingToken, &existingProxy)

	storedToken := existingToken
	if acc.TokenFromEnv {
		storedToken = ""
	} else if updateToken {
		var sealErr error
		storedToken, sealErr = s.secrets.Seal("tg_bot_token", strings.TrimSpace(acc.BotToken))
		if sealErr != nil {
			return fmt.Errorf("seal telegram bot_token: %w", sealErr)
		}
	}

	storedProxy := existingProxy
	if acc.ProxyFromEnv {
		storedProxy = ""
	} else if updateProxy {
		var sealErr error
		storedProxy, sealErr = s.secrets.Seal("tg_proxy_url", strings.TrimSpace(acc.ProxyURL))
		if sealErr != nil {
			return fmt.Errorf("seal telegram proxy_url: %w", sealErr)
		}
	}

	usersJSON, err := json.Marshal(dedupeStrings(acc.AllowedUsers))
	if err != nil {
		return err
	}
	chatsJSON, err := json.Marshal(dedupeStrings(acc.AllowedChats))
	if err != nil {
		return err
	}

	status := strings.TrimSpace(acc.Status)
	if status == "" {
		if acc.Enabled {
			status = "active"
		} else {
			status = "disabled"
		}
	}

	now := formatTime(time.Now())
	_, err = tx.ExecContext(ctx, `
INSERT INTO telegram_accounts(
    id, bot_id, bot_username, bot_token, proxy_url, enabled,
    allowed_users_json, allowed_chats_json, status, last_error, updated_at
) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    bot_id = excluded.bot_id,
    bot_username = excluded.bot_username,
    bot_token = excluded.bot_token,
    proxy_url = excluded.proxy_url,
    enabled = excluded.enabled,
    allowed_users_json = excluded.allowed_users_json,
    allowed_chats_json = excluded.allowed_chats_json,
    status = excluded.status,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at`,
		strings.TrimSpace(acc.BotID),
		strings.TrimPrefix(strings.TrimSpace(acc.BotUsername), "@"),
		storedToken,
		storedProxy,
		boolToInt(acc.Enabled),
		string(usersJSON),
		string(chatsJSON),
		status,
		security.RedactString(acc.LastError),
		now,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateTelegramRuntimeState 更新 Telegram 渠道运行状态、脱敏错误信息及探测到的 Bot 身份信息。
func (s *Store) UpdateTelegramRuntimeState(ctx context.Context, status, lastErr, botID, botUsername string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := formatTime(time.Now())
	cleanBotID := strings.TrimSpace(botID)
	cleanUser := strings.TrimPrefix(strings.TrimSpace(botUsername), "@")
	safeErr := security.RedactString(lastErr)
	if status == "" {
		status = "disabled"
	}

	_, err := s.db.ExecContext(ctx, `
INSERT INTO telegram_accounts(
    id, bot_id, bot_username, bot_token, proxy_url, enabled,
    allowed_users_json, allowed_chats_json, status, last_error, updated_at
) VALUES (1, ?, ?, '', '', 0, '[]', '[]', ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    bot_id = CASE WHEN excluded.bot_id <> '' THEN excluded.bot_id ELSE telegram_accounts.bot_id END,
    bot_username = CASE WHEN excluded.bot_username <> '' THEN excluded.bot_username ELSE telegram_accounts.bot_username END,
    status = excluded.status,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at`,
		cleanBotID, cleanUser, status, safeErr, now)
	return err
}

func parseTelegramTokenBotID(token string) string {
	token = strings.TrimSpace(token)
	idx := strings.IndexByte(token, ':')
	if idx <= 0 {
		return ""
	}
	prefix := token[:idx]
	id, err := strconv.ParseInt(prefix, 10, 64)
	if err != nil || id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
