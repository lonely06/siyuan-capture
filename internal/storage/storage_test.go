package storage

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/security"
)

func TestAtomicIngestCursorRollbackAndFailClosed(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	box, _ := security.NewSecretBox("test-master-key-for-unit-test")
	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), box)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	items := []IngestItem{
		{
			Authorized: true,
			ContextTok: "ctx_owner_1",
			Message: Message{
				ID:            "m1",
				Channel:       "wechat",
				AccountID:     "bot_1",
				ExternalMsgID: "9007199254740992",
				SenderID:      "owner@im.wechat",
				MsgType:       "text",
				RouteAlias:    "daily_inbox",
				ContentText:   "note 1",
				PayloadSHA256: security.SHA256Hex("note 1"),
				SiYuanBlockID: "20261210120000-aaaaaaa",
			},
		},
		{
			Authorized: true,
			ContextTok: "ctx_owner_2",
			Message: Message{
				ID:            "m2",
				Channel:       "wechat",
				AccountID:     "bot_1",
				ExternalMsgID: "9007199254740993",
				SenderID:      "owner@im.wechat",
				MsgType:       "text",
				RouteAlias:    "daily_inbox",
				ContentText:   "note 2",
				PayloadSHA256: security.SHA256Hex("note 2"),
				SiYuanBlockID: "20261210120001-bbbbbbb",
			},
		},
	}

	// 1. Mid-batch failure MUST roll back BOTH message inserts AND cursor advancement!
	_, err = store.IngestBatchAndAdvanceCursor(ctx, "wechat", "bot_1", items, "cursor_v1", func(idx int) error {
		if idx == 1 {
			return errors.New("simulated mid-batch disk failure")
		}
		return nil
	})
	if err == nil {
		t.Fatalf("expected injected error")
	}
	cursor, _ := store.GetCursor(ctx, "wechat", "bot_1")
	if cursor != "" {
		t.Fatalf("cursor advanced despite rollback: %q", cursor)
	}
	msgs, _ := store.ListMessages(ctx, "all", "all", 50)
	if len(msgs) != 0 {
		t.Fatalf("expected 0 messages after rollback, got %d", len(msgs))
	}

	// 2. Mixed batch with unauthorized sender: stranger body MUST NOT be stored, cursor MUST advance!
	mixed := append(items, IngestItem{
		Authorized: false,
		Message: Message{
			ID:            "m_stranger",
			Channel:       "wechat",
			AccountID:     "bot_1",
			ExternalMsgID: "9007199254740994",
			SenderID:      "stranger_evil@im.wechat",
			ContentText:   "TOP_SECRET_STRANGER_PAYLOAD_DO_NOT_STORE",
		},
	})
	res, err := store.IngestBatchAndAdvanceCursor(ctx, "wechat", "bot_1", mixed, "cursor_v1", nil)
	if err != nil {
		t.Fatalf("mixed ingest failed: %v", err)
	}
	if res.Inserted != 2 || res.Rejected != 1 || res.Duplicates != 0 {
		t.Fatalf("unexpected ingest result: %+v", res)
	}
	cursor, _ = store.GetCursor(ctx, "wechat", "bot_1")
	if cursor != "cursor_v1" {
		t.Fatalf("expected cursor_v1, got %q", cursor)
	}
	// Verify unauthorized content and raw sender ID are completely absent from messages & audit_events
	msgs, _ = store.ListMessages(ctx, "all", "all", 50)
	for _, m := range msgs {
		if strings.Contains(m.ContentText, "TOP_SECRET_STRANGER") {
			t.Fatalf("stranger body persisted in messages!")
		}
	}
	audits, _ := store.ListAuditEvents(ctx, 20)
	if len(audits) != 1 || audits[0].EventType != "unauthorized_sender_dropped" {
		t.Fatalf("expected 1 unauthorized audit event, got %+v", audits)
	}
	if strings.Contains(audits[0].Detail, "TOP_SECRET_STRANGER") || strings.Contains(audits[0].ActorHash, "stranger_evil") {
		t.Fatalf("stranger data leaked into audit event: %+v", audits[0])
	}

	// 3. Replaying identical batch must be deduplicated cleanly while advancing cursor
	res2, err := store.IngestBatchAndAdvanceCursor(ctx, "wechat", "bot_1", items, "cursor_v2", nil)
	if err != nil || res2.Inserted != 0 || res2.Duplicates != 2 {
		t.Fatalf("replay dedup failed: res=%+v err=%v", res2, err)
	}
	cursor, _ = store.GetCursor(ctx, "wechat", "bot_1")
	if cursor != "cursor_v2" {
		t.Fatalf("expected cursor_v2, got %q", cursor)
	}

	// 4. Verify latest context_token persisted and decrypted transparently
	ctxTok, err := store.GetLatestWeChatContextToken(ctx, "bot_1", "owner@im.wechat")
	if err != nil || ctxTok != "ctx_owner_2" {
		t.Fatalf("expected ctx_owner_2, got %q err=%v", ctxTok, err)
	}
}

func TestCrashRecoveryAndVacuumBackup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	stagingDir := filepath.Join(tmp, "staging")
	backupDir := filepath.Join(tmp, "backups")
	_ = os.MkdirAll(stagingDir, 0o700)
	_ = os.WriteFile(filepath.Join(stagingDir, "att1.png"), []byte("PNGDATA"), 0o600)

	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close(ctx)

	_, err = store.IngestBatchAndAdvanceCursor(ctx, "wechat", "bot1", []IngestItem{
		{
			Authorized: true,
			Message: Message{
				ID:            "pre_write",
				Channel:       "wechat",
				AccountID:     "bot1",
				ExternalMsgID: "101",
				SenderID:      "u1",
				MsgType:       "image",
				RouteAlias:    "daily_inbox",
				ContentText:   "img",
				PayloadSHA256: "h1",
			},
			Attachments: []Attachment{
				{
					ID:             "a1",
					Kind:           MediaImage,
					OriginalName:   "pic.png",
					StoredFilename: "att1.png",
					MimeType:       "image/png",
					SizeBytes:      7,
					SHA256:         "abc",
				},
			},
		},
		{
			Authorized: true,
			Message: Message{
				ID:            "mid_write",
				Channel:       "wechat",
				AccountID:     "bot1",
				ExternalMsgID: "102",
				SenderID:      "u1",
				MsgType:       "text",
				RouteAlias:    "daily_inbox",
				ContentText:   "in flight",
				PayloadSHA256: "h2",
			},
		},
	}, "cur1", nil)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}

	// Claim both; mark only mid_write as write_started=1
	m1, _ := store.ClaimNextPending(ctx)
	m2, _ := store.ClaimNextPending(ctx)
	if m1 == nil || m2 == nil {
		t.Fatalf("expected 2 claimed messages")
	}
	if err := store.MarkWriteStarted(ctx, "mid_write", "nb1", "doc1", "收集箱/2026-12-10", "20261210120000-1234567", "md"); err != nil {
		t.Fatalf("MarkWriteStarted: %v", err)
	}

	// Simulate process restart recovery
	rec, err := store.RecoverOnStartup(ctx)
	if err != nil {
		t.Fatalf("RecoverOnStartup: %v", err)
	}
	if rec.RequeuedPending != 1 || rec.MarkedUncertain != 1 {
		t.Fatalf("unexpected recovery report: %+v", rec)
	}
	g1, _ := store.GetMessage(ctx, "pre_write")
	g2, _ := store.GetMessage(ctx, "mid_write")
	if g1.Status != StatusPending || g2.Status != StatusUncertain {
		t.Fatalf("unexpected post-recovery statuses: g1=%s g2=%s", g1.Status, g2.Status)
	}

	// Cleanup MUST NOT delete staging file of uncompleted message!
	removed, err := store.CleanupCompletedStaging(ctx, stagingDir, time.Nanosecond)
	if err != nil || removed != 0 {
		t.Fatalf("cleanup should not touch pending staging file: removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, "att1.png")); err != nil {
		t.Fatalf("att1.png was deleted prematurely!")
	}

	// VACUUM INTO consistent backup MUST include capture.db and staging/att1.png
	archivePath, err := store.CreateConsistentBackup(ctx, stagingDir, backupDir, 5)
	if err != nil {
		t.Fatalf("CreateConsistentBackup: %v", err)
	}
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read: %v", err)
		}
		found[hdr.Name] = true
	}
	if !found["capture.db"] || !found["staging/att1.png"] {
		t.Fatalf("backup archive missing expected files: %+v", found)
	}

	// Second backup within the same second must succeed with a distinct archive path.
	archivePath2, err := store.CreateConsistentBackup(ctx, stagingDir, backupDir, 5)
	if err != nil || archivePath2 == archivePath {
		t.Fatalf("same-second backup collision: path1=%s path2=%s err=%v", archivePath, archivePath2, err)
	}
}

func TestFixedWidthTimestampStatsSessionPruneAndStatusGuards(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close(ctx)

	// EnsureAdminUser rejects malformed PHC hash
	if _, err := store.EnsureAdminUser(ctx, "", "broken_hash"); err == nil {
		t.Fatalf("expected error on invalid admin password hash")
	}

	// Insert a message inside the first second of today (00:00:00.123456789) and verify GetStats counts it.
	loc, _ := time.LoadLocation("Asia/Shanghai")
	nowLocal := time.Now().In(loc)
	firstSecondToday := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 123456789, loc).UTC()
	_, err = store.EnqueueSingleMessage(ctx, Message{
		ID:            "first-sec-msg",
		Channel:       "web",
		AccountID:     "admin",
		ExternalMsgID: "ext-first-sec",
		SenderID:      "admin",
		MsgType:       "text",
		RouteAlias:    "daily_inbox",
		ContentText:   "midnight note",
		PayloadSHA256: "h-mid",
		Status:        StatusPending,
		ReplyStatus:   ReplySkipped,
		CreatedAt:     firstSecondToday,
	}, nil)
	if err != nil {
		t.Fatalf("enqueue first-sec-msg: %v", err)
	}

	stats, err := store.GetStats(ctx, "Asia/Shanghai")
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if stats.TodayTotal != 1 || stats.PendingCount != 1 {
		t.Fatalf("expected TodayTotal=1 PendingCount=1 for 00:00:00.123456789, got %+v", stats)
	}

	// Mark processing: ListMessages("pending") MUST include processing items to match PendingCount.
	claimed, err := store.ClaimNextPending(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("ClaimNextPending: %v", err)
	}
	pendingList, err := store.ListMessages(ctx, StatusPending, "all", 20)
	if err != nil || len(pendingList) != 1 {
		t.Fatalf("ListMessages(pending) should include processing items, got %d err=%v", len(pendingList), err)
	}

	// Mark completed and verify stale ManualAbandonMessage cannot revert completed -> failed.
	if err := store.MarkCompleted(ctx, "first-sec-msg", "doc1", "收集箱/today", "20261211000000-abcdef1", "ok"); err != nil {
		t.Fatalf("MarkCompleted: %v", err)
	}
	abandoned, err := store.ManualAbandonMessage(ctx, "first-sec-msg", "stale ui click", "")
	if err != nil || abandoned {
		t.Fatalf("ManualAbandonMessage must not overwrite completed record: abandoned=%v err=%v", abandoned, err)
	}
	got, _ := store.GetMessage(ctx, "first-sec-msg")
	if got.Status != StatusCompleted {
		t.Fatalf("expected status to remain completed, got %s", got.Status)
	}

	// PruneExpiredSessions removes expired sessions while keeping valid ones.
	if _, err := store.CreateSession(ctx, -time.Minute); err != nil {
		t.Fatalf("CreateSession expired: %v", err)
	}
	validSess, err := store.CreateSession(ctx, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession valid: %v", err)
	}
	removed, err := store.PruneExpiredSessions(ctx, 12*time.Hour)
	if err != nil || removed != 1 {
		t.Fatalf("PruneExpiredSessions: removed=%d err=%v", removed, err)
	}
	if s, err := store.GetSession(ctx, validSess.ID, 12*time.Hour); err != nil || s == nil {
		t.Fatalf("valid session was unexpectedly pruned: %v", err)
	}
}

func TestTelegramAccountStorageEnvOverrideAndPendingReplies(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	box, err := security.NewSecretBox("test-master-key-tg-0123456789abcdef")
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), box)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close(ctx)

	// 1. UI 保存的 Token 与代理应加密落库，并在 LoadTelegramAccount 时无损解封
	err = store.SaveTelegramAccount(ctx, TelegramAccount{
		BotID:        "123456789",
		BotUsername:  "my_capture_bot",
		BotToken:     "123456789:AAH_db_secret_token_value",
		ProxyURL:     "socks5://u1:p1@127.0.0.1:1080",
		Enabled:      true,
		AllowedUsers: []string{"10001", "10001"},
		AllowedChats: []string{"-100999"},
		Status:       "active",
	}, true, true)
	if err != nil {
		t.Fatalf("SaveTelegramAccount: %v", err)
	}

	loaded, err := store.LoadTelegramAccount(ctx, nil)
	if err != nil {
		t.Fatalf("LoadTelegramAccount: %v", err)
	}
	if loaded.BotToken != "123456789:AAH_db_secret_token_value" || loaded.ProxyURL != "socks5://u1:p1@127.0.0.1:1080" ||
		len(loaded.AllowedUsers) != 1 || loaded.AllowedUsers[0] != "10001" || len(loaded.AllowedChats) != 1 || loaded.AllowedChats[0] != "-100999" {
		t.Fatalf("unexpected loaded TelegramAccount: %+v", loaded)
	}

	// 2. 环境变量优先注入时，SaveTelegramAccount 绝不将敏感凭据写入 SQLite
	envCfg := &config.Config{
		TelegramToken:        "987654321:AAH_env_only_secret_token",
		TelegramTokenFromEnv: true,
		TelegramProxy:        "http://envu:envp@127.0.0.1:7890",
		TelegramProxyFromEnv: true,
	}
	envLoaded, err := store.LoadTelegramAccount(ctx, envCfg)
	if err != nil {
		t.Fatalf("LoadTelegramAccount env: %v", err)
	}
	if !envLoaded.TokenFromEnv || envLoaded.BotID != "987654321" || envLoaded.BotUsername != "" || !envLoaded.ProxyFromEnv {
		t.Fatalf("env override should switch bot_id and clear stale username: %+v", envLoaded)
	}
	if err := store.SaveTelegramAccount(ctx, *envLoaded, true, true); err != nil {
		t.Fatalf("SaveTelegramAccount env: %v", err)
	}
	var rawTok, rawProxy string
	if err := store.db.QueryRowContext(ctx, `SELECT bot_token, proxy_url FROM telegram_accounts WHERE id = 1`).Scan(&rawTok, &rawProxy); err != nil {
		t.Fatalf("query raw telegram_accounts: %v", err)
	}
	if rawTok != "" || rawProxy != "" {
		t.Fatalf("env-injected Telegram secrets must NOT be persisted in SQLite, got token=%q proxy=%q", rawTok, rawProxy)
	}

	// 3. ListPendingReplies 同时返回 wechat 与 telegram 待回执记录
	_, err = store.IngestBatchAndAdvanceCursor(ctx, "telegram", "987654321", []IngestItem{
		{
			Authorized: true,
			Message: Message{
				ID:            "tg_m1",
				Channel:       "telegram",
				AccountID:     "987654321",
				ExternalMsgID: "10001:42",
				SenderID:      "10001",
				MsgType:       "text",
				RouteAlias:    "daily_inbox",
				ContentText:   "hello tg",
				PayloadSHA256: security.SHA256Hex("hello tg"),
				Status:        StatusCompleted,
				ReplyStatus:   ReplyPending,
				ReplyText:     "✅ 已归档至思源：收集箱/随手记录",
			},
		},
	}, "101", nil)
	if err != nil {
		t.Fatalf("ingest telegram message: %v", err)
	}
	replies, err := store.ListPendingReplies(ctx, 10)
	if err != nil || len(replies) != 1 || replies[0].Channel != "telegram" || replies[0].ID != "tg_m1" {
		t.Fatalf("expected 1 telegram pending reply, got %+v err=%v", replies, err)
	}
}
