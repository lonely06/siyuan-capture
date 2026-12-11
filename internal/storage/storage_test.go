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
}
