package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lonely06/siyuan-capture/internal/config"
)

func TestBackupSnapshotManifestSurvivesLiveCompletion(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	msg := Message{ID: "file-before-completion", Channel: "web", ExternalMsgID: "file-before-completion", MsgType: "file"}
	att := Attachment{ID: "first-att", Kind: MediaFile, StoredFilename: "expected.bin"}
	if _, err := store.EnqueueSingleMessage(ctx, msg, []Attachment{att}); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(tmp, "snapshot.db")
	if _, err := store.db.ExecContext(ctx, "VACUUM INTO ?", snapshot); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCompleted(ctx, msg.ID, "doc", "path", "block", ""); err != nil {
		t.Fatal(err)
	}
	newID := "file-after-snapshot"
	msg.ID, msg.ExternalMsgID = newID, newID
	att.ID, att.StoredFilename = "later-att", "not-in-snapshot.bin"
	if _, err := store.EnqueueSingleMessage(ctx, msg, []Attachment{att}); err != nil {
		t.Fatal(err)
	}
	names, err := listSnapshotStagingFiles(ctx, snapshot)
	if err != nil || !slices.Equal(names, []string{"expected.bin"}) {
		t.Fatalf("附件清单必须来自快照，实际 %v，错误 %v", names, err)
	}
}

func TestBackupMissingRequiredAttachmentDoesNotPublishOrRotate(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	staging, backups := filepath.Join(tmp, "staging"), filepath.Join(tmp, "backups")
	for _, dir := range []string{staging, backups} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old := "siyuan-capture-backup-20000101-000000-old.tar.gz"
	if err := os.WriteFile(filepath.Join(backups, old), []byte("existing-good-backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	msg := Message{ID: "missing-file", Channel: "web", ExternalMsgID: "missing-file", MsgType: "file"}
	att := Attachment{ID: "missing-att", Kind: MediaFile, StoredFilename: "missing.bin"}
	if _, err := store.EnqueueSingleMessage(ctx, msg, []Attachment{att}); err != nil {
		t.Fatal(err)
	}
	path, err := store.CreateConsistentBackup(ctx, staging, backups, 1)
	if path != "" || err == nil || !strings.Contains(err.Error(), "missing.bin") {
		t.Fatalf("缺少快照要求的文件时应显式失败：path=%q err=%v", path, err)
	}
	entries, err := os.ReadDir(backups)
	if err != nil || len(entries) != 1 || entries[0].Name() != old {
		t.Fatalf("失败后只能保留原备份，不能轮转或发布半成品：entries=%v err=%v", entries, err)
	}
}

func TestSiYuanDestinationGuardProtectsInFlightAndStagedJobs(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "capture.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	a := config.DefaultRuntimeSettings(nil)
	a.SiYuanURL, a.NotebookID = "http://workspace-a.test", "notebook-a"
	if err := store.SaveRuntimeSettings(ctx, a, false, false); err != nil {
		t.Fatal(err)
	}
	msg := Message{ID: "work", Channel: "web", ExternalMsgID: "work", MsgType: "file"}
	att := Attachment{ID: "media", Kind: MediaFile, StoredFilename: "test.bin"}
	if _, err := store.EnqueueSingleMessage(ctx, msg, []Attachment{att}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.ClaimNextPending(ctx); err != nil || got == nil {
		t.Fatalf("无法领取模拟任务：%v", err)
	}
	b := a
	b.SiYuanURL = "http://workspace-b.test"
	b.InboxRoot = "不能部分保存"
	if err := store.SaveRuntimeSettings(ctx, b, false, false); !errors.Is(err, ErrSiYuanQueueDestination) {
		t.Fatalf("处理中的任务应阻止更改，即使尚未持久化附件路径：%v", err)
	}
	if err := store.UpdateAttachmentAssetPath(ctx, att.ID, "assets/test.bin"); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkRetrying(ctx, msg.ID, 1, msg.NextRetryAt, "模拟中断", false); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRuntimeSettings(ctx, b, false, false); !errors.Is(err, ErrSiYuanQueueDestination) {
		t.Fatalf("已在旧工作区暂存附件的任务应阻止地址更改：%v", err)
	}
	b = a
	b.NotebookID = "notebook-b"
	if err := store.SaveRuntimeSettings(ctx, b, false, false); !errors.Is(err, ErrSiYuanQueueDestination) {
		t.Fatalf("已绑定任务也应阻止切换笔记本：%v", err)
	}
	a.SiYuanURL += "/"
	a.SiYuanToken = "mock-rotated-token"
	if err := store.SaveRuntimeSettings(ctx, a, true, false); err != nil {
		t.Fatalf("同目的地轮换凭据不应受阻：%v", err)
	}
	loaded, err := store.LoadRuntimeSettings(ctx, nil)
	if err != nil || loaded.InboxRoot != a.InboxRoot || loaded.SiYuanToken != a.SiYuanToken {
		t.Fatalf("被拒绝的配置不得部分生效，合法轮换必须成功：%v", err)
	}
	if err := store.MarkCompleted(ctx, msg.ID, "doc", "path", "block", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRuntimeSettings(ctx, b, false, false); err != nil {
		t.Fatalf("全部核对完成后可主动改目的地：%v", err)
	}
}

func TestSiYuanDestinationBindingSurvivesEnvironmentChangeAndRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "capture.db")
	store, err := Open(ctx, dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := config.DefaultRuntimeSettings(nil)
	a.NotebookID = "selected-notebook"
	if err := store.SaveRuntimeSettings(ctx, a, false, false); err != nil {
		t.Fatal(err)
	}
	envA := &config.Config{SiYuanURL: "http://workspace-a.test"}
	rt, err := store.LoadRuntimeSettings(ctx, envA)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindQueueDestination(ctx, rt); err != nil {
		t.Fatal(err)
	}
	msg := Message{
		ID: "ambiguous-write", Channel: "web", ExternalMsgID: "ambiguous-write",
		Status: StatusUncertain, WriteStarted: true, SiYuanBlockID: "20261218120000-block01",
	}
	if _, err := store.EnqueueSingleMessage(ctx, msg, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
	store, err = Open(ctx, dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	envB := &config.Config{SiYuanURL: "http://workspace-b.test"}
	rt, err = store.LoadRuntimeSettings(ctx, envB)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindQueueDestination(ctx, rt); !errors.Is(err, ErrSiYuanQueueDestination) {
		t.Fatalf("环境变量改地址后不得到另一个工作区对账：%v", err)
	}
	got, err := store.GetMessage(ctx, msg.ID)
	if err != nil || got.Status != StatusUncertain || !got.WriteStarted {
		t.Fatalf("未决任务必须保留在队列：%v", err)
	}
	rt, err = store.LoadRuntimeSettings(ctx, envA)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindQueueDestination(ctx, rt); err != nil {
		t.Fatalf("恢复原目的地后应允许对账：%v", err)
	}
}
