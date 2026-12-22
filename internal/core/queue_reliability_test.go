package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

func newQueueReliabilityFixture(t *testing.T, handler http.HandlerFunc) (*storage.Store, *Worker) {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	tmp := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(ctx) })
	rt := config.DefaultRuntimeSettings(nil)
	rt.SiYuanURL = srv.URL
	rt.NotebookID = "nb1"
	if err := store.SaveRuntimeSettings(ctx, rt, false, false); err != nil {
		t.Fatal(err)
	}
	w := NewWorker(store, nil, &config.Config{DataDir: tmp}, func(r config.RuntimeSettings) (*siyuan.Client, error) {
		return siyuan.NewClientWithHTTPClient(r.SiYuanURL, r.SiYuanToken, srv.Client()), nil
	}, nil, nil)
	return store, w
}

func mustEnqueueReliabilityMessage(t *testing.T, store *storage.Store, msg storage.Message) {
	t.Helper()
	msg.Channel = "wechat"
	msg.AccountID = "mock-bot"
	msg.ExternalMsgID = msg.ID
	msg.SenderID = "mock-user"
	msg.RouteAlias = RouteDailyInbox
	if _, err := store.EnqueueSingleMessage(context.Background(), msg, nil); err != nil {
		t.Fatal(err)
	}
}

func mustReadReliabilityMessage(t *testing.T, store *storage.Store, id string) *storage.Message {
	t.Helper()
	msg, err := store.GetMessage(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestWorkerRejectsLegacyEmptyIntakeRetry(t *testing.T) {
	var calls atomic.Int32
	store, w := newQueueReliabilityFixture(t, func(rw http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		rw.WriteHeader(http.StatusInternalServerError)
	})
	const reason = "模拟文件暂存失败"
	mustEnqueueReliabilityMessage(t, store, storage.Message{
		ID: "legacy-media-retry", MsgType: "file", LastError: reason,
	})
	if !w.ProcessOnce(context.Background()) {
		t.Fatal("未领取旧版本留下的待投递任务")
	}
	got := mustReadReliabilityMessage(t, store, "legacy-media-retry")
	if got.Status != storage.StatusFailed || got.LastError != reason || got.WriteStarted || calls.Load() != 0 {
		t.Fatalf("空采集不应写入思源：status=%s err=%q write_started=%t calls=%d", got.Status, got.LastError, got.WriteStarted, calls.Load())
	}
}

func TestWorkerReconciliationDoesNotStarveNewerMessages(t *testing.T) {
	var reads, writes atomic.Int32
	lastBlockID := "20261218120000-0000020"
	store, w := newQueueReliabilityFixture(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/attr/getBlockAttrs" {
			writes.Add(1)
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		reads.Add(1)
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		if payload["id"] != lastBlockID {
			// 不是可确认的“块不存在”，不能重新投递。
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"code": 0, "data": map[string]string{
			"id": lastBlockID, "custom-capture-id": "reconcile-20",
		}})
	})
	for i := 0; i <= 20; i++ {
		mustEnqueueReliabilityMessage(t, store, storage.Message{
			ID: fmt.Sprintf("reconcile-%02d", i), MsgType: "text", ContentText: "模拟正文",
			Status: storage.StatusUncertain, LastError: "原始待核对原因",
			WriteStarted: true, SiYuanBlockID: fmt.Sprintf("20261218120000-%07d", i),
		})
	}
	ctx := context.Background()
	w.ReconcileUncertain(ctx)
	if got := mustReadReliabilityMessage(t, store, "reconcile-20"); got.Status != storage.StatusUncertain || reads.Load() != 20 {
		t.Fatalf("首轮应只检查前 20 条：status=%s reads=%d", got.Status, reads.Load())
	}
	w.ReconcileUncertain(ctx)
	if got := mustReadReliabilityMessage(t, store, "reconcile-20"); got.Status != storage.StatusCompleted {
		t.Fatalf("第 21 条可核对记录未完成：status=%s err=%q", got.Status, got.LastError)
	}
	if old := mustReadReliabilityMessage(t, store, "reconcile-00"); old.Status != storage.StatusUncertain || old.LastError != "原始待核对原因" || writes.Load() != 0 {
		t.Fatalf("待核对失败不应盲目写入或丢失诊断：status=%s err=%q writes=%d", old.Status, old.LastError, writes.Load())
	}
}

func TestWorkerPersistsUncertainAfterOperationDeadline(t *testing.T) {
	var appends atomic.Int32
	store, w := newQueueReliabilityFixture(t, func(rw http.ResponseWriter, r *http.Request) {
		var result any
		switch r.URL.Path {
		case "/api/system/bootProgress":
			result = map[string]any{"progress": 100}
		case "/api/notebook/lsNotebooks":
			result = map[string]any{"notebooks": []map[string]any{{"id": "nb1", "name": "模拟笔记本", "closed": false}}}
		case "/api/filetree/resolveDocPath":
			result = map[string]any{"status": "resolved", "resolved": map[string]any{"id": "20261218120000-doc0001"}}
		case "/api/block/prependBlock":
			result = []map[string]any{{"doOperations": []map[string]any{{"id": "20261218000000-hd00001"}}}}
		case "/api/block/insertBlock", "/api/block/appendBlock":
			appends.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		case "/api/attr/getBlockAttrs":
			var req struct{ ID string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.ID == "20261218120000-block01" {
				result = map[string]string{"id": "20261218120000-block01", "custom-capture-id": "deadline"}
			} else {
				_ = json.NewEncoder(rw).Encode(map[string]any{"code": -1, "msg": "block not found"})
				return
			}
		default:
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"code": 0, "data": result})
	})
	ctx := context.Background()
	mustEnqueueReliabilityMessage(t, store, storage.Message{
		ID: "deadline", MsgType: "text", ContentText: "模拟正文", SiYuanBlockID: "20261218120000-block01",
	})
	msg, err := store.ClaimNextPending(ctx)
	if err != nil || msg == nil {
		t.Fatalf("未领取待处理任务：%v", err)
	}
	stateCtx, cancelState := context.WithTimeout(ctx, 8*time.Second)
	defer cancelState()
	opCtx, cancelOp := context.WithTimeout(stateCtx, 2*time.Second)
	defer cancelOp()
	w.deliverMessage(opCtx, stateCtx, msg)
	got := mustReadReliabilityMessage(t, store, "deadline")
	if appends.Load() != 1 || got.Status != storage.StatusUncertain || !got.WriteStarted || !strings.Contains(got.LastError, "deadline") {
		t.Fatalf("远端超时后必须持久化为待核对：status=%s write_started=%t err=%q append=%d", got.Status, got.WriteStarted, got.LastError, appends.Load())
	}
	w.ReconcileUncertain(ctx)
	if got := mustReadReliabilityMessage(t, store, "deadline"); got.Status != storage.StatusCompleted || appends.Load() != 1 {
		t.Fatalf("无需重启或重复写入即可对账：status=%s append=%d", got.Status, appends.Load())
	}
}

func TestRecoverProcessingBeforeLeavesFreshClaimsAlone(t *testing.T) {
	store, _ := newQueueReliabilityFixture(t, func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusInternalServerError)
	})
	ctx := context.Background()
	mustEnqueueReliabilityMessage(t, store, storage.Message{
		ID: "prewrite", MsgType: "text", ContentText: "尚未写入",
	})
	mustEnqueueReliabilityMessage(t, store, storage.Message{
		ID: "postwrite", MsgType: "text", ContentText: "写入结果未知",
		WriteStarted: true, SiYuanBlockID: "20261218120000-block01",
	})
	for range 2 {
		if msg, err := store.ClaimNextPending(ctx); err != nil || msg == nil {
			t.Fatalf("未领取待处理任务：%v", err)
		}
	}
	if report, err := store.RecoverProcessingBefore(ctx, time.Now().Add(-time.Minute)); err != nil || report.RequeuedPending != 0 || report.MarkedUncertain != 0 {
		t.Fatalf("不能抢占仍在处理的任务：report=%+v err=%v", report, err)
	}
	if report, err := store.RecoverProcessingBefore(ctx, time.Now().Add(time.Minute)); err != nil || report.RequeuedPending != 1 || report.MarkedUncertain != 1 {
		t.Fatalf("陈旧任务没有按是否已写入分流：report=%+v err=%v", report, err)
	}
	pre := mustReadReliabilityMessage(t, store, "prewrite")
	post := mustReadReliabilityMessage(t, store, "postwrite")
	if pre.Status != storage.StatusPending || post.Status != storage.StatusUncertain || !post.WriteStarted {
		t.Fatalf("恢复后状态错误：pre=%s post=%s write_started=%t", pre.Status, post.Status, post.WriteStarted)
	}
}

func TestReconcileStaysOnOriginalSiYuanAfterEnvironmentDrift(t *testing.T) {
	ctx := context.Background()
	var originalCalls, replacementCalls atomic.Int32
	original := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		originalCalls.Add(1)
		if r.URL.Path != "/api/attr/getBlockAttrs" {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"code": 0, "data": map[string]string{
			"id": "20261218120000-block01", "custom-capture-id": "at-original",
		}})
	}))
	defer original.Close()
	replacement := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		replacementCalls.Add(1)
		_ = json.NewEncoder(rw).Encode(map[string]any{"code": -1, "msg": "block not found"})
	}))
	defer replacement.Close()
	store, err := storage.Open(ctx, filepath.Join(t.TempDir(), "capture.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(ctx)
	rt := config.DefaultRuntimeSettings(nil)
	rt.NotebookID = "nb1"
	if err := store.SaveRuntimeSettings(ctx, rt, false, false); err != nil {
		t.Fatal(err)
	}
	rt.SiYuanURL = original.URL
	if err := store.BindQueueDestination(ctx, rt); err != nil {
		t.Fatal(err)
	}
	mustEnqueueReliabilityMessage(t, store, storage.Message{
		ID: "at-original", MsgType: "text", ContentText: "尚待核对",
		Status: storage.StatusUncertain, WriteStarted: true, SiYuanBlockID: "20261218120000-block01",
	})
	newWorker := func(srv *httptest.Server) *Worker {
		return NewWorker(store, nil, &config.Config{SiYuanURL: srv.URL}, func(rt config.RuntimeSettings) (*siyuan.Client, error) {
			return siyuan.NewClientWithHTTPClient(rt.SiYuanURL, rt.SiYuanToken, srv.Client()), nil
		}, nil, nil)
	}
	driftedWorker := newWorker(replacement)
	driftedWorker.ReconcileUncertain(ctx)
	if _, err := driftedWorker.ReconcileMessageNow(ctx, "at-original"); !errors.Is(err, storage.ErrSiYuanQueueDestination) {
		t.Fatalf("手动核对也应拒绝错误目的地：%v", err)
	}
	if got := mustReadReliabilityMessage(t, store, "at-original"); got.Status != storage.StatusUncertain || replacementCalls.Load() != 0 {
		t.Fatalf("替换工作区不得被查询或写入：status=%s calls=%d", got.Status, replacementCalls.Load())
	}
	newWorker(original).ReconcileUncertain(ctx)
	if got := mustReadReliabilityMessage(t, store, "at-original"); got.Status != storage.StatusCompleted || originalCalls.Load() != 1 {
		t.Fatalf("恢复原工作区只应读回原块：status=%s calls=%d", got.Status, originalCalls.Load())
	}
}
