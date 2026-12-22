package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

type stubReplySender struct {
	mu      sync.Mutex
	failErr error
	replies []string
}

func (s *stubReplySender) SendReply(ctx context.Context, accountID, toUserID, contextToken, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	s.replies = append(s.replies, text)
	return nil
}

func TestRouteTextAndTargetSegments(t *testing.T) {
	alias, cmd, _, body := RouteText("/todo 买牛奶", false, 800)
	if alias != RouteTodos || cmd != "/todo" || body != "买牛奶" {
		t.Fatalf("todo route failed: %s %s %s", alias, cmd, body)
	}

	alias, _, _, body = RouteText("https://example.com/article", false, 800)
	if alias != RouteBookmarks || body != "https://example.com/article" {
		t.Fatalf("pure url route failed: %s %s", alias, body)
	}
	alias, _, _, body = RouteText("HTTPS://EXAMPLE.COM/path", false, 800)
	if alias != RouteBookmarks || body != "HTTPS://EXAMPLE.COM/path" {
		t.Fatalf("uppercase scheme url route failed: %s %s", alias, body)
	}

	alias, cmd, title, body := RouteText("/doc 架构笔记\n第一行正文", false, 800)
	if alias != RouteArticles || cmd != "/doc" || title != "架构笔记" || body != "第一行正文" {
		t.Fatalf("doc route failed: %s %s %s %s", alias, cmd, title, body)
	}

	longStr := strings.Repeat("思", 850)
	alias, _, _, body = RouteText(longStr, false, 800)
	if alias != RouteDailyInbox || body != longStr {
		t.Fatalf("long text without /doc should route to monthly stream, got %s", alias)
	}

	rt := config.DefaultRuntimeSettings(nil)
	rt.Timezone = "Asia/Shanghai"
	ts := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC) // 2027-01-01 01:00 CST!
	segs := BuildTargetSegments(rt, RouteDailyInbox, ts)
	if strings.Join(segs, "/") != "2027-01" {
		t.Fatalf("default monthly path mismatch: got %s want 2027-01", strings.Join(segs, "/"))
	}
	if strings.Join(BuildTargetSegments(rt, RouteTodos, ts), "/") != "2027-01" {
		t.Fatalf("todos should share monthly document path")
	}
	rt.InboxRoot = "收集箱"
	segsWithRoot := BuildTargetSegments(rt, RouteBookmarks, ts)
	if strings.Join(segsWithRoot, "/") != "收集箱/2027-01" {
		t.Fatalf("monthly path with optional InboxRoot mismatch: got %s want 收集箱/2027-01", strings.Join(segsWithRoot, "/"))
	}
}

func TestWorkerTimeoutReconciliationAndDecoupledReply(t *testing.T) {
	var mu sync.Mutex
	docs := map[string]string{}
	blocks := map[string]map[string]string{}
	appendCalls := 0
	dropFirstAppend := true
	ialRe := regexp.MustCompile(`\{:\s*([^}]+)\}`)
	kvRe := regexp.MustCompile(`([a-zA-Z0-9_\-]+)="([^"]*)"`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/system/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": "3.9.0"})
		case "/api/system/bootProgress":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"progress": 100}})
		case "/api/notebook/lsNotebooks":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"notebooks": []map[string]any{{"id": "nb1", "name": "收集箱", "closed": false}}}})
		case "/api/filetree/resolveDocPath":
			var req struct{ Segments []string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			parent := ""
			var matched []map[string]any
			missing := -1
			for i, s := range req.Segments {
				if id, ok := docs[parent+"|"+s]; ok {
					matched = append(matched, map[string]any{"id": id, "title": s})
					parent = id
				} else {
					missing = i
					break
				}
			}
			mu.Unlock()
			if missing == -1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"status": "resolved", "resolved": map[string]any{"id": parent}}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"status": "missing", "nextIndex": missing, "matched": matched}})
			}
		case "/api/filetree/createDocByParent":
			var req siyuan.CreateDocByParentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			p := ""
			if req.ParentID != nil {
				p = *req.ParentID
			}
			mu.Lock()
			docs[p+"|"+req.Title.Text] = req.ID
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"id": req.ID}})
		case "/api/asset/upload":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"succFiles": []map[string]any{{"index": 0, "name": "v.wav", "path": "assets/v-1.wav"}}}})
		case "/api/block/prependBlock":
			var req struct{ Data string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := map[string]string{}
			if m := ialRe.FindStringSubmatch(req.Data); len(m) == 2 {
				for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
					attrs[kv[1]] = kv[2]
				}
			}
			id := attrs["id"]
			mu.Lock()
			blocks[id] = attrs
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []map[string]any{{"doOperations": []map[string]any{{"id": id}}}}})
		case "/api/block/insertBlock", "/api/block/appendBlock":
			var req struct{ Data string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := map[string]string{}
			if m := ialRe.FindStringSubmatch(req.Data); len(m) == 2 {
				for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
					attrs[kv[1]] = kv[2]
				}
			}
			id := attrs["id"]
			mu.Lock()
			appendCalls++
			blocks[id] = attrs
			drop := dropFirstAppend
			dropFirstAppend = false
			mu.Unlock()
			if drop {
				// Simulate server committing block then HTTP 502 / connection error before client sees 200!
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("upstream reset"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []map[string]any{{"doOperations": []map[string]any{{"id": id}}}}})
		case "/api/attr/getBlockAttrs":
			var req struct{ ID string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			attrs, ok := blocks[req.ID]
			mu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": attrs})
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	tmp := t.TempDir()
	stagingDir := filepath.Join(tmp, "staging")
	_ = os.MkdirAll(stagingDir, 0o700)
	_ = os.WriteFile(filepath.Join(stagingDir, "voice1.wav"), []byte("RIFF....WAVE"), 0o600)

	store, err := storage.Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	rt := config.DefaultRuntimeSettings(nil)
	rt.SiYuanURL = srv.URL
	rt.SiYuanToken = "tok"
	rt.NotebookID = "nb1"
	if err := store.SaveRuntimeSettings(ctx, rt, true, false); err != nil {
		t.Fatalf("SaveRuntimeSettings: %v", err)
	}

	stager := media.NewTestStager(stagingDir, 100<<20, nil, srv.Client())
	// Reply sender deliberately fails (simulating 24h ret=-2 window expiry)!
	replyStub := &stubReplySender{failErr: errors.New("ret=-2 window expired")}
	worker := NewWorker(store, stager, &config.Config{DataDir: tmp}, func(r config.RuntimeSettings) (*siyuan.Client, error) {
		return siyuan.NewClientWithHTTPClient(r.SiYuanURL, r.SiYuanToken, srv.Client()), nil
	}, replyStub, nil)

	_, err = store.EnqueueSingleMessage(ctx, storage.Message{
		ID:            "msg-e2e-1",
		Channel:       "wechat",
		AccountID:     "bot1",
		ExternalMsgID: "9007199254740993",
		SenderID:      "owner1",
		MsgType:       "voice",
		RouteAlias:    RouteDailyInbox,
		ContentText:   "语音备注",
		ContextToken:  "ctx_1",
		PayloadSHA256: "sha1",
	}, []storage.Attachment{
		{
			ID:              "att-1",
			Kind:            storage.MediaVoice,
			OriginalName:    "voice1.wav",
			StoredFilename:  "voice1.wav",
			MimeType:        "audio/wav",
			SizeBytes:       12,
			SHA256:          "abc",
			DurationMS:      3000,
			Transcript:      "这是语音转写",
			TranscodeStatus: storage.TranscodeConvertedWAV,
		},
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// ProcessOnce: appendBlock gets 502 after remote commit -> immediate getBlockAttrs reconciles to completed with ZERO duplicate write!
	if !worker.ProcessOnce(ctx) {
		t.Fatalf("expected ProcessOnce to process message")
	}
	// DispatchReplies fails with ret=-2 -> MUST NOT roll back completed note status or re-trigger appendBlock!
	worker.DispatchReplies(ctx)

	got, err := store.GetMessage(ctx, "msg-e2e-1")
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if got.Status != storage.StatusCompleted {
		t.Fatalf("expected completed after reconciliation, got status=%s err=%s", got.Status, got.LastError)
	}
	if got.ReplyStatus != storage.ReplyFailed {
		t.Fatalf("expected reply_status=failed while note stays completed, got %s", got.ReplyStatus)
	}
	if appendCalls != 1 {
		t.Fatalf("expected exactly 1 appendBlock call (zero duplicate writes), got %d", appendCalls)
	}
	// Running ProcessOnce again must do nothing (message is already completed!)
	if worker.ProcessOnce(ctx) {
		t.Fatalf("completed message should not be reprocessed after reply failure!")
	}
}

func TestWorkerPreWriteReconcileDoesNotFallThroughAndVerifiesCaptureID(t *testing.T) {
	var mu sync.Mutex
	appendCalls := 0
	failGetAttrs := true
	mismatchCaptureID := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/attr/getBlockAttrs":
			mu.Lock()
			fail := failGetAttrs
			mismatch := mismatchCaptureID
			mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("offline"))
				return
			}
			if mismatch {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]string{
						"id":                "20261211120000-abcdef1",
						"custom-capture-id": "other-msg-id",
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "block not found"})
		case "/api/block/appendBlock":
			mu.Lock()
			appendCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []any{}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"progress": 100}})
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	tmp := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	rt := config.DefaultRuntimeSettings(nil)
	rt.SiYuanURL = srv.URL
	rt.NotebookID = "nb1"
	_ = store.SaveRuntimeSettings(ctx, rt, false, false)

	worker := NewWorker(store, media.NewTestStager(filepath.Join(tmp, "staging"), 10<<20, nil, srv.Client()), &config.Config{DataDir: tmp},
		func(r config.RuntimeSettings) (*siyuan.Client, error) {
			return siyuan.NewClientWithHTTPClient(r.SiYuanURL, r.SiYuanToken, srv.Client()), nil
		}, nil, nil)

	_, err = store.EnqueueSingleMessage(ctx, storage.Message{
		ID:            "msg-guard-1",
		Channel:       "web",
		AccountID:     "admin",
		ExternalMsgID: "ext-guard-1",
		SenderID:      "admin",
		MsgType:       "text",
		RouteAlias:    RouteDailyInbox,
		ContentText:   "must not duplicate",
		PayloadSHA256: "sha-guard",
		WriteStarted:  true,
		SiYuanBlockID: "20261211120000-abcdef1",
	}, nil)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// 1. When getBlockAttrs fails (SiYuan unreachable), Worker MUST mark uncertain and NEVER call appendBlock!
	if !worker.ProcessOnce(ctx) {
		t.Fatalf("expected ProcessOnce to claim message")
	}
	got, _ := store.GetMessage(ctx, "msg-guard-1")
	if got.Status != storage.StatusUncertain {
		t.Fatalf("expected uncertain when pre-write reconcile unreachable, got %s", got.Status)
	}
	if appendCalls != 0 {
		t.Fatalf("appendBlock MUST NOT be called on unreachable pre-write reconcile, got %d", appendCalls)
	}

	// 2. When block exists with different custom-capture-id, ReconcileMessageNow must return error (never %!w(<nil>)) and keep uncertain.
	mu.Lock()
	failGetAttrs = false
	mismatchCaptureID = true
	mu.Unlock()
	if _, err := worker.ReconcileMessageNow(ctx, "msg-guard-1"); err == nil || strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("expected mismatch error without <nil>, got %v", err)
	}
	got, _ = store.GetMessage(ctx, "msg-guard-1")
	if got.Status != storage.StatusUncertain {
		t.Fatalf("mismatched custom-capture-id must stay uncertain, got %s", got.Status)
	}
}
