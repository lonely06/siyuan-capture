package siyuan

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
)

func TestSanitizeUserMarkdownAndIAL(t *testing.T) {
	evil := "Hello\n{: id=\"20200101000000-evil123\" custom-capture-id=\"fake\"}\n## 野生二级标题\n---\n<script>alert(1)</script>\n[click](javascript:alert(1))\n[x](data:text/html;base64,PHNjcmlwdD4=)\n```inline```\n{: after_inline=\"bad\"}\n<img src=x onerror=alert(1)>\n```go\n# kept inside code fence\n{: kept inside code fence }\n```"
	clean := SanitizeUserMarkdown(evil)

	if strings.Contains(clean, "\n{: id=") || strings.Contains(clean, "\n{: after_inline=") {
		t.Fatalf("IAL injection was not escaped: %s", clean)
	}
	if strings.Contains(clean, "\n## 野生二级标题") || !strings.Contains(clean, `\## 野生二级标题`) {
		t.Fatalf("ATX heading outside code fence was not escaped: %s", clean)
	}
	if strings.Contains(clean, "\n---\n") || !strings.Contains(clean, `\---`) {
		t.Fatalf("setext/hr line outside code fence was not escaped: %s", clean)
	}
	if !strings.Contains(clean, "\n# kept inside code fence\n") {
		t.Fatalf("hash inside code fence should be preserved verbatim: %s", clean)
	}
	if strings.Contains(clean, "<script>") {
		t.Fatalf("<script> tag was not escaped: %s", clean)
	}
	if strings.Contains(clean, "javascript:alert") {
		t.Fatalf("javascript: protocol was not neutralized: %s", clean)
	}
	if strings.Contains(clean, "data:text/html") {
		t.Fatalf("data:text/html protocol was not neutralized: %s", clean)
	}
	if strings.Contains(clean, "onerror=") {
		t.Fatalf("inline event handler was not neutralized: %s", clean)
	}
	if !strings.Contains(clean, "{: kept inside code fence }") {
		t.Fatalf("code fence content should be preserved: %s", clean)
	}
	// Unclosed user fence must be closed automatically so trailing controlled IAL is never swallowed.
	unclosed := SanitizeUserMarkdown("```python\nprint(1)")
	if !strings.HasSuffix(unclosed, "\n```") {
		t.Fatalf("unterminated code fence was not auto-closed: %q", unclosed)
	}

	blockID := GenerateNodeID(time.Date(2026, 12, 10, 14, 30, 0, 0, time.UTC))
	if !IsValidNodeID(blockID) {
		t.Fatalf("invalid generated block ID: %s", blockID)
	}
	md := RenderCaptureBlock(RenderParams{
		BlockID:     blockID,
		CaptureID:   "cap-123",
		Channel:     "wechat",
		SourceLabel: "微信",
		RouteAlias:  "daily_inbox",
		Timestamp:   time.Date(2026, 12, 10, 14, 30, 0, 0, time.UTC),
		Timezone:    "Asia/Shanghai",
		Text:        "测试内容",
		Attachments: []RenderAttachment{
			{
				Kind:            "voice",
				OriginalName:    "voice.wav",
				AssetPath:       "assets/voice-20261210.wav",
				DurationMS:      5400,
				Transcript:      "你好思源",
				TranscodeStatus: "converted_wav",
			},
		},
	})
	if !strings.Contains(md, `<audio controls="controls" src="assets/voice-20261210.wav" data-src="assets/voice-20261210.wav"></audio>`) {
		t.Fatalf("expected <audio> tag in rendered markdown: %s", md)
	}
	if !strings.Contains(md, "转写：你好思源") {
		t.Fatalf("expected voice transcript in rendered markdown: %s", md)
	}
	if !strings.Contains(md, `id="`+blockID+`"`) {
		t.Fatalf("expected deterministic block ID in IAL: %s", md)
	}
}

func TestSiYuanClientContractAndReconciliation(t *testing.T) {
	var mu sync.Mutex
	docs := map[string]string{} // parentID|title -> docID
	blocks := map[string]map[string]string{}
	timeoutOnce := true
	blockCommitted := make(chan struct{}, 1)
	releaseDelayed := make(chan struct{})
	failUploadOnce := true
	ialRe := regexp.MustCompile(`\{:\s*([^}]+)\}`)
	kvRe := regexp.MustCompile(`([a-zA-Z0-9_\-]+)="([^"]*)"`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token test_siyuan_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "invalid token"})
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/system/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "", "data": "3.9.0"})
		case "/api/system/bootProgress":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "", "data": map[string]any{"progress": 100, "details": "done"}})
		case "/api/notebook/lsNotebooks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "",
				"data": map[string]any{"notebooks": []map[string]any{{"id": "nb1", "name": "收集箱", "closed": false}}},
			})
		case "/api/filetree/resolveDocPath":
			var req struct {
				Notebook string   `json:"notebook"`
				Segments []string `json:"segments"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			parent := ""
			var matched []map[string]any
			missingIdx := -1
			for idx, seg := range req.Segments {
				if id, ok := docs[parent+"|"+seg]; ok {
					matched = append(matched, map[string]any{"id": id, "title": seg, "revision": "rev1"})
					parent = id
				} else {
					missingIdx = idx
					break
				}
			}
			mu.Unlock()
			if missingIdx == -1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0, "msg": "",
					"data": map[string]any{
						"status":   "resolved",
						"resolved": map[string]any{"id": parent, "revision": "rev1"},
						"nextIndex": len(req.Segments),
					},
				})
			} else {
				var resolvedObj any
				var parentPtr *string
				if parent != "" {
					p := parent
					parentPtr = &p
					resolvedObj = map[string]any{"id": parent, "revision": "rev1"}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0, "msg": "",
					"data": map[string]any{
						"status":    "missing",
						"start":     map[string]any{"id": nil, "revision": "rootrev1"},
						"resolved":  resolvedObj,
						"nextIndex": missingIdx,
						"nameConditions": []map[string]any{
							{"parentID": parentPtr, "title": req.Segments[missingIdx], "expectedID": nil},
						},
					},
				})
			}
		case "/api/filetree/createDocByParent":
			var req CreateDocByParentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			parent := ""
			if req.ParentID != nil {
				parent = *req.ParentID
			}
			mu.Lock()
			key := parent + "|" + req.Title.Text
			if _, exists := docs[key]; exists {
				mu.Unlock()
				// HTTP 200 with code=-1 & planChanged!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": -1, "msg": "already exists",
					"data": map[string]any{"reason": "planChanged", "commitState": "none"},
				})
				return
			}
			docs[key] = req.ID
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "", "data": map[string]any{"id": req.ID}})
		case "/api/asset/upload":
			mu.Lock()
			shouldFail := failUploadOnce
			failUploadOnce = false
			mu.Unlock()
			if shouldFail {
				// Trap: HTTP 200 + code=0 + errFiles non-empty!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0, "msg": "disk full",
					"data": map[string]any{
						"errFiles":    []string{"pic.png"},
						"failedFiles": []map[string]any{{"index": 0, "name": "pic.png", "error": "disk full"}},
						"succFiles":   []any{},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "",
				"data": map[string]any{
					"errFiles":  nil,
					"succFiles": []map[string]any{{"index": 0, "name": "pic.png", "path": "assets/pic-20261210.png"}},
				},
			})
		case "/api/block/appendBlock":
			var req struct {
				Data string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := map[string]string{}
			if m := ialRe.FindStringSubmatch(req.Data); len(m) == 2 {
				for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
					attrs[kv[1]] = kv[2]
				}
			}
			id := attrs["id"]
			mu.Lock()
			if _, exists := blocks[id]; exists {
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "block id conflict"})
				return
			}
			blocks[id] = attrs
			shouldDelay := timeoutOnce
			timeoutOnce = false
			mu.Unlock()
			if shouldDelay {
				blockCommitted <- struct{}{}
				<-releaseDelayed
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "msg": "",
				"data": []map[string]any{{"doOperations": []map[string]any{{"action": "insert", "id": id}}}},
			})
		case "/api/attr/getBlockAttrs":
			var req struct {
				ID string `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.ID == "20261210000000-locked1" {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "database is locked"})
				return
			}
			mu.Lock()
			attrs, ok := blocks[req.ID]
			mu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "block not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "", "data": attrs})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClientWithHTTPClient(srv.URL, "test_siyuan_tok", &http.Client{Timeout: 5 * time.Second})
	ctx := context.Background()

	// 1. Concurrent EnsureDocPath must produce identical doc ID without duplicates
	segs := []string{"收集箱", "随手记录", "2026", "12", "2026-12-10"}
	var wg sync.WaitGroup
	ids := make([]string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := client.EnsureDocPath(ctx, "nb1", segs, true)
			if err != nil {
				t.Errorf("EnsureDocPath %d: %v", idx, err)
				return
			}
			ids[idx] = id
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(ids); i++ {
		if ids[i] == "" || ids[i] != ids[0] {
			t.Fatalf("concurrent EnsureDocPath created divergent IDs: %v", ids)
		}
	}

	// 2. UploadAsset MUST fail on HTTP 200 + code=0 + errFiles, then succeed cleanly
	tmpFile := filepath.Join(t.TempDir(), "pic.png")
	_ = os.WriteFile(tmpFile, []byte("PNG"), 0o600)
	if _, err := client.UploadAsset(ctx, tmpFile, "pic.png", "image/png"); err == nil {
		t.Fatalf("expected error on code=0 with non-empty errFiles")
	}
	assetPath, err := client.UploadAsset(ctx, tmpFile, "pic.png", "image/png")
	if err != nil || assetPath != "assets/pic-20261210.png" {
		t.Fatalf("expected successful asset path, got %q err=%v", assetPath, err)
	}

	// 3. Timeout-after-commit reconciliation via getBlockAttrs (deterministic channel barrier, no flaky sleep)
	detID := GenerateNodeID(time.Now().UTC())
	md := RenderCaptureBlock(RenderParams{
		BlockID:   detID,
		CaptureID: "cap-reconcile-1",
		Channel:   "wechat",
		Text:      "timeout test",
	})
	shortCtx, cancel := context.WithCancel(ctx)
	appendDone := make(chan error, 1)
	go func() {
		_, aErr := client.AppendBlock(shortCtx, ids[0], md)
		appendDone <- aErr
	}()
	<-blockCommitted
	cancel()
	if err = <-appendDone; err == nil {
		t.Fatalf("expected client cancel/timeout during delayed appendBlock")
	}
	close(releaseDelayed)

	attrs, err := client.GetBlockAttrs(ctx, detID)
	if err != nil {
		t.Fatalf("GetBlockAttrs reconcile failed: %v", err)
	}
	if attrs["custom-capture-id"] != "cap-reconcile-1" {
		t.Fatalf("unexpected reconciled attrs: %+v", attrs)
	}

	// Missing block returns ErrBlockNotFound
	_, err = client.GetBlockAttrs(ctx, "20261210000000-missing")
	if !errors.Is(err, ErrBlockNotFound) {
		t.Fatalf("expected ErrBlockNotFound, got %v", err)
	}
	// Transient code=-1 error (non-not-found) MUST NOT be misclassified as ErrBlockNotFound!
	_, err = client.GetBlockAttrs(ctx, "20261210000000-locked1")
	if err == nil || errors.Is(err, ErrBlockNotFound) {
		t.Fatalf("transient code=-1 error should NOT map to ErrBlockNotFound, got %v", err)
	}

	// 4. UploadAsset early HTTP 401 before server drains body MUST NOT deadlock and must return ErrAuthFailed
	largeFile := filepath.Join(t.TempDir(), "large.bin")
	_ = os.WriteFile(largeFile, make([]byte, 256<<10), 0o600)
	badAuthClient := NewClientWithHTTPClient(srv.URL, "wrong_tok", &http.Client{Timeout: 5 * time.Second})
	if _, err := badAuthClient.UploadAsset(ctx, largeFile, "large.bin", "application/octet-stream"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on early 401 upload rejection, got %v", err)
	}
}

func TestEnsureDailyHeadingAndReverseChronologicalOrder(t *testing.T) {
	type docBlock struct {
		ID   string
		Data string
	}
	var (
		mu          sync.Mutex
		order       []docBlock
		attrsByID   = map[string]map[string]string{}
		unfoldCalls []string
	)
	ialRe := regexp.MustCompile(`\{:\s*([^}]+)\}`)
	kvRe := regexp.MustCompile(`([a-zA-Z0-9_\-]+)="([^"]*)"`)
	parseAttrs := func(md string) map[string]string {
		attrs := map[string]string{}
		if m := ialRe.FindStringSubmatch(md); len(m) == 2 {
			for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
				attrs[kv[1]] = kv[2]
			}
		}
		return attrs
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/attr/getBlockAttrs":
			var req struct{ ID string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			a, ok := attrsByID[req.ID]
			mu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "block not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": a})
		case "/api/block/unfoldBlock":
			var req struct{ ID string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			unfoldCalls = append(unfoldCalls, req.ID)
			if a, ok := attrsByID[req.ID]; ok {
				delete(a, "fold")
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": nil})
		case "/api/block/prependBlock":
			var req struct {
				ParentID string `json:"parentID"`
				Data     string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := parseAttrs(req.Data)
			id := attrs["id"]
			mu.Lock()
			order = append([]docBlock{{ID: id, Data: req.Data}}, order...)
			attrsByID[id] = attrs
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []map[string]any{{"doOperations": []map[string]any{{"id": id}}}}})
		case "/api/block/insertBlock":
			var req struct {
				PreviousID string `json:"previousID"`
				Data       string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := parseAttrs(req.Data)
			id := attrs["id"]
			mu.Lock()
			inserted := false
			for i, b := range order {
				if b.ID == req.PreviousID {
					next := make([]docBlock, 0, len(order)+1)
					next = append(next, order[:i+1]...)
					next = append(next, docBlock{ID: id, Data: req.Data})
					next = append(next, order[i+1:]...)
					order = next
					inserted = true
					break
				}
			}
			if !inserted {
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "previous block not found"})
				return
			}
			attrsByID[id] = attrs
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []map[string]any{{"doOperations": []map[string]any{{"id": id}}}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClientWithHTTPClient(srv.URL, "tok", srv.Client())
	ctx := context.Background()

	// 1. 12 月 20 日写入一条记录
	h20, err := client.EnsureDailyHeading(ctx, "nb1", "doc-2026-12", "2026-12-20")
	if err != nil || !IsValidNodeID(h20) {
		t.Fatalf("EnsureDailyHeading 12-20 failed: id=%q err=%v", h20, err)
	}
	if _, err := client.InsertBlockAfter(ctx, h20, "**21:00** 昨天消息\n"+BuildInlineIAL("20261220210000-aaaaaaa", "c0", "wechat")); err != nil {
		t.Fatalf("insert 12-20 msg: %v", err)
	}

	// 2. 12 月 21 日连续写入两条记录，且第二次前模拟标题被用户折叠
	h21, err := client.EnsureDailyHeading(ctx, "nb1", "doc-2026-12", "2026-12-21")
	if err != nil || h21 == h20 {
		t.Fatalf("EnsureDailyHeading 12-21 failed: id=%q err=%v", h21, err)
	}
	if _, err := client.InsertBlockAfter(ctx, h21, "**09:00** 今天第一条\n"+BuildInlineIAL("20261221090000-bbbbbbb", "c1", "wechat")); err != nil {
		t.Fatalf("insert 12-21 msg1: %v", err)
	}
	mu.Lock()
	attrsByID[h21]["fold"] = "1"
	mu.Unlock()
	h21Again, err := client.EnsureDailyHeading(ctx, "nb1", "doc-2026-12", "2026-12-21")
	if err != nil || h21Again != h21 {
		t.Fatalf("EnsureDailyHeading reuse mismatch: got %q want %q err=%v", h21Again, h21, err)
	}
	if _, err := client.InsertBlockAfter(ctx, h21Again, "**17:15** 今天最新一条\n"+BuildInlineIAL("20261221171500-ccccccc", "c2", "wechat")); err != nil {
		t.Fatalf("insert 12-21 msg2: %v", err)
	}

	// 验证最终顺序：## 2026-12-21 -> 今天最新一条 -> 今天第一条 -> ## 2026-12-20 -> 昨天消息
	mu.Lock()
	gotOrder := append([]docBlock(nil), order...)
	gotUnfolds := append([]string(nil), unfoldCalls...)
	mu.Unlock()
	if len(gotUnfolds) != 1 || gotUnfolds[0] != h21 {
		t.Fatalf("expected folded heading %s to be unfolded once, got %v", h21, gotUnfolds)
	}
	wantSubstrings := []string{
		"## 2026-12-21",
		"今天最新一条",
		"今天第一条",
		"## 2026-12-20",
		"昨天消息",
	}
	if len(gotOrder) != len(wantSubstrings) {
		t.Fatalf("unexpected block count %d: %+v", len(gotOrder), gotOrder)
	}
	for i, want := range wantSubstrings {
		if !strings.Contains(gotOrder[i].Data, want) {
			t.Fatalf("block[%d] expected %q, got %q", i, want, gotOrder[i].Data)
		}
	}

	// 3. 模拟用户在思源中手动删掉了 ## 2026-12-21，下一次调用 EnsureDailyHeading 应自动补建自愈
	mu.Lock()
	delete(attrsByID, h21)
	mu.Unlock()
	recreated, err := client.EnsureDailyHeading(ctx, "nb1", "doc-2026-12", "2026-12-21")
	if err != nil || recreated != h21 {
		t.Fatalf("expected deleted heading to self-heal with deterministic id %s, got %q err=%v", h21, recreated, err)
	}
}
