package core_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/lonely06/siyuan-capture/internal/channels/wechat"
	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

func TestFullWeChatAllMediaTypesToSiYuanE2E(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	aesKey, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	b64HexKey := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(aesKey)))

	silkSample, err := os.ReadFile(filepath.Join("..", "media", "testdata", "sample_440hz.silk"))
	if err != nil {
		t.Fatalf("read sample silk: %v", err)
	}
	encVoice, _ := media.EncryptAES128ECB(silkSample, aesKey)
	mp4Bytes := append([]byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2'}, []byte("MOCKMP4DATA")...)
	encVideo, _ := media.EncryptAES128ECB(mp4Bytes, aesKey)
	fileBytes := []byte("PDF_OR_REPORT_CONTENT")
	encFile, _ := media.EncryptAES128ECB(fileBytes, aesKey)

	// 1. Mock WeChat CDN + API server
	var wxMu sync.Mutex
	var wxReplies []string
	wxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/c2c/download":
			eqp := r.URL.Query().Get("encrypted_query_param")
			w.Header().Set("Content-Type", "application/octet-stream")
			switch eqp {
			case "voice1":
				_, _ = w.Write(encVoice)
			case "video1":
				_, _ = w.Write(encVideo)
			case "file1":
				_, _ = w.Write(encFile)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case "/ilink/bot/sendmessage":
			var body struct {
				Msg struct {
					ItemList []struct {
						TextItem struct{ Text string } `json:"text_item"`
					} `json:"item_list"`
				} `json:"msg"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			wxMu.Lock()
			if len(body.Msg.ItemList) > 0 {
				wxReplies = append(wxReplies, body.Msg.ItemList[0].TextItem.Text)
			}
			wxMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0, "message_id": "100"})
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0})
		}
	}))
	defer wxSrv.Close()

	// 2. Mock SiYuan v3.9+ server capturing all appended Markdown blocks
	var syMu sync.Mutex
	syDocs := map[string]string{}
	var appendedBlocks []string
	ialRe := regexp.MustCompile(`\{:\s*([^}]+)\}`)
	kvRe := regexp.MustCompile(`([a-zA-Z0-9_\-]+)="([^"]*)"`)
	syBlockAttrs := map[string]map[string]string{}

	sySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			syMu.Lock()
			parent := ""
			var matched []map[string]any
			missing := -1
			for i, s := range req.Segments {
				if id, ok := syDocs[parent+"|"+s]; ok {
					matched = append(matched, map[string]any{"id": id, "title": s})
					parent = id
				} else {
					missing = i
					break
				}
			}
			syMu.Unlock()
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
			syMu.Lock()
			syDocs[p+"|"+req.Title.Text] = req.ID
			syMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"id": req.ID}})
		case "/api/asset/upload":
			_ = r.ParseMultipartForm(10 << 20)
			name := "asset.bin"
			if files := r.MultipartForm.File["file[]"]; len(files) > 0 {
				name = files[0].Filename
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"succFiles": []map[string]any{{"index": 0, "name": name, "path": "assets/" + name}},
				},
			})
		case "/api/block/appendBlock":
			var req struct{ Data string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			attrs := map[string]string{}
			if m := ialRe.FindStringSubmatch(req.Data); len(m) == 2 {
				for _, kv := range kvRe.FindAllStringSubmatch(m[1], -1) {
					attrs[kv[1]] = kv[2]
				}
			}
			syMu.Lock()
			appendedBlocks = append(appendedBlocks, req.Data)
			if id := attrs["id"]; id != "" {
				syBlockAttrs[id] = attrs
			}
			syMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": []map[string]any{{"doOperations": []map[string]any{{"id": attrs["id"]}}}}})
		case "/api/attr/getBlockAttrs":
			var req struct{ ID string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			syMu.Lock()
			a, ok := syBlockAttrs[req.ID]
			syMu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": a})
		}
	}))
	defer sySrv.Close()

	// 3. Wire full application pipeline (Store + SilkTranscoder + Stager + Worker + WeChat Monitor)
	cfg := &config.Config{
		DataDir:           tmp,
		Timezone:          "Asia/Shanghai",
		MaxImageBytes:     25 << 20,
		MaxFileBytes:      25 << 20,
		MaxVoiceBytes:     5 << 20,
		MaxVideoBytes:     50 << 20,
		MaxStagingBytes:   100 << 20,
		LongTextThreshold: 800,
	}
	_ = cfg.EnsureDirs()

	store, err := storage.Open(ctx, cfg.DBPath(), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	rt := config.DefaultRuntimeSettings(cfg)
	rt.SiYuanURL = sySrv.URL
	rt.SiYuanToken = "tok"
	rt.NotebookID = "nb1"
	_ = store.SaveRuntimeSettings(ctx, rt, true, false)

	acc := storage.WeChatAccount{
		AccountID:      "bot1",
		BotToken:       "wx_tok",
		BaseURL:        wxSrv.URL,
		OwnerUserID:    "owner1",
		AllowedSenders: []string{"owner1"},
		Status:         "active",
	}
	_ = store.SaveWeChatAccount(ctx, acc)

	silkTr, err := media.NewSilkTranscoder()
	if err != nil {
		t.Fatalf("NewSilkTranscoder: %v", err)
	}
	stager := media.NewTestStager(cfg.StagingDir(), cfg.MaxStagingBytes, silkTr, wxSrv.Client())
	wxClient := wechat.NewTestClient(wxSrv.URL, wxSrv.URL+"/c2c", wxSrv.Client())

	worker := core.NewWorker(store, stager, cfg, func(r config.RuntimeSettings) (*siyuan.Client, error) {
		return siyuan.NewClientWithHTTPClient(r.SiYuanURL, r.SiYuanToken, sySrv.Client()), nil
	}, nil, nil)

	monitor := wechat.NewMonitor(wxClient, store, stager, cfg, wechat.MonitorHooks{
		LoadSettings: func(c context.Context) (config.RuntimeSettings, error) {
			return store.LoadRuntimeSettings(c, cfg)
		},
		RouteText:    core.RouteText,
		FormatStatus: worker.FormatStatusText,
		FormatHelp:   core.FormatHelpText,
	}, nil)
	worker.SetReplySender(monitor)

	// Batch 1: Base note + /todo + Voice (SILK->WAV + transcript) + Video (.mp4) + File (path traversal filename sanitized!) + /help
	batch1 := []wechat.WeixinMessage{
		{
			MessageID:    "9007199254741001",
			FromUserID:   "owner1",
			ContextToken: "ctx_1",
			ItemList:     []wechat.MessageItem{{Type: wechat.ItemTypeText, TextItem: &wechat.TextItem{Text: "原始灵感记录"}}},
		},
		{
			MessageID:    "9007199254741002",
			FromUserID:   "owner1",
			ContextToken: "ctx_2",
			ItemList:     []wechat.MessageItem{{Type: wechat.ItemTypeText, TextItem: &wechat.TextItem{Text: "/todo 核对季度预算"}}},
		},
		{
			MessageID:    "9007199254741003",
			FromUserID:   "owner1",
			ContextToken: "ctx_3",
			ItemList: []wechat.MessageItem{{
				Type: wechat.ItemTypeVoice,
				VoiceItem: &wechat.VoiceItem{
					Playtime: 4000,
					Text:     "会议纪要语音转写",
					Media:    &wechat.CDNMedia{EncryptQueryParam: "voice1", AESKey: b64HexKey},
				},
			}},
		},
		{
			MessageID:    "9007199254741004",
			FromUserID:   "owner1",
			ContextToken: "ctx_4",
			ItemList: []wechat.MessageItem{{
				Type: wechat.ItemTypeVideo,
				VideoItem: &wechat.VideoItem{
					PlayLength: 12,
					VideoSize:  int64(len(mp4Bytes)),
					Media:      &wechat.CDNMedia{EncryptQueryParam: "video1", AESKey: b64HexKey},
				},
			}},
		},
		{
			MessageID:    "9007199254741005",
			FromUserID:   "owner1",
			ContextToken: "ctx_5",
			ItemList: []wechat.MessageItem{{
				Type: wechat.ItemTypeFile,
				FileItem: &wechat.FileItem{
					FileName: "../../etc/年度报告.pdf",
					Len:      "21",
					Media:    &wechat.CDNMedia{EncryptQueryParam: "file1", AESKey: b64HexKey},
				},
			}},
		},
		{
			MessageID:    "9007199254741006",
			FromUserID:   "owner1",
			ContextToken: "ctx_6",
			ItemList:     []wechat.MessageItem{{Type: wechat.ItemTypeText, TextItem: &wechat.TextItem{Text: "/help"}}},
		},
	}

	if err := monitor.ProcessBatchForTest(ctx, acc, batch1, "cur_b1"); err != nil {
		t.Fatalf("ProcessBatch 1: %v", err)
	}
	for worker.ProcessOnce(ctx) {
	}
	worker.DispatchReplies(ctx)

	// Batch 2: Quote message referencing svr_id = 9007199254741001 -> must become SiYuan block ref ((block_id "原始灵感记录"))!
	batch2 := []wechat.WeixinMessage{
		{
			MessageID:    "9007199254741007",
			FromUserID:   "owner1",
			ContextToken: "ctx_7",
			ItemList: []wechat.MessageItem{{
				Type:     wechat.ItemTypeText,
				TextItem: &wechat.TextItem{Text: "补充一条跟进想法"},
				RefMsg:   &wechat.RefMessage{SvrID: "9007199254741001"},
			}},
		},
	}
	if err := monitor.ProcessBatchForTest(ctx, acc, batch2, "cur_b2"); err != nil {
		t.Fatalf("ProcessBatch 2: %v", err)
	}
	for worker.ProcessOnce(ctx) {
	}
	worker.DispatchReplies(ctx)

	// Verify all rendered SiYuan Markdown blocks
	syMu.Lock()
	allMD := strings.Join(appendedBlocks, "\n---\n")
	blockCount := len(appendedBlocks)
	syMu.Unlock()

	if blockCount != 6 {
		t.Fatalf("expected 6 SiYuan blocks (excluding /help), got %d:\n%s", blockCount, allMD)
	}
	expectations := []string{
		"原始灵感记录",
		"* [ ] 核对季度预算",
		`<audio controls="controls" src="assets/`,
		".wav",
		"转写：会议纪要语音转写",
		`<video controls="controls" src="assets/`,
		".mp4",
		"[年度报告.pdf](assets/年度报告.pdf)",
		`引用 ((`,
		`"原始灵感记录"))`,
	}
	for _, want := range expectations {
		if !strings.Contains(allMD, want) {
			t.Fatalf("expected SiYuan block output to contain %q, got:\n%s", want, allMD)
		}
	}
	if strings.Contains(allMD, "../../etc") {
		t.Fatalf("path traversal filename was not sanitized: %s", allMD)
	}

	// Verify WeChat replies included /help AND archive confirmations
	wxMu.Lock()
	replies := strings.Join(wxReplies, "\n")
	replyCnt := len(wxReplies)
	wxMu.Unlock()
	if replyCnt < 7 || !strings.Contains(replies, "使用说明") || !strings.Contains(replies, "✅ 已归档至思源") {
		t.Fatalf("unexpected WeChat replies (count=%d): %s", replyCnt, replies)
	}
}
