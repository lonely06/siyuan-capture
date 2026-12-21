package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

func TestRestoreTextLinksUTF16AndCommandNormalization(t *testing.T) {
	// "📌 " 占 2+1=3 个 UTF-16 code units；"🚀 " 再占 2+1=3 个 UTF-16 code units
	text := "📌 查看文档 与 🚀 备用链接"
	// "查看文档" offset=3, len=4; "备用链接" offset=3+4+3+3=13, len=4
	got := RestoreTextLinks(text, []MessageEntity{
		{Type: "text_link", Offset: 3, Length: 4, URL: "https://example.com/doc?a=1"},
		{Type: "text_link", Offset: 13, Length: 4, URL: "https://example.com/backup(1)"},
		{Type: "text_link", Offset: 0, Length: 2, URL: "javascript:alert(1)"}, // 危险协议必须过滤
		{Type: "text_link", Offset: 999, Length: 5, URL: "https://oob.example"},
	})
	want := "📌 [查看文档](https://example.com/doc?a=1) 与 🚀 [备用链接](https://example.com/backup%281%29)"
	if got != want {
		t.Fatalf("RestoreTextLinks mismatch:\ngot : %q\nwant: %q", got, want)
	}

	// 可见文本本身即是 URL 时不重复包裹 [url](url)，保留纯链接路由识别
	pure := "https://example.org/page"
	if gotPure := RestoreTextLinks(pure, []MessageEntity{{Type: "text_link", Offset: 0, Length: len(pure), URL: pure}}); gotPure != pure {
		t.Fatalf("expected pure URL preserved, got %q", gotPure)
	}

	// 群聊指令 @bot_username 剥离与 @其他机器人 区分
	norm, other := NormalizeCommandForBot("/todo@MyCaptureBot 整理周报", "mycapturebot")
	if other || norm != "/todo 整理周报" {
		t.Fatalf("NormalizeCommandForBot own bot: norm=%q other=%v", norm, other)
	}
	_, other = NormalizeCommandForBot("/help@AnotherBot", "mycapturebot")
	if !other {
		t.Fatalf("expected command addressed to another bot to be flagged")
	}
}

func TestTelegramMonitorWhitelistAlbum20MBWebhookAndCircuitBreaker(t *testing.T) {
	const testToken = "123456789:AAH_super_secret_telegram_token_xyz"

	var (
		mu              sync.Mutex
		pollStep        int
		deleteWebhookOK bool
		deleteDropPend  bool
		getFileIDs      []string
		sentReplies     []struct {
			ChatID  int64
			ReplyTo int64
			Text    string
		}
	)

	pngBytes := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("MOCK_TG_PNG")...)
	oggBytes := append([]byte("OggS\x00\x02"), []byte("MOCK_OPUS_VOICE")...)
	mp4Bytes := append([]byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2'}, []byte("MOCK_GIF_MP4")...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/bot"+testToken+"/getMe":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"id": 123456789, "is_bot": true, "first_name": "SiYuan", "username": "my_siyuan_bot"},
			})

		case r.URL.Path == "/bot"+testToken+"/getWebhookInfo":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"url": "https://old.example.com/hook", "pending_update_count": 2},
			})

		case r.URL.Path == "/bot"+testToken+"/deleteWebhook":
			var req struct {
				DropPendingUpdates bool `json:"drop_pending_updates"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			deleteWebhookOK = true
			deleteDropPend = req.DropPendingUpdates
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case r.URL.Path == "/bot"+testToken+"/getUpdates":
			var req struct {
				Offset  int64 `json:"offset"`
				Timeout int   `json:"timeout"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			pollStep++
			step := pollStep
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch step {
			case 1:
				// 首次长轮询唤醒：返回相册第 1 张照片（触发 300ms 不推进游标补拉）+ 未授权私聊 + 未授权群聊
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"result": []map[string]any{
						{
							"update_id": 100,
							"message": map[string]any{
								"message_id": 10,
								"date":       1765411200,
								"from":       map[string]any{"id": 999999, "first_name": "Stranger"},
								"chat":       map[string]any{"id": 999999, "type": "private"},
								"text":       "STRANGER_SECRET_BODY_DO_NOT_STORE",
							},
						},
						{
							// 用户在白名单，但群组 chat.id 不在群白名单 -> 必须拒绝！
							"update_id": 101,
							"message": map[string]any{
								"message_id": 11,
								"date":       1765411201,
								"from":       map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":       map[string]any{"id": -100777777, "type": "supergroup", "title": "Unlisted Group"},
								"text":       "UNLISTED_GROUP_SECRET_BODY",
							},
						},
						{
							// 相册图 1（包含缩略图和高清图，必须选 photo[-1] = hd_photo_1）
							"update_id": 102,
							"message": map[string]any{
								"message_id":     12,
								"date":           1765411202,
								"media_group_id": "album_01",
								"from":           map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":           map[string]any{"id": 10001, "type": "private"},
								"caption":        "两张相册合集",
								"photo": []map[string]any{
									{"file_id": "thumb_photo_1", "width": 90, "height": 90, "file_size": 1000},
									{"file_id": "hd_photo_1", "width": 1920, "height": 1080, "file_size": 12000},
								},
							},
						},
					},
				})
			case 2:
				// 相册补拉：验证 offset 必须仍是 100（绝不提前确认），并返回包含相册图 2 + 语音 + GIF + 超 20MB 文件的完整超集
				if req.Offset != 100 || req.Timeout != 0 {
					t.Errorf("album coalesce peek must NOT advance offset: got offset=%d timeout=%d", req.Offset, req.Timeout)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"result": []map[string]any{
						{
							"update_id": 102,
							"message": map[string]any{
								"message_id":     12,
								"date":           1765411202,
								"media_group_id": "album_01",
								"from":           map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":           map[string]any{"id": 10001, "type": "private"},
								"caption":        "两张相册合集",
								"photo": []map[string]any{
									{"file_id": "thumb_photo_1", "width": 90, "height": 90, "file_size": 1000},
									{"file_id": "hd_photo_1", "width": 1920, "height": 1080, "file_size": 12000},
								},
							},
						},
						{
							"update_id": 103,
							"message": map[string]any{
								"message_id":     13,
								"date":           1765411203,
								"media_group_id": "album_01",
								"from":           map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":           map[string]any{"id": 10001, "type": "private"},
								"photo": []map[string]any{
									{"file_id": "hd_photo_2", "width": 1920, "height": 1080, "file_size": 14000},
								},
							},
						},
						{
							// Telegram 语音 .ogg 直通
							"update_id": 104,
							"message": map[string]any{
								"message_id": 14,
								"date":       1765411204,
								"from":       map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":       map[string]any{"id": 10001, "type": "private"},
								"voice":      map[string]any{"file_id": "voice_ogg_1", "duration": 7, "mime_type": "audio/ogg", "file_size": 4096},
							},
						},
						{
							// GIF 同时携带 animation 与 document -> 只应下载 1 次，不能双份重复
							"update_id": 105,
							"message": map[string]any{
								"message_id": 15,
								"date":       1765411205,
								"from":       map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":       map[string]any{"id": 10001, "type": "private"},
								"animation":  map[string]any{"file_id": "anim_mp4_1", "file_name": "demo.mp4", "mime_type": "video/mp4", "duration": 3, "file_size": 2048},
								"document":   map[string]any{"file_id": "dup_doc_ignored", "file_name": "demo.mp4", "mime_type": "video/mp4", "file_size": 2048},
							},
						},
						{
							// 超过 20 MiB 的大文件 -> 必须直接提示官方限制，绝不调用 getFile
							"update_id": 106,
							"message": map[string]any{
								"message_id": 16,
								"date":       1765411206,
								"from":       map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":       map[string]any{"id": 10001, "type": "private"},
								"document":   map[string]any{"file_id": "huge_25mb_file", "file_name": "huge.zip", "file_size": 25 << 20},
							},
						},
						{
							// 已授权群组中发送 /help@my_siyuan_bot -> 应即时回复帮助且不入思源队列
							"update_id": 107,
							"message": map[string]any{
								"message_id": 17,
								"date":       1765411207,
								"from":       map[string]any{"id": 10001, "first_name": "Owner"},
								"chat":       map[string]any{"id": -100888888, "type": "supergroup", "title": "Allowed Group"},
								"text":       "/help@my_siyuan_bot",
							},
						},
					},
				})
			case 3:
				// 验证提交后游标精确推进至 108，然后模拟 409 冲突 -> 再切 401 熔断停机
				if req.Offset != 108 {
					t.Errorf("expected committed offset=108, got %d", req.Offset)
				}
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 409, "description": "Conflict: terminated by other getUpdates request"})
			default:
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 401, "description": "Unauthorized"})
			}

		case r.URL.Path == "/bot"+testToken+"/getFile":
			var req struct {
				FileID string `json:"file_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			getFileIDs = append(getFileIDs, req.FileID)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch req.FileID {
			case "hd_photo_1":
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"file_id": req.FileID, "file_path": "photos/p1.png", "file_size": len(pngBytes)}})
			case "hd_photo_2":
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"file_id": req.FileID, "file_path": "photos/p2.png", "file_size": len(pngBytes)}})
			case "voice_ogg_1":
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"file_id": req.FileID, "file_path": "voice/v1.ogg", "file_size": len(oggBytes)}})
			case "anim_mp4_1":
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"file_id": req.FileID, "file_path": "animations/a1.mp4", "file_size": len(mp4Bytes)}})
			default:
				t.Errorf("unexpected getFile call for %q", req.FileID)
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: file is too big"})
			}

		case strings.HasPrefix(r.URL.Path, "/file/bot"+testToken+"/"):
			switch {
			case strings.HasSuffix(r.URL.Path, ".png"):
				_, _ = w.Write(pngBytes)
			case strings.HasSuffix(r.URL.Path, ".ogg"):
				_, _ = w.Write(oggBytes)
			case strings.HasSuffix(r.URL.Path, ".mp4"):
				_, _ = w.Write(mp4Bytes)
			default:
				w.WriteHeader(http.StatusNotFound)
			}

		case r.URL.Path == "/bot"+testToken+"/sendMessage":
			var req struct {
				ChatID          int64  `json:"chat_id"`
				Text            string `json:"text"`
				ReplyParameters *struct {
					MessageID int64 `json:"message_id"`
				} `json:"reply_parameters"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var repID int64
			if req.ReplyParameters != nil {
				repID = req.ReplyParameters.MessageID
			}
			mu.Lock()
			sentReplies = append(sentReplies, struct {
				ChatID  int64
				ReplyTo int64
				Text    string
			}{ChatID: req.ChatID, ReplyTo: repID, Text: req.Text})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 500}})
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	acc := storage.TelegramAccount{
		BotID:        "123456789",
		BotToken:     testToken,
		Enabled:      true,
		AllowedUsers: []string{"10001"},
		AllowedChats: []string{"-100888888"},
		Status:       "active",
	}
	if err := store.SaveTelegramAccount(ctx, acc, true, false); err != nil {
		t.Fatalf("SaveTelegramAccount: %v", err)
	}

	stager := media.NewTestStager(filepath.Join(tmp, "staging"), 100<<20, nil, srv.Client())
	monitor := NewMonitor(func(proxyURL string) (*Client, error) {
		return NewTestClient(srv.URL, srv.Client()), nil
	}, store, stager, &config.Config{MaxImageBytes: 20 << 20, MaxFileBytes: 20 << 20, MaxVoiceBytes: 5 << 20, MaxVideoBytes: 20 << 20}, MonitorHooks{
		RouteText:  core.RouteText,
		FormatHelp: core.FormatHelpText,
	}, nil)
	monitor.SetPollingOptionsForTest(1, 20*time.Millisecond)

	if err := monitor.StartIfEnabled(ctx); err != nil {
		t.Fatalf("StartIfEnabled: %v", err)
	}
	defer monitor.Stop()

	// 等待 401 熔断停止（第 3 轮 409 退避 2s 后第 4 轮返回 401）
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if monitor.State().Status == "auth_failed" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if monitor.State().Status != "auth_failed" {
		t.Fatalf("expected auth_failed after 401, got %+v", monitor.State())
	}

	mu.Lock()
	whCleared := deleteWebhookOK
	whDrop := deleteDropPend
	fetched := append([]string(nil), getFileIDs...)
	replies := append([]struct {
		ChatID  int64
		ReplyTo int64
		Text    string
	}(nil), sentReplies...)
	mu.Unlock()

	if !whCleared || whDrop {
		t.Fatalf("expected residual webhook deleted with drop_pending_updates=false, got cleared=%v drop=%v", whCleared, whDrop)
	}

	// 核查 getFile 绝不拉取 thumb_photo_1、dup_doc_ignored 或 huge_25mb_file
	fetchedJoined := strings.Join(fetched, ",")
	for _, forbidden := range []string{"thumb_photo_1", "dup_doc_ignored", "huge_25mb_file"} {
		if strings.Contains(fetchedJoined, forbidden) {
			t.Fatalf("unexpected getFile for %q (all=%s)", forbidden, fetchedJoined)
		}
	}

	// 核查入队消息：应包含 4 条授权记录（合并后的双图相册、.ogg 语音、GIF 动图、20MB 超限失败项）
	msgs, err := store.ListMessages(ctx, "all", "telegram", 50)
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(msgs) != 4 {
		t.Fatalf("expected 4 telegram messages (album+voice+anim+oversized), got %d", len(msgs))
	}
	var foundAlbum, foundVoice, foundOversized bool
	for _, m := range msgs {
		if strings.Contains(m.ContentText, "STRANGER_SECRET") || strings.Contains(m.ContentText, "UNLISTED_GROUP") {
			t.Fatalf("unauthorized message content leaked into DB: %+v", m)
		}
		if m.ExternalMsgID == "10001:12" {
			foundAlbum = true
			if len(m.Attachments) != 2 || m.ContentText != "两张相册合集" {
				t.Fatalf("album merge failed: len(att)=%d text=%q", len(m.Attachments), m.ContentText)
			}
		}
		if m.ExternalMsgID == "10001:14" {
			foundVoice = true
			if len(m.Attachments) != 1 || m.Attachments[0].TranscodeStatus != storage.TranscodePassthrough || m.Attachments[0].MimeType != "audio/ogg" {
				t.Fatalf("voice ogg passthrough failed: %+v", m.Attachments)
			}
		}
		if m.ExternalMsgID == "10001:16" {
			foundOversized = true
			if m.Status != storage.StatusFailed || !strings.Contains(m.ReplyText, "20 MiB") {
				t.Fatalf("oversized 20 MiB file not handled cleanly: status=%s reply=%q", m.Status, m.ReplyText)
			}
		}
	}
	if !foundAlbum || !foundVoice || !foundOversized {
		t.Fatalf("missing expected messages: album=%v voice=%v oversized=%v", foundAlbum, foundVoice, foundOversized)
	}

	// 核查未授权审计（2 条：陌生人私聊 + 未授权群组），且游标已推进到 108
	audits, _ := store.ListAuditEvents(ctx, 20)
	unauthCount := 0
	for _, a := range audits {
		if a.EventType == "unauthorized_sender_dropped" && a.Channel == "telegram" {
			unauthCount++
			if strings.Contains(a.Detail, "STRANGER_SECRET") || strings.Contains(a.Detail, "UNLISTED_GROUP") {
				t.Fatalf("unauthorized payload leaked into audit: %+v", a)
			}
		}
	}
	if unauthCount != 2 {
		t.Fatalf("expected 2 unauthorized audit events, got %d", unauthCount)
	}
	cur, _ := store.GetCursor(ctx, "telegram", "123456789")
	if cur != "108" {
		t.Fatalf("expected persisted telegram offset cursor=108, got %q", cur)
	}
	if len(replies) != 1 || replies[0].ChatID != -100888888 || replies[0].ReplyTo != 17 || !strings.Contains(replies[0].Text, "使用说明") {
		t.Fatalf("unexpected /help@my_siyuan_bot reply: %+v", replies)
	}
}

func TestTelegramClientErrorNeverLeaksBotToken(t *testing.T) {
	// 指向立即关闭的本地端口，触发 Go net/http *url.Error，校验报错绝不泄露明文 Token
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	const secretTok = "555666777:AAH_NEVER_LEAK_THIS_TOKEN_99999"
	cli := NewTestClient(deadURL, &http.Client{Timeout: time.Second})
	_, err := cli.GetMe(context.Background(), secretTok)
	if err == nil {
		t.Fatalf("expected error calling closed server")
	}
	if strings.Contains(err.Error(), secretTok) || strings.Contains(err.Error(), "NEVER_LEAK_THIS_TOKEN") {
		t.Fatalf("bot token leaked in Client error: %v", err)
	}

	// 模拟 getFile 返回 400 file is too big 映射为 ErrFileTooBig
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: file is too big"})
	}))
	defer bigSrv.Close()
	cliBig := NewTestClient(bigSrv.URL, bigSrv.Client())
	if _, err := cliBig.GetFile(context.Background(), secretTok, "fid_1"); !errors.Is(err, ErrFileTooBig) {
		t.Fatalf("expected ErrFileTooBig, got %v", err)
	}
}
