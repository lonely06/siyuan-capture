package wechat

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/media"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

func TestHeadersAndLosslessUint64Parsing(t *testing.T) {
	if got := EncodeClientVersion("1.0.11"); got != "65547" {
		t.Fatalf("EncodeClientVersion(1.0.11)=%s want 65547", got)
	}
	if got := EncodeClientVersion("3.0.1"); got != "196609" {
		t.Fatalf("EncodeClientVersion(3.0.1)=%s want 196609", got)
	}
	uin := GenerateWeChatUIN()
	dec, err := base64.StdEncoding.DecodeString(uin)
	if err != nil || len(dec) == 0 {
		t.Fatalf("invalid X-WECHAT-UIN: %q err=%v", uin, err)
	}

	raw := `{"ret":0,"msgs":[{"message_id":9007199254740992},{"message_id":9007199254740993,"item_list":[{"type":1,"msg_id":18446744073709551615,"ref_msg":{"svr_id":9007199254740999}}]}]}`
	var resp GetUpdatesResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal uint64 response: %v", err)
	}
	if got := normalizePlaytimeMS(200); got != 200 {
		t.Fatalf("normalizePlaytimeMS(200)=%d want 200ms", got)
	}
	if got := normalizePlaytimeMS(15); got != 15000 {
		t.Fatalf("normalizePlaytimeMS(15)=%d want 15000ms", got)
	}
	fallbackMsg := WeixinMessage{
		FromUserID:   "u1",
		CreateTimeMS: 1700000000000,
		ItemList:     []MessageItem{{Type: ItemTypeText, TextItem: &TextItem{Text: "same"}}},
	}
	if extractExternalMsgID(fallbackMsg) != extractExternalMsgID(fallbackMsg) {
		t.Fatalf("fallback external msg ID must be deterministic for deduplication")
	}
}

func TestQRPINRedirectStateMachineAndMonitorE2E(t *testing.T) {
	var mu sync.Mutex
	pollStep := 0
	updatesStep := 0
	var sentReplies []string
	var sentCtxTokens []string
	rawKey, _ := hex.DecodeString("fedcba98765432100123456789abcdef")

	// Prepare encrypted real SILK voice sample and PNG image
	silkSample, err := os.ReadFile(filepath.Join("..", "..", "media", "testdata", "sample_440hz.silk"))
	if err != nil {
		t.Fatalf("read sample_440hz.silk: %v", err)
	}
	encSilk, _ := media.EncryptAES128ECB(silkSample, rawKey)
	pngPlain := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("MOCKIMAGEPAYLOAD")...)
	encPNG, _ := media.EncryptAES128ECB(pngPlain, rawKey)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/c2c/download" {
			if r.Header.Get("iLink-App-Id") != "bot" || r.Header.Get("iLink-App-ClientVersion") != "196609" {
				t.Errorf("missing required iLink headers on %s: %v", r.URL.Path, r.Header)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}

		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			if r.Header.Get("AuthorizationType") != "ilink_bot_token" || r.Header.Get("X-WECHAT-UIN") == "" {
				t.Errorf("missing POST headers on get_bot_qrcode")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"qrcode":             "qrc_test_123",
				"qrcode_img_content": "https://ilinkai.weixin.qq.com/qr/test",
			})

		case "/ilink/bot/get_qrcode_status":
			if r.Header.Get("Authorization") != "" {
				t.Errorf("get_qrcode_status must NOT carry Authorization header")
			}
			mu.Lock()
			pollStep++
			step := pollStep
			mu.Unlock()
			verifyCode := r.URL.Query().Get("verify_code")
			switch step {
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "scaned_but_redirect", "redirect_host": strings.TrimPrefix(srvURL, "http://")})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "need_verifycode"})
			case 3:
				if verifyCode != "654321" {
					t.Errorf("expected verify_code=654321, got %q", verifyCode)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":        "confirmed",
					"bot_token":     "tok_secret_bound",
					"ilink_bot_id":  "bot_001@im.wechat",
					"baseurl":       srvURL,
					"ilink_user_id": "owner_u1@im.wechat",
				})
			}

		case "/c2c/download":
			eqp := r.URL.Query().Get("encrypted_query_param")
			w.Header().Set("Content-Type", "application/octet-stream")
			if eqp == "voice_eqp" {
				_, _ = w.Write(encSilk)
			} else {
				_, _ = w.Write(encPNG)
			}

		case "/ilink/bot/getupdates":
			if r.Header.Get("Authorization") != "Bearer tok_secret_bound" {
				t.Errorf("missing bearer auth on getupdates")
			}
			mu.Lock()
			updatesStep++
			st := updatesStep
			mu.Unlock()
			if st == 1 {
				b64HexKey := base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(rawKey)))
				b64RawKey := base64.StdEncoding.EncodeToString(rawKey)
				rawJSON := `{"ret":0,"get_updates_buf":"cur_2","longpolling_timeout_ms":35000,"msgs":[` +
					`{"message_id":9007199254740992,"from_user_id":"stranger@im.wechat","context_token":"ctx_bad","item_list":[{"type":1,"text_item":{"text":"evil stranger body"}}]},` +
					`{"message_id":9007199254740993,"from_user_id":"owner_u1@im.wechat","context_token":"ctx_owner_1","item_list":[` +
					`{"type":1,"text_item":{"text":"记录一条语音和图"}},` +
					`{"type":2,"image_item":{"media":{"encrypt_query_param":"img_eqp","aes_key":"` + b64RawKey + `"}}},` +
					`{"type":3,"voice_item":{"playtime":5400,"text":"你好思源笔记","media":{"encrypt_query_param":"voice_eqp","aes_key":"` + b64HexKey + `"}}}` +
					`]},` +
					`{"message_id":9007199254740994,"from_user_id":"owner_u1@im.wechat","context_token":"ctx_owner_2","item_list":[{"type":99}]}` +
					`]}`
				_, _ = w.Write([]byte(rawJSON))
			} else {
				// Trigger -14 stale token circuit breaker!
				_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0, "errcode": -14, "errmsg": "stale token"})
			}

		case "/ilink/bot/sendmessage":
			var body struct {
				Msg struct {
					ContextToken string `json:"context_token"`
					ItemList     []struct {
						TextItem struct {
							Text string `json:"text"`
						} `json:"text_item"`
					} `json:"item_list"`
				} `json:"msg"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			sentCtxTokens = append(sentCtxTokens, body.Msg.ContextToken)
			if len(body.Msg.ItemList) > 0 {
				sentReplies = append(sentReplies, body.Msg.ItemList[0].TextItem.Text)
			}
			replyCount := len(sentReplies)
			mu.Unlock()
			// Simulate 24h reply window expired on second call
			if replyCount == 2 {
				_ = json.NewEncoder(w).Encode(map[string]any{"ret": -2, "errmsg": "window expired"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0, "message_id": "9999999"})

		case "/ilink/bot/msg/notifystart", "/ilink/bot/msg/notifystop":
			_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0})
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(tmp, "capture.db"), nil)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close(ctx)

	silkTr, err := media.NewSilkTranscoder()
	if err != nil {
		t.Fatalf("NewSilkTranscoder: %v", err)
	}
	stager := media.NewTestStager(filepath.Join(tmp, "staging"), 100<<20, silkTr, srv.Client())
	wxClient := NewTestClient(srv.URL, srv.URL+"/c2c", srv.Client())

	boundCh := make(chan storage.WeChatAccount, 1)
	binder := NewBindingManager(wxClient, store, nil, func(acc storage.WeChatAccount) {
		boundCh <- acc
	})

	snap, err := binder.StartBinding(ctx)
	if err != nil || snap.QRImageB64 == "" {
		t.Fatalf("StartBinding failed: err=%v qrLen=%d", err, len(snap.QRImageB64))
	}

	// Wait until need_pin triggers after redirect
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if binder.Snapshot().State == BindStateNeedPIN {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if binder.Snapshot().State != BindStateNeedPIN {
		t.Fatalf("expected need_pin state, got %+v", binder.Snapshot())
	}
	if err := binder.SubmitVerifyCode("654321"); err != nil {
		t.Fatalf("SubmitVerifyCode: %v", err)
	}

	var boundAcc storage.WeChatAccount
	select {
	case boundAcc = <-boundCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for confirmed binding, state=%+v", binder.Snapshot())
	}
	if boundAcc.OwnerUserID != "owner_u1@im.wechat" || len(boundAcc.AllowedSenders) != 1 || boundAcc.AllowedSenders[0] != "owner_u1@im.wechat" {
		t.Fatalf("fail-closed owner whitelist not set: %+v", boundAcc)
	}

	// Start monitor -> processes batch 1 (stranger rejected + owner img/voice transcoded + unsupported type 99) -> hits -14 circuit breaker!
	monitor := NewMonitor(wxClient, store, stager, &config.Config{MaxImageBytes: 10 << 20, MaxVoiceBytes: 5 << 20}, MonitorHooks{}, nil)
	monitor.StartAccount(ctx, boundAcc)

	// Wait for -14 circuit breaker to stop monitor
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if monitor.State().Status == "auth_expired" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if monitor.State().Status != "auth_expired" {
		t.Fatalf("expected auth_expired after -14 circuit breaker, got %+v", monitor.State())
	}

	// Verify DB contents: 2 owner messages (1 mixed pending with PNG + WAV, 1 unsupported failed), 0 stranger messages!
	msgs, err := store.ListMessages(ctx, "all", "wechat", 20)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d err=%v", len(msgs), err)
	}
	var foundMixed, foundUnsupported bool
	for _, msg := range msgs {
		if msg.ExternalMsgID == "9007199254740993" {
			foundMixed = true
			if len(msg.Attachments) != 2 {
				t.Fatalf("expected 2 attachments (image + voice wav), got %d", len(msg.Attachments))
			}
			var gotWAV bool
			for _, att := range msg.Attachments {
				if att.Kind == storage.MediaVoice && att.TranscodeStatus == storage.TranscodeConvertedWAV && att.Transcript == "你好思源笔记" && strings.HasSuffix(att.StoredFilename, ".wav") {
					gotWAV = true
				}
			}
			if !gotWAV {
				t.Fatalf("expected transcoded WAV voice with transcript, got %+v", msg.Attachments)
			}
		}
		if msg.ExternalMsgID == "9007199254740994" && msg.Status == storage.StatusFailed && msg.MsgType == "unsupported" {
			foundUnsupported = true
		}
	}
	if !foundMixed || !foundUnsupported {
		t.Fatalf("missing expected messages: mixed=%v unsupported=%v", foundMixed, foundUnsupported)
	}

	// Verify SendTextReply echoes context_token and recognizes ret=-2 gracefully
	if err := wxClient.SendTextReply(ctx, srv.URL, "tok_secret_bound", "owner_u1@im.wechat", "ctx_owner_1", "c1", "已保存"); err != nil {
		t.Fatalf("SendTextReply 1 failed: %v", err)
	}
	if err := wxClient.SendTextReply(ctx, srv.URL, "tok_secret_bound", "owner_u1@im.wechat", "ctx_owner_1", "c2", "已保存2"); !errors.Is(err, ErrReplyWindowExpired) {
		t.Fatalf("expected ErrReplyWindowExpired on ret=-2, got %v", err)
	}
	mu.Lock()
	gotTokens := append([]string(nil), sentCtxTokens...)
	mu.Unlock()
	if len(gotTokens) == 0 || gotTokens[0] != "ctx_owner_1" {
		t.Fatalf("context_token not echoed: %v", gotTokens)
	}
}

func TestIntakeReadyRequiresRecentSuccessfulPoll(t *testing.T) {
	now := time.Now()
	base := MonitorState{Status: "active", Running: true}
	if base.IntakeReady(now) {
		t.Fatal("仅启动长轮询不证明微信可用")
	}
	base.LastPollAt = now.Add(-time.Minute)
	if !base.IntakeReady(now) {
		t.Fatal("近期确认过上游回复的活跃监控应就绪")
	}
	if base.IntakeReady(now.Add(3 * time.Minute)) {
		t.Fatal("长时间未获得上游确认后不应继续报告就绪")
	}
	base.LastError = "模拟暂存失败"
	if base.IntakeReady(now) {
		t.Fatal("尚未恢复的采集错误不能报告就绪")
	}
}
