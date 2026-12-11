package wechat

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/storage"
	qrcode "github.com/skip2/go-qrcode"
)

// Binding state constants exposed to Web UI HTMX polling.
const (
	BindStateIdle        = "idle"
	BindStateWaitingScan = "waiting_scan"
	BindStateScanned     = "scanned"
	BindStateNeedPIN     = "need_pin"
	BindStateConfirmed   = "confirmed"
	BindStateExpired     = "expired"
	BindStateFailed      = "failed"

	maxQRRefreshes = 3
)

// BindingSnapshot is the safe read-only view of the interactive QR + PIN flow for the Admin UI.
type BindingSnapshot struct {
	State       string
	StatusText  string
	QRImageB64  string // locally rendered PNG data URI (never calls external QR APIs!)
	RefreshCnt  int
	NeedsPIN    bool
	Active      bool
	OwnerUserID string
	AccountID   string
	ErrorMsg    string
	UpdatedAt   time.Time
}

// BindingManager runs the interactive WeChat ClawBot QR + mobile PIN verification state machine.
type BindingManager struct {
	mu       sync.Mutex
	client   *Client
	store    *storage.Store
	logger   *slog.Logger
	onBound  func(acc storage.WeChatAccount)
	gen      uint64
	cancelFn context.CancelFunc
	pinCh    chan string
	wg       sync.WaitGroup
	snapshot BindingSnapshot
}

// NewBindingManager creates a QR/PIN binding controller.
func NewBindingManager(client *Client, store *storage.Store, logger *slog.Logger, onBound func(acc storage.WeChatAccount)) *BindingManager {
	if logger == nil {
		logger = slog.Default()
	}
	return &BindingManager{
		client:  client,
		store:   store,
		logger:  logger,
		onBound: onBound,
		snapshot: BindingSnapshot{
			State:      BindStateIdle,
			StatusText: "未启动扫码绑定",
		},
	}
}

// Snapshot returns a thread-safe copy of the current binding UI state.
func (m *BindingManager) Snapshot() BindingSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot
}

// Cancel stops any active binding session and waits briefly for its goroutine to exit cleanly.
func (m *BindingManager) Cancel() {
	m.mu.Lock()
	m.gen++
	cancel := m.cancelFn
	m.cancelFn = nil
	m.pinCh = nil
	m.snapshot = BindingSnapshot{
		State:      BindStateIdle,
		StatusText: "已取消扫码流程",
		UpdatedAt:  time.Now(),
	}
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

// SubmitVerifyCode feeds the mobile PIN code entered by the admin into the active polling loop.
func (m *BindingManager) SubmitVerifyCode(pin string) error {
	pin = strings.TrimSpace(pin)
	if pin == "" || len(pin) > 16 {
		return errors.New("请输入有效的手机微信 PIN 验证码")
	}
	m.mu.Lock()
	ch := m.pinCh
	st := m.snapshot.State
	if ch == nil || st != BindStateNeedPIN {
		m.mu.Unlock()
		return errors.New("当前绑定会话未在等待 PIN 验证码")
	}
	m.snapshot.StatusText = "已提交手机 PIN 码，正在等待微信服务端核验…"
	m.snapshot.NeedsPIN = false
	m.snapshot.UpdatedAt = time.Now()
	m.mu.Unlock()

	select {
	case ch <- pin:
		return nil
	default:
		return errors.New("PIN 码提交繁忙，请稍后重试")
	}
}

// StartBinding requests a fresh QR code, renders it locally in memory via go-qrcode,
// and starts a background goroutine executing the full v3.0.1 polling/PIN/redirect state machine.
func (m *BindingManager) StartBinding(parentCtx context.Context) (BindingSnapshot, error) {
	// Advance generation and cancel any previous binding flow atomically before remote HTTP calls.
	m.mu.Lock()
	m.gen++
	myGen := m.gen
	prevCancel := m.cancelFn
	m.cancelFn = nil
	m.pinCh = nil
	m.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	knownTokens, err := m.store.ListKnownWeChatTokens(parentCtx)
	if err != nil {
		return BindingSnapshot{}, fmt.Errorf("load known tokens: %w", err)
	}

	qrResp, err := m.client.GetBotQRCode(parentCtx, knownTokens)
	if err != nil {
		m.mu.Lock()
		if m.gen == myGen {
			m.snapshot = BindingSnapshot{
				State:      BindStateFailed,
				StatusText: "获取微信绑定二维码失败",
				ErrorMsg:   security.RedactString(err.Error()),
				UpdatedAt:  time.Now(),
			}
		}
		snap := m.snapshot
		m.mu.Unlock()
		return snap, err
	}

	pngBytes, err := qrcode.Encode(qrResp.QRCodeImgContent, qrcode.Medium, 280)
	if err != nil {
		return BindingSnapshot{}, fmt.Errorf("render qr png locally: %w", err)
	}

	ctx, cancel := context.WithCancel(parentCtx)
	pinCh := make(chan string, 1)

	m.mu.Lock()
	if m.gen != myGen {
		// Superseded by a newer StartBinding or Cancel while GetBotQRCode was in flight.
		snap := m.snapshot
		m.mu.Unlock()
		cancel()
		return snap, nil
	}
	m.cancelFn = cancel
	m.pinCh = pinCh
	m.snapshot = BindingSnapshot{
		State:      BindStateWaitingScan,
		StatusText: "请使用手机微信（≥ 8.0.70）扫描二维码并确认授权",
		QRImageB64: base64.StdEncoding.EncodeToString(pngBytes),
		RefreshCnt: 0,
		Active:     true,
		UpdatedAt:  time.Now(),
	}
	snap := m.snapshot
	m.wg.Add(1)
	m.mu.Unlock()

	_ = m.store.AddAuditEvent(ctx, "wechat_bind_started", "wechat", "admin", "interactive QR binding initiated")

	go m.pollLoop(ctx, cancel, myGen, qrResp.QRCode, knownTokens, pinCh)
	return snap, nil
}

func (m *BindingManager) pollLoop(ctx context.Context, cancel context.CancelFunc, gen uint64, initialQR string, knownTokens []string, pinCh chan string) {
	defer m.wg.Done()
	defer cancel()
	defer func() {
		m.mu.Lock()
		if m.gen == gen {
			m.snapshot.Active = false
			m.cancelFn = nil
			m.pinCh = nil
		}
		m.mu.Unlock()
	}()

	currentQR := initialQR
	pollBaseURL := m.client.defaultBaseURL
	pendingVerifyCode := ""
	refreshes := 0

	refreshQR := func(reason string) bool {
		if refreshes >= maxQRRefreshes {
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateExpired
				s.StatusText = fmt.Sprintf("二维码已过期（已自动刷新 %d 次），请手动重新发起绑定", maxQRRefreshes)
				s.NeedsPIN = false
				s.Active = false
			})
			return false
		}
		refreshes++
		qrResp, err := m.client.GetBotQRCode(ctx, knownTokens)
		if err != nil {
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateFailed
				s.StatusText = "自动刷新二维码失败"
				s.ErrorMsg = security.RedactString(err.Error())
				s.NeedsPIN = false
				s.Active = false
			})
			return false
		}
		pngBytes, err := qrcode.Encode(qrResp.QRCodeImgContent, qrcode.Medium, 280)
		if err != nil {
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateFailed
				s.StatusText = "本地生成刷新二维码失败"
				s.ErrorMsg = security.RedactString(err.Error())
				s.Active = false
			})
			return false
		}
		currentQR = qrResp.QRCode
		pollBaseURL = m.client.defaultBaseURL
		pendingVerifyCode = ""
		m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
			s.State = BindStateWaitingScan
			s.StatusText = fmt.Sprintf("%s，已自动刷新二维码（第 %d/%d 次）", reason, refreshes, maxQRRefreshes)
			s.QRImageB64 = base64.StdEncoding.EncodeToString(pngBytes)
			s.RefreshCnt = refreshes
			s.NeedsPIN = false
			s.ErrorMsg = ""
		})
		return true
	}

	for {
		if ctx.Err() != nil {
			return
		}

		statusResp, err := m.client.GetQRCodeStatus(ctx, pollBaseURL, currentQR, pendingVerifyCode)
		pendingVerifyCode = "" // consume verify_code once per challenge poll

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Timeout on long poll is normal; brief backoff on transient network glitch
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			m.logger.Warn("wechat get_qrcode_status transient error", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		switch statusResp.Status {
		case "", "wait":
			// Continue waiting for scan
			continue

		case "scaned":
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateScanned
				s.StatusText = "已扫码，请在手机微信上点击「确认授权」"
				s.NeedsPIN = false
				s.ErrorMsg = ""
			})

		case "scaned_but_redirect":
			if strings.TrimSpace(statusResp.RedirectHost) != "" {
				redirURL, valErr := m.client.validateRedir(statusResp.RedirectHost)
				if valErr != nil {
					m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
						s.State = BindStateFailed
						s.StatusText = "微信重定向主机未通过安全域名校验"
						s.ErrorMsg = security.RedactString(valErr.Error())
						s.Active = false
					})
					return
				}
				pollBaseURL = redirURL
			}
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateScanned
				s.StatusText = "已扫码（IDC 就近接入），请在手机微信确认授权"
				s.NeedsPIN = false
			})

		case "need_verifycode", "confirmed_but_need_verifycode":
			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateNeedPIN
				s.StatusText = "微信触发安全校验：请输入手机微信屏幕上显示的 PIN 数字验证码"
				s.NeedsPIN = true
				s.ErrorMsg = ""
			})
			// Block until admin submits PIN via UI or timeout/cancel
			select {
			case <-ctx.Done():
				return
			case pin := <-pinCh:
				pendingVerifyCode = pin
			case <-time.After(3 * time.Minute):
				if !refreshQR("PIN 码输入超时") {
					return
				}
			}

		case "verify_code_blocked":
			if !refreshQR("PIN 码校验次数受限") {
				return
			}

		case "expired":
			if !refreshQR("二维码已过期") {
				return
			}

		case "binded_redirect":
			// Reuse existing local valid credentials
			existing, getErr := m.store.GetActiveWeChatAccount(ctx)
			if getErr == nil && existing != nil && existing.BotToken != "" {
				existing.Status = "active"
				existing.LastError = ""
				_ = m.store.SaveWeChatAccount(ctx, *existing)
				m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
					s.State = BindStateConfirmed
					s.StatusText = "检测到已绑定本实例，已自动复用本地有效会话凭据"
					s.NeedsPIN = false
					s.Active = false
					s.AccountID = existing.AccountID
					s.OwnerUserID = existing.OwnerUserID
				})
				if m.onBound != nil {
					m.onBound(*existing)
				}
				return
			}
			if !refreshQR("服务端返回已绑定但本地无有效会话") {
				return
			}

		case "confirmed":
			if statusResp.BotToken == "" || statusResp.ILinkBotID == "" || statusResp.ILinkUserID == "" {
				m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
					s.State = BindStateFailed
					s.StatusText = "授权确认响应缺少关键凭据字段"
					s.ErrorMsg = "missing bot_token / ilink_bot_id / ilink_user_id"
					s.Active = false
				})
				return
			}
			assignedBase := strings.TrimRight(strings.TrimSpace(statusResp.BaseURL), "/")
			if assignedBase == "" {
				assignedBase = m.client.defaultBaseURL
			} else if err := m.client.validateHost(assignedBase); err != nil {
				m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
					s.State = BindStateFailed
					s.StatusText = "微信下发接入域名未通过安全白名单校验"
					s.ErrorMsg = security.RedactString(err.Error())
					s.Active = false
				})
				return
			}

			// Strict Fail-Closed default whitelist: ONLY the scanning owner's ilink_user_id!
			acc := storage.WeChatAccount{
				AccountID:      statusResp.ILinkBotID,
				BotToken:       statusResp.BotToken,
				BaseURL:        assignedBase,
				OwnerUserID:    statusResp.ILinkUserID,
				AllowedSenders: []string{statusResp.ILinkUserID},
				Status:         "active",
			}
			if err := m.store.SaveWeChatAccount(ctx, acc); err != nil {
				m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
					s.State = BindStateFailed
					s.StatusText = "持久化微信会话凭据失败"
					s.ErrorMsg = security.RedactString(err.Error())
					s.Active = false
				})
				return
			}
			_ = m.store.AddAuditEvent(ctx, "wechat_bound", "wechat",
				security.ShortHash(acc.OwnerUserID),
				fmt.Sprintf("bound bot=%s owner_hash=%s", acc.AccountID, security.ShortHash(acc.OwnerUserID)))

			m.setSnapshotForGen(gen, func(s *BindingSnapshot) {
				s.State = BindStateConfirmed
				s.StatusText = "微信 ClawBot 绑定成功！已自动将扫码本人设为唯一白名单并启动监听"
				s.NeedsPIN = false
				s.Active = false
				s.AccountID = acc.AccountID
				s.OwnerUserID = acc.OwnerUserID
				s.ErrorMsg = ""
			})
			if m.onBound != nil {
				m.onBound(acc)
			}
			return

		default:
			m.logger.Warn("wechat unknown qrcode status", "status", statusResp.Status)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (m *BindingManager) setSnapshotForGen(gen uint64, fn func(*BindingSnapshot)) {
	m.mu.Lock()
	if m.gen == gen {
		fn(&m.snapshot)
		m.snapshot.UpdatedAt = time.Now()
	}
	m.mu.Unlock()
}
