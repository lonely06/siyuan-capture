package web

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lonely06/siyuan-capture/internal/channels/telegram"
	"github.com/lonely06/siyuan-capture/internal/channels/wechat"
	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/core"
	"github.com/lonely06/siyuan-capture/internal/security"
	"github.com/lonely06/siyuan-capture/internal/siyuan"
	"github.com/lonely06/siyuan-capture/internal/storage"
)

type baseViewData struct {
	PageTitle          string
	ActiveNav          string
	AppVersion         string
	CSRFToken          string
	MustChangePassword bool
	WeChatAuthExpired  bool
	TelegramAlert      string
	FlashOK            string
	FlashErr           string
	Runtime            config.RuntimeSettings
	Stats              storage.DashboardStats
	WeChatState        wechat.MonitorState
	TelegramState      telegram.MonitorState
}

func (s *Server) buildBaseData(r *http.Request, sess *storage.Session, title, nav string) baseViewData {
	ctx := r.Context()
	rt, _ := s.store.LoadRuntimeSettings(ctx, s.cfg)
	stats, _ := s.store.GetStats(ctx, rt.Timezone)
	admin, _ := s.store.GetAdminUser(ctx)
	wxState := wechat.MonitorState{Status: "unbound"}
	if s.wxMonitor != nil {
		wxState = s.wxMonitor.State()
	}
	tgState := telegram.MonitorState{Status: "unconfigured"}
	if s.tgMonitor != nil {
		tgState = s.tgMonitor.State()
	}
	tgAlert := ""
	switch tgState.Status {
	case "auth_failed":
		tgAlert = "Telegram Bot Token 无效或已被吊销（401），长轮询已自动停止，请前往渠道管理更新 Token。"
	case "conflict":
		tgAlert = "检测到 Telegram 多实例冲突轮询（409 Conflict）：同一 Bot Token 正在被其他实例拉取，请停止冲突实例。"
	}
	mustChange := admin != nil && admin.MustChangePassword
	return baseViewData{
		PageTitle:          title,
		ActiveNav:          nav,
		AppVersion:         config.AppVersion,
		CSRFToken:          sess.CSRFToken,
		MustChangePassword: mustChange,
		WeChatAuthExpired:  wxState.Status == "auth_expired",
		TelegramAlert:      tgAlert,
		FlashOK:            r.URL.Query().Get("ok"),
		FlashErr:           r.URL.Query().Get("err"),
		Runtime:            rt,
		Stats:              stats,
		WeChatState:        wxState,
		TelegramState:      tgState,
	}
}

// --- Auth Handlers ---

func (s *Server) renderLoginPage(w http.ResponseWriter, status int, errMsg string) {
	var buf bytes.Buffer
	if err := s.loginTmpl.Execute(&buf, map[string]any{"Error": errMsg}); err != nil {
		s.logger.Error("render login template failed", "err", err)
		http.Error(w, "internal template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	_, _ = buf.WriteTo(w)
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if s.currentSession(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLoginPage(w, http.StatusOK, r.URL.Query().Get("err"))
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := s.validateOrigin(r); err != nil {
		http.Error(w, "Forbidden: "+err.Error(), http.StatusForbidden)
		return
	}
	ip := clientIP(r)
	if !s.limiter.Allow(ip) {
		_ = s.store.AddAuditEvent(r.Context(), "admin_login_rate_limited", "web", security.ShortHash(ip), "too many failed attempts")
		s.renderLoginPage(w, http.StatusTooManyRequests, "登录失败次数过多，请 5 分钟后再试")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	admin, err := s.store.GetAdminUser(r.Context())
	if err != nil || username != admin.Username {
		s.limiter.RecordFailure(ip)
		_ = s.store.AddAuditEvent(r.Context(), "admin_login_failed", "web", security.ShortHash(ip), "invalid username")
		s.renderLoginPage(w, http.StatusUnauthorized, "账号或密码不正确")
		return
	}

	ok, vErr := security.VerifyPassword(password, admin.PasswordHash)
	if vErr != nil || !ok {
		s.limiter.RecordFailure(ip)
		_ = s.store.AddAuditEvent(r.Context(), "admin_login_failed", "web", security.ShortHash(ip), "invalid password")
		s.renderLoginPage(w, http.StatusUnauthorized, "账号或密码不正确")
		return
	}

	s.limiter.ResetIP(ip)
	sess, err := s.store.CreateSession(r.Context(), sessionTTL)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "admin_login_success", "web", security.ShortHash(ip), "session established")

	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(r),
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.useSecureCookie(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogoutPost(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	_ = s.store.DeleteSession(r.Context(), sess.ID)
	// Per RFC 6265bis, deleting a __Host- cookie requires Secure=true; otherwise browsers ignore the Set-Cookie header.
	http.SetCookie(w, &http.Cookie{
		Name:     cookieNameHost,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     cookieNamePlain,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- 1. Dashboard & Quick Capture ---

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	base := s.buildBaseData(r, sess, "概览与快记", "dashboard")
	syOK, syVer, syDetail := s.worker.CheckSiYuanLive(r.Context())
	recent, _ := s.store.ListMessages(r.Context(), "all", "all", 8)

	s.renderPage(w, "dashboard", struct {
		baseViewData
		SiYuanOK       bool
		SiYuanVersion  string
		SiYuanDetail   string
		RecentMessages []storage.Message
	}{
		baseViewData:   base,
		SiYuanOK:       syOK,
		SiYuanVersion:  syVer,
		SiYuanDetail:   syDetail,
		RecentMessages: recent,
	})
}

func (s *Server) handleQuickCapture(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	if s.cfg != nil && s.cfg.MaxPendingQueue > 0 {
		if pending, err := s.store.CountPendingQueue(ctx); err == nil && pending >= s.cfg.MaxPendingQueue {
			redirectWithFlash(w, r, "/", "", fmt.Sprintf("待处理队列已达上限（%d/%d），请等待思源恢复或先在队列页处理积压任务", pending, s.cfg.MaxPendingQueue))
			return
		}
	}

	rt, _ := s.store.LoadRuntimeSettings(ctx, s.cfg)
	rawText := strings.TrimSpace(r.FormValue("text"))
	routeChoice := strings.TrimSpace(r.FormValue("route"))
	if !isAllowedRouteChoice(routeChoice) {
		redirectWithFlash(w, r, "/", "", "无效的目标路由选项")
		return
	}

	var attachments []storage.Attachment
	if r.MultipartForm != nil {
		if files := r.MultipartForm.File["file"]; len(files) > 0 && files[0].Size > 0 {
			fh := files[0]
			kind := classifyUploadKind(fh.Filename)
			maxBytes := s.uploadLimitForKind(rt, kind)

			f, err := fh.Open()
			if err != nil {
				redirectWithFlash(w, r, "/", "", "读取上传附件失败: "+security.RedactString(err.Error()))
				return
			}
			data, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
			_ = f.Close()
			if readErr != nil || int64(len(data)) > maxBytes {
				redirectWithFlash(w, r, "/", "", fmt.Sprintf("上传附件读取失败或超过当前类型大小上限（%.0f MiB）", float64(maxBytes)/(1<<20)))
				return
			}
			staged, stErr := s.stager.StageFromBytes(ctx, kind, fh.Filename, data, maxBytes)
			if stErr != nil {
				redirectWithFlash(w, r, "/", "", "暂存附件失败: "+security.RedactString(stErr.Error()))
				return
			}
			attachments = append(attachments, storage.Attachment{
				Kind:            kind,
				OriginalName:    staged.OriginalName,
				StoredFilename:  staged.StoredFilename,
				MimeType:        staged.MimeType,
				SizeBytes:       staged.SizeBytes,
				SHA256:          staged.SHA256,
				DurationMS:      staged.DurationMS,
				TranscodeStatus: staged.TranscodeStatus,
			})
		}
	}

	if rawText == "" && len(attachments) == 0 {
		redirectWithFlash(w, r, "/", "", "请输入文本或选择一个附件后再提交")
		return
	}

	routeAlias, cmd, title, cleanText := core.RouteText(rawText, len(attachments) > 0, rt.LongTextThreshold)
	if routeChoice != "" && routeChoice != "auto" {
		routeAlias = routeChoice
	}

	extID, _ := security.NewUUID()
	msgType := "text"
	if len(attachments) > 0 && cleanText == "" {
		msgType = attachments[0].Kind
	} else if len(attachments) > 0 {
		msgType = "mixed"
	} else if routeAlias == core.RouteBookmarks {
		msgType = "link"
	}

	_, err := s.store.EnqueueSingleMessage(ctx, storage.Message{
		Channel:       "web",
		AccountID:     "admin",
		ExternalMsgID: extID,
		SenderID:      "admin",
		MsgType:       msgType,
		RouteAlias:    routeAlias,
		Command:       cmd,
		Title:         title,
		ContentText:   cleanText,
		PayloadSHA256: security.SHA256Hex(cleanText + "|" + extID),
		Status:        storage.StatusPending,
		ReplyStatus:   storage.ReplySkipped,
		CreatedAt:     time.Now().UTC(),
	}, attachments)
	if err != nil {
		for _, att := range attachments {
			s.stager.RemoveStagedFile(att.StoredFilename)
		}
		redirectWithFlash(w, r, "/", "", "入队失败: "+security.RedactString(err.Error()))
		return
	}
	s.worker.Wake()
	redirectWithFlash(w, r, "/", "已加入本地持久化队列，正在归档至思源笔记！", "")
}

// --- 2. Channels (WeChat ClawBot QR + PIN + Whitelist) ---

func (s *Server) handleChannels(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	base := s.buildBaseData(r, sess, "渠道管理", "channels")
	acc, _ := s.store.GetActiveWeChatAccount(r.Context())
	snap := wechat.BindingSnapshot{State: wechat.BindStateIdle, StatusText: "未启动扫码绑定"}
	if s.wxBinder != nil {
		snap = s.wxBinder.Snapshot()
	}
	allowedText := ""
	if acc != nil {
		allowedText = strings.Join(acc.AllowedSenders, "\n")
	}

	tgAcc, _ := s.store.LoadTelegramAccount(r.Context(), s.cfg)
	if tgAcc == nil {
		tgAcc = &storage.TelegramAccount{Status: "disabled"}
	}

	s.renderPage(w, "channels", struct {
		baseViewData
		WeChatAccount            *storage.WeChatAccount
		BindSnap                 wechat.BindingSnapshot
		AllowedSendersText       string
		TelegramAccount          *storage.TelegramAccount
		MaskedTelegramToken      string
		MaskedTelegramProxy      string
		TelegramAllowedUsersText string
		TelegramAllowedChatsText string
	}{
		baseViewData:             base,
		WeChatAccount:            acc,
		BindSnap:                 snap,
		AllowedSendersText:       allowedText,
		TelegramAccount:          tgAcc,
		MaskedTelegramToken:      security.MaskSecret(tgAcc.BotToken),
		MaskedTelegramProxy:      security.MaskProxyURL(tgAcc.ProxyURL),
		TelegramAllowedUsersText: strings.Join(tgAcc.AllowedUsers, "\n"),
		TelegramAllowedChatsText: strings.Join(tgAcc.AllowedChats, "\n"),
	})
}

func (s *Server) handleWeChatQRPanel(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	snap := wechat.BindingSnapshot{State: wechat.BindStateIdle}
	if s.wxBinder != nil {
		snap = s.wxBinder.Snapshot()
	}
	var buf bytes.Buffer
	if err := s.partials.ExecuteTemplate(&buf, "wechat_qr_panel", map[string]any{
		"BindSnap":  snap,
		"CSRFToken": sess.CSRFToken,
	}); err != nil {
		s.logger.Error("render wechat qr partial failed", "err", err)
		http.Error(w, "internal template error", http.StatusInternalServerError)
		return
	}
	// Refresh full /channels page automatically once HTMX polling observes binding confirmation
	// so the left status card and sender whitelist card appear without manual reload.
	if r.Header.Get("HX-Request") == "true" && snap.State == wechat.BindStateConfirmed {
		w.Header().Set("HX-Refresh", "true")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func (s *Server) handleWeChatBindStart(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	if s.wxBinder == nil {
		redirectWithFlash(w, r, "/channels", "", "微信绑定模块未初始化")
		return
	}
	if _, err := s.wxBinder.StartBinding(context.Background()); err != nil {
		redirectWithFlash(w, r, "/channels", "", "获取微信绑定二维码失败: "+security.RedactString(err.Error()))
		return
	}
	redirectWithFlash(w, r, "/channels", "已生成绑定二维码，请使用手机微信扫码确认", "")
}

func (s *Server) handleWeChatBindPIN(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	if s.wxBinder == nil {
		redirectWithFlash(w, r, "/channels", "", "微信绑定模块未初始化")
		return
	}
	pin := strings.TrimSpace(r.FormValue("verify_code"))
	if err := s.wxBinder.SubmitVerifyCode(pin); err != nil {
		redirectWithFlash(w, r, "/channels", "", err.Error())
		return
	}
	redirectWithFlash(w, r, "/channels", "已提交手机 PIN 码，等待微信服务端确认中…", "")
}

func (s *Server) handleWeChatBindCancel(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	if s.wxBinder != nil {
		s.wxBinder.Cancel()
	}
	redirectWithFlash(w, r, "/channels", "已取消扫码绑定流程", "")
}

func (s *Server) handleWeChatUnbind(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	acc, _ := s.store.GetActiveWeChatAccount(r.Context())
	if s.wxMonitor != nil {
		s.wxMonitor.Stop()
	}
	if acc != nil {
		_ = s.store.UpdateWeChatAccountStatus(r.Context(), acc.AccountID, "unbound", "")
		_ = s.store.AddAuditEvent(r.Context(), "wechat_unbound", "wechat", "admin", "unbound bot="+acc.AccountID)
	}
	redirectWithFlash(w, r, "/channels", "已解绑微信 ClawBot 并停止长轮询", "")
}

func (s *Server) handleWeChatWhitelist(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	acc, err := s.store.GetActiveWeChatAccount(r.Context())
	if err != nil || acc == nil {
		redirectWithFlash(w, r, "/channels", "", "尚未绑定微信账号")
		return
	}
	raw := r.FormValue("allowed_senders")
	lines := strings.Split(raw, "\n")
	var senders []string
	for _, line := range lines {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			senders = append(senders, trimmed)
		}
	}
	if err := s.store.UpdateWeChatWhitelist(r.Context(), acc.AccountID, senders); err != nil {
		redirectWithFlash(w, r, "/channels", "", "更新白名单失败: "+security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "wechat_whitelist_updated", "wechat", "admin", fmt.Sprintf("count=%d", len(senders)))
	if len(senders) == 0 {
		redirectWithFlash(w, r, "/channels", "已保存（白名单为空：按 Fail-Closed 策略将拒绝所有入站消息）", "")
		return
	}
	redirectWithFlash(w, r, "/channels", fmt.Sprintf("已更新微信白名单（共 %d 个允许发送者）", len(senders)), "")
}

func (s *Server) handleTelegramSave(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	acc, err := s.store.LoadTelegramAccount(ctx, s.cfg)
	if err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "加载 Telegram 配置失败: "+security.RedactString(err.Error()))
		return
	}

	updateToken := false
	if newTok := strings.TrimSpace(r.FormValue("telegram_token")); newTok != "" && !acc.TokenFromEnv {
		if err := telegram.ValidateBotTokenFormat(newTok); err != nil {
			redirectWithFlash(w, r, "/channels#telegram", "", err.Error())
			return
		}
		if newBotID := telegram.ExtractBotIDFromToken(newTok); newBotID != "" && newBotID != acc.BotID {
			acc.BotID = newBotID
			acc.BotUsername = ""
		}
		acc.BotToken = newTok
		updateToken = true
	}

	updateProxy := false
	if !acc.ProxyFromEnv {
		if r.FormValue("clear_proxy") == "1" {
			acc.ProxyURL = ""
			updateProxy = true
		} else if newProxy := strings.TrimSpace(r.FormValue("telegram_proxy")); newProxy != "" {
			if _, err := security.ValidateProxyURL(newProxy); err != nil {
				redirectWithFlash(w, r, "/channels#telegram", "", "Telegram 代理地址无效: "+err.Error())
				return
			}
			acc.ProxyURL = newProxy
			updateProxy = true
		}
	}

	users, err := parseNumericIDList(r.FormValue("allowed_users"), true)
	if err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "Telegram 用户白名单无效："+err.Error())
		return
	}
	chats, err := parseNumericIDList(r.FormValue("allowed_chats"), false)
	if err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "Telegram 群组白名单无效："+err.Error())
		return
	}
	acc.AllowedUsers = users
	acc.AllowedChats = chats
	acc.Enabled = r.FormValue("enabled") == "1"

	if acc.Enabled && strings.TrimSpace(acc.BotToken) == "" {
		redirectWithFlash(w, r, "/channels#telegram", "", "请先填写 Telegram Bot Token（或通过环境变量注入）后再启用长轮询")
		return
	}
	if acc.Enabled {
		acc.Status = "active"
	} else {
		acc.Status = "disabled"
	}
	acc.LastError = ""

	if err := s.store.SaveTelegramAccount(ctx, *acc, updateToken, updateProxy); err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "保存 Telegram 配置失败: "+security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(ctx, "telegram_settings_updated", "telegram", "admin",
		fmt.Sprintf("enabled=%v token_updated=%v proxy_updated=%v users=%d chats=%d",
			acc.Enabled, updateToken, updateProxy, len(users), len(chats)))

	if s.tgMonitor != nil {
		if err := s.tgMonitor.Reload(context.Background()); err != nil {
			redirectWithFlash(w, r, "/channels#telegram", "", "配置已保存，但启动 Telegram 轮询失败: "+security.RedactString(err.Error()))
			return
		}
	}
	if acc.Enabled && len(users) == 0 {
		redirectWithFlash(w, r, "/channels#telegram", "Telegram 配置已保存并启动（当前用户白名单为空：按 Fail-Closed 策略将拒绝全部入站消息）", "")
		return
	}
	redirectWithFlash(w, r, "/channels#telegram", "Telegram 渠道配置已保存", "")
}

func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	acc, err := s.store.LoadTelegramAccount(ctx, s.cfg)
	if err != nil || acc == nil || strings.TrimSpace(acc.BotToken) == "" {
		redirectWithFlash(w, r, "/channels#telegram", "", "请先填写并保存 Telegram Bot Token 后再测试连接")
		return
	}

	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var (
		user *telegram.User
		wh   *telegram.WebhookInfo
	)
	if s.tgMonitor != nil {
		user, wh, err = s.tgMonitor.TestConnection(probeCtx, acc.BotToken, acc.ProxyURL)
	} else {
		var cli *telegram.Client
		cli, err = telegram.NewClient(acc.ProxyURL)
		if err == nil {
			user, err = cli.GetMe(probeCtx, acc.BotToken)
			if err == nil {
				wh, _ = cli.GetWebhookInfo(probeCtx, acc.BotToken)
			}
		}
	}
	if err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "Telegram 连接测试失败: "+security.RedactString(err.Error()))
		return
	}

	botID := strconv.FormatInt(user.ID, 10)
	curStatus := acc.Status
	if curStatus == "" {
		curStatus = "disabled"
	}
	_ = s.store.UpdateTelegramRuntimeState(ctx, curStatus, "", botID, user.Username)
	_ = s.store.AddAuditEvent(ctx, "telegram_connection_tested", "telegram", "admin",
		fmt.Sprintf("bot_id=%s username=%s", botID, user.Username))

	msg := fmt.Sprintf("Telegram 连接测试成功！Bot：@%s（ID：%s）", user.Username, botID)
	if wh != nil && strings.TrimSpace(wh.URL) != "" {
		msg += "；检测到该 Bot 当前挂载了 Webhook，启用长轮询后将自动安全解除（保留未收消息）"
	}
	redirectWithFlash(w, r, "/channels#telegram", msg, "")
}

func (s *Server) handleTelegramToggle(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	acc, err := s.store.LoadTelegramAccount(ctx, s.cfg)
	if err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "读取 Telegram 配置失败: "+security.RedactString(err.Error()))
		return
	}
	wantEnable := r.FormValue("enable") == "1"
	if wantEnable && strings.TrimSpace(acc.BotToken) == "" {
		redirectWithFlash(w, r, "/channels#telegram", "", "尚未配置 Telegram Bot Token，无法启动监听")
		return
	}
	acc.Enabled = wantEnable
	if wantEnable {
		acc.Status = "active"
	} else {
		acc.Status = "disabled"
	}
	acc.LastError = ""

	if err := s.store.SaveTelegramAccount(ctx, *acc, false, false); err != nil {
		redirectWithFlash(w, r, "/channels#telegram", "", "更新 Telegram 启停状态失败: "+security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(ctx, "telegram_toggled", "telegram", "admin", fmt.Sprintf("enabled=%v", wantEnable))

	if s.tgMonitor != nil {
		if err := s.tgMonitor.Reload(context.Background()); err != nil {
			redirectWithFlash(w, r, "/channels#telegram", "", "切换 Telegram 状态失败: "+security.RedactString(err.Error()))
			return
		}
	}
	if wantEnable {
		redirectWithFlash(w, r, "/channels#telegram", "已启动 Telegram Bot 长轮询监听", "")
		return
	}
	redirectWithFlash(w, r, "/channels#telegram", "已停用 Telegram Bot 长轮询监听", "")
}

func parseNumericIDList(raw string, positiveOnly bool) ([]string, error) {
	replaced := strings.NewReplacer(",", "\n", ";", "\n", " ", "\n", "\t", "\n").Replace(raw)
	lines := strings.Split(replaced, "\n")
	out := make([]string, 0, len(lines))
	seen := make(map[string]bool)
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil || id == 0 || (positiveOnly && id < 0) {
			if positiveOnly {
				return nil, fmt.Errorf("%q 不是有效的正整数用户 ID（请填写数字 from.id，而非 @用户名）", s)
			}
			return nil, fmt.Errorf("%q 不是有效的数字群组 Chat ID（如 -1001234567890）", s)
		}
		norm := strconv.FormatInt(id, 10)
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

// --- 3. SiYuan & Routing ---

func (s *Server) handleSiYuanPage(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	base := s.buildBaseData(r, sess, "思源与路由", "siyuan")
	var notebooks []siyuan.Notebook
	if base.Runtime.SiYuanURL != "" {
		if syClient, err := s.newSiYuan(base.Runtime); err == nil {
			probeCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			if nbs, nbErr := syClient.ListNotebooks(probeCtx); nbErr == nil {
				notebooks = nbs
			}
			cancel()
		}
	}

	s.renderPage(w, "siyuan", struct {
		baseViewData
		Notebooks         []siyuan.Notebook
		MaskedSiYuanToken string
		MaxFileMiB        int64
		MaxVideoMiB       int64
	}{
		baseViewData:      base,
		Notebooks:         notebooks,
		MaskedSiYuanToken: security.MaskSecret(base.Runtime.SiYuanToken),
		MaxFileMiB:        maxInt64(1, base.Runtime.MaxFileBytes/(1<<20)),
		MaxVideoMiB:       maxInt64(1, base.Runtime.MaxVideoBytes/(1<<20)),
	})
}

func (s *Server) handleSiYuanSave(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	rt, err := s.store.LoadRuntimeSettings(ctx, s.cfg)
	if err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "加载配置失败: "+security.RedactString(err.Error()))
		return
	}

	prevURL := rt.SiYuanURL
	rt.SiYuanURL = strings.TrimRight(strings.TrimSpace(r.FormValue("siyuan_url")), "/")
	newTok := strings.TrimSpace(r.FormValue("siyuan_token"))
	updateToken := false
	if newTok != "" && !rt.SiYuanTokenFromEnv {
		rt.SiYuanToken = newTok
		updateToken = true
	}

	prevNotebookID := rt.NotebookID
	rt.NotebookID = strings.TrimSpace(r.FormValue("notebook_id"))
	if rt.NotebookID == "" || rt.NotebookID != prevNotebookID || rt.SiYuanURL != prevURL {
		rt.NotebookName = ""
		rt.InboxInitialized = false
	}
	if tz := strings.TrimSpace(r.FormValue("timezone")); tz != "" {
		if _, tzErr := time.LoadLocation(tz); tzErr != nil {
			redirectWithFlash(w, r, "/siyuan", "", "无效时区: "+tz)
			return
		}
		rt.Timezone = tz
	}
	if _, ok := r.Form["inbox_root"]; ok {
		rt.InboxRoot = strings.TrimSpace(r.FormValue("inbox_root"))
	}
	if v := strings.TrimSpace(r.FormValue("daily_subpath")); v != "" {
		rt.DailySubPath = v
	}
	if v := strings.TrimSpace(r.FormValue("bookmarks_subpath")); v != "" {
		rt.BookmarksSubPath = v
	}
	if v := strings.TrimSpace(r.FormValue("todos_subpath")); v != "" {
		rt.TodosSubPath = v
	}
	if v := strings.TrimSpace(r.FormValue("attachments_subpath")); v != "" {
		rt.AttachmentsSubPath = v
	}
	if v := strings.TrimSpace(r.FormValue("articles_subpath")); v != "" {
		rt.ArticlesSubPath = v
	}
	if raw := strings.TrimSpace(r.FormValue("long_text_threshold")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 100 || n > 20000 {
			redirectWithFlash(w, r, "/siyuan", "", "长文自动建档阈值必须在 100 ~ 20000 字符之间")
			return
		}
		rt.LongTextThreshold = n
	}
	if raw := strings.TrimSpace(r.FormValue("max_file_mb")); raw != "" {
		mb, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || mb < 1 || mb > 100 {
			redirectWithFlash(w, r, "/siyuan", "", "单文件/图片上限必须在 1 ~ 100 MiB 之间")
			return
		}
		rt.MaxFileBytes = mb << 20
	}
	if raw := strings.TrimSpace(r.FormValue("max_video_mb")); raw != "" {
		mb, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || mb < 1 || mb > 200 {
			redirectWithFlash(w, r, "/siyuan", "", "单视频上限必须在 1 ~ 200 MiB 之间")
			return
		}
		rt.MaxVideoBytes = mb << 20
	}
	if r.FormValue("full_form") == "1" {
		rt.AutoCreateDocs = r.FormValue("auto_create_docs") == "1"
	} else if _, ok := r.Form["auto_create_docs"]; ok {
		rt.AutoCreateDocs = r.FormValue("auto_create_docs") == "1"
	}
	if _, ok := r.Form["route_media_to_daily"]; ok {
		rt.RouteMediaToDaily = r.FormValue("route_media_to_daily") == "1"
	}

	// 先原子保存并验证队列边界：拒绝的地址不能收到连接请求或旧 Token。
	if err := s.store.SaveRuntimeSettings(ctx, rt, updateToken, rt.SiYuanTokenFromEnv); err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "保存配置失败: "+security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(ctx, "siyuan_settings_updated", "siyuan", "admin",
		fmt.Sprintf("url=%s notebook=%s token_updated=%v", rt.SiYuanURL, rt.NotebookID, updateToken))
	s.worker.Wake()
	redirectWithFlash(w, r, "/siyuan", "思源连接与路由规则已保存", "")
}

func (s *Server) handleSiYuanTest(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	ctx := r.Context()
	rt, err := s.store.LoadRuntimeSettings(ctx, s.cfg)
	if err != nil || rt.SiYuanURL == "" {
		redirectWithFlash(w, r, "/siyuan", "", "请先填写并保存思源服务地址与 API Token")
		return
	}
	syClient, err := s.newSiYuan(rt)
	if err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "初始化客户端失败: "+err.Error())
		return
	}
	ver, err := syClient.Version(ctx)
	if err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "连接思源失败: "+security.RedactString(err.Error()))
		return
	}
	bp, err := syClient.BootProgress(ctx)
	if err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "读取思源启动进度失败: "+security.RedactString(err.Error()))
		return
	}
	nbs, err := syClient.ListNotebooks(ctx)
	if err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "拉取笔记本列表失败（请确认 API Token 正确）: "+security.RedactString(err.Error()))
		return
	}
	redirectWithFlash(w, r, "/siyuan",
		fmt.Sprintf("思源连接成功！版本 v%s，启动进度 %d%%，发现 %d 个笔记本（请在上方下拉框选择目标笔记本并保存）", ver, bp.Progress, len(nbs)),
		"")
}

func (s *Server) handleSiYuanInitInbox(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	if err := s.worker.InitializeInboxStructure(r.Context()); err != nil {
		redirectWithFlash(w, r, "/siyuan", "", "初始化当月收集文档失败: "+security.RedactString(err.Error()))
		return
	}
	redirectWithFlash(w, r, "/siyuan", "已在目标笔记本中初始化当月收集文档与今日日期标题！", "")
}

// --- 4. Queue, Reconciliation, Audit, Backup & Password ---

func (s *Server) handleQueuePage(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	base := s.buildBaseData(r, sess, "队列与维护", "queue")
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	if statusFilter == "" {
		statusFilter = "all"
	}
	msgs, _ := s.store.ListMessages(r.Context(), statusFilter, "all", 100)
	audits, _ := s.store.ListAuditEvents(r.Context(), 30)
	usageBytes, _ := s.stager.CurrentUsageBytes()
	maxStaging := base.Runtime.MaxStagingBytes
	if maxStaging <= 0 {
		maxStaging = 1 << 30
	}
	usagePct := int((usageBytes * 100) / maxStaging)
	if usagePct > 100 {
		usagePct = 100
	}

	s.renderPage(w, "queue", struct {
		baseViewData
		StatusFilter   string
		Messages       []storage.Message
		AuditEvents    []storage.AuditEvent
		HasMasterKey   bool
		StagingUsageMB string
		StagingMaxMB   string
		StagingPct     int
	}{
		baseViewData:   base,
		StatusFilter:   statusFilter,
		Messages:       msgs,
		AuditEvents:    audits,
		HasMasterKey:   s.store.HasMasterKey(),
		StagingUsageMB: fmt.Sprintf("%.2f", float64(usageBytes)/(1024*1024)),
		StagingMaxMB:   fmt.Sprintf("%.0f", float64(maxStaging)/(1024*1024)),
		StagingPct:     usagePct,
	})
}

func (s *Server) handleQueueRetry(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	id := r.PathValue("id")
	ok, err := s.store.ManualRetryMessage(r.Context(), id)
	if err != nil {
		redirectWithFlash(w, r, "/queue", "", "重试失败: "+security.RedactString(err.Error()))
		return
	}
	if !ok {
		redirectWithFlash(w, r, "/queue", "", "该记录当前状态不可重试（可能已完成或正在处理）")
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "message_manual_retry", "queue", "admin", "msg_id="+id)
	s.worker.Wake()
	redirectWithFlash(w, r, "/queue", "已将任务重新加入投递队列", "")
}

func (s *Server) handleQueueReconcile(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	id := r.PathValue("id")
	summary, err := s.worker.ReconcileMessageNow(r.Context(), id)
	if err != nil {
		redirectWithFlash(w, r, "/queue?status=uncertain", "", security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "message_reconciled", "queue", "admin", "msg_id="+id)
	redirectWithFlash(w, r, "/queue", summary, "")
}

func (s *Server) handleQueueConfirm(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	id := r.PathValue("id")
	ok, err := s.store.ManualConfirmCompleted(r.Context(), id, "✅ 已归档至思源笔记（管理员核对确认）")
	if err != nil {
		redirectWithFlash(w, r, "/queue?status=uncertain", "", "操作失败: "+security.RedactString(err.Error()))
		return
	}
	if !ok {
		redirectWithFlash(w, r, "/queue", "", "该记录状态已变化（可能已自动对账完成），请刷新查看")
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "uncertain_marked_completed", "queue", "admin", "msg_id="+id)
	s.worker.Wake()
	redirectWithFlash(w, r, "/queue", "已人工确认该记录落盘，状态更新为已完成", "")
}

func (s *Server) handleQueueAbandon(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	id := r.PathValue("id")
	ok, err := s.store.ManualAbandonMessage(r.Context(), id, "管理员人工标记放弃", "")
	if err != nil {
		redirectWithFlash(w, r, "/queue?status=uncertain", "", "操作失败: "+security.RedactString(err.Error()))
		return
	}
	if !ok {
		redirectWithFlash(w, r, "/queue", "", "该记录状态已变化（可能已自动完成），未执行覆盖")
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "uncertain_abandoned", "queue", "admin", "msg_id="+id)
	redirectWithFlash(w, r, "/queue", "已将该待核对任务标记为失败（保留本地数据）", "")
}

func (s *Server) handleSystemBackup(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	path, err := s.store.CreateConsistentBackup(r.Context(), s.cfg.StagingDir(), s.cfg.BackupsDir(), 10)
	if err != nil {
		redirectWithFlash(w, r, "/queue#security", "", "生成一致性备份失败: "+security.RedactString(err.Error()))
		return
	}
	_ = s.store.AddAuditEvent(r.Context(), "backup_created", "system", "admin", "file="+filepath.Base(path))
	redirectWithFlash(w, r, "/queue#security", "已生成 VACUUM INTO 一致性备份快照："+filepath.Base(path), "")
}

func (s *Server) handleSystemPassword(w http.ResponseWriter, r *http.Request, sess *storage.Session) {
	cur := r.FormValue("current_password")
	next := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")
	if next != confirm {
		redirectWithFlash(w, r, "/queue#security", "", "两次输入的新密码不一致")
		return
	}
	if len(next) < 8 {
		redirectWithFlash(w, r, "/queue#security", "", "新密码长度至少为 8 位")
		return
	}
	admin, err := s.store.GetAdminUser(r.Context())
	if err != nil {
		redirectWithFlash(w, r, "/queue#security", "", "读取管理员信息失败")
		return
	}
	ok, err := security.VerifyPassword(cur, admin.PasswordHash)
	if err != nil || !ok {
		redirectWithFlash(w, r, "/queue#security", "", "当前密码不正确")
		return
	}
	newHash, err := security.HashPassword(next)
	if err != nil {
		redirectWithFlash(w, r, "/queue#security", "", "密码哈希失败: "+err.Error())
		return
	}
	if err := s.store.UpdateAdminPassword(r.Context(), newHash); err != nil {
		redirectWithFlash(w, r, "/queue#security", "", "更新密码失败: "+err.Error())
		return
	}
	_ = s.store.DeleteOtherSessions(r.Context(), sess.ID)
	_ = s.store.AddAuditEvent(r.Context(), "admin_password_changed", "web", "admin", "other sessions revoked")
	redirectWithFlash(w, r, "/queue#security", "管理员密码已更新，其他历史会话已自动注销", "")
}

func isAllowedRouteChoice(route string) bool {
	switch route {
	case "", "auto", core.RouteDailyInbox, core.RouteTodos, core.RouteBookmarks, core.RouteArticles:
		return true
	default:
		return false
	}
}

func (s *Server) uploadLimitForKind(rt config.RuntimeSettings, kind string) int64 {
	switch kind {
	case storage.MediaVideo:
		if rt.MaxVideoBytes > 0 {
			return rt.MaxVideoBytes
		}
		return 50 << 20
	case storage.MediaVoice:
		if s.cfg != nil && s.cfg.MaxVoiceBytes > 0 {
			return s.cfg.MaxVoiceBytes
		}
		return 5 << 20
	default:
		if rt.MaxFileBytes > 0 {
			return rt.MaxFileBytes
		}
		return 25 << 20
	}
}

func classifyUploadKind(filename string) string {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp":
		return storage.MediaImage
	case ".mp4", ".mov", ".webm":
		return storage.MediaVideo
	case ".wav", ".mp3", ".ogg", ".m4a", ".silk":
		return storage.MediaVoice
	default:
		return storage.MediaFile
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
