package media

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lonely06/siyuan-capture/internal/security"
)

// ErrStagingQuotaExceeded indicates /data/staging has reached its configured disk cap.
var ErrStagingQuotaExceeded = errors.New("staging directory disk quota exceeded")

// StageRequest describes an inbound media download & staging operation.
type StageRequest struct {
	URL          string
	Kind         string // image, file, voice, video
	OriginalName string
	AESKey       []byte // nil means plaintext
	ExpectedMD5  string // optional hex MD5 check after decryption
	MaxBytes     int64
	DurationMS   int
	Transcript   string
	HTTPClient   *http.Client      // 可选渠道隔离客户端（如 Telegram 独立代理连接池）
	ValidateURL  func(string) error // 可选渠道 URL 白名单校验器（默认使用微信白名单）
}

// StagedFile holds verified metadata for a file saved safely under /data/staging/.
type StagedFile struct {
	OriginalName    string
	StoredFilename  string
	MimeType        string
	SizeBytes       int64
	SHA256          string
	DurationMS      int
	Transcript      string
	TranscodeStatus string
	FallbackReason  string
}

// Stager downloads, decrypts, optionally transcodes (SILK->WAV), and safely stores media in /data/staging/.
type Stager struct {
	mu              sync.Mutex
	stagingDir      string
	maxStagingBytes int64
	httpClient      *http.Client
	silk            *SilkTranscoder
	validateURL     func(string) error
}

// NewStager builds a production media Stager enforcing *.weixin.qq.com SSRF allowlist,
// private-IP dial blocking, no redirects, and disk quotas.
func NewStager(stagingDir string, maxStagingBytes int64, silk *SilkTranscoder) *Stager {
	return &Stager{
		stagingDir:      filepath.Clean(stagingDir),
		maxStagingBytes: maxStagingBytes,
		httpClient:      security.NewSafeExternalHTTPClient(120 * time.Second),
		silk:            silk,
		validateURL: func(raw string) error {
			_, err := security.ValidateWeChatURL(raw)
			return err
		},
	}
}

// NewTestStager allows unit/integration tests to point downloads at local httptest servers.
func NewTestStager(stagingDir string, maxStagingBytes int64, silk *SilkTranscoder, client *http.Client) *Stager {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Stager{
		stagingDir:      filepath.Clean(stagingDir),
		maxStagingBytes: maxStagingBytes,
		httpClient:      client,
		silk:            silk,
		validateURL:     func(string) error { return nil },
	}
}

// RemoveStagedFile safely removes a staged file inside stagingDir (e.g. rolling back duplicate/failed ingests).
func (s *Stager) RemoveStagedFile(storedFilename string) {
	if s == nil || strings.TrimSpace(storedFilename) == "" {
		return
	}
	full, err := s.ResolveStagedPath(storedFilename)
	if err != nil {
		return
	}
	_ = os.Remove(full)
}

// CurrentUsageBytes sums file sizes inside /data/staging/.
func (s *Stager) CurrentUsageBytes() (int64, error) {
	entries, err := os.ReadDir(s.stagingDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total, nil
}

// StageFromURL downloads encrypted/plaintext media, enforces SSRF/size/disk quotas,
// decrypts streaming AES-128-ECB, transcodes SILK voice to WAV via wazero, and saves with a random UUID name.
func (s *Stager) StageFromURL(ctx context.Context, req StageRequest) (*StagedFile, error) {
	validator := s.validateURL
	if req.ValidateURL != nil {
		validator = req.ValidateURL
	}
	if err := validator(req.URL); err != nil {
		return nil, fmt.Errorf("blocked media url: %w", err)
	}
	if req.MaxBytes <= 0 {
		req.MaxBytes = 25 << 20
	}
	if err := os.MkdirAll(s.stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("ensure staging dir: %w", err)
	}

	usage, err := s.CurrentUsageBytes()
	if err != nil {
		return nil, fmt.Errorf("measure staging usage: %w", err)
	}
	if s.maxStagingBytes > 0 && usage >= s.maxStagingBytes {
		return nil, fmt.Errorf("%w (%d/%d bytes)", ErrStagingQuotaExceeded, usage, s.maxStagingBytes)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("create media request: %w", err)
	}
	hc := s.httpClient
	if req.HTTPClient != nil {
		hc = req.HTTPClient
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("download media: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("media CDN returned HTTP %d", resp.StatusCode)
	}
	// Reject early if Content-Length clearly exceeds quota (allow 16-byte PKCS#7 overhead).
	if resp.ContentLength > 0 && resp.ContentLength > req.MaxBytes+32 {
		return nil, fmt.Errorf("%w: content-length %d > %d", ErrPayloadTooLarge, resp.ContentLength, req.MaxBytes)
	}

	uuid, err := security.NewUUID()
	if err != nil {
		return nil, err
	}
	tmpPath := filepath.Join(s.stagingDir, uuid+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp staging file: %w", err)
	}

	written, shaHex, md5Hex, decErr := DecryptAES128ECBStream(resp.Body, f, req.AESKey, req.MaxBytes)
	closeErr := f.Close()
	if decErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("decrypt/stream media: %w", decErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, closeErr
	}

	if req.ExpectedMD5 != "" && !strings.EqualFold(strings.TrimSpace(req.ExpectedMD5), md5Hex) {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("media MD5 mismatch: got %s, expected %s", md5Hex, req.ExpectedMD5)
	}

	// 语音附件优先检查文件头：非 SILK 的标准浏览器音频（如 Telegram .ogg/.mp3/.m4a）直接落盘直通，
	// 避免把大音频整文件读入内存或触发 Wasm 沙箱；仅 SILK 或未知音频才交由 stageVoicePayload 处理。
	if req.Kind == "voice" {
		hdr := readFileHeader(tmpPath, 16)
		if !IsSilkHeader(hdr) {
			if ext, mime, ok := DetectAudioFormat(hdr); ok {
				finalName := uuid + ext
				finalPath := filepath.Join(s.stagingDir, finalName)
				s.mu.Lock()
				curUsage, usageErr := s.CurrentUsageBytes()
				if usageErr != nil {
					s.mu.Unlock()
					_ = os.Remove(tmpPath)
					return nil, fmt.Errorf("measure staging usage: %w", usageErr)
				}
				if s.maxStagingBytes > 0 && curUsage > s.maxStagingBytes {
					s.mu.Unlock()
					_ = os.Remove(tmpPath)
					return nil, fmt.Errorf("%w (%d > %d)", ErrStagingQuotaExceeded, curUsage, s.maxStagingBytes)
				}
				if err := os.Rename(tmpPath, finalPath); err != nil {
					s.mu.Unlock()
					_ = os.Remove(tmpPath)
					return nil, fmt.Errorf("finalize staged audio: %w", err)
				}
				_ = os.Chmod(finalPath, 0o600)
				s.mu.Unlock()

				origName := SanitizeFilename(req.OriginalName, ext)
				if origName == "" {
					origName = "voice-" + uuid[:8] + ext
				} else if !strings.HasSuffix(strings.ToLower(origName), ext) {
					origName = strings.TrimSuffix(origName, filepath.Ext(origName)) + ext
				}
				return &StagedFile{
					OriginalName:    origName,
					StoredFilename:  finalName,
					MimeType:        mime,
					SizeBytes:       written,
					SHA256:          shaHex,
					DurationMS:      req.DurationMS,
					Transcript:      strings.TrimSpace(req.Transcript),
					TranscodeStatus: "passthrough",
				}, nil
			}
		}
		rawVoice, readErr := os.ReadFile(tmpPath)
		_ = os.Remove(tmpPath)
		if readErr != nil {
			return nil, fmt.Errorf("read staged voice: %w", readErr)
		}
		return s.stageVoicePayload(ctx, uuid, req.OriginalName, rawVoice, req.DurationMS, req.Transcript)
	}

	// Read first 512 bytes for safe MIME/extension detection
	header := readFileHeader(tmpPath, 512)
	ext, mime := detectKindExtAndMime(req.Kind, req.OriginalName, header)
	finalName := uuid + ext
	finalPath := filepath.Join(s.stagingDir, finalName)

	s.mu.Lock()
	curUsage, usageErr := s.CurrentUsageBytes()
	if usageErr != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("measure staging usage: %w", usageErr)
	}
	// tmpPath is already inside stagingDir so curUsage includes its bytes; reject only if total exceeds cap.
	if s.maxStagingBytes > 0 && curUsage > s.maxStagingBytes {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("%w (%d > %d)", ErrStagingQuotaExceeded, curUsage, s.maxStagingBytes)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		s.mu.Unlock()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("finalize staged file: %w", err)
	}
	_ = os.Chmod(finalPath, 0o600)
	s.mu.Unlock()

	origName := SanitizeFilename(req.OriginalName, ext)
	if origName == "" {
		origName = req.Kind + "-" + uuid[:8] + ext
	}

	return &StagedFile{
		OriginalName:    origName,
		StoredFilename:  finalName,
		MimeType:        mime,
		SizeBytes:       written,
		SHA256:          shaHex,
		DurationMS:      req.DurationMS,
		Transcript:      strings.TrimSpace(req.Transcript),
		TranscodeStatus: "none",
	}, nil
}

func (s *Stager) stageVoicePayload(ctx context.Context, uuid, rawOrigName string, rawVoice []byte, durationMS int, transcript string) (*StagedFile, error) {
	var result VoiceTranscodeResult
	if s.silk != nil {
		result = s.silk.ProcessVoice(ctx, rawVoice)
	} else if ext, mime, ok := DetectAudioFormat(rawVoice); ok {
		result = VoiceTranscodeResult{
			Data:      rawVoice,
			Extension: ext,
			MimeType:  mime,
			Status:    "passthrough",
		}
	} else {
		result = VoiceTranscodeResult{
			Data:           rawVoice,
			Extension:      ".silk",
			MimeType:       "application/octet-stream",
			Status:         "fallback_silk",
			FallbackReason: "silk transcoder unavailable",
		}
	}

	finalName := uuid + result.Extension
	finalPath := filepath.Join(s.stagingDir, finalName)

	// Re-check disk quota AFTER WAV expansion under lock so expanded PCM/WAV cannot bypass maxStagingBytes.
	s.mu.Lock()
	usage, err := s.CurrentUsageBytes()
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("measure staging usage: %w", err)
	}
	if s.maxStagingBytes > 0 && usage+int64(len(result.Data)) > s.maxStagingBytes {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w (%d+%d > %d)", ErrStagingQuotaExceeded, usage, len(result.Data), s.maxStagingBytes)
	}
	if err := os.WriteFile(finalPath, result.Data, 0o600); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("write voice output: %w", err)
	}
	s.mu.Unlock()

	sum := sha256.Sum256(result.Data)
	dur := durationMS
	if dur <= 0 && result.DurationMS > 0 {
		dur = result.DurationMS
	}
	origName := SanitizeFilename(rawOrigName, result.Extension)
	if origName == "" {
		origName = "voice-" + uuid[:8] + result.Extension
	} else if !strings.HasSuffix(strings.ToLower(origName), result.Extension) {
		origName = strings.TrimSuffix(origName, filepath.Ext(origName)) + result.Extension
	}
	return &StagedFile{
		OriginalName:    origName,
		StoredFilename:  finalName,
		MimeType:        result.MimeType,
		SizeBytes:       int64(len(result.Data)),
		SHA256:          hex.EncodeToString(sum[:]),
		DurationMS:      dur,
		Transcript:      strings.TrimSpace(transcript),
		TranscodeStatus: result.Status,
		FallbackReason:  result.FallbackReason,
	}, nil
}

// StageFromBytes stages local/in-memory bytes (e.g. from web upload) safely under /data/staging/.
// Audio uploads (kind == "voice") also go through SILK transcode / standard-audio passthrough handling.
func (s *Stager) StageFromBytes(ctx context.Context, kind, origName string, data []byte, maxBytes int64) (*StagedFile, error) {
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, ErrPayloadTooLarge
	}
	if err := os.MkdirAll(s.stagingDir, 0o700); err != nil {
		return nil, err
	}
	uuid, err := security.NewUUID()
	if err != nil {
		return nil, err
	}
	if kind == "voice" {
		return s.stageVoicePayload(ctx, uuid, origName, data, 0, "")
	}

	header := data
	if len(header) > 512 {
		header = header[:512]
	}
	ext, mime := detectKindExtAndMime(kind, origName, header)
	finalName := uuid + ext
	finalPath := filepath.Join(s.stagingDir, finalName)

	s.mu.Lock()
	usage, err := s.CurrentUsageBytes()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.maxStagingBytes > 0 && usage+int64(len(data)) > s.maxStagingBytes {
		s.mu.Unlock()
		return nil, ErrStagingQuotaExceeded
	}
	if err := os.WriteFile(finalPath, data, 0o600); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	sum := sha256.Sum256(data)
	cleanOrig := SanitizeFilename(origName, ext)
	if cleanOrig == "" {
		cleanOrig = kind + "-" + uuid[:8] + ext
	}
	return &StagedFile{
		OriginalName:    cleanOrig,
		StoredFilename:  finalName,
		MimeType:        mime,
		SizeBytes:       int64(len(data)),
		SHA256:          hex.EncodeToString(sum[:]),
		TranscodeStatus: "none",
	}, nil
}

// ResolveStagedPath validates that storedFilename stays strictly inside stagingDir (anti path-traversal).
func (s *Stager) ResolveStagedPath(storedFilename string) (string, error) {
	base := filepath.Base(strings.TrimSpace(storedFilename))
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return "", errors.New("invalid staged filename")
	}
	full := filepath.Join(s.stagingDir, base)
	clean := filepath.Clean(full)
	if filepath.Dir(clean) != s.stagingDir {
		return "", errors.New("path traversal blocked")
	}
	return clean, nil
}

// SanitizeFilename strips directory traversal, control chars, quotes, and Markdown link breakers.
func SanitizeFilename(raw, fallbackExt string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Replace Windows and Unix separators before taking basename
	s = strings.ReplaceAll(s, "\\", "/")
	s = filepath.Base(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == '"' || r == '\'' ||
			r == '[' || r == ']' || r == '(' || r == ')' || r == '<' || r == '>' || r == '|' || r == ':' {
			b.WriteRune('_')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Trim(b.String(), ". ")
	if out == "" || out == "." || out == ".." {
		return ""
	}
	runes := []rune(out)
	if len(runes) > 120 {
		ext := filepath.Ext(out)
		base := strings.TrimSuffix(out, ext)
		baseRunes := []rune(base)
		if len(baseRunes) > 100 {
			base = string(baseRunes[:100])
		}
		out = base + ext
	}
	if filepath.Ext(out) == "" && fallbackExt != "" {
		out += fallbackExt
	}
	return out
}

func readFileHeader(path string, n int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, _ := io.ReadFull(f, buf)
	return buf[:readN]
}

func detectKindExtAndMime(kind, origName string, header []byte) (ext, mime string) {
	switch kind {
	case "image":
		if len(header) >= 8 && bytes.Equal(header[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			return ".png", "image/png"
		}
		if len(header) >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF {
			return ".jpg", "image/jpeg"
		}
		if len(header) >= 6 && (bytes.HasPrefix(header, []byte("GIF87a")) || bytes.HasPrefix(header, []byte("GIF89a"))) {
			return ".gif", "image/gif"
		}
		if len(header) >= 12 && bytes.Equal(header[0:4], []byte("RIFF")) && bytes.Equal(header[8:12], []byte("WEBP")) {
			return ".webp", "image/webp"
		}
		return ".jpg", "image/jpeg"
	case "video":
		return ".mp4", "video/mp4"
	case "voice":
		if e, m, ok := DetectAudioFormat(header); ok {
			return e, m
		}
		return ".silk", "application/octet-stream"
	default:
		ext = strings.ToLower(filepath.Ext(SanitizeFilename(origName, "")))
		if len(ext) > 12 || strings.ContainsAny(ext, " /\\") {
			ext = ""
		}
		if ext == "" {
			ext = ".bin"
		}
		detected := "application/octet-stream"
		if len(header) > 0 {
			detected = http.DetectContentType(header)
		}
		return ext, detected
	}
}
