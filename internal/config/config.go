package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	AppName    = "siyuan-capture"
	AppVersion = "0.1.0"
)

// Config holds static process configuration loaded from environment variables and *_FILE secrets.
type Config struct {
	BindAddr          string
	DataDir           string
	Timezone          string
	AdminPassword     string
	AdminPasswordHash string
	SiYuanURL            string
	SiYuanToken          string
	SiYuanTokenFromEnv   bool
	SiYuanCACertFile     string
	TelegramToken        string
	TelegramTokenFromEnv bool
	TelegramProxy        string
	TelegramProxyFromEnv bool
	MasterKey            string
	SecureCookie      bool
	LogLevel          string

	// Quotas and limits
	MaxImageBytes     int64
	MaxFileBytes      int64
	MaxVoiceBytes     int64
	MaxVideoBytes     int64
	MaxStagingBytes   int64
	MaxPendingQueue   int
	LongTextThreshold int
	StagingRetention  time.Duration
}

// RuntimeSettings holds mutable runtime configuration persisted in SQLite settings table.
type RuntimeSettings struct {
	SiYuanURL           string
	SiYuanToken         string // Only stored in DB if not injected via env/secret file
	SiYuanTokenFromEnv  bool
	NotebookID          string
	NotebookName        string
	InboxRoot           string
	DailySubPath        string
	BookmarksSubPath    string
	TodosSubPath        string
	AttachmentsSubPath  string
	ArticlesSubPath     string
	Timezone            string
	LongTextThreshold   int
	MaxFileBytes        int64
	MaxVideoBytes       int64
	MaxStagingBytes     int64
	AutoCreateDocs      bool
	InboxInitialized    bool
	RouteMediaToDaily   bool
}

// DefaultRuntimeSettings returns the default SiYuan capture organization rules.
func DefaultRuntimeSettings(cfg *Config) RuntimeSettings {
	tz := "Asia/Shanghai"
	longThreshold := 800
	maxFile := int64(25 << 20)
	maxVideo := int64(50 << 20)
	maxStaging := int64(1 << 30)
	siyuanURL := ""
	siyuanToken := ""
	tokenFromEnv := false

	if cfg != nil {
		if cfg.Timezone != "" {
			tz = cfg.Timezone
		}
		if cfg.LongTextThreshold > 0 {
			longThreshold = cfg.LongTextThreshold
		}
		if cfg.MaxFileBytes > 0 {
			maxFile = cfg.MaxFileBytes
		}
		if cfg.MaxVideoBytes > 0 {
			maxVideo = cfg.MaxVideoBytes
		}
		if cfg.MaxStagingBytes > 0 {
			maxStaging = cfg.MaxStagingBytes
		}
		siyuanURL = cfg.SiYuanURL
		siyuanToken = cfg.SiYuanToken
		tokenFromEnv = cfg.SiYuanTokenFromEnv
	}

	return RuntimeSettings{
		SiYuanURL:          siyuanURL,
		SiYuanToken:        siyuanToken,
		SiYuanTokenFromEnv: tokenFromEnv,
		InboxRoot:          "收集箱",
		DailySubPath:       "随手记录",
		BookmarksSubPath:   "网页收藏",
		TodosSubPath:       "待办事项",
		AttachmentsSubPath: "附件收集",
		ArticlesSubPath:    "长文记录",
		Timezone:           tz,
		LongTextThreshold:  longThreshold,
		MaxFileBytes:       maxFile,
		MaxVideoBytes:      maxVideo,
		MaxStagingBytes:    maxStaging,
		AutoCreateDocs:     true,
		InboxInitialized:   false,
		RouteMediaToDaily:  true,
	}
}

// Load reads Config from environment variables and *_FILE secret files.
func Load() (*Config, error) {
	cfg := &Config{
		BindAddr:          envOrDefault("SIYUAN_CAPTURE_BIND_ADDR", "0.0.0.0:8090"),
		DataDir:           envOrDefault("SIYUAN_CAPTURE_DATA_DIR", "/data"),
		Timezone:          envOrDefault("SIYUAN_CAPTURE_TZ", envOrDefault("TZ", "Asia/Shanghai")),
		SiYuanURL:         strings.TrimRight(strings.TrimSpace(os.Getenv("SIYUAN_CAPTURE_SIYUAN_URL")), "/"),
		SiYuanCACertFile:  strings.TrimSpace(os.Getenv("SIYUAN_CAPTURE_SIYUAN_CA_CERT_FILE")),
		LogLevel:          strings.ToLower(envOrDefault("SIYUAN_CAPTURE_LOG_LEVEL", "info")),
		MaxImageBytes:     envInt64("SIYUAN_CAPTURE_MAX_IMAGE_BYTES", 25<<20),
		MaxFileBytes:      envInt64("SIYUAN_CAPTURE_MAX_FILE_BYTES", 25<<20),
		MaxVoiceBytes:     envInt64("SIYUAN_CAPTURE_MAX_VOICE_BYTES", 5<<20),
		MaxVideoBytes:     envInt64("SIYUAN_CAPTURE_MAX_VIDEO_BYTES", 50<<20),
		MaxStagingBytes:   envInt64("SIYUAN_CAPTURE_MAX_STAGING_BYTES", 1<<30),
		MaxPendingQueue:   int(envInt64("SIYUAN_CAPTURE_MAX_PENDING_QUEUE", 1000)),
		LongTextThreshold: int(envInt64("SIYUAN_CAPTURE_LONG_TEXT_THRESHOLD", 800)),
		StagingRetention:  time.Duration(envInt64("SIYUAN_CAPTURE_STAGING_RETENTION_HOURS", 24)) * time.Hour,
		SecureCookie:      envBool("SIYUAN_CAPTURE_SECURE_COOKIE", false),
	}

	var err error
	if cfg.AdminPassword, err = envOrFile("SIYUAN_CAPTURE_ADMIN_PASSWORD"); err != nil {
		return nil, err
	}
	if cfg.AdminPasswordHash, err = envOrFile("SIYUAN_CAPTURE_ADMIN_PASSWORD_HASH"); err != nil {
		return nil, err
	}
	if cfg.SiYuanToken, err = envOrFile("SIYUAN_CAPTURE_SIYUAN_TOKEN"); err != nil {
		return nil, err
	}
	cfg.SiYuanTokenFromEnv = cfg.SiYuanToken != ""

	if cfg.TelegramToken, err = envOrFile("SIYUAN_CAPTURE_TELEGRAM_TOKEN"); err != nil {
		return nil, err
	}
	cfg.TelegramTokenFromEnv = cfg.TelegramToken != ""

	if cfg.TelegramProxy, err = envOrFile("SIYUAN_CAPTURE_TELEGRAM_PROXY"); err != nil {
		return nil, err
	}
	cfg.TelegramProxyFromEnv = cfg.TelegramProxy != ""

	if cfg.MasterKey, err = envOrFile("SIYUAN_CAPTURE_MASTER_KEY"); err != nil {
		return nil, err
	}

	// Validate timezone early
	if _, err := time.LoadLocation(cfg.Timezone); err != nil {
		cfg.Timezone = "Asia/Shanghai"
	}

	return cfg, nil
}

// DBPath returns the SQLite database file path.
func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, "capture.db")
}

// LockPath returns the exclusive single-instance lock file path.
func (c *Config) LockPath() string {
	return filepath.Join(c.DataDir, "capture.lock")
}

// StagingDir returns the media staging directory path.
func (c *Config) StagingDir() string {
	return filepath.Join(c.DataDir, "staging")
}

// BackupsDir returns the consistent snapshot backups directory path.
func (c *Config) BackupsDir() string {
	return filepath.Join(c.DataDir, "backups")
}

// EnsureDirs creates required data subdirectories with 0700 permissions.
func (c *Config) EnsureDirs() error {
	dirs := []string{c.DataDir, c.StagingDir(), c.BackupsDir()}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("create dir %s: %w", d, err)
		}
		_ = os.Chmod(d, 0o700)
	}
	return nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envOrFile(key string) (string, error) {
	if filePath := strings.TrimSpace(os.Getenv(key + "_FILE")); filePath != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read secret file for %s_FILE: %w", key, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(os.Getenv(key)), nil
}

func envInt64(key string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func envBool(key string, def bool) bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if raw == "" {
		return def
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
