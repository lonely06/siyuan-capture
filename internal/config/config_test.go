package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvAndSecretFiles(t *testing.T) {
	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "siyuan_token")
	keyFile := filepath.Join(tmp, "master_key")
	tgTokFile := filepath.Join(tmp, "telegram_token")
	_ = os.WriteFile(tokFile, []byte("  secret_tok_from_file \n"), 0o600)
	_ = os.WriteFile(keyFile, []byte("master_key_from_file\n"), 0o600)
	_ = os.WriteFile(tgTokFile, []byte("123456789:AAH_tg_token_from_file\n"), 0o600)

	t.Setenv("SIYUAN_CAPTURE_BIND_ADDR", "127.0.0.1:9090")
	t.Setenv("SIYUAN_CAPTURE_DATA_DIR", tmp)
	t.Setenv("SIYUAN_CAPTURE_SIYUAN_URL", "http://siyuan:6806/")
	t.Setenv("SIYUAN_CAPTURE_SIYUAN_TOKEN_FILE", tokFile)
	t.Setenv("SIYUAN_CAPTURE_TELEGRAM_TOKEN_FILE", tgTokFile)
	t.Setenv("SIYUAN_CAPTURE_TELEGRAM_PROXY", "socks5://127.0.0.1:1080")
	t.Setenv("SIYUAN_CAPTURE_MASTER_KEY_FILE", keyFile)
	t.Setenv("SIYUAN_CAPTURE_MAX_VIDEO_BYTES", "62914560")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.BindAddr != "127.0.0.1:9090" {
		t.Fatalf("unexpected BindAddr: %s", cfg.BindAddr)
	}
	if cfg.SiYuanURL != "http://siyuan:6806" {
		t.Fatalf("trailing slash should be trimmed: %s", cfg.SiYuanURL)
	}
	if cfg.SiYuanToken != "secret_tok_from_file" || !cfg.SiYuanTokenFromEnv {
		t.Fatalf("expected SiYuanToken from _FILE secret, got %q fromEnv=%v", cfg.SiYuanToken, cfg.SiYuanTokenFromEnv)
	}
	if cfg.TelegramToken != "123456789:AAH_tg_token_from_file" || !cfg.TelegramTokenFromEnv {
		t.Fatalf("expected TelegramToken from _FILE secret, got %q fromEnv=%v", cfg.TelegramToken, cfg.TelegramTokenFromEnv)
	}
	if cfg.TelegramProxy != "socks5://127.0.0.1:1080" || !cfg.TelegramProxyFromEnv {
		t.Fatalf("expected TelegramProxy from env, got %q fromEnv=%v", cfg.TelegramProxy, cfg.TelegramProxyFromEnv)
	}
	if cfg.MasterKey != "master_key_from_file" {
		t.Fatalf("expected MasterKey from _FILE secret, got %q", cfg.MasterKey)
	}
	if cfg.MaxVideoBytes != 62914560 {
		t.Fatalf("unexpected MaxVideoBytes: %d", cfg.MaxVideoBytes)
	}
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	for _, d := range []string{cfg.DataDir, cfg.StagingDir(), cfg.BackupsDir()} {
		info, err := os.Stat(d)
		if err != nil || !info.IsDir() {
			t.Fatalf("expected dir %s to exist", d)
		}
	}
}
