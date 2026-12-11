package storage

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lonely06/siyuan-capture/internal/config"
	"github.com/lonely06/siyuan-capture/internal/security"
	_ "modernc.org/sqlite"
)

// sqlTimeFormat uses fixed-width 9-digit UTC nanoseconds so SQLite lexicographical TEXT comparisons
// (<=, >=, ORDER BY) are always strictly chronological without variable-length RFC3339Nano inversion.
const sqlTimeFormat = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string {
	return t.UTC().Format(sqlTimeFormat)
}

// Store manages the single-writer SQLite WAL database for siyuan-capture.
type Store struct {
	db      *sql.DB
	secrets *security.SecretBox
	writeMu sync.Mutex
}

// Open initializes SQLite in WAL mode with strict pragmas, single writer connection, and migrations.
func Open(ctx context.Context, dbPath string, secrets *security.SecretBox) (*Store, error) {
	if secrets == nil {
		var err error
		secrets, err = security.NewSecretBox("")
		if err != nil {
			return nil, err
		}
	}

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}

	escapedPath := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(dbPath)
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", escapedPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single write connection eliminates SQLITE_BUSY write-lock contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	if err := runMigrations(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	_ = os.Chmod(dbPath, 0o600)

	return &Store{
		db:      db,
		secrets: secrets,
	}, nil
}

// Ping verifies local SQLite readability for /health/live.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

// Close checkpoints the WAL cleanly and closes the database connection.
func (s *Store) Close(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.db == nil {
		return nil
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	err := s.db.Close()
	s.db = nil
	return err
}

// HasMasterKey reports whether credentials stored in SQLite are encrypted with an external MASTER_KEY.
func (s *Store) HasMasterKey() bool {
	return s.secrets.HasMasterKey()
}

// EnsureAdminUser initializes the singleton admin password on first startup.
// If a password already exists in SQLite, it leaves it untouched and returns ("", nil).
// If no password exists and no env password/hash is provided, it generates a one-time bootstrap
// password, stores its Argon2id hash with must_change_password=1, and returns the plaintext ONCE.
func (s *Store) EnsureAdminUser(ctx context.Context, envPlain, envHash string) (bootstrapPlain string, err error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE id = 1`).Scan(&count); err != nil {
		return "", fmt.Errorf("check admin_users: %w", err)
	}
	if count > 0 {
		return "", nil
	}

	var hash string
	mustChange := 0
	switch {
	case envHash != "":
		if err := security.ValidatePasswordHash(envHash); err != nil {
			return "", fmt.Errorf("invalid SIYUAN_CAPTURE_ADMIN_PASSWORD_HASH (in compose.yaml remember to escape $ as $$): %w", err)
		}
		hash = envHash
	case envPlain != "":
		hash, err = security.HashPassword(envPlain)
		if err != nil {
			return "", fmt.Errorf("hash env admin password: %w", err)
		}
	default:
		bootstrapPlain, err = security.GenerateBootstrapPassword()
		if err != nil {
			return "", err
		}
		hash, err = security.HashPassword(bootstrapPlain)
		if err != nil {
			return "", fmt.Errorf("hash bootstrap password: %w", err)
		}
		mustChange = 1
	}

	now := formatTime(time.Now())
	_, err = s.db.ExecContext(ctx, `
INSERT INTO admin_users(id, username, password_hash, must_change_password, updated_at)
VALUES (1, 'admin', ?, ?, ?)`, hash, mustChange, now)
	if err != nil {
		return "", fmt.Errorf("insert admin user: %w", err)
	}
	return bootstrapPlain, nil
}

// GetAdminUser fetches the singleton administrator record.
func (s *Store) GetAdminUser(ctx context.Context) (*AdminUser, error) {
	var u AdminUser
	var mustChange int
	var updatedStr string
	err := s.db.QueryRowContext(ctx, `
SELECT username, password_hash, must_change_password, updated_at
FROM admin_users WHERE id = 1`).Scan(&u.Username, &u.PasswordHash, &mustChange, &updatedStr)
	if err != nil {
		return nil, err
	}
	u.MustChangePassword = mustChange == 1
	u.UpdatedAt = parseTime(updatedStr)
	return &u, nil
}

// UpdateAdminPassword updates the admin Argon2id hash and clears must_change_password.
func (s *Store) UpdateAdminPassword(ctx context.Context, newPasswordHash string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
UPDATE admin_users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = 1`,
		newPasswordHash, now)
	return err
}

// CreateSession stores a newly minted 256-bit web session and bound CSRF token.
func (s *Store) CreateSession(ctx context.Context, ttl time.Duration) (*Session, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	sid, err := security.NewRandomHex(32)
	if err != nil {
		return nil, err
	}
	csrf, err := security.NewRandomHex(32)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)

	_, err = s.db.ExecContext(ctx, `
INSERT INTO sessions(id, csrf_token, created_at, last_seen_at, expires_at)
VALUES (?, ?, ?, ?, ?)`,
		sid, csrf, formatTime(now), formatTime(now), formatTime(exp))
	if err != nil {
		return nil, err
	}
	return &Session{
		ID:         sid,
		CSRFToken:  csrf,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  exp,
	}, nil
}

// GetSession retrieves a valid, non-expired session and checks idle timeout.
func (s *Store) GetSession(ctx context.Context, id string, idleTimeout time.Duration) (*Session, error) {
	var sess Session
	var createdStr, lastSeenStr, expStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, csrf_token, created_at, last_seen_at, expires_at
FROM sessions WHERE id = ?`, id).Scan(&sess.ID, &sess.CSRFToken, &createdStr, &lastSeenStr, &expStr)
	if err != nil {
		return nil, err
	}
	sess.CreatedAt = parseTime(createdStr)
	sess.LastSeenAt = parseTime(lastSeenStr)
	sess.ExpiresAt = parseTime(expStr)

	now := time.Now().UTC()
	if now.After(sess.ExpiresAt) || (idleTimeout > 0 && now.Sub(sess.LastSeenAt) > idleTimeout) {
		_ = s.DeleteSession(ctx, id)
		return nil, sql.ErrNoRows
	}

	// Refresh last_seen_at at most once per minute to avoid write churn.
	if now.Sub(sess.LastSeenAt) > time.Minute {
		s.writeMu.Lock()
		_, _ = s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id = ?`, formatTime(now), id)
		s.writeMu.Unlock()
		sess.LastSeenAt = now
	}
	return &sess, nil
}

// DeleteSession invalidates a session on logout.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteOtherSessions revokes all sessions except keepID (used after password change).
func (s *Store) DeleteOtherSessions(ctx context.Context, keepID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id <> ?`, keepID)
	return err
}

// PruneExpiredSessions cleans up expired and idle-timed-out web sessions.
func (s *Store) PruneExpiredSessions(ctx context.Context, idleTimeout time.Duration) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := time.Now().UTC()
	nowStr := formatTime(now)
	var (
		res sql.Result
		err error
	)
	if idleTimeout > 0 {
		idleCutoff := formatTime(now.Add(-idleTimeout))
		res, err = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?`, nowStr, idleCutoff)
	} else {
		res, err = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, nowStr)
	}
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// LoadRuntimeSettings merges defaults, SQLite persisted settings, and env secret overrides.
func (s *Store) LoadRuntimeSettings(ctx context.Context, baseCfg *config.Config) (config.RuntimeSettings, error) {
	rt := config.DefaultRuntimeSettings(baseCfg)

	rows, err := s.db.QueryContext(ctx, `SELECT key, value, is_secret FROM settings`)
	if err != nil {
		return rt, fmt.Errorf("query settings: %w", err)
	}
	defer rows.Close()

	vals := make(map[string]string)
	for rows.Next() {
		var k, v string
		var isSecret int
		if err := rows.Scan(&k, &v, &isSecret); err != nil {
			return rt, err
		}
		if isSecret == 1 {
			opened, err := s.secrets.Open("setting:"+k, v)
			if err != nil {
				return rt, fmt.Errorf("decrypt setting %s: %w", k, err)
			}
			vals[k] = opened
		} else {
			vals[k] = v
		}
	}
	if err := rows.Err(); err != nil {
		return rt, err
	}

	if v := strings.TrimSpace(vals["siyuan_url"]); v != "" {
		rt.SiYuanURL = strings.TrimRight(v, "/")
	}
	// Env/Secret-injected SiYuan token always takes precedence and is never written to DB.
	if baseCfg != nil && baseCfg.SiYuanTokenFromEnv {
		rt.SiYuanToken = baseCfg.SiYuanToken
		rt.SiYuanTokenFromEnv = true
	} else if v := strings.TrimSpace(vals["siyuan_token"]); v != "" {
		rt.SiYuanToken = v
	}
	if v := strings.TrimSpace(vals["notebook_id"]); v != "" {
		rt.NotebookID = v
	}
	if v := strings.TrimSpace(vals["notebook_name"]); v != "" {
		rt.NotebookName = v
	}
	if v := strings.TrimSpace(vals["inbox_root"]); v != "" {
		rt.InboxRoot = v
	}
	if v := strings.TrimSpace(vals["daily_subpath"]); v != "" {
		rt.DailySubPath = v
	}
	if v := strings.TrimSpace(vals["bookmarks_subpath"]); v != "" {
		rt.BookmarksSubPath = v
	}
	if v := strings.TrimSpace(vals["todos_subpath"]); v != "" {
		rt.TodosSubPath = v
	}
	if v := strings.TrimSpace(vals["attachments_subpath"]); v != "" {
		rt.AttachmentsSubPath = v
	}
	if v := strings.TrimSpace(vals["articles_subpath"]); v != "" {
		rt.ArticlesSubPath = v
	}
	if v := strings.TrimSpace(vals["timezone"]); v != "" {
		if _, err := time.LoadLocation(v); err == nil {
			rt.Timezone = v
		}
	}
	if v, err := strconv.Atoi(vals["long_text_threshold"]); err == nil && v >= 100 {
		rt.LongTextThreshold = v
	}
	if v, err := strconv.ParseInt(vals["max_file_bytes"], 10, 64); err == nil && v > 0 {
		rt.MaxFileBytes = v
	}
	if v, err := strconv.ParseInt(vals["max_video_bytes"], 10, 64); err == nil && v > 0 {
		rt.MaxVideoBytes = v
	}
	if v, err := strconv.ParseInt(vals["max_staging_bytes"], 10, 64); err == nil && v > 0 {
		rt.MaxStagingBytes = v
	}
	if v, ok := vals["auto_create_docs"]; ok {
		rt.AutoCreateDocs = v == "1" || strings.EqualFold(v, "true")
	}
	if v, ok := vals["inbox_initialized"]; ok {
		rt.InboxInitialized = v == "1" || strings.EqualFold(v, "true")
	}
	if v, ok := vals["route_media_to_daily"]; ok {
		rt.RouteMediaToDaily = v == "1" || strings.EqualFold(v, "true")
	}

	return rt, nil
}

// SaveRuntimeSettings persists mutable settings in a single transaction.
// If updateToken is false or tokenFromEnv is true, the stored siyuan_token is preserved untouched.
func (s *Store) SaveRuntimeSettings(ctx context.Context, rt config.RuntimeSettings, updateToken bool, tokenFromEnv bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := formatTime(time.Now())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	upsert := func(key, value string, isSecret bool) error {
		stored := value
		secretFlag := 0
		if isSecret {
			secretFlag = 1
			var sealErr error
			stored, sealErr = s.secrets.Seal("setting:"+key, value)
			if sealErr != nil {
				return sealErr
			}
		}
		_, execErr := tx.ExecContext(ctx, `
INSERT INTO settings(key, value, is_secret, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    is_secret = excluded.is_secret,
    updated_at = excluded.updated_at`, key, stored, secretFlag, now)
		return execErr
	}

	pairs := map[string]string{
		"siyuan_url":           strings.TrimRight(strings.TrimSpace(rt.SiYuanURL), "/"),
		"notebook_id":          strings.TrimSpace(rt.NotebookID),
		"notebook_name":        strings.TrimSpace(rt.NotebookName),
		"inbox_root":           strings.TrimSpace(rt.InboxRoot),
		"daily_subpath":        strings.TrimSpace(rt.DailySubPath),
		"bookmarks_subpath":    strings.TrimSpace(rt.BookmarksSubPath),
		"todos_subpath":        strings.TrimSpace(rt.TodosSubPath),
		"attachments_subpath":  strings.TrimSpace(rt.AttachmentsSubPath),
		"articles_subpath":     strings.TrimSpace(rt.ArticlesSubPath),
		"timezone":             strings.TrimSpace(rt.Timezone),
		"long_text_threshold":  strconv.Itoa(rt.LongTextThreshold),
		"max_file_bytes":       strconv.FormatInt(rt.MaxFileBytes, 10),
		"max_video_bytes":      strconv.FormatInt(rt.MaxVideoBytes, 10),
		"max_staging_bytes":    strconv.FormatInt(rt.MaxStagingBytes, 10),
		"auto_create_docs":     boolToStr(rt.AutoCreateDocs),
		"inbox_initialized":    boolToStr(rt.InboxInitialized),
		"route_media_to_daily": boolToStr(rt.RouteMediaToDaily),
	}
	for k, v := range pairs {
		if err := upsert(k, v, false); err != nil {
			return err
		}
	}
	if updateToken && !tokenFromEnv && strings.TrimSpace(rt.SiYuanToken) != "" {
		if err := upsert("siyuan_token", strings.TrimSpace(rt.SiYuanToken), true); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AddAuditEvent inserts a sanitized audit event.
func (s *Store) AddAuditEvent(ctx context.Context, eventType, channel, actorHash, detail string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
INSERT INTO audit_events(event_type, channel, actor_hash, detail, created_at)
VALUES (?, ?, ?, ?, ?)`, eventType, channel, actorHash, security.RedactString(detail), now)
	return err
}

// ListAuditEvents returns the latest N audit events.
func (s *Store) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, event_type, channel, actor_hash, detail, created_at
FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var ts string
		if err := rows.Scan(&e.ID, &e.EventType, &e.Channel, &e.ActorHash, &e.Detail, &ts); err != nil {
			return nil, err
		}
		e.CreatedAt = parseTime(ts)
		events = append(events, e)
	}
	return events, rows.Err()
}

// CreateConsistentBackup executes SQLite VACUUM INTO to create a transactionally consistent
// snapshot without copying active WAL files, bundles pending/uncompleted staging files into a
// 0600 .tar.gz archive under backupDir, and rotates old archives keeping keepCount latest.
func (s *Store) CreateConsistentBackup(ctx context.Context, stagingDir, backupDir string, keepCount int) (string, error) {
	if keepCount <= 0 {
		keepCount = 10
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	randSuffix, err := security.NewRandomHex(4)
	if err != nil {
		return "", fmt.Errorf("generate backup suffix: %w", err)
	}
	tmpDBPath := filepath.Join(backupDir, fmt.Sprintf(".tmp-snapshot-%s-%s.db", stamp, randSuffix))
	_ = os.Remove(tmpDBPath)
	defer func() { _ = os.Remove(tmpDBPath) }()

	// Collect active staging files and run VACUUM INTO under write lock.
	var stagingFiles []string
	funcErr := func() error {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()

		escaped := strings.ReplaceAll(tmpDBPath, "'", "''")
		if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
			return fmt.Errorf("vacuum into: %w", err)
		}

		rows, err := s.db.QueryContext(ctx, `
SELECT a.stored_filename
FROM attachments a
JOIN messages m ON m.id = a.message_id
WHERE m.status <> 'completed' AND a.stored_filename <> ''`)
		if err != nil {
			return fmt.Errorf("query uncompleted attachments: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var fn string
			if err := rows.Scan(&fn); err != nil {
				return err
			}
			stagingFiles = append(stagingFiles, fn)
		}
		return rows.Err()
	}()
	if funcErr != nil {
		return "", funcErr
	}

	archivePath := filepath.Join(backupDir, fmt.Sprintf("siyuan-capture-backup-%s-%s.tar.gz", stamp, randSuffix))
	tmpArchive := archivePath + ".tmp"
	f, err := os.OpenFile(tmpArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create backup archive: %w", err)
	}

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	abortArchive := func() {
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
		_ = os.Remove(tmpArchive)
	}

	addFile := func(diskPath, tarName string) error {
		info, err := os.Stat(diskPath)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = tarName
		hdr.Mode = 0o600
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		src, err := os.Open(diskPath)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(tw, src)
		return err
	}

	if err := addFile(tmpDBPath, "capture.db"); err != nil {
		abortArchive()
		return "", fmt.Errorf("archive capture.db: %w", err)
	}

	cleanStaging := filepath.Clean(stagingDir)
	for _, fn := range stagingFiles {
		base := filepath.Base(fn)
		if base == "" || base == "." || base == ".." {
			continue
		}
		full := filepath.Join(cleanStaging, base)
		if _, statErr := os.Stat(full); statErr == nil {
			if err := addFile(full, filepath.Join("staging", base)); err != nil {
				abortArchive()
				return "", fmt.Errorf("archive staging %s: %w", base, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		_ = os.Remove(tmpArchive)
		return "", err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpArchive)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpArchive)
		return "", err
	}
	if err := os.Rename(tmpArchive, archivePath); err != nil {
		_ = os.Remove(tmpArchive)
		return "", err
	}
	_ = os.Chmod(archivePath, 0o600)

	// Rotate old backup archives
	entries, err := os.ReadDir(backupDir)
	if err == nil {
		var backups []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "siyuan-capture-backup-") && strings.HasSuffix(e.Name(), ".tar.gz") {
				backups = append(backups, e.Name())
			}
		}
		sort.Strings(backups)
		for len(backups) > keepCount {
			_ = os.Remove(filepath.Join(backupDir, backups[0]))
			backups = backups[1:]
		}
	}

	return archivePath, nil
}

// CleanupCompletedStaging deletes staged files strictly belonging to completed messages older than retention.
// Files linked to pending/processing/retrying/uncertain/failed messages are NEVER removed.
func (s *Store) CleanupCompletedStaging(ctx context.Context, stagingDir string, retention time.Duration) (int, error) {
	if retention <= 0 {
		retention = 24 * time.Hour
	}
	cutoff := formatTime(time.Now().Add(-retention))

	rows, err := s.db.QueryContext(ctx, `
SELECT a.stored_filename
FROM attachments a
JOIN messages m ON m.id = a.message_id
WHERE m.status = 'completed' AND m.updated_at < ? AND a.stored_filename <> ''
  AND a.stored_filename NOT IN (
      SELECT a2.stored_filename
      FROM attachments a2
      JOIN messages m2 ON m2.id = a2.message_id
      WHERE m2.status <> 'completed'
  )`, cutoff)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var toDelete []string
	for rows.Next() {
		var fn string
		if err := rows.Scan(&fn); err != nil {
			return 0, err
		}
		toDelete = append(toDelete, fn)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	removed := 0
	cleanDir := filepath.Clean(stagingDir)
	for _, fn := range toDelete {
		base := filepath.Base(fn)
		if base == "" || base == "." || base == ".." {
			continue
		}
		target := filepath.Join(cleanDir, base)
		if err := os.Remove(target); err == nil {
			removed++
		} else if !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
	}
	return removed, nil
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

func boolToStr(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
