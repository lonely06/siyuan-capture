package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "init_core_schema",
		sql: `
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    is_secret  INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_users (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    username             TEXT NOT NULL,
    password_hash        TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    csrf_token   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wechat_accounts (
    account_id           TEXT PRIMARY KEY,
    bot_token            TEXT NOT NULL,
    base_url             TEXT NOT NULL,
    owner_user_id        TEXT NOT NULL,
    allowed_senders_json TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('active', 'auth_expired', 'unbound')),
    last_error           TEXT NOT NULL DEFAULT '',
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wechat_contexts (
    account_id    TEXT NOT NULL,
    user_id       TEXT NOT NULL,
    context_token TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (account_id, user_id)
);

CREATE TABLE IF NOT EXISTS channel_cursors (
    channel      TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    cursor_value TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (channel, account_id)
);

CREATE TABLE IF NOT EXISTS messages (
    id                 TEXT PRIMARY KEY,
    channel            TEXT NOT NULL,
    account_id         TEXT NOT NULL,
    external_msg_id    TEXT NOT NULL,
    sender_id          TEXT NOT NULL,
    sender_hash        TEXT NOT NULL,
    msg_type           TEXT NOT NULL,
    route_alias        TEXT NOT NULL,
    command            TEXT NOT NULL DEFAULT '',
    title              TEXT NOT NULL DEFAULT '',
    content_text       TEXT NOT NULL DEFAULT '',
    rendered_markdown  TEXT NOT NULL DEFAULT '',
    ref_summary        TEXT NOT NULL DEFAULT '',
    ref_svr_id         TEXT NOT NULL DEFAULT '',
    context_token      TEXT NOT NULL DEFAULT '',
    payload_sha256     TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN (
                           'pending', 'processing', 'retrying', 'completed', 'failed', 'uncertain'
                       )),
    reply_status       TEXT NOT NULL DEFAULT 'pending' CHECK (reply_status IN (
                           'pending', 'sent', 'skipped', 'failed'
                       )),
    reply_text         TEXT NOT NULL DEFAULT '',
    reply_error        TEXT NOT NULL DEFAULT '',
    write_started      INTEGER NOT NULL DEFAULT 0,
    siyuan_notebook_id TEXT NOT NULL DEFAULT '',
    siyuan_doc_id      TEXT NOT NULL DEFAULT '',
    siyuan_doc_path    TEXT NOT NULL DEFAULT '',
    siyuan_block_id    TEXT NOT NULL DEFAULT '',
    retry_count        INTEGER NOT NULL DEFAULT 0,
    next_retry_at      TEXT NOT NULL DEFAULT '',
    last_error         TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE (channel, account_id, external_msg_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_status_retry ON messages (status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_reply_pending ON messages (status, reply_status);

CREATE TABLE IF NOT EXISTS attachments (
    id                TEXT PRIMARY KEY,
    message_id        TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL,
    original_name     TEXT NOT NULL,
    stored_filename   TEXT NOT NULL,
    mime_type         TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL,
    sha256            TEXT NOT NULL,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    transcript        TEXT NOT NULL DEFAULT '',
    transcode_status  TEXT NOT NULL DEFAULT 'none',
    siyuan_asset_path TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_message_id ON attachments (message_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT NOT NULL,
    channel     TEXT NOT NULL,
    actor_hash  TEXT NOT NULL,
    detail      TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON audit_events (created_at DESC);
`,
	},
	{
		version: 2,
		name:    "add_telegram_accounts",
		sql: `
CREATE TABLE IF NOT EXISTS telegram_accounts (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    bot_id             TEXT NOT NULL DEFAULT '',
    bot_username       TEXT NOT NULL DEFAULT '',
    bot_token          TEXT NOT NULL DEFAULT '',
    proxy_url          TEXT NOT NULL DEFAULT '',
    enabled            INTEGER NOT NULL DEFAULT 0,
    allowed_users_json TEXT NOT NULL DEFAULT '[]',
    allowed_chats_json TEXT NOT NULL DEFAULT '[]',
    status             TEXT NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled', 'active', 'auth_failed', 'conflict', 'error')),
    last_error         TEXT NOT NULL DEFAULT '',
    updated_at         TEXT NOT NULL
);
`,
	},
}

func runMigrations(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL
);`); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	for _, m := range migrations {
		var exists int
		err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, err)
		}
		now := formatTime(time.Now())
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)`, m.version, m.name, now); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
