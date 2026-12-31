-- Database structure only; contains no user data.
-- For a fresh database. Do not run over an existing database.

CREATE TABLE accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL, parent_code_salt TEXT, parent_code_hash TEXT, parent_code_failures INTEGER NOT NULL DEFAULT 0, parent_code_locked_until INTEGER NOT NULL DEFAULT 0);

CREATE TABLE activation_attempts (ip TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT 0);

CREATE TABLE activation_key_views (session_token TEXT PRIMARY KEY, account_id INTEGER NOT NULL, key_enc TEXT NOT NULL, expires_at INTEGER NOT NULL);

CREATE TABLE activation_keys (account_id INTEGER PRIMARY KEY, key_prefix TEXT NOT NULL, key_hash TEXT NOT NULL, key_enc TEXT, created_at TEXT NOT NULL, shown_at TEXT);

CREATE INDEX activation_keys_prefix ON activation_keys (key_prefix);

CREATE TABLE computers (
  id TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL,
  profile_name TEXT NOT NULL COLLATE NOCASE,
  pin_salt TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  protection_on INTEGER NOT NULL DEFAULT 1,
  blocked_sites TEXT NOT NULL,
  blocked_apps TEXT NOT NULL,
  device_token TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL, last_seen_at TEXT, uninstall_requested INTEGER NOT NULL DEFAULT 0, app_version TEXT, allowed_sites TEXT NOT NULL DEFAULT '[]',
  UNIQUE(account_id, profile_name)
);

CREATE TRIGGER computers_limit_five
BEFORE INSERT ON computers
WHEN (SELECT COUNT(*) FROM computers WHERE account_id = NEW.account_id) >= 5
BEGIN
  SELECT RAISE(ABORT, 'computer_limit');
END;

CREATE TABLE control_pin_attempts (
  computer_id TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE control_unlocks (
  session_token TEXT NOT NULL,
  computer_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(session_token, computer_id)
);

CREATE TABLE pairing_tokens (token_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);

CREATE TABLE sessions (token TEXT PRIMARY KEY, account_id INTEGER NOT NULL, expires_at INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS password_resets (
        account_id INTEGER PRIMARY KEY,
        nonce TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        ready INTEGER NOT NULL DEFAULT 0
      );

CREATE TABLE IF NOT EXISTS password_reset_limits (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        started_at INTEGER NOT NULL
      );

CREATE TRIGGER IF NOT EXISTS accounts_password_changed
        AFTER UPDATE OF password_hash ON accounts
        BEGIN
          DELETE FROM control_unlocks WHERE session_token IN
            (SELECT token FROM sessions WHERE account_id = NEW.id);
          DELETE FROM sessions WHERE account_id = NEW.id;
          DELETE FROM password_resets WHERE account_id = NEW.id;
        END;

CREATE TABLE IF NOT EXISTS activation_email_sends (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, sent_at INTEGER NOT NULL, kind TEXT NOT NULL, ok INTEGER NOT NULL DEFAULT 0);
ALTER TABLE computers ADD COLUMN installed_apps TEXT NOT NULL DEFAULT '[]';
ALTER TABLE computers ADD COLUMN app_lock_perms TEXT NOT NULL DEFAULT '{}';
