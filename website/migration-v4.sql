-- v4 additive migration (Kids/Teens SafeGuard web v4)
ALTER TABLE accounts ADD COLUMN parent_code_salt TEXT;
ALTER TABLE accounts ADD COLUMN parent_code_hash TEXT;
ALTER TABLE accounts ADD COLUMN parent_code_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN parent_code_locked_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN allowed_sites TEXT NOT NULL DEFAULT '[]';
CREATE TABLE IF NOT EXISTS activation_keys (account_id INTEGER PRIMARY KEY, key_prefix TEXT NOT NULL, key_hash TEXT NOT NULL, key_enc TEXT, created_at TEXT NOT NULL, shown_at TEXT);
CREATE INDEX IF NOT EXISTS activation_keys_prefix ON activation_keys (key_prefix);
CREATE TABLE IF NOT EXISTS activation_attempts (ip TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS activation_key_views (session_token TEXT PRIMARY KEY, account_id INTEGER NOT NULL, key_enc TEXT NOT NULL, expires_at INTEGER NOT NULL);
