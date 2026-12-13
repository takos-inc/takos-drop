-- Takos Drop initial schema (Takoform Edge SQLiteDatabase 1.0.0 / Cloudflare D1)
CREATE TABLE IF NOT EXISTS drops (
  id TEXT PRIMARY KEY,
  r2_key TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('text', 'file')),
  encrypted INTEGER NOT NULL DEFAULT 1 CHECK (encrypted IN (0, 1)),
  cipher TEXT NOT NULL DEFAULT 'AES-256-GCM',
  language TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
  burn_after_read INTEGER NOT NULL DEFAULT 0 CHECK (burn_after_read IN (0, 1)),
  max_downloads INTEGER CHECK (max_downloads IS NULL OR max_downloads > 0),
  downloads INTEGER NOT NULL DEFAULT 0 CHECK (downloads >= 0),
  claimed_until TEXT,
  delete_token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drops_expires_at ON drops (expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_drops_created_at ON drops (created_at DESC);

-- Durable reconciliation queue so failed bucket deletions never permanently orphan objects.
CREATE TABLE IF NOT EXISTS pending_object_deletes (
  r2_key TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);
