-- Roundlock D1 schema. Run once: wrangler d1 execute roundlock --file schema.sql (or paste in the D1 console).
-- The server stores only what it needs to serve ciphertext. It never sees keys or plaintext.
CREATE TABLE IF NOT EXISTS capsules (
  id TEXT PRIMARY KEY,               -- 16 random bytes, base64url
  round INTEGER NOT NULL,            -- drand quicknet round that unlocks it (also inside the ciphertext)
  unlock_at INTEGER NOT NULL,        -- unix seconds of that round
  sha256 TEXT NOT NULL,              -- SHA-256 of the whole sealed blob (the public commitment)
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,       -- blob is deleted after this (KV TTL); row cleaned up lazily
  public INTEGER NOT NULL DEFAULT 0, -- listed as a commitment page (no link key needed)
  title TEXT,                        -- optional public label for commitment pages
  delete_hash TEXT NOT NULL          -- SHA-256 of the delete token held by the creator
);
CREATE INDEX IF NOT EXISTS capsules_expires ON capsules (expires_at);

CREATE TABLE IF NOT EXISTS rate (
  bucket TEXT PRIMARY KEY,           -- hashed client IP + hour, never the raw IP
  n INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
