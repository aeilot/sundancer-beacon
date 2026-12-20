CREATE TABLE IF NOT EXISTS identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    secret BLOB NOT NULL CHECK(length(secret) = 32),
    roster TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS invitations (
    digest BLOB PRIMARY KEY,
    expires_ms INTEGER NOT NULL,
    target TEXT,
    approved INTEGER NOT NULL CHECK (approved IN (0, 1))
) STRICT;
CREATE TABLE IF NOT EXISTS routes (
    peer TEXT PRIMARY KEY,
    addresses TEXT NOT NULL
) STRICT;
PRAGMA user_version=1;
