-- Runs on SQLite as it is. For PostgreSQL, database/setup.sql builds the same tables.

CREATE TABLE IF NOT EXISTS checks (
    id      INTEGER PRIMARY KEY,
    service TEXT    NOT NULL,
    at      INTEGER NOT NULL,
    ok      INTEGER NOT NULL,
    ms      INTEGER,
    status  INTEGER,
    error   TEXT
);
CREATE INDEX IF NOT EXISTS checks_at ON checks (at);

CREATE TABLE IF NOT EXISTS incidents (
    id         INTEGER PRIMARY KEY,
    service    TEXT    NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at   INTEGER,
    reason     TEXT    NOT NULL
);
-- A service cannot have two open incidents, even if two runs overlap.
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents (service) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS findings (
    target TEXT PRIMARY KEY,
    at     INTEGER NOT NULL,
    data   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id      INTEGER PRIMARY KEY,
    target  TEXT    NOT NULL,
    at      INTEGER NOT NULL,
    message TEXT    NOT NULL,
    sent    INTEGER NOT NULL DEFAULT 0
);
