-- Run once in PostgreSQL (in Supabase: the SQL editor).
-- Yaqith gets its own schema and its own login, which can touch nothing else in the database.
-- Then set its password, and keep it out of this file:
--     ALTER ROLE yaqith_writer PASSWORD '...';

CREATE SCHEMA IF NOT EXISTS yaqith;

CREATE TABLE IF NOT EXISTS yaqith.checks (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service TEXT     NOT NULL,
    at      BIGINT   NOT NULL,
    ok      SMALLINT NOT NULL,
    ms      INTEGER,
    status  INTEGER,
    error   TEXT
);
CREATE INDEX IF NOT EXISTS checks_at ON yaqith.checks (at);

CREATE TABLE IF NOT EXISTS yaqith.incidents (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service    TEXT   NOT NULL,
    started_at BIGINT NOT NULL,
    ended_at   BIGINT,
    reason     TEXT   NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident
    ON yaqith.incidents (service) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS yaqith.findings (
    target TEXT PRIMARY KEY,
    at     BIGINT NOT NULL,
    data   TEXT   NOT NULL
);

CREATE TABLE IF NOT EXISTS yaqith.alerts (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target  TEXT     NOT NULL,
    at      BIGINT   NOT NULL,
    message TEXT     NOT NULL,
    sent    SMALLINT NOT NULL DEFAULT 0
);

DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'yaqith_writer') THEN
        CREATE ROLE yaqith_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

GRANT USAGE ON SCHEMA yaqith TO yaqith_writer;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA yaqith TO yaqith_writer;
GRANT DELETE ON yaqith.checks TO yaqith_writer;

-- A second lock: even if the schema is ever exposed by mistake, only this login sees the rows.
DO $$ DECLARE name TEXT; BEGIN
    FOREACH name IN ARRAY ARRAY['checks', 'incidents', 'findings', 'alerts'] LOOP
        EXECUTE format('ALTER TABLE yaqith.%I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS writer ON yaqith.%I', name);
        EXECUTE format('CREATE POLICY writer ON yaqith.%I TO yaqith_writer USING (true)', name);
    END LOOP;
END $$;
