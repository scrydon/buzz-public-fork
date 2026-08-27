CREATE SCHEMA IF NOT EXISTS scrydon_buzz;

CREATE TABLE IF NOT EXISTS scrydon_buzz.schema_migrations (
    version BIGINT PRIMARY KEY,
    migration_id TEXT NOT NULL UNIQUE,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scrydon_buzz.governed_media_index (
    allocation_id UUID PRIMARY KEY,
    community_id UUID NOT NULL,
    channel_id UUID NOT NULL,
    content_sha256 BYTEA NOT NULL CHECK (length(content_sha256) = 32),
    content_length BIGINT NOT NULL CHECK (content_length > 0 AND content_length <= 104857600),
    media_type TEXT NOT NULL CHECK (octet_length(media_type) BETWEEN 3 AND 255),
    display_filename TEXT NOT NULL CHECK (octet_length(display_filename) BETWEEN 1 AND 512),
    scan_evidence_id TEXT NOT NULL CHECK (octet_length(scan_evidence_id) BETWEEN 1 AND 256),
    uploaded_at_unix_ms BIGINT NOT NULL CHECK (uploaded_at_unix_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS governed_media_index_lookup
    ON scrydon_buzz.governed_media_index (community_id, allocation_id, content_sha256);

INSERT INTO scrydon_buzz.schema_migrations (version, migration_id)
VALUES (2, 'governed-media-index-v1')
ON CONFLICT (version) DO UPDATE
SET migration_id = EXCLUDED.migration_id
WHERE scrydon_buzz.schema_migrations.migration_id = EXCLUDED.migration_id;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM scrydon_buzz.schema_migrations
        WHERE version = 2
          AND migration_id = 'governed-media-index-v1'
    ) THEN
        RAISE EXCEPTION 'Scrydon Buzz migration 2 has a conflicting identity';
    END IF;
END
$$;
