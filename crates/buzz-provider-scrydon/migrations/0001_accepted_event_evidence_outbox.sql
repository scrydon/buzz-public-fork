CREATE SCHEMA IF NOT EXISTS scrydon_buzz;

CREATE TABLE IF NOT EXISTS scrydon_buzz.schema_migrations (
    version BIGINT PRIMARY KEY,
    migration_id TEXT NOT NULL UNIQUE,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scrydon_buzz.accepted_event_evidence_outbox (
    id UUID PRIMARY KEY,
    community_id UUID NOT NULL,
    event_id BYTEA NOT NULL CHECK (length(event_id) = 32),
    payload JSONB NOT NULL CHECK (
        jsonb_typeof(payload) = 'object'
        AND octet_length(payload::text) <= 65536
    ),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'sending', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until TIMESTAMPTZ,
    claim_id UUID,
    last_error_code TEXT CHECK (
        last_error_code IS NULL
        OR last_error_code IN (
            'decode_invalid',
            'provider_internal',
            'provider_invalid_response',
            'provider_timeout',
            'provider_unavailable',
            'provider_unsupported_version'
        )
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ,
    UNIQUE (community_id, event_id),
    CHECK (
        (state = 'sending' AND lease_until IS NOT NULL AND claim_id IS NOT NULL)
        OR (state <> 'sending' AND lease_until IS NULL AND claim_id IS NULL)
    ),
    CHECK ((state = 'delivered') = (delivered_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS accepted_event_evidence_outbox_due
    ON scrydon_buzz.accepted_event_evidence_outbox (next_attempt_at, created_at)
    WHERE state = 'pending';

CREATE INDEX IF NOT EXISTS accepted_event_evidence_outbox_recovery
    ON scrydon_buzz.accepted_event_evidence_outbox (lease_until)
    WHERE state = 'sending';

INSERT INTO scrydon_buzz.schema_migrations (version, migration_id)
VALUES (1, 'accepted-event-evidence-outbox-v1')
ON CONFLICT (version) DO UPDATE
SET migration_id = EXCLUDED.migration_id
WHERE scrydon_buzz.schema_migrations.migration_id = EXCLUDED.migration_id;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM scrydon_buzz.schema_migrations
        WHERE version = 1
          AND migration_id = 'accepted-event-evidence-outbox-v1'
    ) THEN
        RAISE EXCEPTION 'Scrydon Buzz migration 1 has a conflicting identity';
    END IF;
END
$$;
