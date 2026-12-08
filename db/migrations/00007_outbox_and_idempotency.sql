-- +goose Up
-- Transactional e-mail outbox. Rows are written in the same transaction as
-- the token they deliver. The payload (which contains the one-time token)
-- is AES-GCM encrypted by the application. Workers claim rows with
-- FOR UPDATE SKIP LOCKED and hold a lease via locked_at.
CREATE TABLE outbox_emails (
    id                     uuid         PRIMARY KEY,
    event_type             varchar(100) NOT NULL,
    dedup_key              varchar(200) NOT NULL,
    recipient              citext       NOT NULL,
    encrypted_payload      bytea        NOT NULL,
    encryption_key_version integer      NOT NULL,
    status                 varchar(20)  NOT NULL DEFAULT 'pending',
    attempts               integer      NOT NULL DEFAULT 0,
    available_at           timestamptz  NOT NULL DEFAULT now(),
    locked_at              timestamptz,
    sent_at                timestamptz,
    last_error             text,
    created_at             timestamptz  NOT NULL DEFAULT now(),
    updated_at             timestamptz  NOT NULL DEFAULT now(),

    CONSTRAINT outbox_emails_dedup_unique  UNIQUE (dedup_key),
    CONSTRAINT outbox_emails_status        CHECK (status IN ('pending', 'processing', 'sent', 'dead')),
    CONSTRAINT outbox_emails_event_type    CHECK (event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    CONSTRAINT outbox_emails_attempts      CHECK (attempts >= 0),
    CONSTRAINT outbox_emails_key_version   CHECK (encryption_key_version > 0),
    CONSTRAINT outbox_emails_last_error    CHECK (last_error IS NULL OR char_length(last_error) <= 1000),
    CONSTRAINT outbox_emails_sent_state    CHECK ((status = 'sent') = (sent_at IS NOT NULL)),
    CONSTRAINT outbox_emails_locked_state  CHECK (status <> 'processing' OR locked_at IS NOT NULL)
);

-- Claim query: due pending rows, or processing rows whose lease expired.
CREATE INDEX outbox_emails_claim_idx
    ON outbox_emails (available_at)
    WHERE status IN ('pending', 'processing');
CREATE INDEX outbox_emails_created_idx ON outbox_emails (created_at);

CREATE TRIGGER outbox_emails_set_updated_at
    BEFORE UPDATE ON outbox_emails
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Idempotency-Key storage. response_status IS NULL means the original
-- request is still in progress (IDEMPOTENCY_REQUEST_IN_PROGRESS).
CREATE TABLE idempotency_records (
    id              uuid         PRIMARY KEY,
    scope_key       varchar(200) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    request_hash    bytea        NOT NULL,
    response_status integer,
    response_body   jsonb,
    created_at      timestamptz  NOT NULL DEFAULT now(),
    expires_at      timestamptz  NOT NULL,

    CONSTRAINT idempotency_records_key_unique  UNIQUE (scope_key, idempotency_key),
    CONSTRAINT idempotency_records_key_length  CHECK (char_length(idempotency_key) BETWEEN 16 AND 128),
    CONSTRAINT idempotency_records_hash_length CHECK (octet_length(request_hash) = 32),
    CONSTRAINT idempotency_records_status      CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
    CONSTRAINT idempotency_records_body        CHECK (response_body IS NULL OR response_status IS NOT NULL),
    CONSTRAINT idempotency_records_expiry      CHECK (expires_at > created_at)
);
CREATE INDEX idempotency_records_expiry_idx ON idempotency_records (expires_at);

-- +goose Down
DROP TABLE IF EXISTS idempotency_records;
DROP TABLE IF EXISTS outbox_emails;
