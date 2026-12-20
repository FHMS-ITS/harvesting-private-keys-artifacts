-- +goose Up

CREATE INDEX idx_signatures_r ON bn.signatures (r, key_id);

CREATE TABLE bn.nonce_reuse (
    curve              SMALLINT     NOT NULL,
    r                  BYTEA        NOT NULL,
    member_count       INT          NOT NULL,
    distinct_key_count INT          NOT NULL,
    kind               SMALLINT     NOT NULL,
    detected_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (curve, r),
    CONSTRAINT nonce_reuse_kind_chk         CHECK (kind IN (1, 2, 3)),
    CONSTRAINT nonce_reuse_member_count_chk CHECK (member_count >= 2)
);

CREATE TABLE bn.nonce_reuse_members (
    curve     SMALLINT NOT NULL,
    r         BYTEA    NOT NULL,
    pubkey    BYTEA    NOT NULL,
    source    TEXT     NOT NULL,
    msg_hash  BYTEA    NOT NULL,
    recovered BOOLEAN  NOT NULL DEFAULT FALSE,
    PRIMARY KEY (curve, r, pubkey, source, msg_hash)
);

CREATE TABLE bn.reuse_cursor (
    singleton        BOOLEAN     PRIMARY KEY DEFAULT TRUE,
    last_received_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT reuse_cursor_singleton_chk CHECK (singleton)
);
INSERT INTO bn.reuse_cursor (singleton, last_received_at) VALUES (TRUE, 'epoch');

ALTER TABLE bn.recoveries DROP CONSTRAINT recoveries_cause_chk;
ALTER TABLE bn.recoveries ADD  CONSTRAINT recoveries_cause_chk CHECK (recovery_cause IN (1, 2, 3, 4));
ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2, 3, 4, 5));

-- +goose Down
ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2, 3, 4));
ALTER TABLE bn.recoveries DROP CONSTRAINT recoveries_cause_chk;
ALTER TABLE bn.recoveries ADD  CONSTRAINT recoveries_cause_chk CHECK (recovery_cause IN (1, 2, 3));

DROP TABLE bn.reuse_cursor;
DROP TABLE bn.nonce_reuse_members;
DROP TABLE bn.nonce_reuse;
DROP INDEX bn.idx_signatures_r;
