-- +goose Up
ALTER TABLE bn.pending_schedule
    ADD COLUMN claimed_at TIMESTAMPTZ,
    ADD COLUMN claim_id   UUID;

ALTER TABLE bn.keys
    ADD COLUMN dispatched_through_seq BIGINT NOT NULL DEFAULT 0,
    ADD CONSTRAINT keys_dispatched_seq_chk CHECK (dispatched_through_seq >= 0);

-- +goose Down
ALTER TABLE bn.keys
    DROP CONSTRAINT keys_dispatched_seq_chk,
    DROP COLUMN dispatched_through_seq;

ALTER TABLE bn.pending_schedule
    DROP COLUMN claim_id,
    DROP COLUMN claimed_at;
