-- +goose Up
ALTER TABLE bn.attack_outbox ADD COLUMN window_end_seqs BIGINT[];

-- +goose Down
ALTER TABLE bn.attack_outbox DROP COLUMN window_end_seqs;
