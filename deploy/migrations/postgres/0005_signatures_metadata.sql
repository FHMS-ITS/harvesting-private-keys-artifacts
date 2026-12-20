-- +goose Up
ALTER TABLE bn.signatures ADD COLUMN metadata JSONB;

-- +goose Down
ALTER TABLE bn.signatures DROP COLUMN metadata;
