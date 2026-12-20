-- +goose Up
CREATE INDEX idx_attempts_success
    ON bn.attempts (completed_at_ms, source, bias_type, bias_position)
    WHERE outcome = 1;

-- +goose Down
DROP INDEX bn.idx_attempts_success;
