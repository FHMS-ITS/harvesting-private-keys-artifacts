-- +goose Up
CREATE INDEX idx_attempts_error
    ON bn.attempts (completed_at_ms, error_message)
    WHERE outcome = 3;

-- +goose Down
DROP INDEX bn.idx_attempts_error;
