-- +goose Up
ALTER TABLE bn.attack_targeting
    ADD COLUMN window_budget INT,
    ADD COLUMN window_stride INT NOT NULL DEFAULT 1,
    ADD CONSTRAINT attack_targeting_window_budget_chk CHECK (window_budget IS NULL OR window_budget >= 1),
    ADD CONSTRAINT attack_targeting_window_stride_chk  CHECK (window_stride >= 1);

ALTER TABLE bn.attack_targeting_log
    ADD COLUMN window_budget INT,
    ADD COLUMN window_stride INT;

-- +goose Down
ALTER TABLE bn.attack_targeting_log
    DROP COLUMN window_stride,
    DROP COLUMN window_budget;
ALTER TABLE bn.attack_targeting
    DROP CONSTRAINT attack_targeting_window_stride_chk,
    DROP CONSTRAINT attack_targeting_window_budget_chk,
    DROP COLUMN window_stride,
    DROP COLUMN window_budget;
