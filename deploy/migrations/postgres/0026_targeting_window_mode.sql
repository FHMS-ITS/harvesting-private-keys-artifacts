-- +goose Up
ALTER TABLE bn.attack_targeting
    DROP CONSTRAINT attack_targeting_window_budget_chk,
    DROP CONSTRAINT attack_targeting_window_stride_chk,
    DROP COLUMN window_budget,
    ALTER COLUMN window_stride DROP NOT NULL,
    ALTER COLUMN window_stride DROP DEFAULT,
    ADD COLUMN window_mode TEXT,
    ADD CONSTRAINT attack_targeting_window_mode_chk
        CHECK (window_mode IS NULL OR window_mode IN ('none', 'step', 'tile', 'slide')),
    ADD CONSTRAINT attack_targeting_enabled_mode_chk
        CHECK (NOT enabled OR window_mode IS NOT NULL),
    ADD CONSTRAINT attack_targeting_window_stride_chk
        CHECK ((window_mode = 'step') = (window_stride IS NOT NULL AND window_stride >= 2));

ALTER TABLE bn.attack_targeting_log
    DROP COLUMN window_budget,
    ADD COLUMN window_mode TEXT;

-- +goose Down
ALTER TABLE bn.attack_targeting_log
    DROP COLUMN window_mode,
    ADD COLUMN window_budget INT;
UPDATE bn.attack_targeting SET window_stride = 1 WHERE window_stride IS NULL;
ALTER TABLE bn.attack_targeting
    DROP CONSTRAINT attack_targeting_window_stride_chk,
    DROP CONSTRAINT attack_targeting_enabled_mode_chk,
    DROP CONSTRAINT attack_targeting_window_mode_chk,
    DROP COLUMN window_mode,
    ADD COLUMN window_budget INT,
    ALTER COLUMN window_stride SET DEFAULT 1,
    ALTER COLUMN window_stride SET NOT NULL,
    ADD CONSTRAINT attack_targeting_window_budget_chk CHECK (window_budget IS NULL OR window_budget >= 1),
    ADD CONSTRAINT attack_targeting_window_stride_chk CHECK (window_stride >= 1);
