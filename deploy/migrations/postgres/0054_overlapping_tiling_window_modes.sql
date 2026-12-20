-- +goose Up
ALTER TABLE bn.attack_targeting
    DROP CONSTRAINT attack_targeting_window_mode_chk,
    ADD CONSTRAINT attack_targeting_window_mode_chk
        CHECK (window_mode IS NULL OR window_mode IN ('none', 'step', 'tile', 'slide', 'tile2', 'tilehalf'));

ALTER TABLE bn.schedule_coverage
    DROP CONSTRAINT schedule_coverage_window_mode_check,
    ADD CONSTRAINT schedule_coverage_window_mode_check
        CHECK (window_mode IN ('none', 'step', 'tile', 'slide', 'tile2', 'tilehalf'));

-- +goose Down
ALTER TABLE bn.schedule_coverage
    DROP CONSTRAINT schedule_coverage_window_mode_check,
    ADD CONSTRAINT schedule_coverage_window_mode_check
        CHECK (window_mode IN ('none', 'step', 'tile', 'slide'));

ALTER TABLE bn.attack_targeting
    DROP CONSTRAINT attack_targeting_window_mode_chk,
    ADD CONSTRAINT attack_targeting_window_mode_chk
        CHECK (window_mode IS NULL OR window_mode IN ('none', 'step', 'tile', 'slide'));
