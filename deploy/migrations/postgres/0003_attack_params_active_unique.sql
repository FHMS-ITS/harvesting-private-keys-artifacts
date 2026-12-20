-- +goose Up
DROP INDEX bn.idx_attack_params_active;
CREATE UNIQUE INDEX idx_attack_params_active
    ON bn.attack_params (curve, algo, normalized, bias_type, bias_position, bias_size, signature_count)
    WHERE active = true;

-- +goose Down
DROP INDEX bn.idx_attack_params_active;
CREATE INDEX idx_attack_params_active
    ON bn.attack_params (curve, algo, normalized, bias_type, bias_position, bias_size, signature_count)
    WHERE active = true;
