-- +goose Up

ALTER TABLE bn.keys DROP CONSTRAINT keys_curve_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_curve_chk CHECK (curve BETWEEN 1 AND 9);
ALTER TABLE bn.keys DROP CONSTRAINT keys_algo_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_algo_chk  CHECK (algo IN (1, 2, 3));

ALTER TABLE bn.attack_params DROP CONSTRAINT attack_params_curve_chk;
ALTER TABLE bn.attack_params ADD  CONSTRAINT attack_params_curve_chk CHECK (curve BETWEEN 1 AND 9);
ALTER TABLE bn.attack_params DROP CONSTRAINT attack_params_algo_chk;
ALTER TABLE bn.attack_params ADD  CONSTRAINT attack_params_algo_chk  CHECK (algo IN (1, 2, 3));

ALTER TABLE bn.pubkeys DROP CONSTRAINT pubkeys_curve_chk;
ALTER TABLE bn.pubkeys ADD  CONSTRAINT pubkeys_curve_chk CHECK (curve BETWEEN 1 AND 9);
ALTER TABLE bn.pubkeys DROP CONSTRAINT pubkeys_algo_chk;
ALTER TABLE bn.pubkeys ADD  CONSTRAINT pubkeys_algo_chk  CHECK (algo IN (1, 2, 3));

ALTER TABLE bn.attempts DROP CONSTRAINT attempts_curve_chk;
ALTER TABLE bn.attempts ADD  CONSTRAINT attempts_curve_chk CHECK (curve BETWEEN 1 AND 9);
ALTER TABLE bn.attempts DROP CONSTRAINT attempts_algo_chk;
ALTER TABLE bn.attempts ADD  CONSTRAINT attempts_algo_chk  CHECK (algo IN (1, 2, 3));

-- +goose Down
ALTER TABLE bn.attempts DROP CONSTRAINT attempts_algo_chk;
ALTER TABLE bn.attempts ADD  CONSTRAINT attempts_algo_chk  CHECK (algo IN (1, 2));
ALTER TABLE bn.attempts DROP CONSTRAINT attempts_curve_chk;
ALTER TABLE bn.attempts ADD  CONSTRAINT attempts_curve_chk CHECK (curve BETWEEN 1 AND 7);

ALTER TABLE bn.pubkeys DROP CONSTRAINT pubkeys_algo_chk;
ALTER TABLE bn.pubkeys ADD  CONSTRAINT pubkeys_algo_chk  CHECK (algo IN (1, 2));
ALTER TABLE bn.pubkeys DROP CONSTRAINT pubkeys_curve_chk;
ALTER TABLE bn.pubkeys ADD  CONSTRAINT pubkeys_curve_chk CHECK (curve BETWEEN 1 AND 7);

ALTER TABLE bn.attack_params DROP CONSTRAINT attack_params_algo_chk;
ALTER TABLE bn.attack_params ADD  CONSTRAINT attack_params_algo_chk  CHECK (algo IN (1, 2));
ALTER TABLE bn.attack_params DROP CONSTRAINT attack_params_curve_chk;
ALTER TABLE bn.attack_params ADD  CONSTRAINT attack_params_curve_chk CHECK (curve BETWEEN 1 AND 7);

ALTER TABLE bn.keys DROP CONSTRAINT keys_algo_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_algo_chk  CHECK (algo IN (1, 2));
ALTER TABLE bn.keys DROP CONSTRAINT keys_curve_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_curve_chk CHECK (curve BETWEEN 1 AND 7);
