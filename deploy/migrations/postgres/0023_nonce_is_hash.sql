-- +goose Up
ALTER TABLE bn.recoveries DROP CONSTRAINT recoveries_cause_chk;
ALTER TABLE bn.recoveries ADD  CONSTRAINT recoveries_cause_chk CHECK (recovery_cause IN (1, 2, 3, 4, 5, 6));
ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2, 3, 4, 5, 6, 7));

-- +goose Down
ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2, 3, 4, 5, 6));
ALTER TABLE bn.recoveries DROP CONSTRAINT recoveries_cause_chk;
ALTER TABLE bn.recoveries ADD  CONSTRAINT recoveries_cause_chk CHECK (recovery_cause IN (1, 2, 3, 4, 5));
