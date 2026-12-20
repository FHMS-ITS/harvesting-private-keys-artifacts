-- +goose Up
ALTER TABLE bn.key_break_class DROP CONSTRAINT key_break_class_class_chk;
ALTER TABLE bn.key_break_class
    ADD CONSTRAINT key_break_class_class_chk CHECK (class IN (1, 2, 3, 4, 5, 6, 7, 8, 9));

-- +goose Down
ALTER TABLE bn.key_break_class DROP CONSTRAINT key_break_class_class_chk;
ALTER TABLE bn.key_break_class
    ADD CONSTRAINT key_break_class_class_chk CHECK (class IN (1, 2, 3, 4, 5, 6, 7, 8));
