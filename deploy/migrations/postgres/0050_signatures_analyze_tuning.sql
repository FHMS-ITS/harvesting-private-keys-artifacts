-- +goose NO TRANSACTION
-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
    part regclass;
    col  text;
BEGIN
    FOR col IN
        SELECT attname FROM pg_attribute
        WHERE attrelid = 'bn.signatures'::regclass AND attnum > 0 AND NOT attisdropped
        ORDER BY attnum
    LOOP
        EXECUTE format('ALTER TABLE ONLY bn.signatures ALTER COLUMN %I SET STATISTICS 10', col);
    END LOOP;
    COMMIT;

    FOR part IN
        SELECT inhrelid::regclass FROM pg_inherits
        WHERE inhparent = 'bn.signatures'::regclass
        ORDER BY inhrelid::regclass::text
    LOOP
        EXECUTE format(
            'ALTER TABLE %s SET (autovacuum_analyze_scale_factor = 0.4, autovacuum_analyze_threshold = 50000)',
            part);
        FOR col IN
            SELECT attname FROM pg_attribute
            WHERE attrelid = part AND attnum > 0 AND NOT attisdropped
            ORDER BY attnum
        LOOP
            EXECUTE format('ALTER TABLE %s ALTER COLUMN %I SET STATISTICS 10', part, col);
        END LOOP;
        COMMIT;
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE
    part regclass;
    col  text;
BEGIN
    FOR col IN
        SELECT attname FROM pg_attribute
        WHERE attrelid = 'bn.signatures'::regclass AND attnum > 0 AND NOT attisdropped
        ORDER BY attnum
    LOOP
        EXECUTE format('ALTER TABLE ONLY bn.signatures ALTER COLUMN %I SET STATISTICS -1', col);
    END LOOP;
    COMMIT;

    FOR part IN
        SELECT inhrelid::regclass FROM pg_inherits
        WHERE inhparent = 'bn.signatures'::regclass
        ORDER BY inhrelid::regclass::text
    LOOP
        EXECUTE format(
            'ALTER TABLE %s RESET (autovacuum_analyze_scale_factor, autovacuum_analyze_threshold)',
            part);
        FOR col IN
            SELECT attname FROM pg_attribute
            WHERE attrelid = part AND attnum > 0 AND NOT attisdropped
            ORDER BY attnum
        LOOP
            EXECUTE format('ALTER TABLE %s ALTER COLUMN %I SET STATISTICS -1', part, col);
        END LOOP;
        COMMIT;
    END LOOP;
END $$;
-- +goose StatementEnd
