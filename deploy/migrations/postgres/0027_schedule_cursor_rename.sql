-- +goose Up
ALTER TABLE bn.schedule_backfill_cursor RENAME TO schedule_cursor;

-- +goose Down
ALTER TABLE bn.schedule_cursor RENAME TO schedule_backfill_cursor;
