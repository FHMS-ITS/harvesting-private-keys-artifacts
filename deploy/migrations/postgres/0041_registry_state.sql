-- +goose Up
CREATE TABLE bn.registry_state (
    singleton     BOOLEAN NOT NULL DEFAULT TRUE PRIMARY KEY,
    needs_rebuild BOOLEAN NOT NULL DEFAULT TRUE,
    running       BOOLEAN NOT NULL DEFAULT FALSE,
    host_boot_id  TEXT    NOT NULL DEFAULT '',
    CONSTRAINT registry_state_singleton_chk CHECK (singleton),
    CONSTRAINT registry_state_running_boot_id_chk CHECK (NOT running OR host_boot_id <> '')
);
INSERT INTO bn.registry_state (singleton) VALUES (TRUE);

-- +goose Down
DROP TABLE bn.registry_state;
