-- +goose Up
DROP TABLE bn.registry_seed;

-- +goose Down
CREATE TABLE bn.registry_seed (
    singleton  BOOLEAN     PRIMARY KEY DEFAULT TRUE,
    seeded_at  TIMESTAMPTZ NULL,
    max_bits   SMALLINT    NULL,
    CONSTRAINT registry_seed_singleton_chk CHECK (singleton)
);
INSERT INTO bn.registry_seed (singleton, seeded_at, max_bits) VALUES (TRUE, NULL, NULL);
