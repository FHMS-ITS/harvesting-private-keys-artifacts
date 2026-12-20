-- +goose Up
CREATE TABLE bn.attack_targeting (
    source     TEXT        NOT NULL REFERENCES bn.sources (source),
    bias_type  TEXT        NOT NULL,
    position   TEXT        NOT NULL,
    enabled    BOOLEAN     NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    note       TEXT,
    PRIMARY KEY (source, bias_type, position),
    CONSTRAINT attack_targeting_bias_type_chk CHECK (bias_type IN ('zero', 'common')),
    CONSTRAINT attack_targeting_position_chk  CHECK (position IN ('prefix', 'suffix', 'offset'))
);

CREATE TABLE bn.attack_targeting_log (
    id         BIGSERIAL   PRIMARY KEY,
    source     TEXT        NOT NULL,
    bias_type  TEXT        NOT NULL,
    position   TEXT        NOT NULL,
    action     TEXT        NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    note       TEXT,
    CONSTRAINT attack_targeting_log_action_chk CHECK (action IN ('enable', 'disable'))
);

-- +goose Down
DROP TABLE bn.attack_targeting_log;
DROP TABLE bn.attack_targeting;
