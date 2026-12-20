-- +goose Up
CREATE TABLE bn.schedule_coverage (
    curve         SMALLINT    NOT NULL,
    algo          SMALLINT    NOT NULL,
    source        TEXT        NOT NULL REFERENCES bn.sources (source),
    bias_type     TEXT        NOT NULL CHECK (bias_type IN ('zero', 'common')),
    position      TEXT        NOT NULL CHECK (position IN ('prefix', 'suffix', 'offset')),
    window_mode   TEXT        NOT NULL CHECK (window_mode IN ('none', 'step', 'tile', 'slide')),
    window_stride INT,
    last_key_id   BIGINT      NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (curve, algo, source, bias_type, position, window_mode),
    CONSTRAINT schedule_coverage_window_stride_chk
        CHECK ((window_mode = 'step') = (window_stride IS NOT NULL AND window_stride >= 2))
);

-- +goose Down
DROP TABLE bn.schedule_coverage;
