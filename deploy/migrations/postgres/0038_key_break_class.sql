-- +goose Up
CREATE TABLE bn.key_break_class (
    pubkey BYTEA    NOT NULL,
    source TEXT     NOT NULL,
    class  SMALLINT NOT NULL,
    replay JSONB,
    PRIMARY KEY (pubkey, source, class),
    CONSTRAINT key_break_class_class_chk CHECK (class IN (1, 2, 3, 4, 5, 6))
);

INSERT INTO bn.key_break_class (pubkey, source, class, replay)
SELECT rec.pubkey, rec.source, rec.recovery_cause,
       jsonb_build_object(
           'v', 1,
           'class', rec.recovery_cause,
           'curve', k.curve,
           'algo', k.algo,
           'signatures', jsonb_agg(
               jsonb_build_object(
                   'r', encode(rec.r, 'hex'),
                   'msg_hash', encode(rec.msg_hash, 'hex')
               ) ORDER BY rec.r, rec.msg_hash
           )
       )
FROM bn.recoveries rec
LEFT JOIN bn.keys k ON k.pubkey = rec.pubkey AND k.source = rec.source
GROUP BY rec.pubkey, rec.source, rec.recovery_cause, k.curve, k.algo
ON CONFLICT (pubkey, source, class) DO NOTHING;

-- +goose Down
DROP TABLE bn.key_break_class;
