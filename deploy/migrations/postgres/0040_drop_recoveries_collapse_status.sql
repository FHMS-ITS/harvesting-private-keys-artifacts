-- +goose Up
DROP TABLE bn.recoveries;

UPDATE bn.keys SET status = 2 WHERE status > 1;

ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2));

-- +goose Down
ALTER TABLE bn.keys DROP CONSTRAINT keys_status_chk;
ALTER TABLE bn.keys ADD  CONSTRAINT keys_status_chk CHECK (status IN (1, 2, 3, 4, 5, 6, 7));

CREATE TABLE bn.recoveries (
    pubkey         BYTEA    NOT NULL,
    source         TEXT     NOT NULL,
    r              BYTEA    NOT NULL,
    msg_hash       BYTEA    NOT NULL,
    recovery_cause SMALLINT NOT NULL,
    PRIMARY KEY (pubkey, source, r, msg_hash),
    CONSTRAINT recoveries_cause_chk CHECK (recovery_cause IN (1, 2, 3, 4, 5, 6))
);

INSERT INTO bn.recoveries (pubkey, source, r, msg_hash, recovery_cause)
SELECT kbc.pubkey, kbc.source,
       decode(sig->>'r', 'hex'), decode(sig->>'msg_hash', 'hex'), kbc.class
FROM bn.key_break_class kbc,
     LATERAL jsonb_array_elements(kbc.replay->'signatures') AS sig
WHERE kbc.replay IS NOT NULL
ON CONFLICT DO NOTHING;
