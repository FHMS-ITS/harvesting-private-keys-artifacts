-- +goose Up
CREATE TABLE bn.cross_key_member (
    pubkey BYTEA    NOT NULL,
    curve  SMALLINT NOT NULL,
    r      BYTEA    NOT NULL,
    PRIMARY KEY (pubkey, curve, r)
);

INSERT INTO bn.cross_key_member (pubkey, curve, r)
SELECT DISTINCT m.pubkey, m.curve, m.r
FROM bn.nonce_reuse_members m
JOIN (
    SELECT curve, r
    FROM bn.nonce_reuse_members
    GROUP BY curve, r
    HAVING count(DISTINCT pubkey) >= 2
) x ON x.curve = m.curve AND x.r = m.r
ON CONFLICT DO NOTHING;

-- +goose Down
DROP TABLE bn.cross_key_member;
