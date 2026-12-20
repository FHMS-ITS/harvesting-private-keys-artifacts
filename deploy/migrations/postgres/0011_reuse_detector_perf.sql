-- +goose Up
CREATE INDEX idx_signatures_received_at ON bn.signatures (received_at);

UPDATE bn.nonce_reuse nr SET
    member_count       = agg.member_count,
    distinct_key_count = agg.distinct_key_count,
    kind = CASE
        WHEN agg.distinct_key_count = 1 THEN 1
        WHEN agg.distinct_key_count = agg.member_count THEN 2
        ELSE 3 END
FROM (
    SELECT pk.curve AS curve, sig.r AS r,
           count(*) AS member_count, count(DISTINCT sig.key_id) AS distinct_key_count
    FROM bn.signatures sig
    JOIN bn.pubkeys pk ON pk.key_id = sig.key_id
    WHERE (pk.curve, sig.r) IN (SELECT curve, r FROM bn.nonce_reuse)
    GROUP BY pk.curve, sig.r
) agg
WHERE nr.curve = agg.curve AND nr.r = agg.r;

-- +goose Down
DROP INDEX bn.idx_signatures_received_at;
