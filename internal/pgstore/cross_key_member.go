package pgstore

import (
	"context"
	"fmt"
)

func writeCrossKeyMemberTx(ctx context.Context, q execer, curve int16, r, pubkey []byte) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.cross_key_member (pubkey, curve, r)
		VALUES ($1, $2, $3)
		ON CONFLICT DO NOTHING`, pubkey, curve, r); err != nil {
		return fmt.Errorf("write cross_key_member (curve=%d r=%x pubkey=%x): %w", curve, r, pubkey, err)
	}
	return nil
}

func populateCrossKeyMembersForComponentTx(ctx context.Context, q execer, curves []int16, rs [][]byte) error {
	if _, err := q.Exec(ctx, `
		INSERT INTO bn.cross_key_member (pubkey, curve, r)
		SELECT DISTINCT m.pubkey, m.curve, m.r
		FROM bn.nonce_reuse_members m
		WHERE (m.curve, m.r) IN (SELECT * FROM unnest($1::smallint[], $2::bytea[]))
		  AND (m.curve, m.r) IN (
			SELECT curve, r
			FROM bn.nonce_reuse_members
			WHERE (curve, r) IN (SELECT * FROM unnest($1::smallint[], $2::bytea[]))
			GROUP BY curve, r
			HAVING count(DISTINCT pubkey) >= 2
		  )
		ORDER BY m.pubkey, m.curve, m.r
		ON CONFLICT DO NOTHING`, curves, rs); err != nil {
		return fmt.Errorf("populate cross_key_member for component: %w", err)
	}
	return nil
}
