package pgstore

import "context"

func SetLiveSlideCapsForTest(targetMs, maxEmbeddedSigs int) (restore func()) {
	pt, pm := liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs
	liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = targetMs, maxEmbeddedSigs
	return func() { liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = pt, pm }
}

const (
	SlideWindowPoolPerSourceSQL = slideWindowPoolPerSourceSQL
	SlideWindowPoolPooledSQL    = slideWindowPoolPooledSQL
)

const RebuildPageRowsForTest = rebuildPageRows

func RebuildShardTablesForTest(t testingT, ctx context.Context, s *Store) []string {
	t.Helper()
	shards, err := s.rebuildShards(ctx)
	if err != nil {
		t.Fatalf("rebuildShards: %v", err)
	}
	out := make([]string, 0, len(shards))
	for _, sh := range shards {
		out = append(out, sh.table)
	}
	return out
}

func RebuildPageSQLForTest(table string) string { return rebuildPageSQL(table) }

func (s *Store) EnqueueKeyReuseGroupsForTest(ctx context.Context, pubkey []byte) error {
	return enqueueKeyReuseGroupsTx(ctx, s.pool, pubkey)
}

type testingT interface {
	Helper()
	Fatalf(format string, args ...any)
}

const (
	SeqBandAfterPerSourceSQL = seqBandAfterPerSourceSQL
	SeqBandAfterPooledSQL    = seqBandAfterPooledSQL
)
