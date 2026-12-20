package pgstore

import (
	"bn/internal/outbox"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func (s *Store) AEFormulaCrosses(curve v1.Curve, algo v1.Algo, source string, sourceNormalized bool, count int64) ([]Cross, error) {
	return s.formulaCrosses(curve, algo, source, sourceNormalized, 0, count)
}

func (s *Store) AEInlineSmallNonce(u IngestUpdate) ([]byte, SignatureRef, error) {
	rs := make([][]byte, len(u.Sigs))
	for i, sig := range u.Sigs {
		rs[i] = sig.R
	}
	findings, err := s.resolveBloomSmallNonce(int16(u.Curve), rs)
	if err != nil {
		return nil, SignatureRef{}, err
	}
	return s.recoverInlineSmallNonce(u, findings)
}

func AEBuildEmbeddedOldestJob(pubkey []byte, curve v1.Curve, algo v1.Algo, source string, params []outbox.Param, oldest []SigRow, keyID int64) (*v1.AttackJob, error) {
	_, job, err := buildEmbeddedOldestJob(pubkey, curve, algo, source, params, oldest, keyID)
	return job, err
}
