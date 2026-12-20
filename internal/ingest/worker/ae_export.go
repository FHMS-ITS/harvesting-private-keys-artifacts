package worker

import (
	"fmt"

	"bn/internal/pgstore"
	"bn/internal/trivialcheck"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type AERecovery struct {
	Priv  []byte
	Cause pgstore.RecoveryCause
}

func AEDetectAtIngest(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) ([]AERecovery, error) {
	var out []AERecovery
	singles := []struct {
		name string
		find func(trivialcheck.Engine, []byte, []*v1.Signature) (*recovery, error)
	}{
		{"k==d", findKEqualsD},
		{"k==h", findHEqualsD},
		{"k==qx", findKEqualsQx},
		{"k==qy", findKEqualsQy},
	}
	for _, c := range singles {
		rec, err := c.find(eng, pubkey, sigs)
		if err != nil {
			return nil, fmt.Errorf("%s recovery: %w", c.name, err)
		}
		if rec != nil {
			out = append(out, AERecovery{Priv: rec.priv, Cause: rec.cause})
		}
	}
	priv, _, err := findRecovery(eng, pubkey, sigs)
	if err != nil {
		return nil, fmt.Errorf("dup-nonce recovery: %w", err)
	}
	if priv != nil {
		out = append(out, AERecovery{Priv: priv, Cause: pgstore.CauseDupNonce})
	}
	return out, nil
}
