package reuse

import (
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
	"bn/internal/pgstore"
	"bn/internal/recover"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const (
	kindIntraKey int16 = 1
	kindCrossKey int16 = 2
	kindMixed    int16 = 3
)

type groupKey struct {
	curve int16
	r     string
}

func Detect(members []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, error) {
	groups := map[groupKey][]pgstore.ReuseMember{}
	var order []groupKey
	for _, m := range members {
		gk := groupKey{m.Curve, string(m.R)}
		if _, seen := groups[gk]; !seen {
			order = append(order, gk)
		}
		groups[gk] = append(groups[gk], m)
	}

	known := map[string][]byte{}
	for _, m := range members {
		if m.KnownPriv != nil {
			known[string(m.Pubkey)] = m.KnownPriv
		}
	}
	recovered := map[string]pgstore.SharedNonceRecovery{}

	for {
		progress, err := recoverPass(order, groups, known, recovered)
		if err != nil {
			return nil, nil, err
		}
		if !progress {
			break
		}
	}

	findings := buildFindings(order, groups, known)
	recoveries := orderRecoveries(members, recovered)
	return findings, recoveries, nil
}

func recoverPass(order []groupKey, groups map[groupKey][]pgstore.ReuseMember, known map[string][]byte, recovered map[string]pgstore.SharedNonceRecovery) (bool, error) {
	progress := false
	for _, gk := range order {
		grp := groups[gk]
		if len(grp) < 2 {
			continue
		}
		lever := findLever(grp, known)
		if lever == nil {
			continue
		}
		ks, err := sharedNonce(*lever, known[string(lever.Pubkey)])
		if err != nil {
			return false, err
		}
		if len(ks) == 0 {
			continue
		}
		for i := range grp {
			m := grp[i]
			if _, isKnown := known[string(m.Pubkey)]; isKnown {
				continue
			}
			if m.Algo != lever.Algo {
				continue
			}
			for _, k := range ks {
				priv, ok, err := recoverWithNonce(m, k)
				if err != nil {
					return false, err
				}
				if !ok {
					continue
				}
				known[string(m.Pubkey)] = priv
				recovered[string(m.Pubkey)] = pgstore.SharedNonceRecovery{
					Pubkey:  m.Pubkey,
					Source:  m.Source,
					Privkey: priv,
					Cause:   pgstore.CauseSharedNonce,
				}
				progress = true
				break
			}
		}
	}
	return progress, nil
}

func findLever(grp []pgstore.ReuseMember, known map[string][]byte) *pgstore.ReuseMember {
	for i := range grp {
		if _, ok := known[string(grp[i].Pubkey)]; ok {
			return &grp[i]
		}
	}
	return nil
}

func buildFindings(order []groupKey, groups map[groupKey][]pgstore.ReuseMember, known map[string][]byte) []pgstore.NonceReuseFinding {
	var findings []pgstore.NonceReuseFinding
	for _, gk := range order {
		grp := groups[gk]
		if len(grp) < 2 {
			continue
		}
		distinct := map[int64]struct{}{}
		refs := make([]pgstore.ReuseMemberRef, 0, len(grp))
		for _, m := range grp {
			distinct[m.KeyID] = struct{}{}
			_, broken := known[string(m.Pubkey)]
			refs = append(refs, pgstore.ReuseMemberRef{
				Pubkey: m.Pubkey, Source: m.Source, MsgHash: m.MsgHash, Recovered: broken,
			})
		}
		findings = append(findings, pgstore.NonceReuseFinding{
			Curve: gk.curve, R: grp[0].R, Kind: classify(len(grp), len(distinct)),
			MemberCount: len(grp), DistinctKeyCount: len(distinct), Members: refs,
		})
	}
	return findings
}

func orderRecoveries(members []pgstore.ReuseMember, recovered map[string]pgstore.SharedNonceRecovery) []pgstore.SharedNonceRecovery {
	var out []pgstore.SharedNonceRecovery
	seen := map[string]bool{}
	for _, m := range members {
		key := string(m.Pubkey)
		if rec, ok := recovered[key]; ok && !seen[key] {
			seen[key] = true
			out = append(out, rec)
		}
	}
	return out
}

func classify(memberCount, distinctKeys int) int16 {
	switch {
	case distinctKeys == 1:
		return kindIntraKey
	case distinctKeys == memberCount:
		return kindCrossKey
	default:
		return kindMixed
	}
}

func sharedNonce(m pgstore.ReuseMember, priv []byte) ([]*big.Int, error) {
	sig := toSig(m)
	d := new(big.Int).SetBytes(priv)
	switch m.Algo {
	case int16(v1.Algo_ALGO_ECDSA):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return nil, err
		}
		if k, ok := recover.NonceFromKey(c, d, sig); ok {
			return []*big.Int{k}, nil
		}
		return nil, nil
	case int16(v1.Algo_ALGO_SCHNORR):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return nil, err
		}
		var cands []*big.Int
		if k, ok := recover.NonceFromKeySchnorr(c, d, m.Pubkey, sig); ok {
			cands = append(cands, k)
		}
		if !m.Normalized {
			dOdd := new(big.Int).Sub(c.Order(), d)
			if k, ok := recover.NonceFromKeySchnorr(c, dOdd, m.Pubkey, sig); ok {
				cands = append(cands, k)
			}
		}
		return cands, nil
	case int16(v1.Algo_ALGO_EDDSA):
		ec, err := edwards(m.Curve)
		if err != nil {
			return nil, err
		}
		if k, ok := recover.NonceFromKeyEdDSA(ec, d, sig); ok {
			return []*big.Int{k}, nil
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("reuse: unknown algo %d", m.Algo)
	}
}

func recoverWithNonce(m pgstore.ReuseMember, k *big.Int) ([]byte, bool, error) {
	sig := toSig(m)
	switch m.Algo {
	case int16(v1.Algo_ALGO_ECDSA):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.KeyFromKnownNonce(c, k, sig, m.Pubkey)
	case int16(v1.Algo_ALGO_SCHNORR):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.KeyFromKnownNonceSchnorr(c, k, m.Pubkey, sig, m.Normalized)
	case int16(v1.Algo_ALGO_EDDSA):
		ec, err := edwards(m.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.KeyFromKnownNonceEdDSA(ec, k, sig, m.Pubkey)
	default:
		return nil, false, fmt.Errorf("reuse: unknown algo %d", m.Algo)
	}
}

func weierstrass(code int16) (curve.Curve, error) {
	c, ok := curve.FromInt(int(code))
	if !ok {
		return curve.Curve(0), fmt.Errorf("reuse: unknown Weierstrass curve code %d", code)
	}
	return c, nil
}

func edwards(code int16) (eddsa.Curve, error) {
	ec, ok := eddsa.FromInt(int(code))
	if !ok {
		return eddsa.Curve(0), fmt.Errorf("reuse: unknown Edwards curve code %d", code)
	}
	return ec, nil
}

func toSig(m pgstore.ReuseMember) recover.Sig {
	return recover.Sig{
		R:       new(big.Int).SetBytes(m.R),
		S:       new(big.Int).SetBytes(m.S),
		MsgHash: new(big.Int).SetBytes(m.MsgHash),
	}
}
