package producer

import (
	"encoding/asn1"
	"fmt"
	"math/big"
)

func DecodeECDSASig(der []byte, n *big.Int) (r, s *big.Int, err error) {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &parsed)
	if err != nil {
		return nil, nil, fmt.Errorf("DecodeECDSASig: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("DecodeECDSASig: %d trailing byte(s) after signature SEQUENCE", len(rest))
	}
	if parsed.R == nil || parsed.S == nil {
		return nil, nil, fmt.Errorf("DecodeECDSASig: missing r or s")
	}
	if parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 {
		return nil, nil, fmt.Errorf("DecodeECDSASig: r and s must be positive")
	}
	if parsed.R.Cmp(n) >= 0 || parsed.S.Cmp(n) >= 0 {
		return nil, nil, fmt.Errorf("DecodeECDSASig: r or s >= group order")
	}
	return parsed.R, parsed.S, nil
}
