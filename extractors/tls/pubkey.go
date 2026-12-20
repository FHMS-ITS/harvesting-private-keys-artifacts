package main

import (
	"fmt"
	"math/big"
)

func CompressUncompressedPoint(uncompressed []byte, ci curveInfo) ([]byte, error) {
	want := 1 + 2*ci.fieldBytes
	if len(uncompressed) != want {
		return nil, fmt.Errorf("CompressUncompressedPoint: length = %d, want %d for %s",
			len(uncompressed), want, ci.curve.Params().Name)
	}
	if uncompressed[0] != 0x04 {
		return nil, fmt.Errorf("CompressUncompressedPoint: prefix = 0x%02x, want 0x04 (uncompressed)", uncompressed[0])
	}
	xb := uncompressed[1 : 1+ci.fieldBytes]
	yb := uncompressed[1+ci.fieldBytes:]
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	if !ci.curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("CompressUncompressedPoint: point not on %s", ci.curve.Params().Name)
	}

	out := make([]byte, 1+ci.fieldBytes)
	if y.Bit(0) == 0 {
		out[0] = 0x02
	} else {
		out[0] = 0x03
	}
	copy(out[1:], xb)
	return out, nil
}
