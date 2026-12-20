package smallbloom

import (
	"bytes"
	"encoding/binary"
	"fmt"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"

	"bn/internal/curve"
)

const batchSeg = 1024

var secpOrder = func() [32]byte {
	var b [32]byte
	curve.Secp256k1.Order().FillBytes(b[:])
	return b
}()

func generatorJacobian() secp.JacobianPoint {
	var one secp.ModNScalar
	one.SetInt(1)
	var g secp.JacobianPoint
	secp.ScalarBaseMultNonConst(&one, &g)
	g.ToAffine()
	return g
}

func batchAffineX(xs, zs, out []secp.FieldVal) {
	m := len(zs)
	prefix := make([]secp.FieldVal, m)
	var acc secp.FieldVal
	acc.SetInt(1)
	for i := 0; i < m; i++ {
		prefix[i].Set(&acc)
		acc.Mul(&zs[i])
	}
	acc.Inverse()
	for i := m - 1; i >= 0; i-- {
		var zinv secp.FieldVal
		zinv.Mul2(&acc, &prefix[i])
		acc.Mul(&zs[i])
		var z2inv secp.FieldVal
		z2inv.SquareVal(&zinv)
		out[i].Mul2(&xs[i], &z2inv)
		out[i].Normalize()
	}
}

func forEachSmallXSegment(start, end uint64, fn func(x []byte) error) error {
	if start >= end {
		return nil
	}
	var s secp.ModNScalar
	var sb [32]byte
	binary.BigEndian.PutUint64(sb[24:], start)
	s.SetBytes(&sb)
	var acc secp.JacobianPoint
	secp.ScalarBaseMultNonConst(&s, &acc)
	acc.ToAffine()
	G := generatorJacobian()

	xs := make([]secp.FieldVal, batchSeg)
	zs := make([]secp.FieldVal, batchSeg)
	out := make([]secp.FieldVal, batchSeg)

	for k := start; k < end; {
		seg := uint64(batchSeg)
		if end-k < seg {
			seg = end - k
		}
		for i := uint64(0); i < seg; i++ {
			xs[i].Set(&acc.X)
			zs[i].Set(&acc.Z)
			secp.AddNonConst(&acc, &G, &acc)
		}
		batchAffineX(xs[:seg], zs[:seg], out[:seg])
		for i := uint64(0); i < seg; i++ {
			xb := out[i].Bytes()
			if bytes.Compare(xb[:], secpOrder[:]) >= 0 {
				return fmt.Errorf("smallbloom: k=%d yields x >= n (reduced ECDSA r); "+
					"unreachable at E[#]<=2^-95 for secp256k1", k+i)
			}
			if err := fn(xb[:]); err != nil {
				return err
			}
		}
		k += seg
	}
	return nil
}
