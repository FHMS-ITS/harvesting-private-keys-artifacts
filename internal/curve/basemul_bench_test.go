package curve

import "testing"

var sinkPoint Point

func BenchmarkScalarMulGenerator(b *testing.B) {
	for _, c := range All {
		k := repScalar(c)
		b.Run(curveName[c], func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				sinkPoint = c.ScalarMulGenerator(k)
			}
		})
	}
}

func BenchmarkScalarMulGeneratorAffine(b *testing.B) {
	for _, c := range All {
		k := repScalar(c)
		g := c.Generator()
		b.Run(curveName[c], func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				sinkPoint = c.scalarMul(g, k)
			}
		})
	}
}
