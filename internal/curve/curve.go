package curve

import (
	"errors"
	"fmt"
	"math/big"
)

var (
	ErrInvalidEncoding = errors.New("curve: invalid SEC1 encoding")
	ErrNotOnCurve      = errors.New("curve: point not on curve")
)

type Curve uint8

const (
	Secp256k1       Curve = 1
	Secp256r1       Curve = 2
	Secp384r1       Curve = 3
	Secp521r1       Curve = 4
	BrainpoolP256r1 Curve = 5
	BrainpoolP384r1 Curve = 6
	BrainpoolP512r1 Curve = 7
)

var All = []Curve{
	Secp256k1, Secp256r1, Secp384r1, Secp521r1,
	BrainpoolP256r1, BrainpoolP384r1, BrainpoolP512r1,
}

type Point struct {
	X, Y     *big.Int
	Infinity bool
}

func (p Point) Equal(q Point) bool {
	if p.Infinity || q.Infinity {
		return p.Infinity == q.Infinity
	}
	return p.X.Cmp(q.X) == 0 && p.Y.Cmp(q.Y) == 0
}

type params struct {
	p, a, b, gx, gy, n *big.Int
}

func mustHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic(fmt.Sprintf("curve: invalid static hex parameter %q", s))
	}
	return n
}

var curveParams = map[Curve]*params{
	Secp256k1: {
		p:  mustHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
		a:  big.NewInt(0),
		b:  big.NewInt(7),
		gx: mustHex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
		gy: mustHex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
		n:  mustHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
	},
	Secp256r1: {
		p:  mustHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
		a:  mustHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"),
		b:  mustHex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
		gx: mustHex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
		gy: mustHex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
		n:  mustHex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
	},
	Secp384r1: {
		p:  mustHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
		a:  mustHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC"),
		b:  mustHex("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"),
		gx: mustHex("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7"),
		gy: mustHex("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F"),
		n:  mustHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
	},
	Secp521r1: {
		p:  mustHex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
		a:  mustHex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC"),
		b:  mustHex("51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00"),
		gx: mustHex("C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66"),
		gy: mustHex("11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650"),
		n:  mustHex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
	},
	BrainpoolP256r1: {
		p:  mustHex("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377"),
		a:  mustHex("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9"),
		b:  mustHex("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6"),
		gx: mustHex("8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262"),
		gy: mustHex("547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997"),
		n:  mustHex("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7"),
	},
	BrainpoolP384r1: {
		p:  mustHex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53"),
		a:  mustHex("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826"),
		b:  mustHex("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11"),
		gx: mustHex("1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E"),
		gy: mustHex("8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315"),
		n:  mustHex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565"),
	},
	BrainpoolP512r1: {
		p:  mustHex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3"),
		a:  mustHex("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
		b:  mustHex("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723"),
		gx: mustHex("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822"),
		gy: mustHex("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"),
		n:  mustHex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"),
	},
}

func (c Curve) p() *params {
	pm, ok := curveParams[c]
	if !ok {
		panic(fmt.Sprintf("curve: unknown curve %d", c))
	}
	return pm
}

func FromInt(v int) (Curve, bool) {
	c := Curve(v)
	if _, ok := curveParams[c]; ok {
		return c, true
	}
	return 0, false
}

func (c Curve) Order() *big.Int {
	return new(big.Int).Set(c.p().n)
}

func (c Curve) Generator() Point {
	pm := c.p()
	return Point{X: new(big.Int).Set(pm.gx), Y: new(big.Int).Set(pm.gy)}
}

func (c Curve) FieldBytes() int {
	return (c.p().p.BitLen() + 7) / 8
}

func (c Curve) SEC1Len() int {
	return 1 + c.FieldBytes()
}

func (c Curve) SEC1Compress(point Point) []byte {
	if point.Infinity {
		return []byte{0x00}
	}
	prefix := byte(0x02)
	if point.Y.Bit(0) == 1 {
		prefix = 0x03
	}
	out := make([]byte, 1+c.FieldBytes())
	out[0] = prefix
	point.X.FillBytes(out[1:])
	return out
}

func (c Curve) SEC1Decompress(b []byte) (Point, error) {
	pm := c.p()
	if len(b) != 1+c.FieldBytes() {
		return Point{}, ErrInvalidEncoding
	}
	var odd bool
	switch b[0] {
	case 0x02:
		odd = false
	case 0x03:
		odd = true
	default:
		return Point{}, ErrInvalidEncoding
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(pm.p) >= 0 {
		return Point{}, ErrInvalidEncoding
	}
	rhs := new(big.Int).Exp(x, big.NewInt(3), pm.p)
	ax := new(big.Int).Mul(pm.a, x)
	ax.Mod(ax, pm.p)
	rhs.Add(rhs, ax)
	rhs.Add(rhs, pm.b)
	rhs.Mod(rhs, pm.p)
	y, err := modSqrt(rhs, pm.p)
	if err != nil {
		return Point{}, err
	}
	check := new(big.Int).Mul(y, y)
	check.Mod(check, pm.p)
	if check.Cmp(rhs) != 0 {
		return Point{}, ErrNotOnCurve
	}
	if (y.Bit(0) == 1) != odd {
		y.Sub(pm.p, y)
	}
	return Point{X: x, Y: y}, nil
}

func modSqrt(a, p *big.Int) (*big.Int, error) {
	if new(big.Int).Mod(p, big.NewInt(4)).Cmp(big.NewInt(3)) != 0 {
		return nil, ErrNotOnCurve
	}
	exp := new(big.Int).Add(p, big.NewInt(1))
	exp.Rsh(exp, 2)
	return new(big.Int).Exp(a, exp, p), nil
}

func (c Curve) ScalarMulGenerator(k *big.Int) Point {
	switch c {
	case Secp256k1:
		return c.baseMulSecp256k1(k)
	case Secp256r1, Secp384r1, Secp521r1:
		return c.baseMulNistec(k)
	default:
		return c.scalarMul(c.Generator(), k)
	}
}

func (c Curve) scalarMul(point Point, k *big.Int) Point {
	pm := c.p()
	result := Point{Infinity: true}
	addend := point
	e := new(big.Int).Set(k)
	for e.Sign() > 0 {
		if e.Bit(0) == 1 {
			result = c.add(result, addend, pm)
		}
		addend = c.add(addend, addend, pm)
		e.Rsh(e, 1)
	}
	return result
}

func (c Curve) add(a, b Point, pm *params) Point {
	if a.Infinity {
		return b
	}
	if b.Infinity {
		return a
	}
	if a.X.Cmp(b.X) == 0 {
		if a.Y.Cmp(b.Y) != 0 || a.Y.Sign() == 0 {
			return Point{Infinity: true}
		}
		num := new(big.Int).Mul(big.NewInt(3), new(big.Int).Exp(a.X, big.NewInt(2), pm.p))
		num.Add(num, pm.a)
		num.Mod(num, pm.p)
		den := new(big.Int).Lsh(a.Y, 1)
		den.Mod(den, pm.p)
		lambda := mulModInverse(num, den, pm.p)
		return applyLambda(lambda, a.X, a.X, a.Y, pm.p)
	}
	num := subMod(b.Y, a.Y, pm.p)
	den := subMod(b.X, a.X, pm.p)
	lambda := mulModInverse(num, den, pm.p)
	return applyLambda(lambda, a.X, b.X, a.Y, pm.p)
}

func applyLambda(lambda, x1, x2, y1, p *big.Int) Point {
	x3 := new(big.Int).Exp(lambda, big.NewInt(2), p)
	x3 = subMod(x3, x1, p)
	x3 = subMod(x3, x2, p)
	y3 := new(big.Int).Mul(lambda, subMod(x1, x3, p))
	y3.Mod(y3, p)
	y3 = subMod(y3, y1, p)
	return Point{X: x3, Y: y3}
}

func subMod(a, b, p *big.Int) *big.Int {
	r := new(big.Int).Sub(a, b)
	return r.Mod(r, p)
}

func mulModInverse(num, den, p *big.Int) *big.Int {
	inv := new(big.Int).ModInverse(den, p)
	if inv == nil {
		panic("curve: non-invertible denominator modulo p")
	}
	r := new(big.Int).Mul(num, inv)
	return r.Mod(r, p)
}
