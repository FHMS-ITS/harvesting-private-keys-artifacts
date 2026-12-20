package trivialbackfill

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"bn/internal/curve"
	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func weierstrassCoords(t *testing.T, d int64) (qx, qy *big.Int) {
	t.Helper()
	c, ok := curve.FromInt(int(v1.Curve_CURVE_SECP256K1))
	if !ok {
		t.Fatal("secp256k1 curve unavailable")
	}
	q := c.ScalarMulGenerator(big.NewInt(d))
	n := c.Order()
	return new(big.Int).Mod(q.X, n), new(big.Int).Mod(q.Y, n)
}

func plantECDSAKEqualsQx(t *testing.T, d, h int64) testsig.Keyed {
	qx, _ := weierstrassCoords(t, d)
	return testsig.ECDSANonceKeyBig(t, d, qx, h)
}

func plantECDSAKEqualsQy(t *testing.T, d, h int64) testsig.Keyed {
	_, qy := weierstrassCoords(t, d)
	return testsig.ECDSANonceKeyBig(t, d, qy, h)
}

type fakeKey struct {
	keyID  int64
	curve  v1.Curve
	algo   v1.Algo
	pubkey []byte
}

type fakeSig struct {
	keyID   int64
	r, s, m []byte
	source  string
}

type fakeStore struct {
	keys []fakeKey
	sigs []fakeSig
	norm map[string]bool

	smallRecover func(pubkey []byte, k int64) ([]byte, bool)

	mu          sync.Mutex
	broken      map[string]bool
	classSrc    map[string]map[pgstore.BreakClass]map[string]bool
	recoveredPK map[string][]byte
	recordCalls int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		norm:        map[string]bool{},
		broken:      map[string]bool{},
		classSrc:    map[string]map[pgstore.BreakClass]map[string]bool{},
		recoveredPK: map[string][]byte{},
	}
}

func (f *fakeStore) addKey(k fakeKey) { f.keys = append(f.keys, k) }
func (f *fakeStore) addSig(s fakeSig) { f.sigs = append(f.sigs, s) }

func (f *fakeStore) PubkeyKeyIDRange(context.Context) (int64, int64, bool, error) {
	if len(f.keys) == 0 {
		return 0, 0, false, nil
	}
	lo, hi := f.keys[0].keyID, f.keys[0].keyID
	for _, k := range f.keys {
		if k.keyID < lo {
			lo = k.keyID
		}
		if k.keyID > hi {
			hi = k.keyID
		}
	}
	return lo, hi, true, nil
}

func (f *fakeStore) EstimatedPubkeyCount(context.Context) (int64, bool, error) {
	return int64(len(f.keys)), true, nil
}

func (f *fakeStore) DistinctCorpusCurves(context.Context) ([]int16, error) {
	seen := map[int16]bool{}
	var out []int16
	for _, k := range f.keys {
		c := int16(k.curve)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeStore) StreamPubkeys(_ context.Context, lo, hi int64, fn func(int64, v1.Curve, v1.Algo, []byte) error) error {
	for _, k := range f.keys {
		if k.keyID < lo || k.keyID >= hi {
			continue
		}
		if err := fn(k.keyID, k.curve, k.algo, k.pubkey); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeStore) SignaturePartitions(context.Context) ([]string, error) {
	return []string{"sig_p0"}, nil
}

func (f *fakeStore) StreamPartition(_ context.Context, _ string, fn func(int64, []byte) error) error {
	for _, s := range f.sigs {
		if err := fn(s.keyID, s.r); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeStore) StreamPartitionWithHash(_ context.Context, _ string, fn func(int64, []byte, []byte) error) error {
	for _, s := range f.sigs {
		if err := fn(s.keyID, s.r, s.m); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeStore) RefetchKEqualsHSig(_ context.Context, keyID int64, r, msgHash []byte) ([]byte, string, error) {
	for _, s := range f.sigs {
		if s.keyID == keyID && string(s.r) == string(r) && string(s.m) == string(msgHash) {
			return s.s, s.source, nil
		}
	}
	return nil, "", fmt.Errorf("no signature for (key_id=%d r=%x msg_hash=%x)", keyID, r, msgHash)
}

func (f *fakeStore) LookupPubkeyByKeyID(_ context.Context, keyID int64) (v1.Curve, v1.Algo, []byte, error) {
	for _, k := range f.keys {
		if k.keyID == keyID {
			return k.curve, k.algo, k.pubkey, nil
		}
	}
	return 0, 0, nil, fmt.Errorf("no pubkey for key_id %d", keyID)
}

func (f *fakeStore) RefetchTrivialSigsPerSource(_ context.Context, keyID int64, r []byte) ([]pgstore.TrivialSourceSig, error) {
	seen := map[string]bool{}
	var out []pgstore.TrivialSourceSig
	for _, s := range f.sigs {
		if s.keyID == keyID && string(s.r) == string(r) && !seen[s.source] {
			seen[s.source] = true
			out = append(out, pgstore.TrivialSourceSig{Source: s.source, S: s.s, MsgHash: s.m})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no signature for (key_id=%d r=%x)", keyID, r)
	}
	return out, nil
}

func (f *fakeStore) SourceNormalized(_ context.Context, source string) (bool, error) {
	return f.norm[source], nil
}

func (f *fakeStore) RecordSmallNonceBreak(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, k int64, r, sSig, msgHash []byte, normalized bool) (bool, error) {
	if f.smallRecover == nil {
		return false, fmt.Errorf("fakeStore.RecordSmallNonceBreak called with no smallRecover configured")
	}
	priv, ok := f.smallRecover(pubkey, k)
	if !ok {
		return false, nil
	}
	return f.RecordTrivialBreak(ctx, pgstore.ClassSmallNonce, curve, algo, pubkey, source, priv, []pgstore.SignatureRef{{R: r, MsgHash: msgHash}})
}

func (f *fakeStore) RecordTrivialBreak(_ context.Context, class pgstore.BreakClass, _ v1.Curve, _ v1.Algo, pubkey []byte, source string, priv []byte, _ []pgstore.SignatureRef) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordCalls++
	hexpk := hex.EncodeToString(pubkey)
	if f.classSrc[hexpk] == nil {
		f.classSrc[hexpk] = map[pgstore.BreakClass]map[string]bool{}
	}
	if f.classSrc[hexpk][class] == nil {
		f.classSrc[hexpk][class] = map[string]bool{}
	}
	f.classSrc[hexpk][class][source] = true
	broke := !f.broken[hexpk]
	f.broken[hexpk] = true
	if broke {
		f.recoveredPK[hexpk] = append([]byte(nil), priv...)
	}
	return broke, nil
}

func (f *fakeStore) classesFor(pubkey []byte) map[pgstore.BreakClass]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[pgstore.BreakClass]bool{}
	for cls := range f.classSrc[hex.EncodeToString(pubkey)] {
		out[cls] = true
	}
	return out
}

func (f *fakeStore) sourcesForClass(pubkey []byte, class pgstore.BreakClass) map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for src := range f.classSrc[hex.EncodeToString(pubkey)][class] {
		out[src] = true
	}
	return out
}

func (f *fakeStore) totalClassRows() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, byClass := range f.classSrc {
		for _, srcs := range byClass {
			n += len(srcs)
		}
	}
	return n
}

func runOnce(t *testing.T, f *fakeStore) Summary {
	t.Helper()
	r := NewRunner(f, Config{ScanConcurrency: 2, BuildConcurrency: 2, ReadConcurrency: 2, FP: 1e-6})
	sum, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return sum
}

func TestRunnerRecordsPerKeyTrivialBreaks(t *testing.T) {
	f := newFakeStore()
	f.norm["src"] = false

	kqx := plantECDSAKEqualsQx(t, 0x1111, 3)
	kqy := plantECDSAKEqualsQy(t, 0x2222, 4)
	kd := testsig.ECDSANonceKey(t, 0x3333, 0x3333, 5)
	edd := testsig.EdDSANonceKey(t, 0x44, 0x44, 6)
	clean := testsig.ECDSANonceKey(t, 0x5555, 987654, 7)

	type planted struct {
		curve v1.Curve
		algo  v1.Algo
		k     testsig.Keyed
	}
	all := []planted{
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, kqx},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, kqy},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, kd},
		{v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, edd},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, clean},
	}
	for i, p := range all {
		id := int64(i + 1)
		f.addKey(fakeKey{keyID: id, curve: p.curve, algo: p.algo, pubkey: p.k.Pubkey})
		f.addSig(fakeSig{keyID: id, r: p.k.Sig.R, s: p.k.Sig.S, m: p.k.Sig.MsgHash, source: "src"})
	}

	sum := runOnce(t, f)

	if sum.Breaks != 4 {
		t.Errorf("Breaks = %d, want 4 (kqx, kqy, kd-ecdsa, kd-eddsa; clean untouched)", sum.Breaks)
	}
	if sum.Resolved != 4 {
		t.Errorf("Resolved = %d, want 4", sum.Resolved)
	}
	want := map[*testsig.Keyed]pgstore.BreakClass{
		&kqx: pgstore.ClassKEqualQx,
		&kqy: pgstore.ClassKEqualQy,
		&kd:  pgstore.ClassKEqualD,
		&edd: pgstore.ClassKEqualD,
	}
	for k, cls := range want {
		got := f.classesFor(k.Pubkey)
		if !got[cls] {
			t.Errorf("pubkey %x: class %d not recorded (got %v)", k.Pubkey, cls, got)
		}
	}
	if got := f.classesFor(clean.Pubkey); len(got) != 0 {
		t.Errorf("clean key recorded classes %v, want none", got)
	}
	for k := range want {
		rec := f.recoveredPK[hex.EncodeToString(k.Pubkey)]
		if string(rec) != string(k.Priv) {
			t.Errorf("pubkey %x recovered %x, want %x", k.Pubkey, rec, k.Priv)
		}
	}

	before := f.totalClassRows()
	rerun := runOnce(t, f)
	if rerun.Breaks != 0 {
		t.Errorf("re-run Breaks = %d, want 0 (no key should flip a second time)", rerun.Breaks)
	}
	if after := f.totalClassRows(); after != before {
		t.Errorf("re-run added class rows: %d -> %d (want no change)", before, after)
	}
}

func TestRunnerMultiClassAndAccumulation(t *testing.T) {
	f := newFakeStore()
	f.norm["src"] = false

	const dA = 0x6001
	qx, qy := weierstrassCoords(t, dA)
	aqx := testsig.ECDSANonceKeyBig(t, dA, qx, 11)
	aqy := testsig.ECDSANonceKeyBig(t, dA, qy, 12)
	f.addKey(fakeKey{keyID: 1, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA, pubkey: aqx.Pubkey})
	f.addSig(fakeSig{keyID: 1, r: aqx.Sig.R, s: aqx.Sig.S, m: aqx.Sig.MsgHash, source: "src"})
	f.addSig(fakeSig{keyID: 1, r: aqy.Sig.R, s: aqy.Sig.S, m: aqy.Sig.MsgHash, source: "src"})

	kqxB := plantECDSAKEqualsQx(t, 0x6002, 13)
	f.addKey(fakeKey{keyID: 2, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA, pubkey: kqxB.Pubkey})
	f.addSig(fakeSig{keyID: 2, r: kqxB.Sig.R, s: kqxB.Sig.S, m: kqxB.Sig.MsgHash, source: "src"})
	f.broken[hex.EncodeToString(kqxB.Pubkey)] = true

	sum := runOnce(t, f)

	gotA := f.classesFor(aqx.Pubkey)
	if !gotA[pgstore.ClassKEqualQx] || !gotA[pgstore.ClassKEqualQy] {
		t.Errorf("key A classes = %v, want both 7 and 8", gotA)
	}
	gotB := f.classesFor(kqxB.Pubkey)
	if !gotB[pgstore.ClassKEqualQx] {
		t.Errorf("key B class 7 not accumulated onto already-broken key (got %v)", gotB)
	}
	if sum.Breaks != 1 {
		t.Errorf("Breaks = %d, want 1 (only key A; key B was already broken)", sum.Breaks)
	}
}

type fakeSmallFilters struct {
	curves []int16
	small  map[string]uint64
}

func (f *fakeSmallFilters) Curves() []int16 { return f.curves }

func (f *fakeSmallFilters) Probe(_ int16, r []byte) bool {
	_, ok := f.small[hex.EncodeToString(r)]
	return ok
}

func (f *fakeSmallFilters) Confirm(_ int16, r []byte) (uint64, bool, error) {
	k, ok := f.small[hex.EncodeToString(r)]
	return k, ok, nil
}

func TestRunnerSmallNonceFoldIn(t *testing.T) {
	f := newFakeStore()
	f.norm["src"] = false

	kqx := plantECDSAKEqualsQx(t, 0x8001, 3)
	const smallK = 12345
	sn := testsig.ECDSANonceKey(t, 0x8002, smallK, 5)

	f.addKey(fakeKey{keyID: 1, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA, pubkey: kqx.Pubkey})
	f.addSig(fakeSig{keyID: 1, r: kqx.Sig.R, s: kqx.Sig.S, m: kqx.Sig.MsgHash, source: "src"})
	f.addKey(fakeKey{keyID: 2, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA, pubkey: sn.Pubkey})
	f.addSig(fakeSig{keyID: 2, r: sn.Sig.R, s: sn.Sig.S, m: sn.Sig.MsgHash, source: "src"})

	f.smallRecover = func(pubkey []byte, k int64) ([]byte, bool) {
		if hex.EncodeToString(pubkey) == hex.EncodeToString(sn.Pubkey) && k == smallK {
			return sn.Priv, true
		}
		return nil, false
	}
	filters := &fakeSmallFilters{
		curves: []int16{int16(v1.Curve_CURVE_SECP256K1)},
		small:  map[string]uint64{hex.EncodeToString(sn.Sig.R): smallK},
	}

	r := NewRunner(f, Config{ScanConcurrency: 2, BuildConcurrency: 2, ReadConcurrency: 2, FP: 1e-6, SmallNonce: filters})
	sum, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := f.classesFor(kqx.Pubkey); !got[pgstore.ClassKEqualQx] {
		t.Errorf("k==qx key: class 7 not recorded (got %v)", got)
	}
	if got := f.classesFor(sn.Pubkey); !got[pgstore.ClassSmallNonce] {
		t.Errorf("small-nonce key: class 5 not recorded in the folded-in scan (got %v)", got)
	}
	if string(f.recoveredPK[hex.EncodeToString(sn.Pubkey)]) != string(sn.Priv) {
		t.Errorf("small-nonce recovered key mismatch")
	}
	if sum.Breaks != 2 {
		t.Errorf("Breaks = %d, want 2 (k==qx + small-nonce)", sum.Breaks)
	}
	if sum.ByClass[pgstore.ClassSmallNonce] != 1 {
		t.Errorf("ByClass[small_nonce] = %d, want 1", sum.ByClass[pgstore.ClassSmallNonce])
	}
}

func TestRunnerKEqualsHFoldIn(t *testing.T) {
	f := newFakeStore()
	f.norm["src"] = false

	kqx := plantECDSAKEqualsQx(t, 0x9001, 3)
	kh := testsig.ECDSANonceKey(t, 0x9002, 777, 777)
	clean := testsig.ECDSANonceKey(t, 0x9003, 555555, 4)
	edd := testsig.EdDSANonceKey(t, 0x99, 12345, 6)

	specs := []struct {
		curve v1.Curve
		algo  v1.Algo
		k     testsig.Keyed
	}{
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, kqx},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, kh},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, clean},
		{v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, edd},
	}
	for i, sp := range specs {
		id := int64(i + 1)
		f.addKey(fakeKey{keyID: id, curve: sp.curve, algo: sp.algo, pubkey: sp.k.Pubkey})
		f.addSig(fakeSig{keyID: id, r: sp.k.Sig.R, s: sp.k.Sig.S, m: sp.k.Sig.MsgHash, source: "src"})
	}

	r := NewRunner(f, Config{ScanConcurrency: 2, BuildConcurrency: 2, ReadConcurrency: 2, FP: 1e-6, IncludeKEqualsH: true})
	sum, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := f.classesFor(kh.Pubkey); !got[pgstore.ClassKEqualH] {
		t.Errorf("k==h key: class 6 not recorded (got %v)", got)
	}
	if string(f.recoveredPK[hex.EncodeToString(kh.Pubkey)]) != string(kh.Priv) {
		t.Errorf("k==h recovered key mismatch")
	}
	if got := f.classesFor(kqx.Pubkey); !got[pgstore.ClassKEqualQx] {
		t.Errorf("k==qx key: class 7 not recorded in the same pass (got %v)", got)
	}
	if got := f.classesFor(clean.Pubkey); len(got) != 0 {
		t.Errorf("clean key recorded classes %v, want none", got)
	}
	if got := f.classesFor(edd.Pubkey); len(got) != 0 {
		t.Errorf("EdDSA key recorded classes %v under k==h, want none (un-backfillable, must be skipped)", got)
	}
	if sum.ByClass[pgstore.ClassKEqualH] != 1 {
		t.Errorf("ByClass[k_eq_h] = %d, want 1", sum.ByClass[pgstore.ClassKEqualH])
	}
	if sum.Breaks != 2 {
		t.Errorf("Breaks = %d, want 2 (k==qx + k==h; clean and EdDSA untouched)", sum.Breaks)
	}
}

func TestRunnerRecordsBreakPerSource(t *testing.T) {
	f := newFakeStore()
	f.norm["bitcoin"] = false
	f.norm["ethereum"] = false

	const d = 0xA001
	qx, _ := weierstrassCoords(t, d)
	sigBTC := testsig.ECDSANonceKeyBig(t, d, qx, 11)
	sigETH := testsig.ECDSANonceKeyBig(t, d, qx, 12)
	if string(sigBTC.Sig.R) != string(sigETH.Sig.R) {
		t.Fatal("planted k==qx signatures should share r (constant for a degenerate key)")
	}
	f.addKey(fakeKey{keyID: 1, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA, pubkey: sigBTC.Pubkey})
	f.addSig(fakeSig{keyID: 1, r: sigBTC.Sig.R, s: sigBTC.Sig.S, m: sigBTC.Sig.MsgHash, source: "bitcoin"})
	f.addSig(fakeSig{keyID: 1, r: sigETH.Sig.R, s: sigETH.Sig.S, m: sigETH.Sig.MsgHash, source: "ethereum"})

	sum := runOnce(t, f)

	got := f.sourcesForClass(sigBTC.Pubkey, pgstore.ClassKEqualQx)
	if !got["bitcoin"] || !got["ethereum"] || len(got) != 2 {
		t.Errorf("class-7 sources = %v, want {bitcoin, ethereum}", got)
	}
	if sum.Breaks != 1 {
		t.Errorf("Breaks = %d, want 1 (one key flips once despite two source rows)", sum.Breaks)
	}
	if sum.ByClass[pgstore.ClassKEqualQx] != 2 {
		t.Errorf("ByClass[k_eq_qx] = %d, want 2 (one row per source)", sum.ByClass[pgstore.ClassKEqualQx])
	}
}
