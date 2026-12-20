package contract_test

import (
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"

	"google.golang.org/protobuf/proto"
)

var update = flag.Bool("update", false, "rewrite golden files produced by Go")

var (
	canonPubkey = func() []byte {
		gx, _ := new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
		out := make([]byte, 33)
		out[0] = 0x02
		gx.FillBytes(out[1:])
		return out
	}()
	canonPriv = func() []byte {
		out := make([]byte, 32)
		out[31] = 0x01
		return out
	}()
)

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func canonicalAttackJob() *v1.AttackJob {
	return &v1.AttackJob{
		JobId:  repeat(0x11, 16),
		Pubkey: canonPubkey,
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Params: []*v1.AttackParam{
			{
				BiasType:             v1.BiasType_BIAS_TYPE_ZERO,
				BiasPosition:         1,
				BiasSize:             4,
				SignatureCount:       100,
				Normalized:           false,
				Reduction:            "flatter",
				ReductionParams:      "{}",
				EliminateAlpha:       true,
				Centering:            true,
				ReconcileOrientation: false,
				WindowOffsets:        []uint32{0},
				WindowIngestOffsets:  []uint32{0},
			},
			{
				BiasType:             v1.BiasType_BIAS_TYPE_COMMON,
				BiasPosition:         2,
				BiasSize:             6,
				SignatureCount:       150,
				Normalized:           true,
				Reduction:            "bkz",
				ReductionParams:      `{"block_size":20}`,
				EliminateAlpha:       true,
				Centering:            false,
				ReconcileOrientation: true,
				WindowOffsets:        []uint32{0},
				WindowIngestOffsets:  []uint32{0},
			},
		},
		Source: "test",
	}
}

func goldenPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "testdata", name)
}

func TestSignatureRoundTrip(t *testing.T) {
	in := &v1.Signature{
		MsgHash:  repeat(0x11, 32),
		R:        repeat(0x22, 32),
		S:        repeat(0x33, 32),
		Metadata: map[string]string{"blk": "850000"},
	}
	wire, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out v1.Signature
	if err := proto.Unmarshal(wire, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(in, &out) {
		t.Fatalf("round-trip mismatch:\n in=%v\nout=%v", in, &out)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	in := &v1.Bundle{
		Pubkey:         canonPubkey,
		Curve:          v1.Curve_CURVE_SECP256K1,
		Algo:           v1.Algo_ALGO_ECDSA,
		Source:         "bitcoin-mainnet",
		PubkeyMetadata: map[string]string{"first_seen_blk": "850000"},
		Signatures: []*v1.Signature{
			{MsgHash: repeat(0x11, 32), R: repeat(0x22, 32), S: repeat(0x33, 32)},
			{MsgHash: repeat(0x44, 32), R: repeat(0x55, 32), S: repeat(0x66, 32), Metadata: map[string]string{"txid": "deadbeef"}},
		},
	}
	wire, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out v1.Bundle
	if err := proto.Unmarshal(wire, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(in, &out) {
		t.Fatalf("round-trip mismatch")
	}
}

func TestAttackJobRoundTrip(t *testing.T) {
	in := canonicalAttackJob()
	wire, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out v1.AttackJob
	if err := proto.Unmarshal(wire, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(in, &out) {
		t.Fatalf("round-trip mismatch")
	}
}

func TestAttackJobGoldenProduce(t *testing.T) {
	path := goldenPath(t, "attack_job.golden.pb")
	wire, err := proto.Marshal(canonicalAttackJob())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, wire, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	var decoded v1.AttackJob
	if err := proto.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("golden does not decode: %v", err)
	}
	if !proto.Equal(canonicalAttackJob(), &decoded) {
		t.Fatalf("golden decodes to a non-canonical AttackJob")
	}
}

func TestAttackJobResultFromRust(t *testing.T) {
	path := goldenPath(t, "attack_job_result.golden.pb")
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("rust-produced golden missing at %s: %v", path, err)
	}
	var got v1.AttackJobResult
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("decode rust golden: %v", err)
	}
	if !bytesEqual(got.JobId, repeat(0x22, 16)) {
		t.Errorf("job_id = %x", got.JobId)
	}
	if got.Curve != v1.Curve_CURVE_SECP256K1 || got.Algo != v1.Algo_ALGO_ECDSA {
		t.Errorf("curve/algo = %v/%v", got.Curve, got.Algo)
	}
	if len(got.Attempts) != 2 {
		t.Fatalf("attempts len = %d, want 2", len(got.Attempts))
	}
	a0, a1 := got.Attempts[0], got.Attempts[1]
	if a0.Outcome != v1.Outcome_OUTCOME_FAILURE {
		t.Errorf("attempt0 outcome = %v", a0.Outcome)
	}
	if a1.Outcome != v1.Outcome_OUTCOME_SUCCESS {
		t.Errorf("attempt1 outcome = %v", a1.Outcome)
	}
	if got := a1.GetRecoveredPrivateKey(); !bytesEqual(got, canonPriv) {
		t.Errorf("attempt1 recovered_private_key = %x", got)
	}
	if a0.WindowsTried != 1 {
		t.Errorf("attempt0 windows_tried = %d, want 1", a0.WindowsTried)
	}
	if a1.WindowsTried != 3 || a1.WinningOffset != 2 {
		t.Errorf("attempt1 windows_tried/winning_offset = %d/%d, want 3/2", a1.WindowsTried, a1.WinningOffset)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
