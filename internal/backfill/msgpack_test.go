package backfill

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/vmihailenco/msgpack/v5"
	"google.golang.org/protobuf/proto"

	"bn/internal/eddsa"
	"bn/internal/testsig"
	"bn/internal/validate"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestDecodeMsgpackCapturesProvenanceGenerically(t *testing.T) {
	rawSig := map[string]interface{}{
		"h": []byte("hash"), "r": []byte("rr"), "s": []byte("ss"),
		"blk": uint32(654074), "tx": []byte{0xde, 0xad, 0xbe, 0xef},
		"sp": int8(18), "ht": uint8(129), "t": uint32(1603524175),
		"zone": "example.com",
		"flag": true, "ratio": float64(1.5), "missing": nil,
	}
	raw := map[string]interface{}{"Q": []byte("\x02pk"), "sig": []interface{}{rawSig}}
	blob, err := msgpack.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var rec MsgpackRecord
	if err := msgpack.Unmarshal(blob, &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(rec.Sig) != 1 {
		t.Fatalf("sigs = %d, want 1", len(rec.Sig))
	}
	sig := rec.Sig[0]
	if !bytes.Equal(sig.H, []byte("hash")) || !bytes.Equal(sig.R, []byte("rr")) || !bytes.Equal(sig.S, []byte("ss")) {
		t.Fatalf("h/r/s not decoded: %x / %x / %x", sig.H, sig.R, sig.S)
	}
	want := map[string]string{
		"blk": "654074", "tx": "deadbeef", "sp": "18", "ht": "129",
		"t": "1603524175", "zone": "example.com",
		"flag": "true", "ratio": "1.5", "missing": "",
	}
	if !reflect.DeepEqual(sig.Meta, want) {
		t.Fatalf("Meta = %v, want %v", sig.Meta, want)
	}
}

func TestRecordToBundleECDSA(t *testing.T) {
	sigs := testsig.ECDSA(t, 2)
	rec := MsgpackRecord{
		Q: []byte("\x02pubkey-bytes"),
		Sig: []MsgpackRecordSig{
			{H: sigs[0].MsgHash, R: sigs[0].R, S: sigs[0].S},
			{H: sigs[1].MsgHash, R: sigs[1].R, S: sigs[1].S},
		},
	}
	got, err := recordToBundle(rec, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
	if err != nil {
		t.Fatalf("recordToBundle: %v", err)
	}
	if !bytes.Equal(got.Pubkey, rec.Q) {
		t.Errorf("Pubkey = %x, want %x", got.Pubkey, rec.Q)
	}
	if got.Curve != v1.Curve_CURVE_SECP256K1 {
		t.Errorf("Curve = %v, want SECP256K1", got.Curve)
	}
	if got.Algo != v1.Algo_ALGO_ECDSA {
		t.Errorf("Algo = %v, want ECDSA", got.Algo)
	}
	if got.Source != "src" {
		t.Errorf("Source = %q, want src", got.Source)
	}
	if len(got.Signatures) != 2 {
		t.Fatalf("Signatures len = %d, want 2", len(got.Signatures))
	}
	if !bytes.Equal(got.Signatures[0].MsgHash, sigs[0].MsgHash) {
		t.Errorf("Signatures[0].MsgHash = %x, want %x", got.Signatures[0].MsgHash, sigs[0].MsgHash)
	}
	if !bytes.Equal(got.Signatures[1].R, sigs[1].R) {
		t.Errorf("Signatures[1].R = %x, want %x", got.Signatures[1].R, sigs[1].R)
	}
}

func TestRecordToBundleForwardsSigMetadata(t *testing.T) {
	sigs := testsig.ECDSA(t, 2)
	withMeta := MsgpackRecordSig{H: sigs[0].MsgHash, R: sigs[0].R, S: sigs[0].S,
		Meta: map[string]string{"blk": "654074", "tx": "deadbeef"}}
	noMeta := MsgpackRecordSig{H: sigs[1].MsgHash, R: sigs[1].R, S: sigs[1].S}
	rec := MsgpackRecord{
		Q:   []byte("\x02pubkey-bytes"),
		Sig: []MsgpackRecordSig{withMeta, noMeta},
	}
	got, err := recordToBundle(rec, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
	if err != nil {
		t.Fatalf("recordToBundle: %v", err)
	}
	md := got.Signatures[0].GetMetadata()
	if md["blk"] != "654074" || md["tx"] != "deadbeef" {
		t.Fatalf("Signatures[0].metadata = %v, want blk=654074 tx=deadbeef", md)
	}
	if len(got.Signatures[1].GetMetadata()) != 0 {
		t.Fatalf("Signatures[1].metadata = %v, want empty (no Meta on the source sig)", got.Signatures[1].GetMetadata())
	}
}

func TestRecordToBundleSchnorr(t *testing.T) {
	sig := testsig.Schnorr(t, 1)[0]
	rec := MsgpackRecord{
		Q:   []byte("\x02xonly-pubkey"),
		Sig: []MsgpackRecordSig{{H: sig.MsgHash, R: sig.R, S: sig.S}},
	}
	got, err := recordToBundle(rec, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR, "btc")
	if err != nil {
		t.Fatalf("recordToBundle: %v", err)
	}
	if got.Algo != v1.Algo_ALGO_SCHNORR {
		t.Errorf("Algo = %v, want SCHNORR", got.Algo)
	}
	if got.Source != "btc" {
		t.Errorf("Source = %q", got.Source)
	}
}

func TestRecordToBundleEdDSA(t *testing.T) {
	g := testsig.EdDSAMessage(t, eddsa.Ed25519, 7, 5, []byte("solana-eddsa-message"))
	rec := MsgpackRecord{
		Q: g.Pubkey,
		Sig: []MsgpackRecordSig{
			{H: g.MsgHash, R: g.R, S: g.S, NH: g.EddsaNonceHash,
				Meta: map[string]string{"m": hex.EncodeToString(g.M), "ts": "1500000000"}},
		},
	}
	got, err := recordToBundle(rec, v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, "solana")
	if err != nil {
		t.Fatalf("recordToBundle: %v", err)
	}
	if got.Algo != v1.Algo_ALGO_EDDSA || got.Curve != v1.Curve_CURVE_EDWARDS25519 {
		t.Fatalf("algo/curve = %v/%v, want EDDSA/EDWARDS25519", got.Algo, got.Curve)
	}
	if !bytes.Equal(got.Signatures[0].EddsaNonceHash, g.EddsaNonceHash) {
		t.Errorf("EddsaNonceHash = %x, want %x", got.Signatures[0].EddsaNonceHash, g.EddsaNonceHash)
	}
	if got.Signatures[0].GetMetadata()["ts"] != "1500000000" {
		t.Errorf("provenance dropped: metadata = %v", got.Signatures[0].GetMetadata())
	}
	if err := validate.Full(got, true); err != nil {
		t.Fatalf("validate.Full rejected a well-formed EdDSA bundle: %v", err)
	}
}

func TestRecordToBundleEdDSARejectsMissingNonceHash(t *testing.T) {
	k := testsig.EdDSANonceKey(t, 7, 5, 9)
	rec := MsgpackRecord{
		Q:   k.Pubkey,
		Sig: []MsgpackRecordSig{{H: k.Sig.MsgHash, R: k.Sig.R, S: k.Sig.S}},
	}
	if _, err := recordToBundle(rec, v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, "solana"); err == nil {
		t.Fatal("expected error on EdDSA record missing nh, got nil")
	}
}

func TestRecordToBundleRejectsNonceHashForNonEdDSA(t *testing.T) {
	sigs := testsig.ECDSA(t, 1)
	rec := MsgpackRecord{
		Q: []byte("\x02pubkey-bytes"),
		Sig: []MsgpackRecordSig{
			{H: sigs[0].MsgHash, R: sigs[0].R, S: sigs[0].S, NH: bytes.Repeat([]byte{0x01}, 32)},
		},
	}
	if _, err := recordToBundle(rec, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src"); err == nil {
		t.Fatal("expected error: nonce hash on a non-EdDSA record, got nil")
	}
}

func TestDecodeMsgpackCapturesNonceHash(t *testing.T) {
	rawSig := map[string]interface{}{
		"h": []byte("e"), "r": []byte("R"), "s": []byte("s"),
		"nh": []byte("nonce-hash"), "ts": uint32(1500000000),
	}
	raw := map[string]interface{}{"Q": []byte("A"), "sig": []interface{}{rawSig}}
	blob, err := msgpack.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var rec MsgpackRecord
	if err := msgpack.Unmarshal(blob, &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sig := rec.Sig[0]
	if !bytes.Equal(sig.NH, []byte("nonce-hash")) {
		t.Errorf("NH = %x, want %q", sig.NH, "nonce-hash")
	}
	if _, leaked := sig.Meta["nh"]; leaked {
		t.Errorf("nh leaked into Meta: %v", sig.Meta)
	}
	if sig.Meta["ts"] != "1500000000" {
		t.Errorf("ts provenance = %q, want 1500000000", sig.Meta["ts"])
	}
}

func TestRecordToBundleCompressesUncompressedPubkey(t *testing.T) {
	x := bytes.Repeat([]byte{0xAB}, 32)
	for _, tc := range []struct {
		name       string
		yLast      byte
		wantPrefix byte
	}{
		{"even Y -> 0x02", 0x00, 0x02},
		{"odd Y -> 0x03", 0x01, 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := append(bytes.Repeat([]byte{0xCD}, 31), tc.yLast)
			q := append(append([]byte{0x04}, x...), y...)
			got, err := recordToBundle(
				MsgpackRecord{Q: q, Sig: []MsgpackRecordSig{{H: []byte("h"), R: []byte("r"), S: []byte("s")}}},
				v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
			if err != nil {
				t.Fatalf("recordToBundle: %v", err)
			}
			if len(got.Pubkey) != 33 {
				t.Fatalf("compressed len = %d, want 33", len(got.Pubkey))
			}
			if got.Pubkey[0] != tc.wantPrefix {
				t.Errorf("prefix = %#x, want %#x", got.Pubkey[0], tc.wantPrefix)
			}
			if !bytes.Equal(got.Pubkey[1:], x) {
				t.Errorf("X not preserved: %x", got.Pubkey[1:])
			}
		})
	}
}

func TestRecordToBundleCompressesBarePubkey(t *testing.T) {
	x := bytes.Repeat([]byte{0xAB}, 32)
	for _, tc := range []struct {
		name       string
		yLast      byte
		wantPrefix byte
	}{
		{"even Y -> 0x02", 0x00, 0x02},
		{"odd Y -> 0x03", 0x01, 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			y := append(bytes.Repeat([]byte{0xCD}, 31), tc.yLast)
			q := append(append([]byte{}, x...), y...)
			got, err := recordToBundle(
				MsgpackRecord{Q: q, Sig: []MsgpackRecordSig{{H: []byte("h"), R: []byte("r"), S: []byte("s")}}},
				v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
			if err != nil {
				t.Fatalf("recordToBundle: %v", err)
			}
			if len(got.Pubkey) != 33 || got.Pubkey[0] != tc.wantPrefix || !bytes.Equal(got.Pubkey[1:], x) {
				t.Errorf("got %x (len %d), want prefix %#x + X", got.Pubkey, len(got.Pubkey), tc.wantPrefix)
			}
		})
	}
}

func TestRecordToBundleLeavesCompressedAndXOnlyUntouched(t *testing.T) {
	for _, q := range [][]byte{
		append([]byte{0x02}, bytes.Repeat([]byte{0xAB}, 32)...),
		append([]byte{0x03}, bytes.Repeat([]byte{0xAB}, 32)...),
		bytes.Repeat([]byte{0xAB}, 32),
	} {
		got, err := recordToBundle(
			MsgpackRecord{Q: q, Sig: []MsgpackRecordSig{{H: []byte("h"), R: []byte("r"), S: []byte("s")}}},
			v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
		if err != nil {
			t.Fatalf("recordToBundle: %v", err)
		}
		if !bytes.Equal(got.Pubkey, q) {
			t.Errorf("pubkey altered: got %x, want %x", got.Pubkey, q)
		}
	}
}

func TestRecordToBundleRejectsEmptyPubkey(t *testing.T) {
	_, err := recordToBundle(MsgpackRecord{Sig: []MsgpackRecordSig{{H: []byte("h"), R: []byte("r"), S: []byte("s")}}},
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
	if err == nil {
		t.Fatal("expected error on empty Q, got nil")
	}
}

func TestRecordToBundleRejectsEmptySig(t *testing.T) {
	_, err := recordToBundle(MsgpackRecord{Q: []byte("pubkey")},
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
	if err == nil {
		t.Fatal("expected error on empty sig list, got nil")
	}
}

func TestRecordToBundleRejectsEmptyHRS(t *testing.T) {
	rec := MsgpackRecord{
		Q: []byte("pubkey"),
		Sig: []MsgpackRecordSig{
			{H: []byte("h"), R: []byte{}, S: []byte("s")},
		},
	}
	_, err := recordToBundle(rec, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "src")
	if err == nil {
		t.Fatal("expected error on empty R, got nil")
	}
}

func TestSplitBundleBySizeUnderCapIsSingleChunk(t *testing.T) {
	b := &v1.Bundle{
		Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1,
		Algo: v1.Algo_ALGO_SCHNORR, Source: "btc",
		Signatures: []*v1.Signature{
			{MsgHash: []byte("h1"), R: []byte("r1"), S: []byte("s1")},
			{MsgHash: []byte("h2"), R: []byte("r2"), S: []byte("s2")},
		},
	}
	chunks := splitBundleBySize(b, 1<<20, maxBundleSigCount)
	if len(chunks) != 1 {
		t.Fatalf("chunks = %d, want 1", len(chunks))
	}
	if len(chunks[0].Signatures) != 2 {
		t.Errorf("sigs in chunk = %d, want 2", len(chunks[0].Signatures))
	}
}

func TestSplitBundleBySizeSplitsAndPreservesOrderAndMeta(t *testing.T) {
	const n = 100
	sigs := make([]*v1.Signature, n)
	for i := range sigs {
		sigs[i] = &v1.Signature{MsgHash: []byte(fmt.Sprintf("%010d", i)), R: []byte("0123456789"), S: []byte("0123456789")}
	}
	b := &v1.Bundle{
		Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1,
		Algo: v1.Algo_ALGO_ECDSA, Source: "btc", Signatures: sigs,
	}
	chunks := splitBundleBySize(b, 100, maxBundleSigCount)
	if len(chunks) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	var flat []*v1.Signature
	for _, c := range chunks {
		if c.Curve != b.Curve || c.Algo != b.Algo || c.Source != b.Source || !bytes.Equal(c.Pubkey, b.Pubkey) {
			t.Errorf("chunk metadata not copied: %+v", c)
		}
		payload := 0
		for _, s := range c.Signatures {
			payload += len(s.MsgHash) + len(s.R) + len(s.S)
		}
		if payload > 100 && len(c.Signatures) > 1 {
			t.Errorf("multi-sig chunk payload %d exceeds cap 100", payload)
		}
		flat = append(flat, c.Signatures...)
	}
	if len(flat) != n {
		t.Fatalf("total sigs across chunks = %d, want %d", len(flat), n)
	}
	for i, s := range flat {
		if want := fmt.Sprintf("%010d", i); string(s.MsgHash) != want {
			t.Fatalf("sig at position %d has MsgHash %q, want %q (order not preserved)", i, s.MsgHash, want)
		}
	}
}

func TestSplitBundleBySizeBoundsMetadataBytes(t *testing.T) {
	const (
		n   = 200
		cap = 4000
	)
	sigs := make([]*v1.Signature, n)
	for i := range sigs {
		sigs[i] = &v1.Signature{
			MsgHash: []byte("0123456789012345678901234567890123456789"),
			R:       []byte("01234567890123456789012345678901"),
			S:       []byte("01234567890123456789012345678901"),
			Metadata: map[string]string{
				"tx":  string(bytes.Repeat([]byte("a"), 600)),
				"blk": "850000",
				"idx": fmt.Sprintf("%d", i),
			},
		}
	}
	b := &v1.Bundle{
		Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1,
		Algo: v1.Algo_ALGO_ECDSA, Source: "btc", Signatures: sigs,
	}
	chunks := splitBundleBySize(b, cap, maxBundleSigCount)
	var flat int
	for ci, c := range chunks {
		wire := 0
		for _, s := range c.Signatures {
			wire += proto.Size(s)
		}
		if wire > cap {
			t.Errorf("chunk %d signatures serialise to %d bytes, exceeds cap %d (metadata not counted)", ci, wire, cap)
		}
		flat += len(c.Signatures)
	}
	if flat != n {
		t.Fatalf("total sigs across chunks = %d, want %d", flat, n)
	}
}

func TestSplitBundleBySizeOversizedLoneSig(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 200)
	b := &v1.Bundle{
		Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "btc",
		Signatures: []*v1.Signature{
			{MsgHash: big, R: big, S: big},
			{MsgHash: []byte("h"), R: []byte("r"), S: []byte("s")},
		},
	}
	chunks := splitBundleBySize(b, 100, maxBundleSigCount)
	if len(chunks) != 2 {
		t.Fatalf("chunks = %d, want 2 (oversized sig isolated)", len(chunks))
	}
	if len(chunks[0].Signatures) != 1 {
		t.Errorf("oversized sig should be alone in its chunk; got %d", len(chunks[0].Signatures))
	}
}

func TestSplitBundleBySizeBoundsSigCount(t *testing.T) {
	const (
		n       = 25
		sigCap  = 10
		byteCap = 1 << 20
	)
	sigs := make([]*v1.Signature, n)
	for i := range sigs {
		sigs[i] = &v1.Signature{MsgHash: []byte(fmt.Sprintf("%010d", i)), R: []byte("r"), S: []byte("s")}
	}
	b := &v1.Bundle{
		Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1,
		Algo: v1.Algo_ALGO_ECDSA, Source: "eth-mainnet", Signatures: sigs,
	}
	chunks := splitBundleBySize(b, byteCap, sigCap)
	if len(chunks) != 3 {
		t.Fatalf("chunks = %d, want 3 (25 sigs, count cap 10)", len(chunks))
	}
	var flat []*v1.Signature
	for ci, c := range chunks {
		if len(c.Signatures) > sigCap {
			t.Errorf("chunk %d has %d sigs, exceeds count cap %d", ci, len(c.Signatures), sigCap)
		}
		flat = append(flat, c.Signatures...)
	}
	if len(flat) != n {
		t.Fatalf("total sigs across chunks = %d, want %d", len(flat), n)
	}
	for i, s := range flat {
		if want := fmt.Sprintf("%010d", i); string(s.MsgHash) != want {
			t.Fatalf("sig at position %d has MsgHash %q, want %q (order not preserved)", i, s.MsgHash, want)
		}
	}
}

func TestMsgpackSubmissionIDIsDeterministic(t *testing.T) {
	a := MsgpackSubmissionID("/data/foo.msgpack", 0)
	b := MsgpackSubmissionID("/data/foo.msgpack", 0)
	if a != b {
		t.Errorf("deterministic id differs: %q != %q", a, b)
	}
}

func TestMsgpackSubmissionIDDistinguishesOffset(t *testing.T) {
	a := MsgpackSubmissionID("/data/foo.msgpack", 0)
	b := MsgpackSubmissionID("/data/foo.msgpack", 1)
	if a == b {
		t.Errorf("ids collide for different offsets: %q", a)
	}
}

func TestMsgpackSubmissionIDDistinguishesFile(t *testing.T) {
	a := MsgpackSubmissionID("/data/foo.msgpack", 0)
	b := MsgpackSubmissionID("/data/bar.msgpack", 0)
	if a == b {
		t.Errorf("ids collide for different files: %q", a)
	}
}

func TestValidateMsgpackArgs(t *testing.T) {
	good := MsgpackArgs{
		From: "/tmp/f", Source: "src",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		APIAddr: "localhost:50051", Streams: 1,
	}
	if err := validateMsgpackArgs(good); err != nil {
		t.Errorf("good args rejected: %v", err)
	}
	for name, mut := range map[string]func(*MsgpackArgs){
		"empty from":       func(a *MsgpackArgs) { a.From = "" },
		"empty source":     func(a *MsgpackArgs) { a.Source = "" },
		"unspec curve":     func(a *MsgpackArgs) { a.Curve = v1.Curve_CURVE_UNSPECIFIED },
		"unspec algo":      func(a *MsgpackArgs) { a.Algo = v1.Algo_ALGO_UNSPECIFIED },
		"empty api-addr":   func(a *MsgpackArgs) { a.APIAddr = "" },
		"negative skip":    func(a *MsgpackArgs) { a.Skip = -1 },
		"zero streams":     func(a *MsgpackArgs) { a.Streams = 0 },
		"negative streams": func(a *MsgpackArgs) { a.Streams = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			args := good
			mut(&args)
			if err := validateMsgpackArgs(args); err == nil {
				t.Errorf("%s: expected error, got nil", name)
			}
		})
	}
}

func TestMsgpackRunRejectsBadRate(t *testing.T) {
	args := MsgpackArgs{
		From: "/tmp/does-not-matter", Source: "src",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		APIAddr: "127.0.0.1:1", RatePerSec: -1, Streams: 1,
	}
	if _, err := MsgpackRun(context.Background(), args, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("MsgpackRun with negative rate: expected error, got nil")
	}
}

func TestRecordRejectSampleAndBucket(t *testing.T) {
	s := MsgpackSummary{RejectsByReason: map[string]int{}}
	for i := 0; i < maxSampleRejects+5; i++ {
		recordReject(&s, "the same reason every time, well past 60 chars to verify the bucket truncation works")
	}
	if len(s.SampleRejects) != maxSampleRejects {
		t.Errorf("SampleRejects len = %d, want %d", len(s.SampleRejects), maxSampleRejects)
	}
	if len(s.RejectsByReason) != 1 {
		t.Errorf("RejectsByReason should have 1 bucket, got %d", len(s.RejectsByReason))
	}
	for k, v := range s.RejectsByReason {
		if len(k) != 60 {
			t.Errorf("bucket key len = %d, want 60", len(k))
		}
		if v != maxSampleRejects+5 {
			t.Errorf("bucket count = %d, want %d", v, maxSampleRejects+5)
		}
	}
}
