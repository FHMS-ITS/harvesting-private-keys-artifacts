package backfill

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/vmihailenco/msgpack/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func sigMap(r, h string) map[string]interface{} {
	return map[string]interface{}{"r": []byte(r), "s": []byte("sig-s"), "h": []byte(h), "blk": int64(654074)}
}

func marshalRecords(t *testing.T, records []map[string]interface{}) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := msgpack.NewEncoder(&buf)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			t.Fatalf("encode record: %v", err)
		}
	}
	return buf.Bytes()
}

func rec(q string, sigs ...map[string]interface{}) map[string]interface{} {
	arr := make([]interface{}, len(sigs))
	for i, s := range sigs {
		arr[i] = s
	}
	return map[string]interface{}{"Q": []byte(q), "sig": arr}
}

func scanArgs() ScanArgs {
	return ScanArgs{Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: true}
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)) }

func TestScanRunDistinctHistogram(t *testing.T) {
	blob := marshalRecords(t, []map[string]interface{}{
		rec("pk1", sigMap("r1", "h1")),
		rec("pk2", sigMap("r1", "h1"), sigMap("r2", "h2")),
		rec("pk3", sigMap("r1", "h1"), sigMap("r1", "h1"), sigMap("r3", "h3")),
	})
	got, err := scanReaderForTest(t, blob, scanArgs())
	if err != nil {
		t.Fatal(err)
	}
	if got.Pubkeys != 3 {
		t.Errorf("pubkeys=%d want 3", got.Pubkeys)
	}
	if got.Signatures != 5 {
		t.Errorf("signatures=%d want 5", got.Signatures)
	}
	if want := map[int]int64{1: 1, 2: 2}; !equalHist(got.Hist, want) {
		t.Errorf("hist=%v want %v", got.Hist, want)
	}
	if got.MaxSignatureCount != 2 {
		t.Errorf("max=%d want 2", got.MaxSignatureCount)
	}
}

func TestScanRunDistinctKeepsNonceReuse(t *testing.T) {
	blob := marshalRecords(t, []map[string]interface{}{
		rec("pk1", sigMap("r1", "h1"), sigMap("r1", "h2")),
	})
	got, err := scanReaderForTest(t, blob, scanArgs())
	if err != nil {
		t.Fatal(err)
	}
	if want := map[int]int64{2: 1}; !equalHist(got.Hist, want) {
		t.Errorf("hist=%v want %v (nonce reuse must not dedup)", got.Hist, want)
	}
}

func TestScanRunEmptyFile(t *testing.T) {
	got, err := scanReaderForTest(t, nil, scanArgs())
	if err != nil {
		t.Fatal(err)
	}
	if got.Pubkeys != 0 || len(got.Hist) != 0 {
		t.Errorf("empty file -> pubkeys=%d hist=%v, want 0/empty", got.Pubkeys, got.Hist)
	}
}

func TestScanRunAbortsOnCorrupt(t *testing.T) {
	blob := marshalRecords(t, []map[string]interface{}{rec("pk1", sigMap("r1", "h1"))})
	blob = append(blob, 0xc1)
	_, err := scanReaderForTest(t, blob, scanArgs())
	if err == nil {
		t.Fatal("expected a decode error on corrupt input")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("decode record")) {
		t.Errorf("error %q should mention 'decode record'", err.Error())
	}
}

func TestScanRunRejectsBadArgs(t *testing.T) {
	cases := map[string]ScanArgs{
		"unspecified curve": {From: "x", Algo: v1.Algo_ALGO_ECDSA},
		"unspecified algo":  {From: "x", Curve: v1.Curve_CURVE_SECP256K1},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateScanArgs(args); err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}

func equalHist(a, b map[int]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func scanReaderForTest(t *testing.T, blob []byte, args ScanArgs) (ScanResult, error) {
	t.Helper()
	if err := validateScanArgs(ScanArgs{From: "mem", Curve: args.Curve, Algo: args.Algo}); err != nil {
		return ScanResult{}, err
	}
	return scanReader(context.Background(), bytes.NewReader(blob), int64(len(blob)), discardLog())
}
