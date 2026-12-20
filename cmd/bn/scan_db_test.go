package main

import (
	"strings"
	"testing"
	"time"

	"bn/internal/pgstore"
)

func TestHistogramFromCount(t *testing.T) {
	ch := pgstore.CountHistogram{
		Source:            "bitcoin",
		Curve:             1,
		Algo:              1,
		Normalized:        true,
		Pubkeys:           3,
		Signatures:        20,
		MaxSignatureCount: 10,
		Hist:              map[int]int64{5: 2, 10: 1},
	}
	h, err := histogramFromCount(ch, time.Unix(0, 0).UTC(), 1.5)
	if err != nil {
		t.Fatalf("histogramFromCount: %v", err)
	}
	if h.Schema != histogramSchema {
		t.Errorf("Schema = %q, want %q", h.Schema, histogramSchema)
	}
	if h.Curve != "SECP256K1" || h.Algo != "ECDSA" {
		t.Errorf("curve/algo = %q/%q, want SECP256K1/ECDSA", h.Curve, h.Algo)
	}
	if !h.Normalized || h.Pubkeys != 3 || h.Signatures != 20 || h.MaxSignatureCount != 10 {
		t.Errorf("header = norm %v pk %d sig %d max %d, want true/3/20/10",
			h.Normalized, h.Pubkeys, h.Signatures, h.MaxSignatureCount)
	}
	if h.Truncated {
		t.Errorf("Truncated = true, want false")
	}
	if h.Hist["5"] != 2 || h.Hist["10"] != 1 || len(h.Hist) != 2 {
		t.Errorf("Hist = %v, want {\"5\":2,\"10\":1}", h.Hist)
	}
}

func TestHistogramFromCount_Eddsa(t *testing.T) {
	ch := pgstore.CountHistogram{
		Source: "cardano", Curve: 8, Algo: 3,
		Normalized: false, Pubkeys: 1, Signatures: 4, MaxSignatureCount: 4,
		Hist: map[int]int64{4: 1},
	}
	h, err := histogramFromCount(ch, time.Unix(0, 0).UTC(), 0.1)
	if err != nil {
		t.Fatalf("histogramFromCount(eddsa): %v", err)
	}
	if h.Curve != "EDWARDS25519" || h.Algo != "EDDSA" {
		t.Errorf("curve/algo = %q/%q, want EDWARDS25519/EDDSA", h.Curve, h.Algo)
	}
	if h.Normalized {
		t.Errorf("Normalized = true, want false (cardano)")
	}
}

func TestScanDBModeValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"all-without-out-dir", []string{"--all"}, "--all requires --out-dir"},
		{"all-with-source", []string{"--all", "--out-dir", "/tmp/x", "--source", "bitcoin"}, "--all is exclusive"},
		{"neither-mode", []string{}, "give --all"},
		{"triple-with-out-dir", []string{"--source", "bitcoin", "--curve", "SECP256K1", "--algo", "ECDSA", "--out-dir", "/tmp/x"}, "--out-dir is for --all only"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd := scanDBCmd()
			cmd.SetArgs(c.args)
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			err := cmd.Execute()
			if err == nil {
				t.Fatalf("want error containing %q, got nil", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), c.want)
			}
		})
	}
}
