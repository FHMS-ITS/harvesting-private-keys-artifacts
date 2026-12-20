package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestServiceSubcommandsRegistered(t *testing.T) {
	want := []string{
		"api", "ingest-worker", "schedule-dispatch", "result-handler", "maintenance",
		"register-source", "backfill", "scan", "feasible-dump", "detect-reuse",
	}
	have := map[string]bool{}
	for _, c := range rootCmd().Commands() {
		have[c.Name()] = true
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("subcommand %q not registered", w)
		}
	}
}

func TestNoSubcommandsAreStubs(t *testing.T) {
	for _, c := range rootCmd().Commands() {
		root := rootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{c.Name(), "--help"})
		_ = root.Execute()
		if strings.Contains(out.String(), "not implemented") {
			t.Errorf("subcommand %q is still a notImplementedCmd stub", c.Name())
		}
	}
}

func TestBackfillExposesRateFlag(t *testing.T) {
	f := backfillCmd().Flags().Lookup("rate")
	if f == nil {
		t.Fatal("backfill: --rate flag not registered")
	}
	if f.DefValue != "0" {
		t.Errorf("backfill --rate default = %q, want \"0\"", f.DefValue)
	}
}

func TestBackfillExposesQueueBackpressureFlags(t *testing.T) {
	flags := backfillCmd().Flags()
	for _, tc := range []struct{ name, def string }{
		{"max-queue-depth", "0"},
		{"resume-queue-depth", "0"},
		{"queue-poll-interval", "2s"},
		{"amqp-url", ""},
	} {
		f := flags.Lookup(tc.name)
		if f == nil {
			t.Errorf("backfill: --%s flag not registered", tc.name)
			continue
		}
		if f.DefValue != tc.def {
			t.Errorf("backfill --%s default = %q, want %q", tc.name, f.DefValue, tc.def)
		}
	}
}

func TestBackfillPublishStreamsFlag(t *testing.T) {
	f := backfillCmd().Flags().Lookup("publish-streams")
	if f == nil {
		t.Fatal("backfill: --publish-streams flag not registered")
	}
	if f.DefValue != "1" {
		t.Errorf("backfill --publish-streams default = %q, want \"1\"", f.DefValue)
	}
	cmd := backfillCmd()
	cmd.SetArgs([]string{"--from", "/tmp/secp256k1_ecdsa.msgpack", "--source", "src",
		"--api-addr", "x:1", "--publish-streams", "0"})
	if err := cmd.Execute(); err == nil {
		t.Error("--publish-streams 0 was accepted, want a loud boundary error")
	}
}

func TestParseCurveAlgoCaseInsensitive(t *testing.T) {
	for _, in := range []string{"SECP256K1", "secp256k1", "Secp256K1"} {
		if c, err := parseCurve(in); err != nil || c != v1.Curve_CURVE_SECP256K1 {
			t.Fatalf("parseCurve(%q) = %v, %v; want SECP256K1", in, c, err)
		}
	}
	for _, in := range []string{"ECDSA", "ecdsa", "Ecdsa"} {
		if a, err := parseAlgo(in); err != nil || a != v1.Algo_ALGO_ECDSA {
			t.Fatalf("parseAlgo(%q) = %v, %v; want ECDSA", in, a, err)
		}
	}
	if _, err := parseCurve("nist256p"); err == nil {
		t.Fatal("parseCurve(nist256p): the flag must reject aliases, got nil error")
	}
}

func TestCurvesInBase(t *testing.T) {
	cases := []struct {
		base string
		want []v1.Curve
	}{
		{"2025_SECP256k1_schnorr.msgpack", []v1.Curve{v1.Curve_CURVE_SECP256K1}},
		{"nist256p_dump.msgpack", []v1.Curve{v1.Curve_CURVE_SECP256R1}},
		{"prime256v1.bin", []v1.Curve{v1.Curve_CURVE_SECP256R1}},
		{"nist256p_secp256r1.msgpack", []v1.Curve{v1.Curve_CURVE_SECP256R1}},
		{"brainpoolP384r1_x.msgpack", []v1.Curve{v1.Curve_CURVE_BRAINPOOLP384R1}},
		{"random_corpus.msgpack", nil},
		{"host_nist256ping.msgpack", nil},
		{"backup_secp256k19.msgpack", nil},
		{"secp256k1_then_secp256r1.msgpack",
			[]v1.Curve{v1.Curve_CURVE_SECP256K1, v1.Curve_CURVE_SECP256R1}},
	}
	for _, tc := range cases {
		got := curvesInBase(tc.base)
		if len(got) != len(tc.want) {
			t.Errorf("curvesInBase(%q) = %v, want %v", tc.base, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("curvesInBase(%q) = %v, want %v", tc.base, got, tc.want)
				break
			}
		}
	}
}

func TestAlgosInBase(t *testing.T) {
	cases := []struct {
		base string
		want []v1.Algo
	}{
		{"x_ECDSA_secp256k1.msgpack", []v1.Algo{v1.Algo_ALGO_ECDSA}},
		{"y_schnorr.bin", []v1.Algo{v1.Algo_ALGO_SCHNORR}},
		{"SECP256k1.json", nil},
		{"taproot_schnorrsig.msgpack", nil},
		{"both_ecdsa_schnorr.msgpack", []v1.Algo{v1.Algo_ALGO_ECDSA, v1.Algo_ALGO_SCHNORR}},
	}
	for _, tc := range cases {
		got := algosInBase(tc.base)
		if len(got) != len(tc.want) {
			t.Errorf("algosInBase(%q) = %v, want %v", tc.base, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("algosInBase(%q) = %v, want %v", tc.base, got, tc.want)
				break
			}
		}
	}
}

func TestResolveCurve(t *testing.T) {
	p := func(name string) string { return filepath.Join("/data", name) }
	if c, err := resolveCurve("SECP256K1", p("corpus.msgpack")); err != nil || c != v1.Curve_CURVE_SECP256K1 {
		t.Fatalf("flag-only: got %v, %v", c, err)
	}
	if c, err := resolveCurve("", p("secp256r1_x.msgpack")); err != nil || c != v1.Curve_CURVE_SECP256R1 {
		t.Fatalf("file-only: got %v, %v", c, err)
	}
	if c, err := resolveCurve("SECP256K1", p("secp256k1.msgpack")); err != nil || c != v1.Curve_CURVE_SECP256K1 {
		t.Fatalf("agree: got %v, %v", c, err)
	}
	if c, err := resolveCurve("SECP256R1", p("nist256p_dump.msgpack")); err != nil || c != v1.Curve_CURVE_SECP256R1 {
		t.Fatalf("alias-agree: got %v, %v", c, err)
	}
	if _, err := resolveCurve("SECP256K1", p("secp256r1.msgpack")); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("disagree: want a disagreement error, got %v", err)
	}
	if _, err := resolveCurve("", p("corpus.msgpack")); err == nil {
		t.Fatal("neither: want a required error")
	}
	if _, err := resolveCurve("", p("secp256k1_secp256r1.msgpack")); err == nil {
		t.Fatal("ambiguous w/o flag: want an error")
	}
	if _, err := resolveCurve("SECP256K1", p("secp256k1_secp256r1.msgpack")); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("ambiguous w/ flag: want a disagreement error, got %v", err)
	}
}

func TestResolveAlgo(t *testing.T) {
	p := func(name string) string { return filepath.Join("/data", name) }
	if a, err := resolveAlgo("ECDSA", p("corpus.msgpack")); err != nil || a != v1.Algo_ALGO_ECDSA {
		t.Fatalf("flag-only: got %v, %v", a, err)
	}
	if a, err := resolveAlgo("", p("x_schnorr.msgpack")); err != nil || a != v1.Algo_ALGO_SCHNORR {
		t.Fatalf("file-only: got %v, %v", a, err)
	}
	if _, err := resolveAlgo("ECDSA", p("x_schnorr.msgpack")); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("disagree: want a disagreement error, got %v", err)
	}
	if _, err := resolveAlgo("", p("corpus.msgpack")); err == nil {
		t.Fatal("neither: want a required error")
	}
}

func TestBackfillInfersCurveAlgoFromFilename(t *testing.T) {
	t.Setenv("BN_API_ADDR", "")
	cmd := backfillCmd()
	cmd.SetArgs([]string{
		"--from", filepath.Join(t.TempDir(), "dump_secp256k1_ecdsa.msgpack"),
		"--source", "src",
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (no api-addr), got nil")
	}
	if strings.Contains(err.Error(), "--curve") || strings.Contains(err.Error(), "--algo") {
		t.Fatalf("curve/algo should infer from the filename, got %v", err)
	}
	if !strings.Contains(err.Error(), "BN_API_ADDR") && !strings.Contains(err.Error(), "api-addr") {
		t.Fatalf("expected the api-addr gate after curve/algo inferred, got %v", err)
	}
}

func TestBackfillAPIAddrEnvFallback(t *testing.T) {
	t.Setenv("BN_API_ADDR", "127.0.0.1:1")
	cmd := backfillCmd()
	cmd.SetArgs([]string{
		"--from", filepath.Join(t.TempDir(), "f.msgpack"),
		"--source", "src",
		"--curve", "SECP256K1", "--algo", "ECDSA",
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected a downstream error (dial/open), got nil")
	}
	if strings.Contains(err.Error(), "api-addr") || strings.Contains(err.Error(), "BN_API_ADDR") {
		t.Fatalf("api-addr should resolve from BN_API_ADDR, not error; got %v", err)
	}
}

func TestBackfillAPIAddrRequired(t *testing.T) {
	t.Setenv("BN_API_ADDR", "")
	cmd := backfillCmd()
	cmd.SetArgs([]string{
		"--from", filepath.Join(t.TempDir(), "f.msgpack"),
		"--source", "src", "--curve", "SECP256K1", "--algo", "ECDSA",
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (no api address), got nil")
	}
	if !strings.Contains(err.Error(), "BN_API_ADDR") || !strings.Contains(err.Error(), "--api-addr") {
		t.Fatalf("expected the requireConn gate naming BN_API_ADDR and --api-addr, got %v", err)
	}
}

func TestBackfillQueueBackpressureRequiresAMQPURL(t *testing.T) {
	t.Setenv("BN_AMQP_URL", "")
	cmd := backfillCmd()
	cmd.SetArgs([]string{
		"--from", filepath.Join(t.TempDir(), "f.msgpack"),
		"--source", "src",
		"--curve", "SECP256K1", "--algo", "ECDSA",
		"--api-addr", "bn-api:50051",
		"--max-queue-depth", "100",
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (backpressure on, no AMQP URL), got nil")
	}
	if !strings.Contains(err.Error(), "BN_AMQP_URL") && !strings.Contains(err.Error(), "amqp-url") {
		t.Fatalf("expected failure naming the AMQP URL source, got %v", err)
	}
}

func TestEnsureBrokerPolicyRequiresAMQPURL(t *testing.T) {
	t.Setenv("BN_AMQP_URL", "")
	cmd := ensureBrokerPolicyCmd()
	cmd.SetArgs(nil)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (no AMQP URL), got nil")
	}
	if !strings.Contains(err.Error(), "BN_AMQP_URL") || !strings.Contains(err.Error(), "amqp-url") {
		t.Fatalf("expected the requireConn gate naming BN_AMQP_URL and --amqp-url, got %v", err)
	}
}

func TestVerifyPipelineAPIAddrEnvFallback(t *testing.T) {
	t.Setenv("BN_API_ADDR", "bn-api:50051")
	t.Setenv("BN_PG_URL", "")
	cmd := verifyPipelineCmd()
	cmd.SetArgs([]string{"--corpus", t.TempDir()})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (no PG URL), got nil")
	}
	if strings.Contains(err.Error(), "api-addr") || strings.Contains(err.Error(), "BN_API_ADDR") {
		t.Fatalf("api-addr should resolve from BN_API_ADDR, not error; got %v", err)
	}
	if !strings.Contains(err.Error(), "BN_PG_URL") {
		t.Fatalf("expected failure on the missing PG URL after api-addr resolved, got %v", err)
	}
}

func TestVerifyPipelineAPIAddrRequired(t *testing.T) {
	t.Setenv("BN_API_ADDR", "")
	cmd := verifyPipelineCmd()
	cmd.SetArgs([]string{"--corpus", t.TempDir()})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected an error (no api address), got nil")
	}
	if !strings.Contains(err.Error(), "BN_API_ADDR") || !strings.Contains(err.Error(), "--api-addr") {
		t.Fatalf("error should name both BN_API_ADDR and --api-addr, got %v", err)
	}
}

func TestSeedSourcesRegistered(t *testing.T) {
	have := map[string]bool{}
	for _, c := range rootCmd().Commands() {
		have[c.Name()] = true
	}
	for _, w := range []string{"seed-sources", "seed-attack-params"} {
		if !have[w] {
			t.Errorf("subcommand %q not registered", w)
		}
	}
}

func TestApplyAttackParamsSource(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("unset source is an error", func(t *testing.T) {
		t.Setenv("BN_ATTACK_PARAMS_SOURCE", "")
		if err := applyAttackParamsSource(ctx, nil, log, "", ""); err == nil {
			t.Fatal("expected error when source is unset")
		}
	})
	t.Run("unknown source is an error", func(t *testing.T) {
		t.Setenv("BN_ATTACK_PARAMS_SOURCE", "")
		if err := applyAttackParamsSource(ctx, nil, log, "bogus", ""); err == nil {
			t.Fatal("expected error for unknown source")
		}
	})
	t.Run("config without a config file is an error", func(t *testing.T) {
		t.Setenv("BN_ATTACK_PARAMS_CONFIG", "")
		if err := applyAttackParamsSource(ctx, nil, log, "config", ""); err == nil {
			t.Fatal("expected error when config mode has no config path")
		}
	})
	t.Run("source resolves from env when the flag is empty", func(t *testing.T) {
		t.Setenv("BN_ATTACK_PARAMS_SOURCE", "bogus")
		if err := applyAttackParamsSource(ctx, nil, log, "", ""); err == nil {
			t.Fatal("expected error for unknown source taken from BN_ATTACK_PARAMS_SOURCE")
		}
	})
	t.Run("config with a valid file selects config mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "params.json")
		cfg := `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},` +
			`"algos":{"ECDSA":{"end":{"zero_prefix":{"bias_loss":2.0,"min_bias":6}}}}}}}`
		if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := applyAttackParamsSource(ctx, pgstore.New(nil), log, "config", path); err != nil {
			t.Fatalf("config mode with a valid file: %v", err)
		}
	})
	t.Run("config with an invalid file fails loud", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(path, []byte(`{"curves":{"NOTACURVE":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{}}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := applyAttackParamsSource(ctx, pgstore.New(nil), log, "config", path); err == nil {
			t.Fatal("expected error for an invalid config (unknown curve)")
		}
	})
}
