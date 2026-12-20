package main

import (
	"fmt"
	"log/slog"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/amqp"
	"bn/internal/backfill"
	"bn/internal/backpressure"
	"bn/internal/schedqueue"
	"bn/internal/telemetry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func backfillCmd() *cobra.Command {
	var from, source, curveName, algoName, apiAddr, amqpURL string
	var skip, maxQueueDepth, resumeQueueDepth, publishStreams int
	var rate float64
	var queuePollInterval time.Duration
	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Replay legacy msgpack data through the ingest API",
		Long: `Replay one pre-rewrite msgpack file through the running bn api.

--from and --source are required. --curve and --algo come from the explicit
flag OR a recognized token in the file's base name (case-insensitive:
secp256k1, secp256r1/nist256p/prime256v1, …, edwards25519/ed25519, ecdsa,
schnorr, eddsa). EdDSA records must carry a precomputed eddsa_nonce_hash on each
signature's "nh" key (the k==h candidate SHA512(M) mod L). This is a strict,
fail-loud match, not a fuzzy guess: a name with no recognized token, or two
conflicting ones, errors rather than defaulting, and an explicit --curve/--algo
that disagrees with the filename is an error (the flag is authoritative; a
mislabeled file can't silently ingest under the wrong curve). --api-addr
resolves from BN_API_ADDR when omitted (the bn-migrate container sets it). The
submission_id on each gRPC request is derived deterministically from (file
path, record offset), so a re-run after operator interruption is safe
(structural dedup).

Validator rejects are skipped-and-counted (not fatal) — a multi-day
backfill over billions of records can't afford to abort on one
malformed legacy row. Decoding errors at the msgpack layer DO abort,
because those indicate file-level corruption.

Progress is logged (stderr) on each whole-percent of the file consumed,
so a long replay shows movement instead of going silent for hours.

--max-queue-depth turns on adaptive backpressure: the replay pauses
whenever the sig.ingest ready backlog floods past the given depth and
resumes once it drains to --resume-queue-depth (default half the cap),
so an unpaced backfill can't pile millions of messages onto the broker
faster than the ingest worker drains them. It needs --amqp-url to read
the live depth, and composes with --rate (the static ceiling).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if from == "" {
				return fmt.Errorf("--from is required")
			}
			curve, err := resolveCurve(curveName, from)
			if err != nil {
				return err
			}
			algo, err := resolveAlgo(algoName, from)
			if err != nil {
				return err
			}
			apiAddr, err := requireConn(apiAddr, "BN_API_ADDR", "--api-addr")
			if err != nil {
				return err
			}
			if publishStreams < 1 {
				return fmt.Errorf("--publish-streams must be >= 1, got %d", publishStreams)
			}
			log := telemetry.NewLogger(slog.LevelInfo)

			var gate *backpressure.QueueGate
			if maxQueueDepth > 0 {
				aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
				if err != nil {
					return err
				}
				conn, err := amqp.Dial(aq)
				if err != nil {
					return err
				}
				defer conn.Close()
				resume := resumeQueueDepth
				if resume == 0 {
					resume = maxQueueDepth / 2
				}
				nShards, err := schedqueue.IngestShards()
				if err != nil {
					return err
				}
				ingestShards := schedqueue.AllShardQueues(schedqueue.IngestBase, nShards)
				gate, err = backpressure.NewQueueGate(
					func() (int, error) {
						total := 0
						for _, q := range ingestShards {
							d, err := conn.QueueDepth(q)
							if err != nil {
								return 0, err
							}
							total += d
						}
						return total, nil
					},
					maxQueueDepth, resume, queuePollInterval, log)
				if err != nil {
					return fmt.Errorf("queue backpressure: %w", err)
				}
				log.Info("backfill queue backpressure enabled",
					"shards", len(ingestShards), "pause_at", maxQueueDepth,
					"resume_at", resume, "poll", queuePollInterval)
			}

			args := backfill.MsgpackArgs{
				From:       from,
				Source:     source,
				Curve:      curve,
				Algo:       algo,
				APIAddr:    apiAddr,
				Skip:       skip,
				RatePerSec: rate,
				Gate:       gate,
				Streams:    publishStreams,
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			summary, err := backfill.MsgpackRun(ctx, args, log)
			printSummary(cmd, summary)
			return err
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "Path to the msgpack file to replay (required)")
	cmd.Flags().StringVar(&source, "source", "", "bn.sources name to tag every bundle with (required)")
	cmd.Flags().StringVar(&curveName, "curve", "", "Curve name: SECP256K1 | SECP256R1 | SECP384R1 | SECP521R1 | BRAINPOOLP256R1 | BRAINPOOLP384R1 | BRAINPOOLP512R1 | EDWARDS25519 | EDWARDS448 (case-insensitive). Inferred from a recognized token in --from's filename if omitted")
	cmd.Flags().StringVar(&algoName, "algo", "", "Signature algorithm: ECDSA | SCHNORR | EDDSA (case-insensitive). Inferred from a recognized token in --from's filename if omitted")
	cmd.Flags().StringVar(&apiAddr, "api-addr", "", "gRPC address of the running bn api (or set BN_API_ADDR; e.g. bn-api:50051). The bn-migrate container sets BN_API_ADDR")
	cmd.Flags().IntVar(&skip, "skip", 0, "Skip the first N records (resume an interrupted run)")
	cmd.Flags().Float64Var(&rate, "rate", 0, "Max bundles (SubmitRequests) submitted per second; 0 = unlimited. Throttles a heavy re-ingest so it can't starve the result-handler on the shared Postgres WAL")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL); required when --max-queue-depth > 0")
	cmd.Flags().IntVar(&maxQueueDepth, "max-queue-depth", 0, "Pause the backfill when the sig.ingest ready-message backlog reaches this many messages, auto-resuming once it drains to --resume-queue-depth; 0 = no adaptive backpressure (static --rate only). Needs --amqp-url")
	cmd.Flags().IntVar(&resumeQueueDepth, "resume-queue-depth", 0, "Resume submitting once sig.ingest drains to this depth (hysteresis low-water mark); 0 = half of --max-queue-depth")
	cmd.Flags().DurationVar(&queuePollInterval, "queue-poll-interval", 2*time.Second, "How often to probe the sig.ingest depth (while flowing below the cap, and while paused above it)")
	cmd.Flags().IntVar(&publishStreams, "publish-streams", 1, "Number of concurrent SubmitStream RPCs to fan the replay across; 1 = single stream. The publish path is broker-confirm-latency bound, so a single stream serialises one confirm per bundle — 4–16 streams pipeline the confirms for a near-linear speedup until the ingest worker becomes the limit. --rate and --max-queue-depth still bound the GLOBAL submission across all streams")
	return cmd
}

func parseCurve(name string) (v1.Curve, error) {
	switch strings.ToUpper(name) {
	case "SECP256K1":
		return v1.Curve_CURVE_SECP256K1, nil
	case "SECP256R1":
		return v1.Curve_CURVE_SECP256R1, nil
	case "SECP384R1":
		return v1.Curve_CURVE_SECP384R1, nil
	case "SECP521R1":
		return v1.Curve_CURVE_SECP521R1, nil
	case "BRAINPOOLP256R1":
		return v1.Curve_CURVE_BRAINPOOLP256R1, nil
	case "BRAINPOOLP384R1":
		return v1.Curve_CURVE_BRAINPOOLP384R1, nil
	case "BRAINPOOLP512R1":
		return v1.Curve_CURVE_BRAINPOOLP512R1, nil
	case "EDWARDS25519":
		return v1.Curve_CURVE_EDWARDS25519, nil
	case "EDWARDS448":
		return v1.Curve_CURVE_EDWARDS448, nil
	case "":
		return 0, fmt.Errorf("--curve is required")
	default:
		return 0, fmt.Errorf("--curve %q: expected one of SECP256K1, SECP256R1, SECP384R1, SECP521R1, BRAINPOOLP256R1, BRAINPOOLP384R1, BRAINPOOLP512R1, EDWARDS25519, EDWARDS448", name)
	}
}

func parseAlgo(name string) (v1.Algo, error) {
	switch strings.ToUpper(name) {
	case "ECDSA":
		return v1.Algo_ALGO_ECDSA, nil
	case "SCHNORR":
		return v1.Algo_ALGO_SCHNORR, nil
	case "EDDSA":
		return v1.Algo_ALGO_EDDSA, nil
	case "":
		return 0, fmt.Errorf("--algo is required")
	default:
		return 0, fmt.Errorf("--algo %q: expected ECDSA, SCHNORR, or EDDSA", name)
	}
}

var curveTokens = map[string]v1.Curve{
	"secp256k1":       v1.Curve_CURVE_SECP256K1,
	"secp256r1":       v1.Curve_CURVE_SECP256R1,
	"prime256v1":      v1.Curve_CURVE_SECP256R1,
	"nist256p":        v1.Curve_CURVE_SECP256R1,
	"secp384r1":       v1.Curve_CURVE_SECP384R1,
	"nist384p":        v1.Curve_CURVE_SECP384R1,
	"secp521r1":       v1.Curve_CURVE_SECP521R1,
	"nist521p":        v1.Curve_CURVE_SECP521R1,
	"brainpoolp256r1": v1.Curve_CURVE_BRAINPOOLP256R1,
	"brainpoolp384r1": v1.Curve_CURVE_BRAINPOOLP384R1,
	"brainpoolp512r1": v1.Curve_CURVE_BRAINPOOLP512R1,
	"edwards25519":    v1.Curve_CURVE_EDWARDS25519,
	"ed25519":         v1.Curve_CURVE_EDWARDS25519,
	"edwards448":      v1.Curve_CURVE_EDWARDS448,
	"ed448":           v1.Curve_CURVE_EDWARDS448,
}

var algoTokens = map[string]v1.Algo{
	"ecdsa":   v1.Algo_ALGO_ECDSA,
	"schnorr": v1.Algo_ALGO_SCHNORR,
	"eddsa":   v1.Algo_ALGO_EDDSA,
}

func alphanumFields(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func curvesInBase(base string) []v1.Curve {
	seen := map[v1.Curve]struct{}{}
	for _, f := range alphanumFields(base) {
		if c, ok := curveTokens[f]; ok {
			seen[c] = struct{}{}
		}
	}
	out := make([]v1.Curve, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func algosInBase(base string) []v1.Algo {
	seen := map[v1.Algo]struct{}{}
	for _, f := range alphanumFields(base) {
		if a, ok := algoTokens[f]; ok {
			seen[a] = struct{}{}
		}
	}
	out := make([]v1.Algo, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func resolveCurve(flagVal, path string) (v1.Curve, error) {
	base := filepath.Base(path)
	matched := curvesInBase(base)
	if flagVal != "" {
		flagCurve, err := parseCurve(flagVal)
		if err != nil {
			return 0, err
		}
		for _, m := range matched {
			if m != flagCurve {
				return 0, fmt.Errorf("--curve %s disagrees with a curve named in filename %q (%s); fix one", flagCurve, base, m)
			}
		}
		return flagCurve, nil
	}
	switch len(matched) {
	case 0:
		return 0, fmt.Errorf("--curve is required: not given and no recognized curve token in filename %q", base)
	case 1:
		return matched[0], nil
	default:
		names := make([]string, len(matched))
		for i, c := range matched {
			names[i] = c.String()
		}
		return 0, fmt.Errorf("filename %q names multiple curves (%s); pass --curve to disambiguate", base, strings.Join(names, ", "))
	}
}

func resolveAlgo(flagVal, path string) (v1.Algo, error) {
	base := filepath.Base(path)
	matched := algosInBase(base)
	if flagVal != "" {
		flagAlgo, err := parseAlgo(flagVal)
		if err != nil {
			return 0, err
		}
		for _, m := range matched {
			if m != flagAlgo {
				return 0, fmt.Errorf("--algo %s disagrees with an algorithm named in filename %q (%s); fix one", flagAlgo, base, m)
			}
		}
		return flagAlgo, nil
	}
	switch len(matched) {
	case 0:
		return 0, fmt.Errorf("--algo is required: not given and no recognized algorithm token in filename %q", base)
	case 1:
		return matched[0], nil
	default:
		names := make([]string, len(matched))
		for i, a := range matched {
			names[i] = a.String()
		}
		return 0, fmt.Errorf("filename %q names multiple algorithms (%s); pass --algo to disambiguate", base, strings.Join(names, ", "))
	}
}

func printSummary(cmd *cobra.Command, s backfill.MsgpackSummary) {
	cmd.Printf("backfill summary: submitted=%d accepted=%d rejected=%d\n",
		s.BundlesSubmitted, s.BundlesAccepted, s.BundlesRejected)
	if s.BundlesRejected == 0 {
		return
	}
	cmd.Printf("rejects by reason class (first 60 chars):\n")
	for reason, count := range s.RejectsByReason {
		cmd.Printf("  [%dx] %s\n", count, reason)
	}
	if len(s.SampleRejects) > 0 {
		cmd.Printf("sample reject messages:\n")
		for _, msg := range s.SampleRejects {
			cmd.Printf("  - %s\n", msg)
		}
	}
}
