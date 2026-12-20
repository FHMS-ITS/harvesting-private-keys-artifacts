package main

import (
	"github.com/spf13/cobra"
)

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "bn",
		Short:         "Biased-nonces attack pipeline",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().String(
		"metrics-addr",
		"",
		"Bind address for Prometheus /metrics (e.g. :9100). Env: BN_METRICS_ADDR",
	)
	root.AddCommand(
		apiCmd(),
		ingestWorkerCmd(),
		scheduleDispatchCmd(),
		resultHandlerCmd(),
		reuseSolverCmd(),
		maintenanceCmd(),
		migrateCmd(),
		migrateCHCmd(),
		ensureBrokerPolicyCmd(),
		seedAttackParamsCmd(),
		seedSourcesCmd(),
		registerSourceCmd(),
		paramsCmd(),
		experimentCmd(),
		detectReuseCmd(),
		backfillCmd(),
		scheduleCmd(),
		scanCmd(),
		scanDBCmd(),
		feasibleDumpCmd(),
		aeDetectCmd(),
		verifyPipelineCmd(),
		purgeCmd(),
		registryPruneOwnersCmd(),
		buildSmallNonceBloomCmd(),
		buildSkipSetCmd(),
		smallNonceCmd(),
		smallPrivatekeyCmd(),
		trivialBackfillCmd(),
		targetCmd(),
		sourceStatsCmd(),
		backfillDispatchCursorCmd(),
		healthProbeCmd(),
	)
	return root
}
