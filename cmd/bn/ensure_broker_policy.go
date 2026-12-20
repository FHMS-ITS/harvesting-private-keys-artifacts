package main

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/brokerpolicy"
	"bn/internal/schedqueue"
)

const readyTimeout = 2 * time.Minute

func ensureBrokerPolicyCmd() *cobra.Command {
	var amqpURL string
	cmd := &cobra.Command{
		Use:   "ensure-broker-policy",
		Short: "Apply the RabbitMQ policies the pipeline depends on (attack.scheduled + sig.ingest reject-publish caps)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
			if err != nil {
				return err
			}
			base, user, pass, err := brokerpolicy.MgmtEndpointFromAMQP(aq)
			if err != nil {
				return fmt.Errorf("derive management endpoint from AMQP URL: %w", err)
			}
			n, err := schedqueue.Shards()
			if err != nil {
				return err
			}
			perShard, err := brokerpolicy.PerShardCapBytes(n)
			if err != nil {
				return err
			}
			nIngest, err := schedqueue.IngestShards()
			if err != nil {
				return err
			}
			sigPerShard, err := brokerpolicy.SigIngestPerShardCapBytes(nIngest)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), readyTimeout)
			defer cancel()
			if err := brokerpolicy.EnsureAttackScheduledCap(ctx, base, user, pass, n); err != nil {
				return err
			}
			if err := brokerpolicy.EnsureSigIngestCap(ctx, base, user, pass, nIngest); err != nil {
				return err
			}
			cmd.Printf("applied broker policy %q: pattern %s, shards=%d, per-shard max-length-bytes=%d, overflow=%s\n",
				brokerpolicy.PolicyName, brokerpolicy.QueuePattern,
				n, perShard, brokerpolicy.Overflow)
			cmd.Printf("applied broker policy %q: pattern %s, shards=%d, per-shard max-length-bytes=%d, overflow=%s\n",
				brokerpolicy.SigIngestPolicyName, brokerpolicy.SigIngestPattern,
				nIngest, sigPerShard, brokerpolicy.Overflow)
			return nil
		},
	}
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	return cmd
}
