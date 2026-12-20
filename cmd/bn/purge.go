package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/spf13/cobra"

	"bn/internal/brokerpolicy"
	"bn/internal/purge"
	"bn/internal/registry"
)

func purgeCmd() *cobra.Command {
	var (
		apply   bool
		pgURL   string
		amqpURL string
		chURL   string
		only    []string
		except  []string

		registryDir string
	)
	cmd := &cobra.Command{
		Use:   "purge",
		Short: "Truncate the bn.* tables and drain the pipeline queues",
		Long: `bn purge inspects every bn.* table and the pipeline queues, prints the
row / message count per surface, and exits without mutating state. Run it
with no flags to see the authoritative list of surfaces and their counts.

Pass --apply to actually delete. The command then prompts for an
interactive y/N confirmation showing the same counts; only "y" proceeds.
A full purge is a clean drop-and-rebuild reset: every table is truncated
(serial identities restart), operator-registered sources are removed
while the migration-installed @-prefix sentinels are preserved, the
small-nonce registry marker is reset to un-seeded so the next ingest boot
re-seeds, and every pipeline queue is drained. This is the explicit
cleanup step the operator runs between bn verify-pipeline and the
production flip.

By default purge clears every surface. Restrict it with --only or
--except (mutually exclusive), each a comma-separated list of surface
tokens or the group aliases "pg" (all tables) and "queues" (all queues).
Surface tokens are the table short-names shown in the dry-run (e.g.
"signatures", "attack_targeting") and the queue names (sig.ingest,
attack.scheduled, attack.result):

  bn purge --only sources,attack.scheduled --apply
  bn purge --only queues --apply
  bn purge --except signatures,attempts_ledger --apply

There is no safeguard against running this on a production stack;
operators are responsible for verifying their target.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("only") && len(only) == 0 {
				return errors.New("--only was set but resolved to no surfaces")
			}
			if cmd.Flags().Changed("except") && len(except) == 0 {
				return errors.New("--except was set but resolved to no surfaces")
			}

			sel, err := purge.ParseSelection(only, except)
			if err != nil {
				return err
			}

			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			rmq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
			if err != nil {
				return err
			}

			ctx := cmd.Context()

			pgPool, err := newPgPool(ctx, pg)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pgPool.Close()

			amqpConn, err := amqp.Dial(rmq)
			if err != nil {
				return fmt.Errorf("dial amqp: %w", err)
			}
			defer amqpConn.Close()
			amqpChan, err := amqpConn.Channel()
			if err != nil {
				return fmt.Errorf("open amqp channel: %w", err)
			}
			defer amqpChan.Close()

			ch, err := openLedger(ctx, chURL)
			if err != nil {
				return err
			}
			defer ch.Close()

			mgmtBase, mgmtUser, mgmtPass, err := brokerpolicy.MgmtEndpointFromAMQP(rmq)
			if err != nil {
				return fmt.Errorf("derive management endpoint from AMQP URL: %w", err)
			}
			brokerQueues, err := brokerpolicy.ListQueues(ctx, mgmtBase, mgmtUser, mgmtPass)
			if err != nil {
				return fmt.Errorf("discover broker queues: %w", err)
			}

			regDir, err := requireRegistryDir(registryDir)
			if err != nil {
				return err
			}
			nonceReg, err := registry.Open(regDir)
			if err != nil {
				return fmt.Errorf("open nonce registry: %w", err)
			}
			defer nonceReg.Close()

			conns := purge.Conns{PG: pgPool, AMQP: amqpChan, CH: ch, BrokerQueues: brokerQueues, Registry: nonceReg}
			counts, err := purge.Count(ctx, conns)
			if err != nil {
				return err
			}
			printCounts(cmd.OutOrStdout(), counts, sel, apply)
			if !apply {
				return nil
			}
			if counts.SelectedTotal(sel) == 0 {
				cmd.Println("purge: nothing to delete (selected counts are zero)")
				return nil
			}
			ok, err := confirm(cmd.OutOrStdout(), os.Stdin)
			if err != nil {
				return err
			}
			if !ok {
				cmd.Println("purge: aborted at confirmation prompt")
				return nil
			}
			if err := purge.Apply(ctx, conns, sel); err != nil {
				return err
			}
			cmd.Println("purge: applied")
			return nil
		},
	}
	cmd.Flags().StringVar(&registryDir, "registry-dir", "",
		"directory holding the embedded (curve, r) nonce registry (or set "+
			"BN_REGISTRY_DIR). Required: purging against the wrong path would leave the "+
			"real registry populated while reporting a clean slate.")
	cmd.Flags().BoolVar(&apply, "apply", false,
		"actually truncate (without it, this command only inspects state)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "",
		"PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "",
		"RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	cmd.Flags().StringVar(&chURL, "ch-url", "",
		"ClickHouse connection URL for the attempts ledger, every outcome (or set BN_CH_URL)")
	cmd.Flags().StringSliceVar(&only, "only", nil,
		"purge only these surfaces (comma-separated tokens or groups pg/queues); default all")
	cmd.Flags().StringSliceVar(&except, "except", nil,
		"purge every surface except these (mutually exclusive with --only)")
	return cmd
}

func printCounts(w io.Writer, counts purge.Counts, sel purge.Selection, apply bool) {
	fmt.Fprintln(w, "purge target:")
	for _, s := range purge.Surfaces() {
		marker := ""
		if !sel.Has(s) {
			marker = "   (skip)"
		}
		fmt.Fprintf(w, "  %-33s = %d%s\n", s.Label(), counts.For(s), marker)
	}
	if !apply {
		fmt.Fprintln(w, "purge: dry-run (pass --apply to truncate)")
	}
}

func confirm(w io.Writer, in *os.File) (bool, error) {
	fmt.Fprintln(w, "purge: continue? (y/N)")
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	answer := strings.TrimSpace(strings.ToLower(line))
	return answer == "y" || answer == "yes", nil
}
