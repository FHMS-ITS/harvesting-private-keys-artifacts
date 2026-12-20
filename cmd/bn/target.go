package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
	"bn/internal/window"
)

func targetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "target",
		Short: "Control per-source attack targeting (which bias classes a source may auto-attack)",
	}
	cmd.AddCommand(targetSetCmd("enable", true), targetSetCmd("disable", false), targetListCmd())
	return cmd
}

func targetSetCmd(use string, enabled bool) *cobra.Command {
	var source, biasType, position, note, pgURL, windowMode string
	var stride int
	cmd := &cobra.Command{
		Use:   use,
		Short: fmt.Sprintf("%s auto-targeting of (bias_type, position) pairs for one or more sources", use),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sources := splitTargetList(source)
			biasTypes := splitTargetList(biasType)
			positions := splitTargetList(position)
			if len(sources) == 0 || len(biasTypes) == 0 || len(positions) == 0 {
				return fmt.Errorf("--source, --type, and --position are required and must each list at least one value")
			}
			for _, src := range sources {
				if src == pgstore.PooledSource {
					return fmt.Errorf("--source %s is not targetable: the pooled axis derives its policy from its constituent sources; enable/disable those instead", pgstore.PooledSource)
				}
			}
			plan, err := resolveWindowPlan(enabled, cmd.Flags().Changed("window-mode"), cmd.Flags().Changed("stride"), windowMode, stride)
			if err != nil {
				return err
			}
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()

			if err := pgstore.New(pool).SetTargetingBatch(ctx, sources, biasTypes, positions, enabled, note, plan); err != nil {
				return err
			}
			planStr := ""
			if enabled {
				planStr = " [" + formatWindowPlan(plan) + "]"
			}
			cmd.Printf("target %s: %d pair(s)%s — sources=%s types=%s positions=%s\n",
				use, len(sources)*len(biasTypes)*len(positions), planStr,
				strings.Join(sources, ","), strings.Join(biasTypes, ","), strings.Join(positions, ","))
			return nil
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "source name(s), comma-separated (e.g. bitcoin,ethereum) — required")
	cmd.Flags().StringVar(&biasType, "type", "", "bias type(s), comma-separated: zero | common (required)")
	cmd.Flags().StringVar(&position, "position", "", "bias position(s), comma-separated: prefix | suffix | offset (required)")
	cmd.Flags().StringVar(&note, "note", "", "free-text note recorded in the audit log (optional)")
	cmd.Flags().StringVar(&windowMode, "window-mode", "", "enable only, REQUIRED: window traversal — none | step | tile | slide | tile2 | tilehalf")
	cmd.Flags().IntVar(&stride, "stride", 0, "enable + --window-mode step only: attack every S-th window (S >= 2)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}

func splitTargetList(v string) []string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(v, ",") {
		p := strings.TrimSpace(part)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func resolveWindowPlan(enabled, modeSet, strideSet bool, modeStr string, stride int) (pgstore.WindowPlan, error) {
	if !enabled {
		if modeSet || strideSet {
			return pgstore.WindowPlan{}, fmt.Errorf("--window-mode/--stride apply only to enable, not disable")
		}
		return pgstore.WindowPlan{}, nil
	}
	if !modeSet {
		return pgstore.WindowPlan{}, fmt.Errorf("--window-mode is required on enable (none|step|tile|slide|tile2|tilehalf)")
	}
	mode, err := window.ParseMode(modeStr)
	if err != nil {
		return pgstore.WindowPlan{}, err
	}
	plan := pgstore.WindowPlan{Mode: mode, Stride: stride}
	if err := plan.Validate(); err != nil {
		return pgstore.WindowPlan{}, err
	}
	return plan, nil
}

func formatWindowPlan(p pgstore.WindowPlan) string {
	if p.Mode == window.Step {
		return fmt.Sprintf("step/stride=%d", p.Stride)
	}
	return string(p.Mode)
}

func targetListCmd() *cobra.Command {
	var source, pgURL string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List per-source attack-targeting state",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()

			rows, err := pgstore.New(pool).ListTargeting(ctx, source)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				cmd.Println("no targeting rows (all sources DEFAULT OFF — nothing auto-scheduled)")
				return nil
			}
			for _, r := range rows {
				state := "disabled"
				plan := ""
				if r.Enabled {
					state = "enabled"
					plan = formatWindowPlan(pgstore.WindowPlan{Mode: window.Mode(r.WindowMode), Stride: r.WindowStride})
				}
				cmd.Printf("%s\t%s/%s\t%s\t%s\t%s\n", r.Source, r.BiasType, r.Position, state, plan, r.Note)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "filter to one source (optional)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}
