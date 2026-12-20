package main

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"bn/internal/params"
)

func paramsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "params",
		Short: "Inspect and toggle attack_params (list / deactivate / activate)",
	}
	cmd.AddCommand(paramsListCmd(), paramsDeactivateCmd(), paramsActivateCmd())
	return cmd
}

type filterFlags struct {
	curve, algo, typ, position, offset, bias, count, reduction string
}

func addFilterFlags(cmd *cobra.Command, ff *filterFlags) {
	cmd.Flags().StringVar(&ff.curve, "curve", "", "filter: curve (secp256k1 … brainpoolp512r1)")
	cmd.Flags().StringVar(&ff.algo, "algo", "", "filter: algo (ecdsa|schnorr)")
	cmd.Flags().StringVar(&ff.typ, "type", "", "filter: bias type (zero|common)")
	cmd.Flags().StringVar(&ff.position, "position", "", "filter: bias position (prefix|suffix|offset)")
	cmd.Flags().StringVar(&ff.offset, "offset", "", "filter: bit offset, requires --position=offset (N, N..M, N.., ..M)")
	cmd.Flags().StringVar(&ff.bias, "bias", "", "filter: bias size (N, N..M, N.., ..M — .. inclusive)")
	cmd.Flags().StringVar(&ff.count, "count", "", "filter: signature count (N, N..M, N.., ..M — .. inclusive)")
	cmd.Flags().StringVar(&ff.reduction, "reduction", "", "filter: reduction (flatter|lll|bkz)")
	cmd.Flags().Bool("normalized", false, "filter: normalized orientation (omit = either)")
	cmd.Flags().Bool("eliminate-alpha", false, "filter: eliminate_alpha (omit = either)")
}

func (ff *filterFlags) raw(cmd *cobra.Command, args []string) (params.RawFilter, error) {
	rf := params.RawFilter{
		Curve: ff.curve, Algo: ff.algo, Type: ff.typ, Position: ff.position,
		Offset: ff.offset, Bias: ff.bias, Count: ff.count, Reduction: ff.reduction,
	}
	norm, err := boolFlagPtr(cmd, "normalized")
	if err != nil {
		return rf, err
	}
	rf.Normalized = norm
	ea, err := boolFlagPtr(cmd, "eliminate-alpha")
	if err != nil {
		return rf, err
	}
	rf.EliminateAlpha = ea
	if len(args) == 1 {
		rf.ID = args[0]
	}
	return rf, nil
}

func boolFlagPtr(cmd *cobra.Command, name string) (*bool, error) {
	if !cmd.Flags().Changed(name) {
		return nil, nil
	}
	v, err := cmd.Flags().GetBool(name)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func guardAll(f params.Filter, all bool) error {
	if f.IsZero() && !all {
		return fmt.Errorf("refusing to operate on all params with no filter; pass --all to target every row, or narrow with filters")
	}
	if !f.IsZero() && all {
		return fmt.Errorf("--all is mutually exclusive with filter flags")
	}
	return nil
}

func paramsDeactivateCmd() *cobra.Command {
	var pgURL string
	var all, dryRun bool
	var ff filterFlags
	cmd := &cobra.Command{
		Use:   "deactivate [id]",
		Short: "Deactivate attack_params matching a filter (stops the scheduler using them)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rf, err := ff.raw(cmd, args)
			if err != nil {
				return err
			}
			f, err := params.ParseFilter(rf)
			if err != nil {
				return err
			}
			if err := guardAll(f, all); err != nil {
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
			n, err := params.Deactivate(ctx, pool, f, dryRun)
			if err != nil {
				return err
			}
			if dryRun {
				cmd.Printf("would deactivate %d rows\n", n)
			} else {
				cmd.Printf("deactivated %d rows\n", n)
			}
			return nil
		},
	}
	addFilterFlags(cmd, &ff)
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().BoolVar(&all, "all", false, "operate on every row (required when no filter is given)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report the count without changing anything")
	return cmd
}

func paramsActivateCmd() *cobra.Command {
	var pgURL string
	var all, dryRun, supersede bool
	var ff filterFlags
	cmd := &cobra.Command{
		Use:   "activate [id]",
		Short: "Activate the newest attack_params row per matched cell (undo a deactivate)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rf, err := ff.raw(cmd, args)
			if err != nil {
				return err
			}
			f, err := params.ParseFilter(rf)
			if err != nil {
				return err
			}
			if err := guardAll(f, all); err != nil {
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
			res, err := params.Activate(ctx, pool, f, supersede, dryRun)
			if err != nil {
				return err
			}
			verb := "activated"
			if dryRun {
				verb = "would activate"
			}
			msg := fmt.Sprintf("%s %d rows", verb, res.Activated)
			if res.Superseded > 0 {
				msg += fmt.Sprintf(" (superseded %d)", res.Superseded)
			}
			cmd.Println(msg)
			return nil
		},
	}
	addFilterFlags(cmd, &ff)
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().BoolVar(&all, "all", false, "operate on every row (required when no filter is given)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report the counts without changing anything")
	cmd.Flags().BoolVar(&supersede, "supersede", false, "on a collision, deactivate the colliding active row instead of refusing")
	return cmd
}

func paramsListCmd() *cobra.Command {
	var pgURL string
	var ff filterFlags
	cmd := &cobra.Command{
		Use:   "list [id]",
		Short: "List attack_params matching a filter (decoded; both active and inactive by default)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rf, err := ff.raw(cmd, args)
			if err != nil {
				return err
			}
			active, err := boolFlagPtr(cmd, "active")
			if err != nil {
				return err
			}
			rf.Active = active
			f, err := params.ParseFilter(rf)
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
			rows, err := params.List(ctx, pool, f)
			if err != nil {
				return err
			}
			printParamRows(cmd, rows)
			return nil
		},
	}
	addFilterFlags(cmd, &ff)
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().Bool("active", false, "filter: active state (omit = both active and inactive)")
	return cmd
}

func printParamRows(cmd *cobra.Command, rows []params.Row) {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ACTIVE\tCURVE\tALGO\tCLASS\tSIZE\tCOUNT\tRED\tNORM\tELIM-A\tCREATED\tID")
	for _, r := range rows {
		fmt.Fprintf(w, "%t\t%s\t%s\t%s-%s\t%d\t%d\t%s\t%t\t%t\t%s\t%s\n",
			r.Active, r.Curve, r.Algo, r.BiasType, r.BiasPosition, r.BiasSize,
			r.SignatureCount, r.Reduction, r.Normalized, r.EliminateAlpha,
			r.CreatedAt.UTC().Format("2006-01-02"), r.ID)
	}
	if err := w.Flush(); err != nil {
		cmd.PrintErrln("flush table:", err)
	}
	cmd.Printf("%d rows\n", len(rows))
}
