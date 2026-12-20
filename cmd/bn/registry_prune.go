package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/registry"
)

func registryPruneOwnersCmd() *cobra.Command {
	var registryDir, curveStr string
	var apply bool
	cmd := &cobra.Command{
		Use:   "registry-prune-owners",
		Short: "Delete a retired curve's stale OWNER points from the nonce registry, keeping its seeds",
		Long: `Delete every OWNER (first-sighting) point for one curve from the embedded (curve, r)
nonce registry, leaving that curve's pre-seeded small-nonce points intact.

Use it after purging a source whose curve is exclusive to it: the bn.signatures are gone, so
the owner points are stale and would fabricate phantom collisions on a re-ingest of the curve,
while the small-nonce seeds are curve-intrinsic and must survive (so this is not a blanket
wipe). Requires the ingest worker STOPPED — it holds the registry's exclusive lock, the same
precondition bn purge has. Dry-run unless --apply.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			curve, err := parseCurve(curveStr)
			if err != nil {
				return err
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
			if !apply {
				cmd.Printf("registry-prune-owners: DRY RUN (pass --apply to delete). target curve=%s at %s; "+
					"owner points would be deleted, small-nonce seeds kept.\n", curveStr, regDir)
				return nil
			}
			deleted, kept, err := nonceReg.PruneOwnersForCurve(int16(curve))
			if err != nil {
				return err
			}
			cmd.Printf("registry-prune-owners: curve=%s — deleted %d owner point(s), kept %d seed point(s)\n",
				curveStr, deleted, kept)
			return nil
		},
	}
	cmd.Flags().StringVar(&registryDir, "registry-dir", "",
		"directory holding the embedded (curve, r) nonce registry (or set BN_REGISTRY_DIR). Required.")
	cmd.Flags().StringVar(&curveStr, "curve", "",
		"curve whose retired OWNER points to prune, e.g. SECP256R1 (required)")
	cmd.Flags().BoolVar(&apply, "apply", false,
		"actually delete (without it, this command only reports what it would do)")
	return cmd
}
