package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"hauler.dev/go/hauler/v2/cmd/hauler/cli/store"
	"hauler.dev/go/hauler/v2/internal/flags"
	"hauler.dev/go/hauler/v2/pkg/consts"
)

const stderrLogs = "hauler.dev/stderr-logs"

func addStoreScan(rso *flags.StoreRootOpts, ro *flags.CliRootOpts) *cobra.Command {
	var opts store.ScanOptions
	cmd := &cobra.Command{
		Use:          "scan",
		Short:        "Scan the content store for vulnerabilities and misconfigurations with Trivy",
		Args:         cobra.NoArgs,
		Annotations:  map[string]string{stderrLogs: "true"},
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceErrors = true
			if opts.Output != "table" && opts.Output != "json" {
				return fmt.Errorf("invalid output format %q (expected table or json)", opts.Output)
			}

			ctx := cmd.Context()
			path, err := flags.ResolveStoreDir(ctx, ro, rso.StoreDir)
			if err != nil {
				return err
			}
			opts.TempDir = rso.TempOverride
			if opts.TempDir == "" {
				opts.TempDir = os.Getenv(consts.HaulerTempDir)
			}
			return store.ScanCmd(ctx, path, opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	cmd.Flags().StringVarP(&opts.Output, "output", "o", "table", "Report format (table or json)")
	cmd.Flags().BoolVar(&opts.Offline, "offline", false, "Use cached Trivy databases and checks and disable online dependency lookups")
	cmd.Flags().StringVar(&opts.CacheDir, "cache-dir", "", "Trivy cache directory (defaults to Trivy's configured cache)")
	return cmd
}
