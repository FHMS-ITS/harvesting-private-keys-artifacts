package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var version string

func buildRevision() string {
	info, _ := debug.ReadBuildInfo()
	return resolveBuildRevision(version, info)
}

func resolveBuildRevision(linkerVersion string, info *debug.BuildInfo) string {
	if linkerVersion != "" {
		return linkerVersion
	}
	if info == nil {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

func resolveMetricsAddr(cmd *cobra.Command) (string, error) {
	addr, err := cmd.Flags().GetString("metrics-addr")
	if err != nil {
		return "", fmt.Errorf("read --metrics-addr flag: %w", err)
	}
	if addr != "" {
		return addr, nil
	}
	return os.Getenv("BN_METRICS_ADDR"), nil
}
