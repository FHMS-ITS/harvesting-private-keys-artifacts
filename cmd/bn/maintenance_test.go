package main

import (
	"testing"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/maintenance"
)

func vacuumIntervalCmd() (*cobra.Command, *time.Duration) {
	cmd := &cobra.Command{Use: "x"}
	var v time.Duration
	cmd.Flags().DurationVar(&v, "vacuum-interval", maintenance.DefaultInterval, "")
	return cmd, &v
}

func TestResolveMaintenanceInterval(t *testing.T) {
	t.Run("default when neither flag nor env set", func(t *testing.T) {
		cmd, v := vacuumIntervalCmd()
		got, err := resolveMaintenanceInterval(cmd, *v)
		if err != nil || got != maintenance.DefaultInterval {
			t.Fatalf("got %s, err %v; want %s, nil", got, err, maintenance.DefaultInterval)
		}
	})

	t.Run("explicit flag wins over env", func(t *testing.T) {
		t.Setenv("BN_MAINTENANCE_VACUUM_INTERVAL", "30s")
		cmd, v := vacuumIntervalCmd()
		if err := cmd.Flags().Set("vacuum-interval", "10s"); err != nil {
			t.Fatalf("set flag: %v", err)
		}
		got, err := resolveMaintenanceInterval(cmd, *v)
		if err != nil || got != 10*time.Second {
			t.Fatalf("got %s, err %v; want 10s, nil (flag overrides env)", got, err)
		}
	})

	t.Run("env used when flag unset", func(t *testing.T) {
		t.Setenv("BN_MAINTENANCE_VACUUM_INTERVAL", "8s")
		cmd, v := vacuumIntervalCmd()
		got, err := resolveMaintenanceInterval(cmd, *v)
		if err != nil || got != 8*time.Second {
			t.Fatalf("got %s, err %v; want 8s, nil", got, err)
		}
	})

	t.Run("empty env fails loud", func(t *testing.T) {
		t.Setenv("BN_MAINTENANCE_VACUUM_INTERVAL", "")
		cmd, v := vacuumIntervalCmd()
		if _, err := resolveMaintenanceInterval(cmd, *v); err == nil {
			t.Fatal("empty BN_MAINTENANCE_VACUUM_INTERVAL accepted; want an error")
		}
	})

	t.Run("non-duration env fails loud", func(t *testing.T) {
		t.Setenv("BN_MAINTENANCE_VACUUM_INTERVAL", "soon")
		cmd, v := vacuumIntervalCmd()
		if _, err := resolveMaintenanceInterval(cmd, *v); err == nil {
			t.Fatal("non-duration BN_MAINTENANCE_VACUUM_INTERVAL accepted; want an error")
		}
	})

	t.Run("zero interval fails loud", func(t *testing.T) {
		t.Setenv("BN_MAINTENANCE_VACUUM_INTERVAL", "0s")
		cmd, v := vacuumIntervalCmd()
		if _, err := resolveMaintenanceInterval(cmd, *v); err == nil {
			t.Fatal("zero interval accepted; want an error")
		}
	})
}
