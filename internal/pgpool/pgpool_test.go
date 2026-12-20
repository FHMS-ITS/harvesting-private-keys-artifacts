package pgpool

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestConfigCapsMaxConns(t *testing.T) {
	cfg, err := Config("postgres://u:p@localhost:5432/db")
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	if cfg.MaxConns != MaxConns {
		t.Errorf("MaxConns = %d, want %d (the pinned ceiling, not the core-count default)",
			cfg.MaxConns, MaxConns)
	}
	def, err := pgxpool.ParseConfig("postgres://u:p@localhost:5432/db")
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if def.MaxConns != MaxConns && cfg.MaxConns == def.MaxConns {
		t.Errorf("Config did not override the default MaxConns (%d) — cap not applied", def.MaxConns)
	}
}

func TestConfigWithMaxConns(t *testing.T) {
	cfg, err := ConfigWithMaxConns("postgres://u:p@localhost:5432/db", 128)
	if err != nil {
		t.Fatalf("ConfigWithMaxConns: %v", err)
	}
	if cfg.MaxConns != 128 {
		t.Errorf("MaxConns = %d, want 128", cfg.MaxConns)
	}
	for _, n := range []int32{0, -1} {
		if _, err := ConfigWithMaxConns("postgres://u:p@localhost:5432/db", n); err == nil {
			t.Errorf("ConfigWithMaxConns(%d): want error, got nil", n)
		}
	}
}

func TestNoRawPgxpoolNewOutsidePackage(t *testing.T) {
	root := repoRoot(t)
	needle := []byte("pgxpool.New(")
	for _, sub := range []string{"cmd", "internal"} {
		dir := filepath.Join(root, sub)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			if strings.Contains(filepath.ToSlash(path), "internal/pgpool/") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.Contains(src, needle) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s calls pgxpool.New directly; use pgpool.New to keep MaxConns capped", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", sub, err)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from test dir")
		}
		dir = parent
	}
}
