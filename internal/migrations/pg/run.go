package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"bn/deploy/migrations"
)

const migrationsDir = "postgres"

func open(url string) (*sql.DB, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	goose.SetBaseFS(migrations.PostgresFS)
	if err := goose.SetDialect("postgres"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set goose dialect: %w", err)
	}
	return db, nil
}

func Up(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := goose.UpContext(ctx, db, migrationsDir); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	return nil
}

func Down(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := goose.DownContext(ctx, db, migrationsDir); err != nil {
		return fmt.Errorf("goose down: %w", err)
	}
	return nil
}

func latestEmbeddedVersion() (int64, error) {
	entries, err := fs.ReadDir(migrations.PostgresFS, migrationsDir)
	if err != nil {
		return 0, fmt.Errorf("read embedded migrations: %w", err)
	}
	var latest int64
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		sep := strings.IndexByte(name, '_')
		if sep <= 0 {
			return 0, fmt.Errorf("migration %q is not NNNN_description.sql", name)
		}
		v, err := strconv.ParseInt(name[:sep], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse version from migration %q: %w", name, err)
		}
		if v > latest {
			latest = v
		}
	}
	if latest == 0 {
		return 0, errors.New("no embedded postgres migrations found")
	}
	return latest, nil
}

func RequireCurrent(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	latest, err := latestEmbeddedVersion()
	if err != nil {
		return err
	}
	dbv, err := goose.GetDBVersionContext(ctx, db)
	if err != nil {
		return fmt.Errorf("read db schema version: %w", err)
	}
	switch {
	case dbv < latest:
		return fmt.Errorf(
			"database schema is behind this binary: db at version %d, binary embeds migrations through %d; run `bn migrate up` before starting this service",
			dbv, latest)
	case dbv > latest:
		return fmt.Errorf(
			"database schema is ahead of this binary: db at version %d, binary only embeds migrations through %d; redeploy this service from a build that includes the newer migration(s)",
			dbv, latest)
	default:
		return nil
	}
}

func Status(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := goose.StatusContext(ctx, db, migrationsDir); err != nil {
		return fmt.Errorf("goose status: %w", err)
	}
	return nil
}
