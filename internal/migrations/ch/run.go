package ch

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	_ "github.com/ClickHouse/clickhouse-go/v2"

	"bn/deploy/migrations"
)

const (
	migrationsDir = "clickhouse"
	versionTable  = "default.schema_migrations"
)

var fileRE = regexp.MustCompile(`^(\d+)_(.+)\.(up|down)\.sql$`)

type migration struct {
	version string
	name    string
	up      string
	down    string
}

func open(url string) (*sql.DB, error) {
	db, err := sql.Open("clickhouse", url)
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	return db, nil
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrations.ClickHouseFS, migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("read embedded clickhouse migrations: %w", err)
	}
	byVersion := map[string]*migration{}
	for _, e := range entries {
		m := fileRE.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("clickhouse migration %q does not match NNNN_name.{up,down}.sql", e.Name())
		}
		version, name, dir := m[1], m[2], m[3]
		body, err := fs.ReadFile(migrations.ClickHouseFS, migrationsDir+"/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		mig := byVersion[version]
		if mig == nil {
			mig = &migration{version: version, name: name}
			byVersion[version] = mig
		}
		switch dir {
		case "up":
			mig.up = string(body)
		case "down":
			mig.down = string(body)
		}
	}
	out := make([]migration, 0, len(byVersion))
	for _, m := range byVersion {
		if m.up == "" {
			return nil, fmt.Errorf("clickhouse migration %s (%s) has no up file", m.version, m.name)
		}
		if m.down == "" {
			return nil, fmt.Errorf("clickhouse migration %s (%s) has no down file", m.version, m.name)
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

func ensureVersionTable(ctx context.Context, db *sql.DB) error {
	const ddl = `CREATE TABLE IF NOT EXISTS ` + versionTable + ` (
		version String,
		applied_at DateTime64(3, 'UTC') DEFAULT now64(3)
	) ENGINE = MergeTree ORDER BY version`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("ensure version table: %w", err)
	}
	return nil
}

func appliedVersions(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT version FROM "+versionTable)
	if err != nil {
		return nil, fmt.Errorf("query applied versions: %w", err)
	}
	defer rows.Close()
	applied := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("scan applied version: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate applied versions: %w", err)
	}
	return applied, nil
}

func execScript(ctx context.Context, db *sql.DB, script string) error {
	for _, stmt := range splitStatements(script) {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec statement %q: %w", firstLine(stmt), err)
		}
	}
	return nil
}

func Up(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := ensureVersionTable(ctx, db); err != nil {
		return err
	}
	migs, err := loadMigrations()
	if err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, db)
	if err != nil {
		return err
	}
	for _, m := range migs {
		if applied[m.version] {
			continue
		}
		if err := execScript(ctx, db, m.up); err != nil {
			return fmt.Errorf("apply migration %s (%s): %w", m.version, m.name, err)
		}
		if _, err := db.ExecContext(ctx,
			"INSERT INTO "+versionTable+" (version) VALUES (?)", m.version); err != nil {
			return fmt.Errorf("record migration %s: %w", m.version, err)
		}
	}
	return nil
}

func Down(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := ensureVersionTable(ctx, db); err != nil {
		return err
	}
	migs, err := loadMigrations()
	if err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, db)
	if err != nil {
		return err
	}
	for i := len(migs) - 1; i >= 0; i-- {
		m := migs[i]
		if !applied[m.version] {
			continue
		}
		if err := execScript(ctx, db, m.down); err != nil {
			return fmt.Errorf("roll back migration %s (%s): %w", m.version, m.name, err)
		}
		if _, err := db.ExecContext(ctx,
			"ALTER TABLE "+versionTable+" DELETE WHERE version = ? SETTINGS mutations_sync = 1",
			m.version); err != nil {
			return fmt.Errorf("clear migration %s from version log: %w", m.version, err)
		}
		return nil
	}
	return nil
}

func Status(ctx context.Context, url string) error {
	db, err := open(url)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := ensureVersionTable(ctx, db); err != nil {
		return err
	}
	migs, err := loadMigrations()
	if err != nil {
		return err
	}
	applied, err := appliedVersions(ctx, db)
	if err != nil {
		return err
	}
	for _, m := range migs {
		state := "pending"
		if applied[m.version] {
			state = "applied"
		}
		fmt.Printf("%-8s %s_%s\n", state, m.version, m.name)
	}
	return nil
}

func splitStatements(script string) []string {
	var out []string
	for _, part := range strings.Split(script, ";") {
		if !hasSQL(part) {
			continue
		}
		out = append(out, strings.TrimSpace(part))
	}
	return out
}

func hasSQL(fragment string) bool {
	for _, line := range strings.Split(fragment, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) != "" {
			return true
		}
	}
	return false
}

func firstLine(stmt string) string {
	for _, line := range strings.Split(stmt, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return stmt
}
