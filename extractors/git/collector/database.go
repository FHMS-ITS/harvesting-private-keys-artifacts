package main

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	createGhReposTable = `
	CREATE TABLE IF NOT EXISTS gh_repos (
		id BIGINT PRIMARY KEY,
		node_id VARCHAR(255) NOT NULL,
		full_name VARCHAR(255) NOT NULL,
		fork BOOLEAN NOT NULL,
		_commit_cnt INT,
		_sig_commit_cnt INT,
		_is_corrupted BOOLEAN NOT NULL DEFAULT FALSE,
		_discovered_at TIMESTAMPTZ,
		_cloned_at TIMESTAMPTZ,
		_completed_at TIMESTAMPTZ,
		UNIQUE (node_id),
		UNIQUE (full_name));`
	createGhReposIndices = `
	CREATE INDEX IF NOT EXISTS idx_gh_repos_uncloned
		ON gh_repos (id, full_name)
		WHERE _cloned_at IS NULL AND _is_corrupted = FALSE;
	CREATE INDEX IF NOT EXISTS idx_gh_repos_unscraped
		ON gh_repos (id, full_name)
		WHERE _cloned_at IS NOT NULL AND _completed_at IS NULL AND _is_corrupted = FALSE;`
	createGhSigCommitsTable = `
	CREATE TABLE IF NOT EXISTS gh_sig_commits (
		id BIGSERIAL PRIMARY KEY,
		repo_id BIGINT NOT NULL,
		commit_sha TEXT NOT NULL,
		commit_raw BYTEA NOT NULL,
		CONSTRAINT fk_repo
			FOREIGN KEY(repo_id)
			REFERENCES gh_repos(id)
			ON DELETE CASCADE);`
	createGhSigCommitsIndices = `
	CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_commit_sha
		ON gh_sig_commits (commit_sha);`
	createTemporaryGhSigCommitsTableTemplate = `CREATE TEMPORARY TABLE "%s" (LIKE gh_sig_commits INCLUDING ALL) ON COMMIT DROP;`
	insertGhRepoSingleTemplate               = `INSERT INTO gh_repos (id, node_id, fork, full_name, _discovered_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`
	insertGhSigCommitsTemplate               = `INSERT INTO gh_sig_commits (repo_id, commit_sha, commit_raw) SELECT repo_id, commit_sha, commit_raw FROM "%s" ON CONFLICT DO NOTHING`
	selectLastRepoId                         = "SELECT COALESCE(MAX(id), -1) FROM gh_repos"
	selectUnclonedRepos                      = "SELECT id, full_name FROM gh_repos WHERE _cloned_at IS NULL AND _is_corrupted = FALSE"
	selectUnscrapedRepos                     = "SELECT id, full_name FROM gh_repos WHERE _cloned_at IS NOT NULL AND _completed_at IS NULL AND _is_corrupted = FALSE"
	updateGhReposMarkCorrupted               = "UPDATE gh_repos SET _is_corrupted = TRUE WHERE id = $1"
	updateGhReposMarkCloned                  = "UPDATE gh_repos SET _cloned_at = $1 WHERE id = $2"
	updateGhReposMarkCompleted               = "UPDATE gh_repos SET _completed_at = $1, _commit_cnt = $2, _sig_commit_cnt = $3 WHERE id = $4"
)

type DbStore struct {
	pool *pgxpool.Pool
}

type RepoEntry struct {
	Id       int64
	FullName string
}

func NewDbStore() *DbStore {
	return &DbStore{}
}

func (s *DbStore) Open(ctx context.Context, dsn string) error {
	if s.pool != nil {
		return fmt.Errorf("database already open")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("failed to parse DSN: %w", err)
	}
	pool, err := pgxpool.New(ctx, config.ConnString())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return fmt.Errorf("failed to ping database: %w", err)
	}
	s.pool = pool
	return nil
}

func (s *DbStore) Close() {
	if s.pool != nil {
		s.pool.Close()
		s.pool = nil
	}
}

func (s *DbStore) CreateTables(ctx context.Context) error {
	if s.pool == nil {
		return fmt.Errorf("database not open")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to start transaction while creating tables: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, ddl := range []struct {
		name string
		sql  string
	}{
		{"gh_repos table", createGhReposTable},
		{"gh_repos indices", createGhReposIndices},
		{"gh_sig_commits table", createGhSigCommitsTable},
		{"gh_sig_commits indices", createGhSigCommitsIndices},
	} {
		if _, err = tx.Exec(ctx, ddl.sql); err != nil {
			return fmt.Errorf("failed to create %s: %w", ddl.name, err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction while creating tables: %w", err)
	}
	return nil
}

func (s *DbStore) GetLastRepoId(ctx context.Context) (int64, error) {
	if s.pool == nil {
		return 0, fmt.Errorf("database not open")
	}
	var lastRepoId int64
	if err := s.pool.QueryRow(ctx, selectLastRepoId).Scan(&lastRepoId); err != nil {
		return 0, fmt.Errorf("failed to query last repo id: %w", err)
	}
	return lastRepoId, nil
}

func (s *DbStore) InsertRepos(ctx context.Context, repos RepositoryList) ([]*RepoEntry, error) {
	if s.pool == nil {
		return nil, fmt.Errorf("database not open")
	}
	if len(repos) == 0 {
		return make([]*RepoEntry, 0), nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction while inserting repositories: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inserted := make([]*RepoEntry, 0, len(repos))
	for _, repo := range repos {
		cmdTag, execErr := tx.Exec(ctx, insertGhRepoSingleTemplate, repo.Id, repo.NodeId, repo.Fork, repo.FullName, time.Now())
		if execErr != nil {
			return nil, fmt.Errorf("failed to insert repository %s: %w", repo.FullName, execErr)
		}
		if cmdTag.RowsAffected() == 1 {
			inserted = append(inserted, &RepoEntry{Id: repo.Id, FullName: repo.FullName})
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit transaction while inserting repositories: %w", err)
	}
	return inserted, nil
}

func (s *DbStore) MarkCloned(ctx context.Context, repoId int64) error {
	if s.pool == nil {
		return fmt.Errorf("database not open")
	}
	if _, err := s.pool.Exec(ctx, updateGhReposMarkCloned, time.Now(), repoId); err != nil {
		return fmt.Errorf("failed to mark cloned repository: %w", err)
	}
	return nil
}

func (s *DbStore) MarkCompleted(ctx context.Context, repoId int64, commitCount int, signedCommitCount int) error {
	if s.pool == nil {
		return fmt.Errorf("database not open")
	}
	if _, err := s.pool.Exec(ctx, updateGhReposMarkCompleted, time.Now(), commitCount, signedCommitCount, repoId); err != nil {
		return fmt.Errorf("failed to mark completed repository: %w", err)
	}
	return nil
}

func (s *DbStore) MarkCorrupted(ctx context.Context, repoId int64) error {
	if s.pool == nil {
		return fmt.Errorf("database not open")
	}
	if _, err := s.pool.Exec(ctx, updateGhReposMarkCorrupted, repoId); err != nil {
		return fmt.Errorf("failed to mark corrupted repository: %w", err)
	}
	return nil
}

func (s *DbStore) InsertSignedCommits(ctx context.Context, repoId int64, commits []SignedCommit) error {
	if s.pool == nil {
		return fmt.Errorf("database not open")
	}
	if len(commits) == 0 {
		return nil
	}
	tmpTable := fmt.Sprintf("_tmp_gh_sig_commits_%d", repoId)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction while inserting signed commits: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, fmt.Sprintf(createTemporaryGhSigCommitsTableTemplate, tmpTable)); err != nil {
		return fmt.Errorf("failed to create temporary table while inserting signed commits: %w", err)
	}
	if _, err = tx.CopyFrom(
		ctx,
		pgx.Identifier{tmpTable},
		[]string{"repo_id", "commit_sha", "commit_raw"},
		pgx.CopyFromSlice(len(commits), func(i int) ([]any, error) {
			return []any{repoId, commits[i].Sha, commits[i].Raw}, nil
		}),
	); err != nil {
		return fmt.Errorf("failed to copy signed commits into temporary table: %w", err)
	}
	if _, err = tx.Exec(ctx, fmt.Sprintf(insertGhSigCommitsTemplate, tmpTable)); err != nil {
		return fmt.Errorf("failed to merge temporary table into gh_sig_commits: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit while trying to insert signed commits: %w", err)
	}
	return nil
}

func (s *DbStore) GetUnclonedRepos(ctx context.Context) ([]*RepoEntry, error) {
	return s.queryRepoEntries(ctx, selectUnclonedRepos, "uncloned")
}

func (s *DbStore) GetUnscrapedRepos(ctx context.Context) ([]*RepoEntry, error) {
	return s.queryRepoEntries(ctx, selectUnscrapedRepos, "unscraped")
}

func (s *DbStore) queryRepoEntries(ctx context.Context, query, label string) ([]*RepoEntry, error) {
	if s.pool == nil {
		return nil, fmt.Errorf("database not open")
	}
	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query %s repositories: %w", label, err)
	}
	repos, err := pgx.CollectRows(rows, pgx.RowToAddrOfStructByPos[RepoEntry])
	if err != nil {
		return nil, fmt.Errorf("failed to read %s repositories: %w", label, err)
	}
	return repos, nil
}
