package pgpool

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxConns = 16

func ConfigWithMaxConns(url string, maxConns int32) (*pgxpool.Config, error) {
	if maxConns < 1 {
		return nil, fmt.Errorf("pgpool max conns must be >= 1, got %d", maxConns)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse postgres URL: %w", err)
	}
	cfg.MaxConns = maxConns
	return cfg, nil
}

func Config(url string) (*pgxpool.Config, error) {
	return ConfigWithMaxConns(url, MaxConns)
}

func NewWithMaxConns(ctx context.Context, url string, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := ConfigWithMaxConns(url, maxConns)
	if err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

func New(ctx context.Context, url string) (*pgxpool.Pool, error) {
	return NewWithMaxConns(ctx, url, MaxConns)
}
