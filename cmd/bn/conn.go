package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/pgpool"
)

func requireConn(flagVal, envKey, flagName string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if v, ok := os.LookupEnv(envKey); ok && v != "" {
		return v, nil
	}
	return "", fmt.Errorf("no connection URL: set %s or pass %s", envKey, flagName)
}

func newPgPool(ctx context.Context, url string) (*pgxpool.Pool, error) {
	return pgpool.New(ctx, url)
}
