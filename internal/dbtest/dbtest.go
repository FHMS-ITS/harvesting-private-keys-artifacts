package dbtest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/testcontainers/testcontainers-go"
	chmod "github.com/testcontainers/testcontainers-go/modules/clickhouse"
	pgmod "github.com/testcontainers/testcontainers-go/modules/postgres"
	rmqmod "github.com/testcontainers/testcontainers-go/modules/rabbitmq"
	"github.com/testcontainers/testcontainers-go/wait"
)

const clickHouseImage = "clickhouse/clickhouse-server:24.8"

const postgresImage = "postgres:18-alpine"

const rabbitMQImage = "rabbitmq:3.13-management-alpine"

const rabbitMQStartupTimeout = 300 * time.Second

func withRabbitMQWait() testcontainers.ContainerCustomizer {
	return testcontainers.WithWaitStrategyAndDeadline(rabbitMQStartupTimeout,
		wait.ForLog(".*Server startup complete.*").AsRegexp())
}

const tmpfsOpts = "size=1g,mode=1777"

func StartPostgres(ctx context.Context) (url string, terminate func(context.Context) error, err error) {
	c, err := pgmod.Run(ctx, postgresImage,
		pgmod.WithDatabase("bn"),
		pgmod.WithUsername("bn"),
		pgmod.WithPassword("bn"),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/postgresql": tmpfsOpts}),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		return "", nil, fmt.Errorf("start postgres container: %w", err)
	}
	url, err = c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return "", nil, errors.Join(
			fmt.Errorf("postgres connection string: %w", err), c.Terminate(ctx))
	}
	return url, func(ctx context.Context) error { return c.Terminate(ctx) }, nil
}

func StartClickHouse(ctx context.Context) (url string, terminate func(context.Context) error, err error) {
	c, err := chmod.Run(ctx, clickHouseImage,
		chmod.WithUsername("bn"),
		chmod.WithPassword("bn"),
		chmod.WithDatabase("default"),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/clickhouse": tmpfsOpts}),
	)
	if err != nil {
		return "", nil, fmt.Errorf("start clickhouse container: %w", err)
	}
	url, err = c.ConnectionString(ctx)
	if err != nil {
		return "", nil, errors.Join(
			fmt.Errorf("clickhouse connection string: %w", err), c.Terminate(ctx))
	}
	return url, func(ctx context.Context) error { return c.Terminate(ctx) }, nil
}

func StartRabbitMQ(ctx context.Context) (url string, terminate func(context.Context) error, err error) {
	c, err := rmqmod.Run(ctx, rabbitMQImage,
		testcontainers.WithTmpfs(map[string]string{"/var/lib/rabbitmq": tmpfsOpts}),
		withRabbitMQWait())
	if err != nil {
		return "", nil, fmt.Errorf("start rabbitmq container: %w", err)
	}
	url, err = c.AmqpURL(ctx)
	if err != nil {
		return "", nil, errors.Join(
			fmt.Errorf("rabbitmq amqp url: %w", err), c.Terminate(ctx))
	}
	return url, func(ctx context.Context) error { return c.Terminate(ctx) }, nil
}

const (
	RabbitMQAdminUser = "guest"
	RabbitMQAdminPass = "guest"
)

func StartRabbitMQMgmt(ctx context.Context) (amqpURL, mgmtURL string, terminate func(context.Context) error, err error) {
	c, err := rmqmod.Run(ctx, rabbitMQImage,
		testcontainers.WithTmpfs(map[string]string{"/var/lib/rabbitmq": tmpfsOpts}),
		withRabbitMQWait())
	if err != nil {
		return "", "", nil, fmt.Errorf("start rabbitmq container: %w", err)
	}
	amqpURL, err = c.AmqpURL(ctx)
	if err != nil {
		return "", "", nil, errors.Join(
			fmt.Errorf("rabbitmq amqp url: %w", err), c.Terminate(ctx))
	}
	mgmtURL, err = c.HttpURL(ctx)
	if err != nil {
		return "", "", nil, errors.Join(
			fmt.Errorf("rabbitmq http url: %w", err), c.Terminate(ctx))
	}
	return amqpURL, mgmtURL, func(ctx context.Context) error { return c.Terminate(ctx) }, nil
}
