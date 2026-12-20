package chstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

type Store struct {
	conn driver.Conn
}

type Option func(*clickhouse.Options)

func WithMaxOpenConns(n int) Option {
	return func(o *clickhouse.Options) {
		o.MaxOpenConns = n
		o.MaxIdleConns = n
	}
}

func Open(url string, opts ...Option) (*Store, error) {
	if url == "" {
		return nil, fmt.Errorf("chstore: empty connection url")
	}
	chOpts, err := clickhouse.ParseDSN(url)
	if err != nil {
		return nil, fmt.Errorf("parse clickhouse dsn: %w", err)
	}
	for _, opt := range opts {
		opt(chOpts)
	}
	conn, err := clickhouse.Open(chOpts)
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	return &Store{conn: conn}, nil
}

func (s *Store) Close() error { return s.conn.Close() }

func (s *Store) Ping(ctx context.Context) error {
	if err := s.conn.Ping(ctx); err != nil {
		return fmt.Errorf("ping clickhouse: %w", err)
	}
	return nil
}

func ClassifyWriteError(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case IsTransient(err):
		return "transient"
	default:
		return "structural"
	}
}

var transientExceptionCodes = map[int32]struct{}{
	159: {},
	202: {},
	203: {},
	209: {},
	210: {},
	252: {},
	425: {},
}

func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		_, ok := transientExceptionCodes[ex.Code]
		return ok
	}
	return false
}
