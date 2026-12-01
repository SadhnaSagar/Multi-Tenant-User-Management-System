// Package database owns the PostgreSQL connection pool, transactions and
// helpers to classify driver errors.
package database

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Connect creates a tuned pgx connection pool and verifies connectivity.
func Connect(ctx context.Context, cfg config.DatabaseConfig) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	pc.MaxConns = cfg.MaxConns
	pc.MinConns = cfg.MinConns
	pc.MaxConnLifetime = cfg.MaxConnLifetime
	pc.MaxConnLifetimeJitter = cfg.MaxConnLifetime / 10 // avoid reconnect stampedes
	pc.MaxConnIdleTime = cfg.MaxConnIdleTime
	pc.HealthCheckPeriod = 30 * time.Second
	// Guard against runaway queries holding connections.
	pc.ConnConfig.RuntimeParams["statement_timeout"] = "15000"
	pc.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	pc.ConnConfig.RuntimeParams["application_name"] = "user-management-api"

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	var lastErr error
	for i := 0; i < 10; i++ { // tolerate DB starting slightly after the API
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		lastErr = pool.Ping(pingCtx)
		cancel()
		if lastErr == nil {
			return pool, nil
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(time.Duration(i+1) * 500 * time.Millisecond):
		}
	}
	pool.Close()
	return nil, fmt.Errorf("database unreachable: %w", lastErr)
}

// Tx runs a function inside a database transaction, handing it a repository
// of type R bound to that transaction. Each domain module declares its own
// Repository interface (the subset of queries it needs); unit tests replace
// Tx with a fake that passes an in-memory repository.
type Tx[R any] interface {
	// WithTx commits when fn returns nil and rolls back otherwise (including on panic).
	WithTx(ctx context.Context, fn func(repo R) error) error
}

type poolTx[R any] struct {
	m    *PoolTxManager
	wrap func(dbgen.Querier) R
}

// NewTx adapts the pool transaction manager to a domain repository type.
func NewTx[R any](m *PoolTxManager, wrap func(dbgen.Querier) R) Tx[R] {
	return poolTx[R]{m: m, wrap: wrap}
}

func (t poolTx[R]) WithTx(ctx context.Context, fn func(repo R) error) error {
	return t.m.WithTx(ctx, func(q dbgen.Querier) error { return fn(t.wrap(q)) })
}

// PoolTxManager starts transactions on the shared pool.
type PoolTxManager struct{ pool *pgxpool.Pool }

func NewTxManager(pool *pgxpool.Pool) *PoolTxManager { return &PoolTxManager{pool: pool} }

func (m *PoolTxManager) WithTx(ctx context.Context, fn func(q dbgen.Querier) error) (err error) {
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(ctx)
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()
	if err = fn(dbgen.New(tx)); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

func IsNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

func pgCode(err error) (string, string) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code, pgErr.ConstraintName
	}
	return "", ""
}

// IsUniqueViolation reports a unique constraint violation; if constraint is
// non-empty the violated constraint/index name must match.
func IsUniqueViolation(err error, constraint string) bool {
	code, name := pgCode(err)
	return code == "23505" && (constraint == "" || name == constraint)
}

func IsForeignKeyViolation(err error) bool {
	code, _ := pgCode(err)
	return code == "23503"
}
