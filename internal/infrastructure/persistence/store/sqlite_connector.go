package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync"

	_ "modernc.org/sqlite"
)

var (
	sqliteDriverOnce sync.Once
	sqliteBaseDriver driver.Driver
)

func baseSQLiteDriver() driver.Driver {
	sqliteDriverOnce.Do(func() {
		db, err := sql.Open("sqlite", ":memory:")
		if err == nil {
			sqliteBaseDriver = db.Driver()
			_ = db.Close()
		}
	})
	return sqliteBaseDriver
}

// safeSQLiteConnector wraps modernc.org/sqlite connections to prevent a driver bug in v1.34.x:
// when a caller cancels ctx mid-QueryContext, modernc.org/sqlite's interruptOnDone goroutine
// calls sqlite3_interrupt and the deferred handler overwrites the returned driver.Rows with nil
// without closing its prepared statement. Subsequent sqlite3_close_v2 leaves a zombie FD holding
// a permanent POSIX SHARED read lock that deadlocks every future write for busy_timeout.
//
// Checking ctx.Err() before starting each short local SQLite operation preserves cancellation
// semantics while passing context.Background() into modernc.org/sqlite avoids interrupt leaks.
type safeSQLiteConnector struct {
	drv driver.Driver
	dsn string
}

func newSafeSQLiteConnector(dsn string) driver.Connector {
	return &safeSQLiteConnector{
		drv: baseSQLiteDriver(),
		dsn: dsn,
	}
}

func (c *safeSQLiteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.drv == nil {
		return nil, errors.New("sqlite driver unavailable")
	}
	raw, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &safeSQLiteConn{raw: raw}, nil
}

func (c *safeSQLiteConnector) Driver() driver.Driver {
	return c.drv
}

type safeSQLiteConn struct {
	raw driver.Conn
}

func (c *safeSQLiteConn) Prepare(query string) (driver.Stmt, error) {
	st, err := c.raw.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &safeSQLiteStmt{raw: st}, nil
}

func (c *safeSQLiteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p, ok := c.raw.(driver.ConnPrepareContext); ok {
		st, err := p.PrepareContext(context.Background(), query)
		if err != nil {
			return nil, err
		}
		return &safeSQLiteStmt{raw: st}, nil
	}
	return c.Prepare(query)
}

func (c *safeSQLiteConn) Close() error {
	return c.raw.Close()
}

func (c *safeSQLiteConn) Begin() (driver.Tx, error) {
	//nolint:staticcheck // driver.Conn requires Begin for interface satisfaction.
	return c.raw.Begin()
}

func (c *safeSQLiteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b, ok := c.raw.(driver.ConnBeginTx); ok {
		return b.BeginTx(context.Background(), opts)
	}
	return c.Begin()
}

func (c *safeSQLiteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e, ok := c.raw.(driver.ExecerContext); ok {
		return e.ExecContext(context.Background(), query, args)
	}
	return nil, driver.ErrSkip
}

func (c *safeSQLiteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q, ok := c.raw.(driver.QueryerContext); ok {
		return q.QueryContext(context.Background(), query, args)
	}
	return nil, driver.ErrSkip
}

func (c *safeSQLiteConn) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p, ok := c.raw.(driver.Pinger); ok {
		return p.Ping(context.Background())
	}
	return nil
}

func (c *safeSQLiteConn) ResetSession(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r, ok := c.raw.(driver.SessionResetter); ok {
		return r.ResetSession(context.Background())
	}
	return nil
}

func (c *safeSQLiteConn) IsValid() bool {
	if v, ok := c.raw.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *safeSQLiteConn) CheckNamedValue(nv *driver.NamedValue) error {
	if ch, ok := c.raw.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

type safeSQLiteStmt struct {
	raw driver.Stmt
}

func (s *safeSQLiteStmt) Close() error  { return s.raw.Close() }
func (s *safeSQLiteStmt) NumInput() int { return s.raw.NumInput() }

func (s *safeSQLiteStmt) Exec(args []driver.Value) (driver.Result, error) {
	//nolint:staticcheck // driver.Stmt requires Exec for interface satisfaction.
	return s.raw.Exec(args)
}

func (s *safeSQLiteStmt) Query(args []driver.Value) (driver.Rows, error) {
	//nolint:staticcheck // driver.Stmt requires Query for interface satisfaction.
	return s.raw.Query(args)
}

func (s *safeSQLiteStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e, ok := s.raw.(driver.StmtExecContext); ok {
		return e.ExecContext(context.Background(), args)
	}
	return nil, driver.ErrSkip
}

func (s *safeSQLiteStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q, ok := s.raw.(driver.StmtQueryContext); ok {
		return q.QueryContext(context.Background(), args)
	}
	return nil, driver.ErrSkip
}

func (s *safeSQLiteStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if ch, ok := s.raw.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}
