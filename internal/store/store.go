package store

import (
	"database/sql"

	_ "modernc.org/sqlite"

	"github.com/MSK998/authz-service/db"
	"github.com/MSK998/authz-service/internal/store/dql"
	"github.com/MSK998/authz-service/internal/telemetry"
	"github.com/pressly/goose/v3"
)

type Database struct {
	Db *sql.DB
	Queries *dql.Queries
}

func New(cxn string) (*Database, error) {
	// SQLite only enforces foreign keys when asked to, per connection. The
	// composite (tenant_id, ...) foreign keys are what make cross-tenant links
	// impossible, so this must be on for every connection in the pool.
	// Transactions take the write lock up front (_txlock=immediate) so the
	// read-check-write sequences behind the grant/manage rules are atomic.
	db, err := telemetry.OpenDB("sqlite", "file:"+cxn+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, err
	} 
	return &Database{
		Db: db,
		Queries: dql.New(db)}, nil
}

func (d *Database) Close() error {
	return d.Db.Close()
}

func (d *Database) Migrate() error {
	goose.SetBaseFS(db.MigrationsFS)
	if err := goose.SetDialect("sqlite"); err != nil {
		return err
	}

	return goose.Up(d.Db, "migrations")
}