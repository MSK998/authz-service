package telemetry

import (
	"context"
	"database/sql"
	"database/sql/driver"

	"github.com/XSAM/otelsql"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// OpenDB opens a database/sql handle whose queries produce spans and metrics.
// The DSN is passed to the driver unchanged.
//
// Spans record the parameterised query text, never argument values. Spans are
// only created inside an existing trace, so startup work such as migrations
// does not emit a root span per statement.
func OpenDB(driverName, dsn string) (*sql.DB, error) {
	opts := []otelsql.Option{
		otelsql.WithAttributes(attribute.String("db.system.name", driverName)),
		otelsql.WithSpanOptions(otelsql.SpanOptions{
			OmitConnResetSession: true,
			OmitConnectorConnect: true,
			OmitRows:             true,
			SpanFilter: func(ctx context.Context, _ otelsql.Method, _ string, _ []driver.NamedValue) bool {
				return trace.SpanContextFromContext(ctx).IsValid()
			},
		}),
	}
	db, err := otelsql.Open(driverName, dsn, opts...)
	if err != nil {
		return nil, err
	}
	// Connection-pool gauges (open, idle, wait time). The registration lives
	// as long as the process; a failure here only loses those gauges.
	_, _ = otelsql.RegisterDBStatsMetrics(db, opts...)
	return db, nil
}
