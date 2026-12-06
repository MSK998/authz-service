package telemetry

import (
	"context"
	"io"
	"log/slog"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/trace"
)

// NewLogger returns the service logger. Every record goes to two places:
//
//   - w, as logfmt text, with trace_id and span_id added when the record was
//     logged with a context inside a trace (so scraped container logs can
//     still be joined to traces);
//   - the global OpenTelemetry LoggerProvider, which exports over OTLP when
//     Setup enabled logs and is a no-op otherwise. The bridge attaches the
//     trace context itself.
//
// Log with the request context (slog.InfoContext, LogAttrs(ctx, ...)) to get
// the trace link. Anything logged here may leave the process: never log API
// keys, request bodies or subjects.
func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewMultiHandler(
		traceIDs{slog.NewTextHandler(w, nil)},
		otelslog.NewHandler(instrumentationName),
	))
}

// traceIDs adds the current trace and span IDs to each record.
type traceIDs struct{ slog.Handler }

func (h traceIDs) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDs) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDs{h.Handler.WithAttrs(attrs)}
}

func (h traceIDs) WithGroup(name string) slog.Handler {
	return traceIDs{h.Handler.WithGroup(name)}
}
