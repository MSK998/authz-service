package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Instruments are created against the global MeterProvider, which delegates
// to whatever Setup installs later, so creating them at init is fine.
var (
	meter = otel.Meter(instrumentationName)

	checkDecisions = must(meter.Int64Counter("authz.check.decisions",
		metric.WithDescription("Permission check decisions, by outcome."),
		metric.WithUnit("{decision}"),
	))
	authFailures = must(meter.Int64Counter("authz.auth.failures",
		metric.WithDescription("Rejected API-key authentications, by internal reason."),
		metric.WithUnit("{request}"),
	))
)

// AuthFailure is why authentication rejected a request. It is for operators
// only: every reason produces the same 401 to the caller.
type AuthFailure string

const (
	AuthMalformed  AuthFailure = "malformed"   // missing or unparseable key
	AuthUnknownKey AuthFailure = "unknown_key" // no key with that ID
	AuthBadSecret  AuthFailure = "bad_secret"  // ID exists, secret wrong
	AuthRevoked    AuthFailure = "revoked"     // correct key, but revoked
	AuthError      AuthFailure = "error"       // storage failure (500)
)

// RecordCheck counts one /check decision.
func RecordCheck(ctx context.Context, allowed bool) {
	checkDecisions.Add(ctx, 1, metric.WithAttributes(attribute.Bool("authz.allowed", allowed)))
}

// RecordAuthFailure counts one rejected authentication.
func RecordAuthFailure(ctx context.Context, reason AuthFailure) {
	authFailures.Add(ctx, 1, metric.WithAttributes(attribute.String("authz.reason", string(reason))))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
