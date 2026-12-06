// Package telemetry sets up OpenTelemetry tracing and metrics for the service
// and holds the instrumentation helpers the rest of the code uses.
//
// Configuration comes from the standard OTEL_* environment variables. Export
// is opt-in: unless an OTLP endpoint is configured, Setup leaves the global
// no-op providers in place, so tests, the bootstrap command and local runs
// without a collector produce no telemetry and no export errors.
//
// What must never reach telemetry: the X-API-Key header, request bodies, and
// subject values. Tenant and key IDs are not secret and may be recorded on
// spans; metrics carry no tenant or subject (unbounded cardinality).
//
// This package imports nothing internal.
package telemetry

import (
	"context"
	"errors"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
)

// ServiceName is the default service.name; OTEL_SERVICE_NAME overrides it.
const ServiceName = "authz-service"

// instrumentationName names the meter and logger this package hands out.
const instrumentationName = "github.com/MSK998/authz-service"

// Shutdown flushes and stops the providers Setup installed.
type Shutdown func(context.Context) error

// Setup installs the global propagator and, for each signal whose export is
// configured, an OTLP trace, metric or log provider. Call the returned
// Shutdown before exit so buffered telemetry is flushed; it is safe to call
// when export is disabled.
func Setup(ctx context.Context) (Shutdown, error) {
	// Propagation is set unconditionally: incoming trace context is still
	// honoured (and forwarded) even when this process exports nothing.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))

	traces, metrics, logs := signalEnabled("TRACES"), signalEnabled("METRICS"), signalEnabled("LOGS")
	if !traces && !metrics && !logs {
		return func(context.Context) error { return nil }, nil
	}

	res, err := newResource(ctx)
	if err != nil {
		return nil, err
	}

	// Each signal is built only when its endpoint (or the shared one) is set,
	// so a traces-only config does not spray metric exports at localhost.
	// The exporters read OTEL_EXPORTER_OTLP_* (endpoint, headers, TLS,
	// timeout) themselves.
	var shutdowns []Shutdown
	shutdown := func(ctx context.Context) error {
		var errs []error
		for _, s := range shutdowns {
			errs = append(errs, s(ctx))
		}
		return errors.Join(errs...)
	}

	if traces {
		exp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, errors.Join(err, shutdown(ctx))
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithBatcher(exp),
			// Sampler honours OTEL_TRACES_SAMPLER / _ARG; defaults to
			// parentbased_always_on.
		)
		otel.SetTracerProvider(tp)
		shutdowns = append(shutdowns, tp.Shutdown)
	}
	if metrics {
		exp, err := otlpmetrichttp.New(ctx)
		if err != nil {
			return nil, errors.Join(err, shutdown(ctx))
		}
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)),
		)
		otel.SetMeterProvider(mp)
		shutdowns = append(shutdowns, mp.Shutdown)
	}
	if logs {
		exp, err := otlploghttp.New(ctx)
		if err != nil {
			return nil, errors.Join(err, shutdown(ctx))
		}
		lp := sdklog.NewLoggerProvider(
			sdklog.WithResource(res),
			sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)),
		)
		global.SetLoggerProvider(lp)
		shutdowns = append(shutdowns, lp.Shutdown)
	}
	return shutdown, nil
}

// Enabled reports whether the environment asks for any telemetry export.
func Enabled() bool {
	return signalEnabled("TRACES") || signalEnabled("METRICS") || signalEnabled("LOGS")
}

// signalEnabled reports whether one signal ("TRACES", "METRICS" or "LOGS") should be
// exported: the SDK is not disabled and the shared or per-signal OTLP
// endpoint is set.
func signalEnabled(signal string) bool {
	if v, err := strconv.ParseBool(os.Getenv("OTEL_SDK_DISABLED")); err == nil && v {
		return false
	}
	for _, k := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_" + signal + "_ENDPOINT",
	} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

// newResource describes this process. resource.New (rather than merging with
// resource.Default) avoids schema-URL conflicts between semconv versions.
// OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES are applied after the
// defaults, so they win.
func newResource(ctx context.Context) (*resource.Resource, error) {
	return resource.New(ctx,
		resource.WithSchemaURL(semconv.SchemaURL),
		resource.WithAttributes(
			semconv.ServiceName(ServiceName),
			semconv.ServiceVersion(version()),
		),
		resource.WithTelemetrySDK(),
		resource.WithHost(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
		resource.WithFromEnv(),
	)
}

// version is the module version, or the VCS revision for a local build.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			return s.Value[:12]
		}
	}
	return "devel"
}
