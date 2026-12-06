package server_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log/global"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/MSK998/authz-service/internal/access"
	"github.com/MSK998/authz-service/internal/bootstrap"
	"github.com/MSK998/authz-service/internal/telemetry"
	"github.com/MSK998/authz-service/internal/tenancy"
)

// TestTelemetry checks what the service emits, and above all what it must
// not: the API key and subject values never appear in any span.
//
// It installs global providers and the default slog logger, so it must not
// run in parallel. The global MeterProvider and LoggerProvider delegate only
// to the first provider ever set, so this is the only test that may set them.
func TestTelemetry(t *testing.T) {
	spans := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	logs := &logRecorder{}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(logs)))
	var text bytes.Buffer
	prevTP, prevMP, prevLP, prevLog := otel.GetTracerProvider(), otel.GetMeterProvider(), global.GetLoggerProvider(), slog.Default()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	global.SetLoggerProvider(lp)
	slog.SetDefault(telemetry.NewLogger(&text))
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		global.SetLoggerProvider(prevLP)
		slog.SetDefault(prevLog)
	})

	a := newApp(t) // after the providers, so otelhttp picks them up
	key := a.rootKey()
	const secretSubject = "subject-that-must-not-leak"

	a.must(404, key, "GET", "/principles/"+secretSubject+"?q="+secretSubject, "")
	a.must(200, key, "POST", "/check", `{"subject":"`+bootstrap.RootAdmin+`","permission":"`+access.PrinciplesRead+`"}`)
	a.must(200, key, "POST", "/check", `{"subject":"`+secretSubject+`","permission":"`+access.PrinciplesRead+`"}`)
	a.must(401, "az_nope_nope", "GET", "/principles/"+secretSubject+"?q="+secretSubject, "")

	ended := spans.Ended()
	if len(ended) == 0 {
		t.Fatal("no spans recorded")
	}

	var names []string
	var sawDB bool
	for _, s := range ended {
		names = append(names, s.Name())
		if strings.HasPrefix(s.Name(), "sql.") {
			sawDB = true
			if !s.Parent().IsValid() {
				t.Errorf("db span %q has no parent", s.Name())
			}
		}
		for _, kv := range s.Attributes() {
			v := kv.Value.Emit()
			if strings.Contains(v, key) || strings.Contains(v, secretSubject) {
				t.Errorf("span %q attribute %s leaks a secret or subject: %q", s.Name(), kv.Key, v)
			}
		}
		if strings.Contains(s.Name(), secretSubject) {
			t.Errorf("span name leaks subject: %q", s.Name())
		}
	}
	if !sawDB {
		t.Errorf("no database spans; got %v", names)
	}

	server := func(name string) sdktrace.ReadOnlySpan {
		for _, s := range ended {
			if s.Name() == name && !s.Parent().IsValid() {
				return s
			}
		}
		t.Fatalf("no server span named %q; got %v", name, names)
		return nil
	}
	getSpan := server("GET /principles/{subject}")
	if v, ok := attr(getSpan.Attributes(), telemetry.AttrTenantID); !ok || v != tenancy.RootTenantID {
		t.Errorf("tenant attribute = %q, %v; want %q", v, ok, tenancy.RootTenantID)
	}
	server("POST /check")
	// The rejected request never reaches the mux, so it has no route.
	if s := server("GET"); hasAttr(s.Attributes(), telemetry.AttrTenantID) {
		t.Error("unauthenticated span carries a tenant")
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if strings.Contains(fmt.Sprintf("%+v", m.Data), secretSubject) {
				t.Errorf("metric %s leaks a subject", m.Name)
			}
		}
	}

	// Logs: one "request" record per request, linked to its server span, with
	// the route template and nothing secret.
	serverTraces := map[string]string{} // trace ID -> server span name
	for _, s := range ended {
		if !s.Parent().IsValid() {
			serverTraces[s.SpanContext().TraceID().String()] = s.Name()
		}
	}
	var requests int
	for _, r := range logs.all() {
		dump := r.Body().Emit()
		r.WalkAttributes(func(kv attribute.KeyValue) bool {
			dump += " " + string(kv.Key) + "=" + kv.Value.Emit()
			return true
		})
		if strings.Contains(dump, key) || strings.Contains(dump, secretSubject) {
			t.Errorf("log record leaks a secret or subject: %s", dump)
		}
		if r.Body().AsString() != "request" {
			continue
		}
		requests++
		if _, ok := serverTraces[r.TraceID().String()]; !ok {
			t.Errorf("request log not linked to a server span: %s", dump)
		}
	}
	if requests != 4 {
		t.Errorf("request log records = %d, want 4", requests)
	}
	out := text.String()
	if strings.Contains(out, key) || strings.Contains(out, secretSubject) {
		t.Errorf("text log leaks a secret or subject:\n%s", out)
	}
	for _, want := range []string{"http.route=/principles/{subject}", "http.route=/{redacted}", "trace_id=", "authz.tenant.id=root"} {
		if !strings.Contains(out, want) {
			t.Errorf("text log missing %q:\n%s", want, out)
		}
	}

	checks := counter(t, rm, "authz.check.decisions")
	if checks[attribute.Bool("authz.allowed", true)] != 1 || checks[attribute.Bool("authz.allowed", false)] != 1 {
		t.Errorf("check decisions = %v; want one allowed, one denied", checks)
	}
	fails := counter(t, rm, "authz.auth.failures")
	if fails[attribute.String("authz.reason", string(telemetry.AuthUnknownKey))] != 1 {
		t.Errorf("auth failures = %v; want one unknown_key", fails)
	}
}

// logRecorder is an in-memory sdklog.Exporter.
type logRecorder struct {
	mu      sync.Mutex
	records []sdklog.Record
}

func (l *logRecorder) Export(_ context.Context, rs []sdklog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range rs {
		l.records = append(l.records, r.Clone())
	}
	return nil
}

func (l *logRecorder) Shutdown(context.Context) error   { return nil }
func (l *logRecorder) ForceFlush(context.Context) error { return nil }

func (l *logRecorder) all() []sdklog.Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]sdklog.Record(nil), l.records...)
}

func attr(kvs []attribute.KeyValue, k attribute.Key) (string, bool) {
	for _, kv := range kvs {
		if kv.Key == k {
			return kv.Value.Emit(), true
		}
	}
	return "", false
}

func hasAttr(kvs []attribute.KeyValue, k attribute.Key) bool {
	_, ok := attr(kvs, k)
	return ok
}

// counter returns an Int64 sum's values keyed by their single attribute.
func counter(t *testing.T, rm metricdata.ResourceMetrics, name string) map[attribute.KeyValue]int64 {
	t.Helper()
	out := map[attribute.KeyValue]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, want Sum[int64]", name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				for _, kv := range dp.Attributes.ToSlice() {
					out[kv] += dp.Value
				}
			}
			return out
		}
	}
	t.Fatalf("metric %s not recorded", name)
	return nil
}
