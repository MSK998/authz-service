package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Span attribute keys for the authenticated caller.
const (
	AttrTenantID = attribute.Key("authz.tenant.id")
	AttrKeyID    = attribute.Key("authz.key.id")
)

// HTTPHandler wraps the whole application in a server span, the standard
// HTTP server metrics and a one-line request log. Put it outermost (outside
// authentication) so rejected requests are measured and logged too.
//
// Paths carry subjects (/principles/{subject}), so the concrete path never
// reaches telemetry: span names are "METHOD /route/{pattern}" once a route
// matches and just "METHOD" otherwise, and url.path is replaced with the
// route, or redactedPath when none matched. No request or response headers
// are captured, and the query string is redacted.
func HTTPHandler(next http.Handler) http.Handler {
	return otelhttp.NewHandler(logRequests(redactPath(next)), "authz",
		otelhttp.WithRouteTracking(),
	)
}

// Routes records the matched ServeMux pattern on the server span and metrics.
// Wrap the mux directly with it: middleware between HTTPHandler and the mux
// copies the request, so the outer handler cannot see the pattern otherwise.
func Routes(mux http.Handler) http.Handler {
	return otelhttp.RouteMiddleware(routePath(mux))
}

// redactedPath stands in for url.path on requests that matched no route
// (including every request rejected by authentication).
const redactedPath = "/{redacted}"

// redactPath overwrites the url.path (and url.query, which any caller can
// fill with anything) that otelhttp set at span start.
func redactPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		span := trace.SpanFromContext(r.Context())
		span.SetAttributes(urlPath.String(redactedPath))
		if r.URL.RawQuery != "" {
			span.SetAttributes(urlQuery.String("{redacted}"))
		}
		next.ServeHTTP(w, r)
	})
}

// routePath sets url.path to the matched route template, which is as much of
// the path as is safe to keep.
func routePath(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if i := strings.IndexByte(r.Pattern, '/'); i >= 0 {
				route := r.Pattern[i:]
				trace.SpanFromContext(r.Context()).SetAttributes(urlPath.String(route))
				if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
					info.route = route
				}
			}
		}()
		mux.ServeHTTP(w, r)
	})
}

const (
	urlPath  = attribute.Key("url.path")
	urlQuery = attribute.Key("url.query")
)

// AnnotateCaller records who an authenticated request belongs to on the
// current span. Never pass the key secret or the subject.
func AnnotateCaller(ctx context.Context, tenantID, keyID string) {
	trace.SpanFromContext(ctx).SetAttributes(
		AttrTenantID.String(tenantID),
		AttrKeyID.String(keyID),
	)
	if info, ok := ctx.Value(reqInfoKey{}).(*reqInfo); ok {
		info.tenantID, info.keyID = tenantID, keyID
	}
}

// reqInfo collects what inner middleware learns about a request (route,
// caller) for the request log. Inner middleware fills it in on the request's
// own goroutine before logRequests reads it, so it needs no lock.
type reqInfo struct{ route, tenantID, keyID string }

type reqInfoKey struct{}

// logRequests writes one record per request through slog.Default(), with the
// request context so the record carries the trace and span IDs. It logs the
// route template, never the concrete path or query.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &reqInfo{}
		ctx := context.WithValue(r.Context(), reqInfoKey{}, info)
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r.WithContext(ctx))

		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		route := info.route
		if route == "" {
			route = redactedPath
		}
		attrs := []slog.Attr{
			slog.String("http.request.method", r.Method),
			slog.String("http.route", route),
			slog.Int("http.response.status_code", status),
			slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
		}
		if info.tenantID != "" {
			attrs = append(attrs,
				slog.String(string(AttrTenantID), info.tenantID),
				slog.String(string(AttrKeyID), info.keyID),
			)
		}
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		slog.Default().LogAttrs(ctx, level, "request", attrs...)
	})
}

// statusWriter records the response status. Unwrap keeps
// http.ResponseController (flush, deadlines) working through it.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
