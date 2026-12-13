package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/guettli/labelgate/internal/tracing"
)

const testTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"

func tracedRequest(t *testing.T, h http.Handler, token string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/prometheus/api/v1/query?query=secret_metric", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Traceparent", "00-"+testTraceID+"-00f067aa0ba902b7-01")
	r.Header.Set("User-Agent", "secret-agent")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestTracing(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(tracing.Redact(exp))))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	// Restoring the previous globals does not work: they are delegates
	// that keep what was set. Set no-ops, as without tracing.
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator())
	})

	iss, up, h := newGateway(t)
	if w := tracedRequest(t, h, iss.Token(t, "alice", "team-a")); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	get(h, "/healthz", "")

	// The upstream continues the client's trace, with labelgate's client
	// span as parent.
	tp := up.last.Header.Get("Traceparent")
	if len(tp) != 55 || tp[3:35] != testTraceID || tp[36:52] == "00f067aa0ba902b7" {
		t.Errorf("upstream traceparent %q", tp)
	}
	spans := exp.GetSpans().Snapshots()
	names := map[string]bool{}
	for _, s := range spans {
		names[s.Name()] = true
		if s.SpanContext().TraceID().String() != testTraceID {
			t.Errorf("span %s in trace %s", s.Name(), s.SpanContext().TraceID())
		}
		// No user data in exported spans.
		dump := fmt.Sprint(s.Attributes(), s.Status(), s.Events())
		for _, secret := range []string{"secret_metric", "system", "secret-agent", "alice"} {
			if strings.Contains(dump, secret) {
				t.Errorf("span %s contains %q: %s", s.Name(), secret, dump)
			}
		}
	}
	if len(spans) != 2 || !names["GET prometheus"] {
		t.Errorf("spans %v", names)
	}
}

// Without tracing, the client's trace context reaches the upstream as is.
func TestTraceparentWithoutTracing(t *testing.T) {
	iss, up, h := newGateway(t)
	tracedRequest(t, h, iss.Token(t, "alice", "team-a"))
	if tp := up.last.Header.Get("Traceparent"); tp != "00-"+testTraceID+"-00f067aa0ba902b7-01" {
		t.Errorf("traceparent %q", tp)
	}
}

func TestSpanMethod(t *testing.T) {
	if spanMethod("GET") != "GET" || spanMethod("FOO") != "_OTHER" {
		t.Error("spanMethod")
	}
}
