package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestTracing(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	iss, up, h := newGateway(t)
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	r := httptest.NewRequest(http.MethodGet, "/prometheus/api/v1/query?query=up", nil)
	r.Header.Set("Authorization", "Bearer "+iss.Token(t, "alice", "team-a"))
	r.Header.Set("Traceparent", "00-"+traceID+"-00f067aa0ba902b7-01")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}

	// The upstream continues the client's trace, with labelgate's client
	// span as parent.
	tp := up.last.Header.Get("Traceparent")
	if len(tp) != 55 || tp[3:35] != traceID || tp[36:52] == "00f067aa0ba902b7" {
		t.Errorf("upstream traceparent %q", tp)
	}
	var names []string
	for _, s := range rec.Ended() {
		names = append(names, s.Name())
		if s.SpanContext().TraceID().String() != traceID {
			t.Errorf("span %s in trace %s", s.Name(), s.SpanContext().TraceID())
		}
	}
	if len(names) != 2 || names[1] != "GET prometheus" {
		t.Errorf("spans %v", names)
	}
}
