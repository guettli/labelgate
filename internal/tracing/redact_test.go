package tracing

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestRedact(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(Redact(exp)))
	_, span := tp.Tracer("t").Start(context.Background(), "op")
	span.SetAttributes(
		attribute.String("url.query", "query=secret"),
		// Built, so that no credential-like URL is in the source.
		attribute.String("url.full", (&url.URL{
			Scheme: "http", User: url.UserPassword("user", "pw"), Host: "mimir:8080",
			Path: "/api/v1/query", RawQuery: "query=secret", Fragment: "x",
		}).String()),
		attribute.String("url.path", "/api/v1/query"),
		attribute.String("client.address", "10.0.0.1"),
		attribute.String("user_agent.original", "agent"),
		attribute.StringSlice("http.request.header.authorization", []string{"Bearer x"}),
		attribute.String("http.url", "::not a url"),
	)
	span.RecordError(errors.New(`Get "http://mimir/api/v1/query?query=secret": refused`))
	span.SetStatus(codes.Error, `Get "http://mimir/api/v1/query?query=secret": refused`)
	span.End()

	s := exp.GetSpans().Snapshots()[0]
	dump := fmt.Sprint(s.Attributes(), s.Status(), s.Events())
	for _, secret := range []string{"secret", "10.0.0.1", "agent", "Bearer", "pw", "#x"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%q in %s", secret, dump)
		}
	}
	attrs := map[attribute.Key]string{}
	for _, kv := range s.Attributes() {
		attrs[kv.Key] = kv.Value.String()
	}
	if attrs["url.full"] != "http://mimir:8080/api/v1/query" || attrs["url.path"] != "/api/v1/query" {
		t.Errorf("attributes %v", attrs)
	}
	if s.Status().Code != codes.Error || len(s.Events()) != 1 {
		t.Errorf("status %v, events %v", s.Status(), s.Events())
	}
}
