package tracing

import (
	"context"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Redact wraps exp so that exported spans carry no user data: no query
// strings (the user's LogQL or PromQL, and the label values labelgate
// injects), no client addresses or user agents, no request headers, and
// no error texts, which can contain the upstream URL.
func Redact(exp sdktrace.SpanExporter) sdktrace.SpanExporter {
	return redactingExporter{exp}
}

type redactingExporter struct {
	sdktrace.SpanExporter
}

func (e redactingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		out[i] = redactedSpan{s}
	}
	return e.SpanExporter.ExportSpans(ctx, out)
}

// droppedKeys are attributes that hold user data.
var droppedKeys = map[attribute.Key]bool{
	"url.query":            true,
	"client.address":       true,
	"client.port":          true,
	"network.peer.address": true,
	"network.peer.port":    true,
	"user_agent.original":  true,
	"http.user_agent":      true,
	"http.client_ip":       true,
	"net.sock.peer.addr":   true,
}

type redactedSpan struct {
	sdktrace.ReadOnlySpan
}

func (s redactedSpan) Attributes() []attribute.KeyValue {
	return redactAttributes(s.ReadOnlySpan.Attributes())
}

func redactAttributes(in []attribute.KeyValue) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(in))
	for _, kv := range in {
		switch {
		case droppedKeys[kv.Key], strings.HasPrefix(string(kv.Key), "http.request.header."),
			strings.HasPrefix(string(kv.Key), "http.response.header."):
			continue
		case kv.Key == "url.full" || kv.Key == "http.url":
			out = append(out, attribute.String(string(kv.Key), withoutQuery(kv.Value.AsString())))
		default:
			out = append(out, kv)
		}
	}
	return out
}

func (s redactedSpan) Status() sdktrace.Status {
	st := s.ReadOnlySpan.Status()
	if st.Code == codes.Error {
		st.Description = "error"
	}
	return st
}

// Events drops the attributes of events, such as exception messages.
func (s redactedSpan) Events() []sdktrace.Event {
	events := s.ReadOnlySpan.Events()
	out := make([]sdktrace.Event, len(events))
	for i, e := range events {
		e.Attributes = nil
		out[i] = e
	}
	return out
}

func withoutQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.User = "", false, "", nil
	return u.String()
}
