package gateway

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/guettli/labelgate/internal/auth"
	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/testoidc"
)

func gatewayWith(t *testing.T, iss *testoidc.Issuer, upstreamURL, extra string) http.Handler {
	t.Helper()
	cfg, err := config.Parse([]byte(`
auth: {issuer: "` + iss.URL + `", audience: ` + testoidc.Audience + `}
policy: {label: system, groups: {team-a: [a]}}
prometheus: {url: "` + upstreamURL + `"}
` + extra))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(context.Background(), cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(cfg, authn)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPerUserLimit(t *testing.T) {
	iss := testoidc.New(t)
	arrived := make(chan struct{}, 10)
	unblock := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-unblock
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	t.Cleanup(up.Close)
	h := gatewayWith(t, iss, up.URL, "limits: {max_in_flight_per_user: 1, max_waiting_per_user: 1}\n")
	alice := iss.Token(t, "alice", "team-a")

	var wg sync.WaitGroup
	codes := make(chan int, 2)
	send := func() {
		defer wg.Done()
		codes <- get(h, "/prometheus/api/v1/query?query=up", alice).Code
	}
	wg.Add(1)
	go send()
	<-arrived // the first is in flight
	wg.Add(1)
	go send() // the second waits
	waitUntil(t, func() bool {
		return strings.Contains(get(h, "/metrics", "").Body.String(), "labelgate_user_requests_waiting 1")
	})

	if w := get(h, "/prometheus/api/v1/query?query=up", alice); w.Code != http.StatusTooManyRequests {
		t.Errorf("third: status %d", w.Code)
	}
	close(unblock)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Errorf("status %d", c)
		}
	}
	body := get(h, "/metrics", "").Body.String()
	for _, want := range []string{
		`labelgate_user_limited_total{result="too_many_waiting"} 1`,
		`labelgate_user_limited_total{result="waited"} 1`,
		`labelgate_user_requests_waiting 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestLogQueries(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	iss := testoidc.New(t)
	up := newUpstream(t)
	alice := iss.Token(t, "alice", "team-a")

	h := gatewayWith(t, iss, up.srv.URL, "")
	get(h, "/prometheus/api/v1/query?query=secret_metric", alice)
	if strings.Contains(buf.String(), "secret_metric") {
		t.Errorf("query logged without log_queries: %s", buf.String())
	}

	buf.Reset()
	h = gatewayWith(t, iss, up.srv.URL, "log_queries: true\nmax_request_body_bytes: 16\n")
	get(h, "/prometheus/api/v1/query?query=my_metric", alice)
	if !strings.Contains(buf.String(), `"params":{"query":["my_metric"]}`) {
		t.Errorf("query not logged: %s", buf.String())
	}

	// A body over the limit ends the request, it is not forwarded with
	// an empty form.
	before := up.count
	r := httptest.NewRequest(http.MethodPost, "/prometheus/api/v1/query", strings.NewReader("query="+strings.Repeat("x", 100)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+alice)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || up.count != before {
		t.Errorf("status %d, forwarded %d", w.Code, up.count-before)
	}
}
