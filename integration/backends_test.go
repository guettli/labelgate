//go:build integration

// Package integration runs labelgate against real Loki and Prometheus
// processes. The binaries come from PATH (mise installs the pinned versions)
// or from LOKI_BINARY / PROMETHEUS_BINARY. A missing binary fails the test:
// silently skipping would make a green run meaningless.
package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
)

func binary(t *testing.T, env, name string) string {
	t.Helper()
	if p := os.Getenv(env); p != "" {
		return p
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s not found: install it with `mise install` or set %s", name, env)
	}
	return p
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// startProcess runs bin in dir and waits until readyURL answers 200.
func startProcess(t *testing.T, name, dir, readyURL string, bin string, args ...string) {
	t.Helper()
	logFile, err := os.Create(filepath.Join(dir, name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir // Loki writes files to its working directory
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		waitErr := <-exited // "signal: killed" after Kill
		_ = logFile.Close()
		if t.Failed() {
			t.Logf("%s exit: %v", name, waitErr)
			out, _ := os.ReadFile(logFile.Name())
			t.Logf("%s log (last 4000 bytes):\n%s", name, tail(out, 4000))
		}
	})
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			exited <- err // for the cleanup
			t.Fatalf("%s exited before it was ready: %v", name, err)
		default:
		}
		resp, err := http.Get(readyURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", name)
}

func tail(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

// lokiOptions are extra YAML lines, indented by two spaces, appended to
// sections of the Loki configuration.
type lokiOptions struct {
	limits     string // limits_config
	queryRange string // query_range
}

// startLoki starts Loki 4 with auth and label-based access control.
func startLoki(t *testing.T, opts lokiOptions) string {
	t.Helper()
	bin := binary(t, "LOKI_BINARY", "loki")
	dir := t.TempDir()
	httpPort, grpcPort := freePort(t), freePort(t)
	cfg := fmt.Sprintf(`auth_enabled: true
lbac:
  enabled: true
server:
  http_listen_address: 127.0.0.1
  http_listen_port: %d
  grpc_listen_address: 127.0.0.1
  grpc_listen_port: %d
  log_level: warn
common:
  path_prefix: %[3]s
  replication_factor: 1
  instance_addr: 127.0.0.1
  ring:
    kvstore:
      store: inmemory
  storage:
    filesystem:
      chunks_directory: %[3]s/chunks
      rules_directory: %[3]s/rules
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
limits_config:
  volume_enabled: true
%[4]s
query_range:
  align_queries_with_step: false
%[5]s
querier:
  multi_tenant_queries_enabled: true
pattern_ingester:
  enabled: true
  flush_check_period: 1s
`, httpPort, grpcPort, dir, opts.limits, opts.queryRange)
	path := filepath.Join(dir, "loki.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	startProcess(t, "loki", dir, base+"/ready", bin, "-config.file="+path)
	return base
}

// startPrometheus starts Prometheus with the remote-write receiver. It
// scrapes one target that exposes the same series as testSeries: Prometheus
// keeps metric metadata only from scrapes, not from remote write. It returns
// the base URL and the TSDB directory.
func startPrometheus(t *testing.T, globalConfig string) (string, string) {
	t.Helper()
	bin := binary(t, "PROMETHEUS_BINARY", "prometheus")
	dir := t.TempDir()
	// The scraped series get an "instance" label, so every test series
	// exists twice: written and scraped. Tests compare sets of systems,
	// not counts or sums.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, exposition(testSeries))
	}))
	t.Cleanup(target.Close)
	cfg := "global: " + globalConfig + `
scrape_configs:
  - job_name: it
    honor_labels: true
    scrape_interval: 1s
    static_configs:
      - targets: ["` + strings.TrimPrefix(target.URL, "http://") + `"]
`
	path := filepath.Join(dir, "prometheus.yml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	data := filepath.Join(dir, "data")
	startProcess(t, "prometheus", dir, "http://"+addr+"/-/ready", bin,
		"--config.file="+path,
		"--storage.tsdb.path="+data,
		"--web.listen-address="+addr,
		"--web.enable-remote-write-receiver",
		"--log.level=warn",
	)
	return "http://" + addr, data
}

// startThanos starts Prometheus, a Thanos sidecar next to it and Thanos
// Query in front of the sidecar. It returns Prometheus' URL (to write to)
// and Thanos Query's URL (to read from).
func startThanos(t *testing.T) (string, string) {
	t.Helper()
	bin := binary(t, "THANOS_BINARY", "thanos")
	// The sidecar requires external labels that identify the Prometheus.
	promURL, data := startPrometheus(t, "{external_labels: {replica: r0}}")
	dir := t.TempDir()
	sidecarGRPC := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	sidecarHTTP := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	startProcess(t, "thanos-sidecar", dir, "http://"+sidecarHTTP+"/-/ready", bin, "sidecar",
		"--prometheus.url="+promURL,
		"--tsdb.path="+data,
		"--grpc-address="+sidecarGRPC,
		"--http-address="+sidecarHTTP,
		"--log.level=warn",
	)
	queryHTTP := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	startProcess(t, "thanos-query", dir, "http://"+queryHTTP+"/-/ready", bin, "query",
		"--endpoint="+sidecarGRPC,
		"--http-address="+queryHTTP,
		fmt.Sprintf("--grpc-address=127.0.0.1:%d", freePort(t)),
		"--log.level=warn",
	)
	return promURL, "http://" + queryHTTP
}

// startMimir starts Mimir as a single binary with multi-tenancy. It returns
// the base URL; writes go to /api/v1/push, reads to /prometheus.
func startMimir(t *testing.T) string {
	t.Helper()
	bin := binary(t, "MIMIR_BINARY", "mimir")
	dir := t.TempDir()
	httpPort, grpcPort := freePort(t), freePort(t)
	cfg := fmt.Sprintf(`target: all
multitenancy_enabled: true
tenant_federation:
  enabled: true
server:
  http_listen_address: 127.0.0.1
  http_listen_port: %d
  grpc_listen_address: 127.0.0.1
  grpc_listen_port: %d
  log_level: warn
common:
  storage:
    backend: filesystem
    filesystem:
      dir: %[3]s/data
blocks_storage:
  storage_prefix: blocks
  tsdb:
    dir: %[3]s/tsdb
  bucket_store:
    sync_dir: %[3]s/tsdb-sync
ingester:
  ring:
    instance_addr: 127.0.0.1
    replication_factor: 1
    kvstore:
      store: inmemory
distributor:
  ring:
    instance_addr: 127.0.0.1
    kvstore:
      store: inmemory
store_gateway:
  sharding_ring:
    instance_addr: 127.0.0.1
    replication_factor: 1
    kvstore:
      store: inmemory
compactor:
  data_dir: %[3]s/compactor
  sharding_ring:
    instance_addr: 127.0.0.1
    kvstore:
      store: inmemory
ruler:
  ring:
    instance_addr: 127.0.0.1
    kvstore:
      store: inmemory
frontend:
  # Without it the frontend advertises the host's IP, where nothing listens.
  address: 127.0.0.1
ruler_storage:
  backend: local
  local:
    directory: %[3]s/rules
`, httpPort, grpcPort, dir)
	if err := os.MkdirAll(filepath.Join(dir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mimir.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	startProcess(t, "mimir", dir, base+"/ready", bin, "-config.file="+path)
	return base
}

// pushLogs writes count lines for each system value into a Loki tenant.
func pushLogs(t *testing.T, lokiURL, tenant, job string, count int, systems ...string) {
	t.Helper()
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	var body struct {
		Streams []stream `json:"streams"`
	}
	now := time.Now().UnixNano()
	for _, s := range systems {
		st := stream{Stream: map[string]string{"job": job, "system": s}}
		for i := range count {
			line := "level=info msg=ok system=" + s
			if s == "c" {
				line = "level=warn msg=login password=hunter2 system=c"
			}
			st.Values = append(st.Values, [2]string{strconv.FormatInt(now-int64(count-i)*int64(time.Millisecond), 10), line})
		}
		body.Streams = append(body.Streams, st)
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, lokiURL+"/loki/api/v1/push", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scope-OrgID", tenant)
	expectStatus(t, req, http.StatusNoContent)
}

// exposition returns series in the Prometheus text format, with a TYPE
// and HELP line per metric.
func exposition(series []map[string]string) string {
	var b strings.Builder
	for _, name := range metricNames(series) {
		fmt.Fprintf(&b, "# HELP %s help of %[1]s\n# TYPE %[1]s counter\n", name)
		for _, s := range series {
			if s["__name__"] != name {
				continue
			}
			var ls []string
			for k, v := range s {
				if k != "__name__" {
					ls = append(ls, fmt.Sprintf("%s=%q", k, v))
				}
			}
			slices.Sort(ls)
			fmt.Fprintf(&b, "%s{%s} 1\n", name, strings.Join(ls, ","))
		}
	}
	return b.String()
}

func metricNames(series []map[string]string) []string {
	var names []string
	for _, s := range series {
		names = append(names, s["__name__"])
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// pushMetrics remote-writes one sample per series to writeURL. tenant is
// sent as X-Scope-OrgID if not empty.
func pushMetrics(t *testing.T, writeURL, tenant string, series ...map[string]string) {
	t.Helper()
	ts := time.Now().UnixMilli()
	var wr prompb.WriteRequest
	for _, s := range series {
		var ls []prompb.Label
		for k, v := range s {
			ls = append(ls, prompb.Label{Name: k, Value: v})
		}
		// Remote write requires labels sorted by name.
		slices.SortFunc(ls, func(a, b prompb.Label) int { return strings.Compare(a.Name, b.Name) })
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Labels:  ls,
			Samples: []prompb.Sample{{Value: 1, Timestamp: ts}},
		})
	}
	// Metadata of each metric, for the backends that store it from
	// remote write.
	for _, name := range metricNames(series) {
		wr.Metadata = append(wr.Metadata, prompb.MetricMetadata{
			Type: prompb.MetricMetadata_COUNTER, MetricFamilyName: name, Help: "help of " + name,
		})
	}
	data, err := wr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, writeURL, bytes.NewReader(snappy.Encode(nil, data)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	if tenant != "" {
		req.Header.Set("X-Scope-OrgID", tenant)
	}
	// Prometheus answers 204, Mimir 200.
	expectStatus(t, req, 0)
}

// expectStatus sends req and fails unless the status is want, or any 2xx
// status if want is 0.
func expectStatus(t *testing.T, req *http.Request, want int) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	if want == 0 && resp.StatusCode/100 == 2 {
		return
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s: status %d, want %d: %s", req.Method, req.URL, resp.StatusCode, want, out)
	}
}
