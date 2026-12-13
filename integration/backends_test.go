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
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logFile.Name())
			t.Logf("%s log (last 4000 bytes):\n%s", name, tail(out, 4000))
		}
	})
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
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

// startLoki starts Loki 4 with auth and label-based access control.
func startLoki(t *testing.T) string {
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
querier:
  multi_tenant_queries_enabled: true
pattern_ingester:
  enabled: true
  flush_check_period: 1s
`, httpPort, grpcPort, dir)
	path := filepath.Join(dir, "loki.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", httpPort)
	startProcess(t, "loki", dir, base+"/ready", bin, "-config.file="+path)
	return base
}

// startPrometheus starts Prometheus with the remote-write receiver and no
// scrape targets, so the test controls every series.
func startPrometheus(t *testing.T) string {
	t.Helper()
	bin := binary(t, "PROMETHEUS_BINARY", "prometheus")
	dir := t.TempDir()
	path := filepath.Join(dir, "prometheus.yml")
	if err := os.WriteFile(path, []byte("global: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	startProcess(t, "prometheus", dir, "http://"+addr+"/-/ready", bin,
		"--config.file="+path,
		"--storage.tsdb.path="+filepath.Join(dir, "data"),
		"--web.listen-address="+addr,
		"--web.enable-remote-write-receiver",
		"--log.level=warn",
	)
	return "http://" + addr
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

// pushMetrics remote-writes one sample per series to Prometheus.
func pushMetrics(t *testing.T, promURL string, series ...map[string]string) {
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
	data, err := wr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, promURL+"/api/v1/write", bytes.NewReader(snappy.Encode(nil, data)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	expectStatus(t, req, http.StatusNoContent)
}

func expectStatus(t *testing.T, req *http.Request, want int) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: status %d, want %d: %s", req.Method, req.URL, resp.StatusCode, want, out)
	}
}
