package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunCheck(t *testing.T) {
	if err := run([]string{"-check", "-config", "../../labelgate.example.yaml"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-check", "-config", "missing.yaml"}); err == nil {
		t.Fatal("missing config: no error")
	}
	if err := run([]string{"-version"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-unknown-flag"}); err == nil {
		t.Fatal("unknown flag: no error")
	}
}

func TestRunFailsWithoutIssuer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	cfg := "listen: 127.0.0.1:0\nauth: {issuer: 'http://127.0.0.1:1', audience: x}\npolicy: {label: s, admin_groups: [a]}\nprometheus: {url: 'http://x'}\n"
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-config", p}); err == nil {
		t.Fatal("no error")
	}
}
