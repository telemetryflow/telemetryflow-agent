// Additional coverage for log-tail, pprof, TLS probe and env-allowlist paths.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"context"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/telemetryflow/telemetryflow-agent/internal/config"
	"go.uber.org/zap"
)

func TestCollectLogs_TailAndScrub(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "agent.log")
	content := "start\nleaked tfs_logsecretvalue12345 here\nend\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Logging.File = logPath
	b := flare.NewBuilder(cfg, zap.NewNop())

	sw, staging := newSW(t, b, "logs")
	if err := b.CollectLogsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectLogs: %v", err)
	}
	out := readFileOrEmpty(t, staging, "logs/agent.log.tail")
	if out == "" {
		t.Fatal("expected log tail file")
	}
	if strings.Contains(out, "tfs_logsecretvalue12345") {
		t.Errorf("secret leaked into log tail: %q", out)
	}
	if !strings.Contains(out, "end") {
		t.Errorf("log tail missing content: %q", out)
	}
}

func TestCollectLogs_StdoutNote(t *testing.T) {
	cfg := &config.Config{} // no Logging.File
	b := flare.NewBuilder(cfg, zap.NewNop())
	sw, staging := newSW(t, b, "logs")
	if err := b.CollectLogsForTest(context.Background(), sw); err != nil {
		t.Fatal(err)
	}
	if readFileOrEmpty(t, staging, "logs/agent.log.tail") != "" {
		t.Error("expected no tail file when logging.file unset")
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a stdout note")
	}
}

func TestTailFileBoundedToSuffix(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.log")
	content := "line1\nline2\nline3\nline4\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := flare.TailFileForTest(p, 8)
	if err != nil {
		t.Fatalf("flare.TailFileForTest: %v", err)
	}
	if int64(len(out)) > 8 {
		t.Errorf("tail exceeded max: %d bytes", len(out))
	}
	if !strings.HasSuffix(content, string(out)) {
		t.Errorf("tail %q is not a suffix of content", out)
	}
}

func TestCollectPprof_Enabled(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/heap") {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0x1f, 0x8b, 0x08, 0x00}) // gzip magic — binary heap profile
			return
		}
		_, _ = w.Write([]byte("goroutine profile: total 7\n1 @ 0x1\n"))
	}))
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "pprof")
	if err := b.CollectPprofForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectPprof: %v", err)
	}
	if out := readFileOrEmpty(t, staging, "pprof/goroutines.txt"); !strings.Contains(out, "goroutine profile") {
		t.Errorf("goroutine dump missing: %q", out)
	}
	if out := readFileOrEmpty(t, staging, "pprof/heap.pprof"); out == "" {
		t.Error("expected heap.pprof to be captured")
	}
}

func TestCollectPprof_Disabled(t *testing.T) {
	b := flare.NewBuilder(&config.Config{}, zap.NewNop())
	sw, staging := newSW(t, b, "pprof")
	if err := b.CollectPprofForTest(context.Background(), sw); err != nil {
		t.Fatal(err)
	}
	if readFileOrEmpty(t, staging, "pprof/goroutines.txt") != "" {
		t.Error("expected no pprof file when API disabled")
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a note when pprof unavailable")
	}
}

func TestConnectivityTLSProbeRecordsHandshake(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()

	cfg := &config.Config{}
	cfg.TelemetryFlow.Endpoint = ts.URL // https://127.0.0.1:port
	b := flare.NewBuilder(cfg, zap.NewNop())

	sw, staging := newSW(t, b, "connectivity")
	if err := b.CollectConnectivityForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectConnectivity: %v", err)
	}
	out := readFileOrEmpty(t, staging, "connectivity/endpoint-probe.json")
	// Self-signed httptest cert is not in the trust store, so the verifying
	// handshake records a TLS error (the whole point of the probe).
	if !strings.Contains(out, `"tls"`) {
		t.Errorf("probe did not attempt TLS: %q", out)
	}
	if !strings.Contains(out, "tls_error") {
		t.Errorf("expected verifying handshake to record an error: %q", out)
	}
}

func TestSchemeDefaultPort(t *testing.T) {
	cases := map[string]string{"http": "80", "https": "443", "grpc": "4317", "": "4317"}
	for scheme, want := range cases {
		if got := flare.SchemeDefaultPortForTest(scheme); got != want {
			t.Errorf("flare.SchemeDefaultPortForTest(%q) = %q, want %q", scheme, got, want)
		}
	}
}

func TestEnvAllowlistDump(t *testing.T) {
	t.Setenv("TFO_LOG_LEVEL", "debug")
	t.Setenv("TFO_SECRET_THING", "should-not-show")
	out := flare.EnvAllowlistDumpForTest()
	if !strings.Contains(out, "TFO_LOG_LEVEL=debug") {
		t.Errorf("allowlisted value should be shown: %q", out)
	}
	if strings.Contains(out, "should-not-show") {
		t.Errorf("non-allowlisted value leaked: %q", out)
	}
	if !strings.Contains(out, "TFO_SECRET_THING="+flare.RedactedTokenForTest) {
		t.Errorf("non-allowlisted key should be redacted: %q", out)
	}
}
