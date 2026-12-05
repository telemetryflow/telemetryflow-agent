// Tests for the live-scrape and connectivity-probe flare sections.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"context"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/telemetryflow/telemetryflow-agent/internal/config"
	"go.uber.org/zap"
)

func hostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("port %q: %v", u.Port(), err)
	}
	return u.Hostname(), p
}

// newSW builds a section writer rooted in a fresh temp dir and returns it with
// a reader for a produced file.
func newSW(t *testing.T, b *flare.Builder, name string) (*flare.SectionWriterForTest, string) {
	t.Helper()
	staging := t.TempDir()
	man := flare.NewManifestForTest("v", "c", "p", "h", "", flare.RedactStrict, "", time.Now())
	sw, err := flare.NewSectionWriterForTest(staging, name, b.RedactorForTest(), man)
	if err != nil {
		t.Fatalf("flare.NewSectionWriterForTest: %v", err)
	}
	return sw, staging
}

func readFileOrEmpty(t *testing.T, staging, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(staging, filepath.FromSlash(rel)))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func TestCollectHealth(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","uptime_seconds":3600}`))
	}))
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "health")
	if err := b.CollectHealthForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectHealth: %v", err)
	}
	body := readFileOrEmpty(t, staging, "health/healthz.body.json")
	if body == "" || !containsAll(body, "status", "ok") {
		t.Errorf("healthz body missing/wrong: %q", body)
	}
	meta := readFileOrEmpty(t, staging, "health/healthz.meta.json")
	if !containsAll(meta, "status_code", "200") {
		t.Errorf("healthz meta missing status: %q", meta)
	}
}

func TestCollectHealth_DisabledNotes(t *testing.T) {
	cfg := &config.Config{} // AgentAPI disabled
	b := flare.NewBuilder(cfg, zap.NewNop())
	sw, staging := newSW(t, b, "health")
	if err := b.CollectHealthForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectHealth: %v", err)
	}
	if body := readFileOrEmpty(t, staging, "health/healthz.body.json"); body != "" {
		t.Errorf("expected no body when API disabled, got %q", body)
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a note explaining the API is disabled")
	}
}

func TestCollectSelfMetrics_Scrubbed(t *testing.T) {
	// A metrics endpoint that (wrongly) leaks a secret in a comment — the flare
	// must scrub it before it lands in the bundle.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# leaked tfs_metricsleaksecret123\ntfo_up 1\n"))
	}))
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.PrometheusServer.Enabled = true
	cfg.PrometheusServer.Port = port
	cfg.PrometheusServer.Path = "/metrics"
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "selfstat")
	if err := b.CollectSelfMetricsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectSelfMetrics: %v", err)
	}
	out := readFileOrEmpty(t, staging, "selfstat/self-metrics.prom")
	if out == "" {
		t.Fatal("expected self-metrics file")
	}
	if containsAll(out, "tfs_metricsleaksecret123") {
		t.Errorf("secret leaked into self-metrics: %q", out)
	}
	if !containsAll(out, "tfo_up 1") {
		t.Errorf("metrics payload missing: %q", out)
	}
}

func TestCollectConnectivity(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()

	cfg := &config.Config{}
	cfg.TelemetryFlow.Endpoint = ts.URL // http://127.0.0.1:port
	b := flare.NewBuilder(cfg, zap.NewNop())

	sw, staging := newSW(t, b, "connectivity")
	if err := b.CollectConnectivityForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectConnectivity: %v", err)
	}
	out := readFileOrEmpty(t, staging, "connectivity/endpoint-probe.json")
	if !containsAll(out, `"tcp_connect": "ok"`) {
		t.Errorf("expected tcp_connect ok in probe: %q", out)
	}
}

func TestCollectConnectivity_UnreachableRecorded(t *testing.T) {
	cfg := &config.Config{}
	// Reserved TEST-NET-1 address, should fail fast to connect.
	cfg.TelemetryFlow.Endpoint = "http://192.0.2.1:65000"
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithHTTPClient(&http.Client{Timeout: 2 * time.Second}))

	sw, staging := newSW(t, b, "connectivity")
	// Bound the probe so the reserved-address dial cannot hang the test.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := b.CollectConnectivityForTest(ctx, sw); err != nil {
		t.Fatalf("collectConnectivity: %v", err)
	}
	out := readFileOrEmpty(t, staging, "connectivity/endpoint-probe.json")
	if !containsAll(out, "tcp_error") && !containsAll(out, `"failed"`) {
		t.Errorf("expected a recorded tcp failure: %q", out)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
