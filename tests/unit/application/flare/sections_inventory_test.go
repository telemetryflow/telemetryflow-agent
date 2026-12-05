// Tests for the inventory section, the authenticated collector-state scrape,
// and the normalized status.json produced by the health section.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/telemetryflow/telemetryflow-agent/internal/config"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"go.uber.org/zap"
)

func TestCollectIntegrations(t *testing.T) {
	cfg := &config.Config{}
	cfg.Collector.System.Enabled = true
	cfg.Collector.Docker.Enabled = false
	cfg.Integrations.Datadog.Enabled = true
	cfg.Integrations.Custom = []config.CustomIntegration{{Name: "my-custom"}}

	b := flare.NewBuilder(cfg, zap.NewNop())
	sw, staging := newSW(t, b, "integrations")
	if err := b.CollectIntegrationsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectIntegrations: %v", err)
	}

	raw := readFileOrEmpty(t, staging, "integrations/inventory.json")
	if raw == "" {
		t.Fatal("expected inventory.json to be written")
	}

	var inv struct {
		Collectors []struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"collectors"`
		Integrations []struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"integrations"`
		CustomIntegrations  int `json:"custom_integrations"`
		EnabledCollectors   int `json:"enabled_collectors"`
		EnabledIntegrations int `json:"enabled_integrations"`
	}
	if err := json.Unmarshal([]byte(raw), &inv); err != nil {
		t.Fatalf("parse inventory.json: %v", err)
	}

	if !findEnabled(t, inv.Collectors, "system") {
		t.Error("system collector should be reported enabled")
	}
	if findEnabled(t, inv.Collectors, "docker") {
		t.Error("docker collector should be reported disabled")
	}
	if !findEnabled(t, inv.Integrations, "datadog") {
		t.Error("datadog integration should be reported enabled")
	}
	if inv.CustomIntegrations != 1 {
		t.Errorf("custom_integrations = %d, want 1", inv.CustomIntegrations)
	}
	if inv.EnabledCollectors < 1 {
		t.Errorf("enabled_collectors = %d, want >=1", inv.EnabledCollectors)
	}
	if inv.EnabledIntegrations < 1 {
		t.Errorf("enabled_integrations = %d, want >=1", inv.EnabledIntegrations)
	}
}

func TestCollectIntegrations_NilConfigNotes(t *testing.T) {
	b := flare.NewBuilder(nil, zap.NewNop())
	sw, staging := newSW(t, b, "integrations")
	if err := b.CollectIntegrationsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectIntegrations: %v", err)
	}
	if body := readFileOrEmpty(t, staging, "integrations/inventory.json"); body != "" {
		t.Errorf("expected no inventory.json with nil config, got %q", body)
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a note explaining config is unavailable")
	}
}

// TestCollectHealth_StatusSummary verifies the normalized status.json is written
// and merges the parsed health body.
func TestCollectHealth_StatusSummary(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","agent_running":"true"}`))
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
	status := readFileOrEmpty(t, staging, "health/status.json")
	if status == "" {
		t.Fatal("expected status.json to be written")
	}
	if !containsAll(status, `"reachable": true`, `"status_code": 200`, `"status": "ok"`) {
		t.Errorf("status.json unexpected: %s", status)
	}
}

// TestCollectHealth_StatusUnreachable verifies status.json is written even when
// the agent API cannot be reached, with reachable=false.
func TestCollectHealth_StatusUnreachable(t *testing.T) {
	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = 1 // nothing listens on port 1
	b := flare.NewBuilder(cfg, zap.NewNop())

	sw, staging := newSW(t, b, "health")
	if err := b.CollectHealthForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectHealth: %v", err)
	}
	status := readFileOrEmpty(t, staging, "health/status.json")
	if !containsAll(status, `"reachable": false`) {
		t.Errorf("status.json should mark unreachable: %s", status)
	}
}

// TestCollectCollectorStates_Authed verifies the collector-state scrape sends
// the configured API key id and captures the collectors payload.
func TestCollectCollectorStates_Authed(t *testing.T) {
	const keyID = "tfk_collectorstatekey"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(flare.KeyIDHeaderNameForTest) != keyID {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"collectors":[{"name":"system","state":"running"}],"count":1}`))
	}))
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	cfg.AgentAPI.APIKey = keyID
	// PrometheusServer stays disabled; collector-state scrape is independent.
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "selfstat")
	if err := b.CollectSelfMetricsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectSelfMetrics: %v", err)
	}
	out := readFileOrEmpty(t, staging, "selfstat/collectors.json")
	if out == "" {
		t.Fatal("expected collectors.json to be written")
	}
	if !containsAll(out, `"name":"system"`, `"state":"running"`) {
		t.Errorf("collectors.json unexpected: %s", out)
	}
}

// TestCollectCollectorStates_503NotFatal verifies a 503 (no supervisor mode) is
// recorded as a note, not a hard error, and writes no collectors.json.
func TestCollectCollectorStates_503NotFatal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "selfstat")
	if err := b.CollectSelfMetricsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectSelfMetrics: %v", err)
	}
	if out := readFileOrEmpty(t, staging, "selfstat/collectors.json"); out != "" {
		t.Errorf("expected no collectors.json on 503, got %q", out)
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a note explaining the 503")
	}
}

const diagnosticsBody = `{
  "generated_at": "2026-12-05T12:00:00Z",
  "process": {"running": true, "uptime_ms": 12345, "pid": 4242, "go_version": "go1.26.11", "num_goroutine": 37},
  "lifecycle": {"reload_count": 4, "last_reload_unix": 1700000500, "heartbeat": {"running": true, "success_count": 11, "error_count": 2, "last_sent_unix": 1700000600}},
  "memstats": {"alloc_bytes": 1048576, "sys_bytes": 8388608, "num_gc": 5},
  "exporters": [{"name": "otlp", "stats": {"metrics_written": 100, "write_errors": 1}}]
}`

// diagnosticsServer serves /api/v1/diagnostics (requires the key id) so the
// runtime and exporter flare sections can be exercised end to end.
func diagnosticsServer(t *testing.T, keyID string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if keyID != "" && r.Header.Get(flare.KeyIDHeaderNameForTest) != keyID {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(diagnosticsBody))
	}))
}

// TestCollectRuntime writes runtime/memstats.json from the diagnostics endpoint.
func TestCollectRuntime(t *testing.T) {
	ts := diagnosticsServer(t, "")
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "runtime")
	if err := b.CollectRuntimeForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectRuntime: %v", err)
	}
	out := readFileOrEmpty(t, staging, "runtime/memstats.json")
	if out == "" {
		t.Fatal("expected runtime/memstats.json")
	}
	if !containsAll(out, `"go_version": "go1.26.11"`, `"uptime_ms": 12345`, `"alloc_bytes": 1048576`) {
		t.Errorf("memstats.json unexpected: %s", out)
	}
}

// TestCollectRuntime_Unavailable records a note (no file) when the agent API is
// disabled, and never a fatal error.
func TestCollectRuntime_Unavailable(t *testing.T) {
	cfg := &config.Config{} // AgentAPI disabled
	b := flare.NewBuilder(cfg, zap.NewNop())
	sw, staging := newSW(t, b, "runtime")
	if err := b.CollectRuntimeForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectRuntime: %v", err)
	}
	if out := readFileOrEmpty(t, staging, "runtime/memstats.json"); out != "" {
		t.Errorf("expected no memstats.json when API disabled, got %q", out)
	}
	if len(sw.Notes()) == 0 {
		t.Error("expected a note explaining diagnostics are unavailable")
	}
}

// TestCollectSelfMetrics_Exporters verifies the selfstat section captures
// per-exporter stats from the authenticated diagnostics endpoint.
func TestCollectSelfMetrics_Exporters(t *testing.T) {
	const keyID = "tfk_diagkey"
	ts := diagnosticsServer(t, keyID)
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	cfg.AgentAPI.APIKey = keyID
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "selfstat")
	if err := b.CollectSelfMetricsForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectSelfMetrics: %v", err)
	}
	out := readFileOrEmpty(t, staging, "selfstat/exporters.json")
	if out == "" {
		t.Fatal("expected selfstat/exporters.json")
	}
	if !containsAll(out, `"name": "otlp"`, `"metrics_written": 100`) {
		t.Errorf("exporters.json unexpected: %s", out)
	}
}

// TestCollectConnectivity_Heartbeat verifies the connectivity section writes
// heartbeat.json from the diagnostics endpoint's lifecycle block.
func TestCollectConnectivity_Heartbeat(t *testing.T) {
	ts := diagnosticsServer(t, "")
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	cfg := &config.Config{}
	cfg.AgentAPI.Enabled = true
	cfg.AgentAPI.Port = port
	cfg.TelemetryFlow.Endpoint = ts.URL
	b := flare.NewBuilder(cfg, zap.NewNop(), flare.WithLocalHost(host), flare.WithHTTPClient(ts.Client()))

	sw, staging := newSW(t, b, "connectivity")
	if err := b.CollectConnectivityForTest(context.Background(), sw); err != nil {
		t.Fatalf("collectConnectivity: %v", err)
	}
	out := readFileOrEmpty(t, staging, "connectivity/heartbeat.json")
	if out == "" {
		t.Fatal("expected connectivity/heartbeat.json")
	}
	if !containsAll(out, `"success_count": 11`, `"error_count": 2`, `"running": true`) {
		t.Errorf("heartbeat.json unexpected: %s", out)
	}
}

// TestCollectHealth_Lifecycle verifies status.json is enriched with the reload
// lifecycle from the diagnostics endpoint.
func TestCollectHealth_Lifecycle(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/diagnostics" {
			_, _ = w.Write([]byte(diagnosticsBody))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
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
	status := readFileOrEmpty(t, staging, "health/status.json")
	if !containsAll(status, `"lifecycle"`, `"reload_count": 4`, `"last_reload_unix": 1700000500`) {
		t.Errorf("status.json missing lifecycle enrichment: %s", status)
	}
}

func findEnabled(t *testing.T, items []struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}, name string) bool {
	t.Helper()
	for _, it := range items {
		if it.Name == name {
			return it.Enabled
		}
	}
	t.Fatalf("item %q not found in inventory", name)
	return false
}
