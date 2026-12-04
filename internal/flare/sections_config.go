// Flare sections: agent metadata and the redacted configuration capture.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/telemetryflow/telemetryflow-agent/internal/version"
)

// configSearchPaths mirrors config.NewLoader's default search paths. Kept in
// sync with internal/config/loader.go (NewLoader) so flare locates the same
// file the agent would load when --config is omitted.
var configSearchPaths = []string{".", "./configs", "/etc/tfo-agent", "$HOME/.tfo-agent"}

var configFileNames = []string{"tfo-agent.yaml", "tfo-agent.yml"}

// collectMetadata writes agent version info and the incident tag.
func (b *Builder) collectMetadata(_ context.Context, w *sectionWriter) error {
	info, err := json.MarshalIndent(version.Get(), "", "  ")
	if err != nil {
		return fmt.Errorf("marshal version: %w", err)
	}
	if err := w.File("version.json", KindJSON, "internal/version", info); err != nil {
		return err
	}
	if b.opts.Incident != "" {
		if err := w.File("incident.txt", KindText, "flag:--incident", []byte(b.opts.Incident+"\n")); err != nil {
			return err
		}
	}
	return nil
}

// collectConfig captures the RAW on-disk config (redacted, never resolved), a
// secret-free effective summary, and the config sources.
func (b *Builder) collectConfig(_ context.Context, w *sectionWriter) error {
	path := b.configPath()
	if path != "" {
		// #nosec G304 -- path is the operator's own agent config file, resolved
		// from the --config flag or the standard search paths.
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			w.Note("could not read config file %q: %v", path, err)
		} else if err := w.File("config.redacted.yaml", KindYAML, path, raw); err != nil {
			return err
		}
	} else {
		w.Note("no config file found in standard locations; agent is running on defaults + env")
	}

	if b.cfg != nil {
		if err := w.File("effective-summary.txt", KindText, "computed", []byte(b.effectiveSummary())); err != nil {
			return err
		}
	}
	return w.File("sources.txt", KindText, "computed", []byte(b.configSources(path)))
}

// configPath resolves the config file flare should capture.
func (b *Builder) configPath() string {
	if p := strings.TrimSpace(b.opts.ConfigFile); p != "" {
		if fileExists(p) {
			return p
		}
		return ""
	}
	for _, dir := range configSearchPaths {
		d := os.ExpandEnv(dir)
		for _, name := range configFileNames {
			cand := filepath.Join(d, name)
			if fileExists(cand) {
				return cand
			}
		}
	}
	return ""
}

// effectiveSummary renders a secret-free configuration summary. It reads only
// via getters and non-secret fields — no credential ever appears here.
func (b *Builder) effectiveSummary() string {
	c := b.cfg
	var s strings.Builder
	fmt.Fprintf(&s, "TelemetryFlow Agent — Effective Configuration (secret-free)\n")
	fmt.Fprintf(&s, "===========================================================\n\n")
	fmt.Fprintf(&s, "Agent:\n")
	fmt.Fprintf(&s, "  ID:          %s\n", c.Agent.ID)
	fmt.Fprintf(&s, "  Hostname:    %s\n", c.Agent.Hostname)
	fmt.Fprintf(&s, "  Name:        %s\n", c.Agent.Name)
	fmt.Fprintf(&s, "  Tags:        %d\n", len(c.Agent.Tags))

	fmt.Fprintf(&s, "\nTelemetryFlow:\n")
	fmt.Fprintf(&s, "  Endpoint:    %s\n", c.GetEffectiveEndpoint())
	fmt.Fprintf(&s, "  Backend:     %s\n", c.GetBackendEndpoint())
	fmt.Fprintf(&s, "  Workspace:   %s\n", c.GetEffectiveWorkspaceID())
	fmt.Fprintf(&s, "  Tenant:      %s\n", c.GetEffectiveTenantID())
	fmt.Fprintf(&s, "  TLS:         %v\n", c.GetEffectiveTLSConfig().Enabled)
	fmt.Fprintf(&s, "  API key id:  %s\n", keyPresence(c.GetEffectiveAPIKeyID()))
	fmt.Fprintf(&s, "  API secret:  %s\n", keyPresence(c.GetEffectiveAPIKeySecret()))

	fmt.Fprintf(&s, "\nExporter (OTLP):\n")
	fmt.Fprintf(&s, "  Enabled:     %v\n", c.Exporter.OTLP.Enabled)
	fmt.Fprintf(&s, "  Compression: %s\n", c.Exporter.OTLP.Compression)

	fmt.Fprintf(&s, "\nBuffer:\n")
	fmt.Fprintf(&s, "  Enabled:     %v\n", c.Buffer.Enabled)
	fmt.Fprintf(&s, "  Path:        %s\n", c.Buffer.Path)
	fmt.Fprintf(&s, "  MaxSizeMB:   %d\n", c.Buffer.MaxSizeMB)

	fmt.Fprintf(&s, "\nServers:\n")
	fmt.Fprintf(&s, "  Prometheus:  enabled=%v port=%d path=%s\n",
		c.PrometheusServer.Enabled, c.PrometheusServer.Port, c.PrometheusServer.Path)
	fmt.Fprintf(&s, "  Agent API:   enabled=%v port=%d\n", c.AgentAPI.Enabled, c.AgentAPI.Port)

	fmt.Fprintf(&s, "\nSupervisor:  enabled=%v hot_reload=%v\n", c.Supervisor.Enabled, c.Supervisor.HotReload)
	fmt.Fprintf(&s, "Logging:     level=%s format=%s file=%s\n", c.Logging.Level, c.Logging.Format, c.Logging.File)
	return s.String()
}

// configSources lists the config file used and which agent env-var KEYS are set
// (values are never included).
func (b *Builder) configSources(path string) string {
	var s strings.Builder
	fmt.Fprintf(&s, "config file: %s\n", orNone(path))
	fmt.Fprintf(&s, "search paths: %s\n", strings.Join(configSearchPaths, ", "))
	fmt.Fprintf(&s, "\nagent environment keys present (values omitted):\n")
	keys := agentEnvKeys()
	if len(keys) == 0 {
		fmt.Fprintf(&s, "  (none)\n")
	}
	for _, k := range keys {
		fmt.Fprintf(&s, "  %s\n", k)
	}
	return s.String()
}

// agentEnvKeys returns sorted env-var keys that belong to the agent.
func agentEnvKeys() []string {
	var keys []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "TFO") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func keyPresence(v string) string {
	if strings.TrimSpace(v) == "" {
		return "(not set)"
	}
	return "(set, redacted)"
}

func orNone(s string) string {
	if s == "" {
		return "(none — defaults + env)"
	}
	return s
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}
