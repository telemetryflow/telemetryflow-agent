// Package config defines the complete agent configuration structure and provides
// Viper-based loading from YAML files and TFOAGENT_ environment variables, with
// sensible defaults for every field.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
// Open Source Software built by Telemetri Data Indonesia.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"

	"github.com/telemetryflow/telemetryflow-agent/internal/migration"
	"go.uber.org/zap"
)

// SecretResolver is the contract for an @{store:key} resolver. The concrete
// implementation lives in internal/secret; the interface is declared here to
// avoid an import cycle (config -> secret -> plugin -> collector -> config).
// Callers (cmd/tfo-agent) wire a *secret.Resolver into the loader.
type SecretResolver interface {
	Resolve(input string) (string, error)
	ResolveBytes(input []byte) ([]byte, error)
}

// Loader handles configuration loading from multiple sources
type Loader struct {
	configPaths []string
	envPrefix   string

	// migrationEnabled gates schema migration on load. Default true.
	migrationEnabled bool
	// secretResolver, when non-nil, resolves @{store:key} references in the
	// raw config bytes. Default nil = secret references pass through verbatim
	// (and parsing likely fails later with a clear error).
	secretResolver SecretResolver
	// logger receives migration / secret-resolution warnings.
	logger *zap.Logger
}

// NewLoader creates a new configuration loader
func NewLoader() *Loader {
	return &Loader{
		configPaths: []string{
			".",
			"./configs",
			"/etc/tfo-agent",
			"$HOME/.tfo-agent",
		},
		envPrefix:        "TFOAGENT",
		migrationEnabled: true,
		logger:           zap.NewNop(),
	}
}

// WithConfigPaths replaces the default config search paths
func (l *Loader) WithConfigPaths(paths ...string) *Loader {
	l.configPaths = paths
	return l
}

// WithEnvPrefix sets the environment variable prefix
func (l *Loader) WithEnvPrefix(prefix string) *Loader {
	l.envPrefix = prefix
	return l
}

// WithSecretResolver wires a secret resolver so @{store:key} references in
// the YAML are expanded before parsing. Returns the loader for chaining.
func (l *Loader) WithSecretResolver(r SecretResolver) *Loader {
	l.secretResolver = r
	return l
}

// WithLogger injects a zap logger for migration / resolution warnings.
func (l *Loader) WithLogger(log *zap.Logger) *Loader {
	if log != nil {
		l.logger = log
	}
	return l
}

// WithMigrationEnabled toggles schema migration on load (default: true).
func (l *Loader) WithMigrationEnabled(enabled bool) *Loader {
	l.migrationEnabled = enabled
	return l
}

// Load loads the configuration from file and environment
func (l *Loader) Load(configFile string) (*Config, error) {
	v := viper.New()

	// Set defaults
	l.setDefaults(v)

	// Configure file search
	v.SetConfigName("tfo-agent")
	v.SetConfigType("yaml")

	// Add config paths
	for _, path := range l.configPaths {
		expandedPath := os.ExpandEnv(path)
		v.AddConfigPath(expandedPath)
	}

	// If explicit config file provided, use it
	if configFile != "" {
		v.SetConfigFile(configFile)
	}

	// Read config file with environment variable expansion.
	// This resolves ${VAR} placeholders in config values (e.g., ${NODE_IP} in cAdvisor endpoint).
	// Viper's ReadInConfig does NOT expand env vars in values — only AutomaticEnv overrides keys.
	//
	// M1 wiring: raw bytes now pass through three transforms before parsing:
	//   1. migration.ApplyLatest — schema upgrades for older configs
	//   2. os.ExpandEnv          — ${VAR} substitution
	//   3. secret.Resolver       — @{store:key} substitution (if resolver wired)
	configLoaded := false
	if configFile != "" {
		raw, err := os.ReadFile(configFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file %s: %w", configFile, err)
		}
		transformed := l.preprocess(raw)
		if err := v.ReadConfig(bytes.NewBufferString(transformed)); err != nil {
			return nil, fmt.Errorf("failed to parse config file: %w", err)
		}
		configLoaded = true
	} else {
		// Let Viper find the config file via search paths
		if err := v.ReadInConfig(); err != nil {
			if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
				return nil, fmt.Errorf("failed to read config file: %w", err)
			}
			// Config file not found is OK, we'll use defaults + env
		} else {
			// Re-read the found file with full preprocessing (migration + env + secret)
			foundFile := v.ConfigFileUsed()
			if foundFile != "" {
				raw, err := os.ReadFile(foundFile)
				if err == nil {
					transformed := l.preprocess(raw)
					_ = v.ReadConfig(bytes.NewBufferString(transformed))
				}
			}
			configLoaded = true
		}
	}
	_ = configLoaded // suppress unused warning

	// Configure environment variables
	v.SetEnvPrefix(l.envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()

	// Bind environment variables explicitly for nested configs
	l.bindEnvVars(v)

	// Honor renamed (deprecated) config keys before unmarshalling so existing
	// configs keep working after the TLS "skip_verify" wording was unified.
	migrateDeprecatedConfigKeys(v)

	// Unmarshal into config struct
	cfg := DefaultConfig()
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Auto-detect hostname if not set
	if cfg.Agent.Hostname == "" {
		hostname, err := os.Hostname()
		if err == nil {
			cfg.Agent.Hostname = hostname
		}
	}

	// Apply one_for_all shorthand: when enabled, set all sub-feature flags to true
	if cfg.OneForAll.Enabled {
		cfg.Collector.Kubernetes.ResourceQuotas = true
		cfg.Collector.Kubernetes.LimitRanges = true
		cfg.Collector.Kubernetes.PodConditions = true
		cfg.Collector.Kubernetes.NodeTaints = true
		cfg.Collector.Kubernetes.WorkloadGenerations = true
		cfg.Collector.Kubernetes.MetricsAPI = true
		cfg.Collector.PrometheusScraper.Enabled = true
		cfg.Collector.RemoteWriteReceiver.Enabled = true
	}

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return cfg, nil
}

// expandEnvWithDefault expands ${VAR}, $VAR and the POSIX ${VAR:-default} form
// in s. Unlike os.ExpandEnv it honors ${VAR:-default}: when VAR is unset or empty
// the default is used. os.ExpandEnv treats the whole "VAR:-default" as a single
// variable name, so the default is silently dropped AND a set variable never
// matches — which left the shipped configs' "${TELEMETRYFLOW_ENDPOINT:-...:4317}",
// backend-endpoint, and HTTP-only logs "${TELEMETRYFLOW_LOGS_ENDPOINT:-...:4318/v2/logs}"
// defaults expanding to empty. An empty logs endpoint falls back to the gRPC :4317
// host, so logs POST HTTP into the gRPC port and ingestion fails. This expander
// keeps plain ${VAR}/$VAR behavior identical to os.ExpandEnv.
func expandEnvWithDefault(s string) string {
	return os.Expand(s, func(key string) string {
		// os.Expand hands us the full brace content, e.g. "VAR:-default".
		name, def, hasDefault := key, "", false
		if n, d, found := strings.Cut(key, ":-"); found {
			name, def, hasDefault = n, d, true
		}
		if v, ok := os.LookupEnv(name); ok && v != "" {
			return v
		}
		if hasDefault {
			return def
		}
		return ""
	})
}

// preprocess runs the three-stage transform pipeline on raw config bytes
// before they reach viper/YAML:
//  1. migration.ApplyLatest — schema upgrades for older configs
//  2. expandEnvWithDefault  — ${VAR} / ${VAR:-default} substitution (always on)
//  3. secret.Resolver       — @{store:key} substitution (when wired)
//
// Failures in (1) and (3) are logged but non-fatal — the config still parses
// and surfaces the actual error from viper, which is more actionable.
func (l *Loader) preprocess(raw []byte) string {
	// Stage 1: schema migrations.
	if l.migrationEnabled {
		out, version, err := migration.ApplyLatest(raw)
		if err != nil {
			l.logger.Warn("config migration failed — using original bytes",
				zap.Error(err))
		} else if out != nil {
			l.logger.Info("config migrated",
				zap.String("to_version", version))
			raw = out
		}
	}

	// Stage 2: ${VAR} / ${VAR:-default} env-var interpolation (always on).
	expanded := expandEnvWithDefault(string(raw))

	// Stage 3: @{store:key} secret resolution.
	if l.secretResolver != nil {
		out, err := l.secretResolver.Resolve(expanded)
		if err != nil {
			l.logger.Warn("secret resolution failed — using env-expanded bytes",
				zap.Error(err))
		} else {
			expanded = out
		}
	}
	return expanded
}

// migrateDeprecatedConfigKeys maps renamed config keys from their old names to
// the current ones so pre-existing configs keep working. The TLS skip-verify
// wording was unified to "skip_verify" across collectors; the old
// *_insecure_skip_verify keys are still honored here (new key wins if both set).
func migrateDeprecatedConfigKeys(v *viper.Viper) { // Scalar 1:1 renames (old key -> new key).
	renames := map[string]string{
		"collectors.cadvisor.insecure_skip_verify":           "collectors.cadvisor.tls_skip_verify",
		"collectors.kubernetes.kubelet_insecure_skip_verify": "collectors.kubernetes.kubelet_skip_verify",
	}
	for oldKey, newKey := range renames {
		if v.IsSet(oldKey) && !v.IsSet(newKey) {
			v.Set(newKey, v.Get(oldKey))
		}
	}

	// mongodb_community instances is a slice; rename the per-instance key
	// tls_insecure_skip_verify -> tls_skip_verify inside each element.
	const instKey = "collectors.mongodb_community.instances"
	if list, ok := v.Get(instKey).([]interface{}); ok {
		changed := false
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if val, has := m["tls_insecure_skip_verify"]; has {
				if _, present := m["tls_skip_verify"]; !present {
					m["tls_skip_verify"] = val
					changed = true
				}
			}
		}
		if changed {
			v.Set(instKey, list)
		}
	}
}

// LoadFromFile loads configuration from a specific file
func (l *Loader) LoadFromFile(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve config path: %w", err)
	}
	return l.Load(absPath)
}

// setDefaults sets default values in viper
func (l *Loader) setDefaults(v *viper.Viper) {
	defaults := DefaultConfig()

	// TelemetryFlow
	v.SetDefault("telemetryflow.endpoint", defaults.TelemetryFlow.Endpoint)
	v.SetDefault("telemetryflow.protocol", defaults.TelemetryFlow.Protocol)
	v.SetDefault("telemetryflow.timeout", defaults.TelemetryFlow.Timeout)
	v.SetDefault("telemetryflow.tls.enabled", defaults.TelemetryFlow.TLS.Enabled)
	v.SetDefault("telemetryflow.tls.skip_verify", defaults.TelemetryFlow.TLS.SkipVerify)
	v.SetDefault("telemetryflow.retry.enabled", defaults.TelemetryFlow.Retry.Enabled)
	v.SetDefault("telemetryflow.retry.max_attempts", defaults.TelemetryFlow.Retry.MaxAttempts)
	v.SetDefault("telemetryflow.retry.initial_interval", defaults.TelemetryFlow.Retry.InitialInterval)
	v.SetDefault("telemetryflow.retry.max_interval", defaults.TelemetryFlow.Retry.MaxInterval)

	// Agent
	v.SetDefault("agent.id", defaults.Agent.ID)
	v.SetDefault("agent.hostname", defaults.Agent.Hostname)

	// API
	v.SetDefault("api.endpoint", defaults.API.Endpoint)
	v.SetDefault("api.timeout", defaults.API.Timeout)
	v.SetDefault("api.retry_attempts", defaults.API.RetryAttempts)
	v.SetDefault("api.retry_delay", defaults.API.RetryDelay)
	v.SetDefault("api.tls.enabled", defaults.API.TLS.Enabled)
	v.SetDefault("api.tls.skip_verify", defaults.API.TLS.SkipVerify)

	// Heartbeat
	v.SetDefault("heartbeat.interval", defaults.Heartbeat.Interval)
	v.SetDefault("heartbeat.timeout", defaults.Heartbeat.Timeout)
	v.SetDefault("heartbeat.include_system_info", defaults.Heartbeat.IncludeSystemInfo)

	// Collectors
	v.SetDefault("collectors.system.enabled", defaults.Collector.System.Enabled)
	v.SetDefault("collectors.system.interval", defaults.Collector.System.Interval)
	v.SetDefault("collectors.system.cpu", defaults.Collector.System.CPU)
	v.SetDefault("collectors.system.memory", defaults.Collector.System.Memory)
	v.SetDefault("collectors.system.disk", defaults.Collector.System.Disk)
	v.SetDefault("collectors.system.network", defaults.Collector.System.Network)
	v.SetDefault("collectors.logs.enabled", defaults.Collector.Logs.Enabled)
	v.SetDefault("collectors.process.enabled", defaults.Collector.Process.Enabled)
	v.SetDefault("collectors.process.interval", defaults.Collector.Process.Interval)

	// Kubernetes collector
	v.SetDefault("collectors.kubernetes.enabled", defaults.Collector.Kubernetes.Enabled)
	v.SetDefault("collectors.kubernetes.interval", defaults.Collector.Kubernetes.Interval)
	v.SetDefault("collectors.kubernetes.nodes", defaults.Collector.Kubernetes.Nodes)
	v.SetDefault("collectors.kubernetes.pods", defaults.Collector.Kubernetes.Pods)
	v.SetDefault("collectors.kubernetes.deployments", defaults.Collector.Kubernetes.Deployments)
	v.SetDefault("collectors.kubernetes.namespaces_collect", defaults.Collector.Kubernetes.NamespacesCollect)
	v.SetDefault("collectors.kubernetes.storage", defaults.Collector.Kubernetes.Storage)
	v.SetDefault("collectors.kubernetes.services", defaults.Collector.Kubernetes.Services)
	v.SetDefault("collectors.kubernetes.workloads", defaults.Collector.Kubernetes.Workloads)
	v.SetDefault("collectors.kubernetes.metrics_api", defaults.Collector.Kubernetes.MetricsAPI)
	v.SetDefault("collectors.kubernetes.sync_to_backend", defaults.Collector.Kubernetes.SyncToBackend)
	v.SetDefault("collectors.kubernetes.sync_interval", defaults.Collector.Kubernetes.SyncInterval)
	v.SetDefault("collectors.kubernetes.sync_timeout", defaults.Collector.Kubernetes.SyncTimeout)

	// Node Exporter collector
	v.SetDefault("collectors.node_exporter.enabled", defaults.Collector.NodeExporter.Enabled)
	v.SetDefault("collectors.node_exporter.interval", defaults.Collector.NodeExporter.Interval)
	v.SetDefault("collectors.node_exporter.cpu", defaults.Collector.NodeExporter.CPU)
	v.SetDefault("collectors.node_exporter.memory", defaults.Collector.NodeExporter.Memory)
	v.SetDefault("collectors.node_exporter.diskio", defaults.Collector.NodeExporter.DiskIO)
	v.SetDefault("collectors.node_exporter.filesystem", defaults.Collector.NodeExporter.Filesystem)
	v.SetDefault("collectors.node_exporter.network", defaults.Collector.NodeExporter.Network)
	v.SetDefault("collectors.node_exporter.loadavg", defaults.Collector.NodeExporter.LoadAvg)
	v.SetDefault("collectors.node_exporter.thermal", defaults.Collector.NodeExporter.Thermal)
	v.SetDefault("collectors.node_exporter.textfile", defaults.Collector.NodeExporter.Textfile)
	v.SetDefault("collectors.node_exporter.conntrack", defaults.Collector.NodeExporter.Conntrack)
	v.SetDefault("collectors.node_exporter.psi", defaults.Collector.NodeExporter.PSI)
	v.SetDefault("collectors.node_exporter.vmstat", defaults.Collector.NodeExporter.VMStat)
	v.SetDefault("collectors.node_exporter.sockstat", defaults.Collector.NodeExporter.Sockstat)
	v.SetDefault("collectors.node_exporter.entropy", defaults.Collector.NodeExporter.Entropy)
	v.SetDefault("collectors.node_exporter.filedesc", defaults.Collector.NodeExporter.FileDesc)
	v.SetDefault("collectors.node_exporter.stat", defaults.Collector.NodeExporter.Stat)
	v.SetDefault("collectors.node_exporter.filesystem_mount_exclude", defaults.Collector.NodeExporter.FilesystemMountExclude)
	v.SetDefault("collectors.node_exporter.filesystem_type_exclude", defaults.Collector.NodeExporter.FilesystemTypeExclude)
	v.SetDefault("collectors.node_exporter.network_device_exclude", defaults.Collector.NodeExporter.NetworkDeviceExclude)
	v.SetDefault("collectors.node_exporter.disk_device_exclude", defaults.Collector.NodeExporter.DiskDeviceExclude)
	v.SetDefault("collectors.node_exporter.textfile_path", defaults.Collector.NodeExporter.TextfilePath)

	// eBPF collector
	v.SetDefault("collectors.ebpf.enabled", defaults.Collector.EBPF.Enabled)
	v.SetDefault("collectors.ebpf.interval", defaults.Collector.EBPF.Interval)
	v.SetDefault("collectors.ebpf.collect_syscalls", defaults.Collector.EBPF.CollectSyscalls)
	v.SetDefault("collectors.ebpf.collect_network", defaults.Collector.EBPF.CollectNetwork)
	v.SetDefault("collectors.ebpf.collect_file_io", defaults.Collector.EBPF.CollectFileIO)
	v.SetDefault("collectors.ebpf.collect_scheduler", defaults.Collector.EBPF.CollectScheduler)
	v.SetDefault("collectors.ebpf.collect_memory", defaults.Collector.EBPF.CollectMemory)
	v.SetDefault("collectors.ebpf.collect_tcp_events", defaults.Collector.EBPF.CollectTCPEvents)
	v.SetDefault("collectors.ebpf.sample_rate", defaults.Collector.EBPF.SampleRate)
	v.SetDefault("collectors.ebpf.ring_buffer_size", defaults.Collector.EBPF.RingBufferSize)
	v.SetDefault("collectors.ebpf.perf_buffer_size", defaults.Collector.EBPF.PerfBufferSize)
	v.SetDefault("collectors.ebpf.pin_path", defaults.Collector.EBPF.PinPath)
	v.SetDefault("collectors.ebpf.cilium.enabled", defaults.Collector.EBPF.Cilium.Enabled)
	v.SetDefault("collectors.ebpf.cilium.hubble_address", defaults.Collector.EBPF.Cilium.HubbleAddress)

	// Prometheus server
	v.SetDefault("prometheus_server.enabled", defaults.PrometheusServer.Enabled)
	v.SetDefault("prometheus_server.port", defaults.PrometheusServer.Port)
	v.SetDefault("prometheus_server.path", defaults.PrometheusServer.Path)
	v.SetDefault("prometheus_server.include_go_metrics", defaults.PrometheusServer.IncludeGoMetrics)
	v.SetDefault("prometheus_server.include_process_metrics", defaults.PrometheusServer.IncludeProcessMetrics)
	v.SetDefault("prometheus_server.metric_prefix", defaults.PrometheusServer.MetricPrefix)
	v.SetDefault("prometheus_server.read_timeout", defaults.PrometheusServer.ReadTimeout)
	v.SetDefault("prometheus_server.write_timeout", defaults.PrometheusServer.WriteTimeout)

	// Agent API server
	v.SetDefault("agent_api.enabled", false)
	v.SetDefault("agent_api.port", 8889)
	v.SetDefault("agent_api.api_key", "")
	v.SetDefault("agent_api.enable_pprof", false)

	// Supervisor (PMM-inspired CollectorManager)
	v.SetDefault("supervisor.enabled", false)
	v.SetDefault("supervisor.hot_reload", false)
	v.SetDefault("supervisor.status_report", false)
	v.SetDefault("supervisor.fsm.max_start_retries", 5)
	v.SetDefault("supervisor.fsm.backoff_initial", "5s")
	v.SetDefault("supervisor.fsm.backoff_max", "5m")
	v.SetDefault("supervisor.fsm.backoff_multiplier", 2.0)
	v.SetDefault("supervisor.fsm.restart_on_config_change", true)
	// Crash-loop auto-flare (opt-in; disk-bounded). Registering defaults here
	// keeps them overridable via TFOAGENT_SUPERVISOR_AUTO_FLARE_* and in step
	// with internal/autoflare's own fallback defaults.
	v.SetDefault("supervisor.auto_flare.enabled", false)
	v.SetDefault("supervisor.auto_flare.failure_threshold", 5)
	v.SetDefault("supervisor.auto_flare.min_interval", "15m")
	v.SetDefault("supervisor.auto_flare.max_retained", 5)
	v.SetDefault("supervisor.auto_flare.output_dir", "")

	// Exporter
	v.SetDefault("exporter.otlp.enabled", defaults.Exporter.OTLP.Enabled)
	v.SetDefault("exporter.otlp.batch_size", defaults.Exporter.OTLP.BatchSize)
	v.SetDefault("exporter.otlp.flush_interval", defaults.Exporter.OTLP.FlushInterval)
	v.SetDefault("exporter.otlp.compression", defaults.Exporter.OTLP.Compression)
	v.SetDefault("exporter.otlp.metrics_endpoint", defaults.Exporter.OTLP.MetricsEndpoint)
	v.SetDefault("exporter.otlp.logs_endpoint", defaults.Exporter.OTLP.LogsEndpoint)

	// Buffer
	v.SetDefault("buffer.enabled", defaults.Buffer.Enabled)
	v.SetDefault("buffer.max_size_mb", defaults.Buffer.MaxSizeMB)
	v.SetDefault("buffer.path", defaults.Buffer.Path)
	v.SetDefault("buffer.flush_interval", defaults.Buffer.FlushInterval)
	v.SetDefault("buffer.max_entries", defaults.Buffer.MaxEntries)
	v.SetDefault("buffer.max_retries", defaults.Buffer.MaxRetries)
	v.SetDefault("buffer.retry_interval", defaults.Buffer.RetryInterval)

	// Logging
	v.SetDefault("logging.level", defaults.Logging.Level)
	v.SetDefault("logging.format", defaults.Logging.Format)
	v.SetDefault("logging.max_size_mb", defaults.Logging.MaxSizeMB)
	v.SetDefault("logging.max_backups", defaults.Logging.MaxBackups)
	v.SetDefault("logging.max_age_days", defaults.Logging.MaxAgeDays)
}

// bindEnvVars explicitly binds environment variables
func (l *Loader) bindEnvVars(v *viper.Viper) {
	// Critical env vars that need explicit binding
	envBindings := map[string]string{
		// TelemetryFlow
		"telemetryflow.endpoint":         "TELEMETRYFLOW_ENDPOINT",
		"telemetryflow.backend_endpoint": "TELEMETRYFLOW_BACKEND_ENDPOINT",
		"telemetryflow.protocol":         "TELEMETRYFLOW_PROTOCOL",
		"telemetryflow.api_key_id":       "TELEMETRYFLOW_API_KEY_ID",
		"telemetryflow.api_key_secret":   "TELEMETRYFLOW_API_KEY_SECRET",
		// TLS. Defaults stay secure (tls.enabled=true, skip_verify=false in
		// DefaultConfig). These bindings make the documented override keys
		// actually take effect: TELEMETRYFLOW_TLS_ENABLED and
		// TELEMETRYFLOW_TLS_SKIP_VERIFY. skip_verify=true is INSECURE and is
		// only intended for dev/test against self-signed certs.
		"telemetryflow.tls.enabled":     "TELEMETRYFLOW_TLS_ENABLED",
		"telemetryflow.tls.skip_verify": "TELEMETRYFLOW_TLS_SKIP_VERIFY",

		// Agent
		"agent.id":           "TELEMETRYFLOW_ID",
		"agent.hostname":     "TELEMETRYFLOW_HOSTNAME",
		"api.endpoint":       "TELEMETRYFLOW_API_ENDPOINT",
		"api.api_key_id":     "TELEMETRYFLOW_API_KEY_ID",
		"api.api_key_secret": "TELEMETRYFLOW_API_KEY_SECRET",
		"api.workspace_id":   "TELEMETRYFLOW_WORKSPACE_ID",
		"api.tenant_id":      "TELEMETRYFLOW_TENANT_ID",
		"heartbeat.interval": "TELEMETRYFLOW_HEARTBEAT_INTERVAL",
		"logging.level":      "TELEMETRYFLOW_LOG_LEVEL",
		"logging.format":     "TELEMETRYFLOW_LOG_FORMAT",
		"buffer.path":        "TELEMETRYFLOW_BUFFER_PATH",

		// Kubernetes collector
		"collectors.kubernetes.enabled":          "TELEMETRYFLOW_K8S_ENABLED",
		"collectors.kubernetes.kubeconfig":       "TELEMETRYFLOW_K8S_KUBECONFIG",
		"collectors.kubernetes.namespaces":       "TELEMETRYFLOW_K8S_NAMESPACES",
		"collectors.kubernetes.cluster_name":     "TELEMETRYFLOW_K8S_CLUSTER_NAME",
		"collectors.kubernetes.cluster_provider": "TELEMETRYFLOW_K8S_CLUSTER_PROVIDER",

		// Node Exporter collector
		"collectors.node_exporter.enabled":       "TELEMETRYFLOW_NODE_EXPORTER_ENABLED",
		"collectors.node_exporter.textfile_path": "TELEMETRYFLOW_NODE_EXPORTER_TEXTFILE_PATH",

		// eBPF collector
		"collectors.ebpf.enabled":  "TELEMETRYFLOW_EBPF_ENABLED",
		"collectors.ebpf.btf_path": "TELEMETRYFLOW_EBPF_BTF_PATH",
		"collectors.ebpf.pin_path": "TELEMETRYFLOW_EBPF_PIN_PATH",

		// Prometheus server
		"prometheus_server.enabled": "TELEMETRYFLOW_PROMETHEUS_ENABLED",
		"prometheus_server.port":    "TELEMETRYFLOW_PROMETHEUS_PORT",

		// Agent API server
		"agent_api.enabled": "TELEMETRYFLOW_AGENT_API_ENABLED",
		"agent_api.port":    "TELEMETRYFLOW_AGENT_API_PORT",
		"agent_api.api_key": "TELEMETRYFLOW_AGENT_API_KEY",
	}

	for key, env := range envBindings {
		_ = v.BindEnv(key, env)
	}
}

// GetConfigFilePath returns the path of the loaded config file
func GetConfigFilePath() string {
	return viper.ConfigFileUsed()
}

// Reload reloads the configuration from the same source as the initial load.
// Returns a new Config without mutating the original.
func (l *Loader) Reload(configFile string) (*Config, error) {
	return l.Load(configFile)
}
