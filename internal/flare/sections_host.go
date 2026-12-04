// Flare sections: host/system information, environment allowlist and log tail.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// maxLogTailBytes bounds how much of the agent log file is captured.
const maxLogTailBytes = 256 << 10 // 256 KiB

// envValueAllowlist are agent env KEYS whose values are safe to include; every
// other agent env key is listed with its value redacted.
var envValueAllowlist = map[string]struct{}{
	"TFO_LOG_LEVEL":      {},
	"TFO_LOG_FORMAT":     {},
	"TFOAGENT_LOG_LEVEL": {},
	"TFO_HOSTNAME":       {},
	"TFO_ENVIRONMENT":    {},
}

// systemInfo is the host snapshot written to host/system-info.json.
type systemInfo struct {
	GoOS           string `json:"go_os"`
	GoArch         string `json:"go_arch"`
	GoVersion      string `json:"go_version"`
	NumCPU         int    `json:"num_cpu"`
	Hostname       string `json:"hostname"`
	OS             string `json:"os,omitempty"`
	Platform       string `json:"platform,omitempty"`
	PlatformVer    string `json:"platform_version,omitempty"`
	KernelVersion  string `json:"kernel_version,omitempty"`
	KernelArch     string `json:"kernel_arch,omitempty"`
	Virtualization string `json:"virtualization,omitempty"`
	UptimeSeconds  uint64 `json:"uptime_seconds,omitempty"`
	CPULogical     int    `json:"cpu_logical,omitempty"`
	CPUPhysical    int    `json:"cpu_physical,omitempty"`
	MemTotalBytes  uint64 `json:"mem_total_bytes,omitempty"`
	MemAvailBytes  uint64 `json:"mem_available_bytes,omitempty"`
	InContainer    bool   `json:"in_container"`
	InKubernetes   bool   `json:"in_kubernetes"`
}

// collectHost gathers OS/host/runtime facts and an env-key allowlist.
func (b *Builder) collectHost(ctx context.Context, w *sectionWriter) error {
	si := systemInfo{
		GoOS:         runtime.GOOS,
		GoArch:       runtime.GOARCH,
		GoVersion:    runtime.Version(),
		NumCPU:       runtime.NumCPU(),
		InContainer:  inContainer(),
		InKubernetes: os.Getenv("KUBERNETES_SERVICE_HOST") != "",
	}
	if h, err := os.Hostname(); err == nil {
		si.Hostname = h
	}
	if info, err := host.InfoWithContext(ctx); err == nil && info != nil {
		si.OS = info.OS
		si.Platform = info.Platform
		si.PlatformVer = info.PlatformVersion
		si.KernelVersion = info.KernelVersion
		si.KernelArch = info.KernelArch
		si.Virtualization = strings.TrimSpace(info.VirtualizationSystem + " " + info.VirtualizationRole)
		si.UptimeSeconds = info.Uptime
	} else if err != nil {
		w.Note("host info unavailable: %v", err)
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		si.CPULogical = n
	}
	if n, err := cpu.CountsWithContext(ctx, false); err == nil {
		si.CPUPhysical = n
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		si.MemTotalBytes = vm.Total
		si.MemAvailBytes = vm.Available
	}

	buf, err := json.MarshalIndent(si, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal system info: %w", err)
	}
	if err := w.File("system-info.json", KindJSON, "gopsutil+runtime", buf); err != nil {
		return err
	}
	return w.File("env-allowlist.txt", KindText, "os.Environ", []byte(envAllowlistDump()))
}

// collectLogs tails the configured log file, or notes that logs go to stdout.
func (b *Builder) collectLogs(_ context.Context, w *sectionWriter) error {
	if b.cfg == nil || strings.TrimSpace(b.cfg.Logging.File) == "" {
		w.Note("agent logs to stdout/stderr (no logging.file set); collect them from the container runtime or journald")
		return nil
	}
	path := b.cfg.Logging.File
	if !fileExists(path) {
		w.Note("configured log file %q does not exist", path)
		return nil
	}
	data, err := tailFile(path, maxLogTailBytes)
	if err != nil {
		w.Note("could not read log file %q: %v", path, err)
		return nil
	}
	return w.File("agent.log.tail", KindText, path, data)
}

// envAllowlistDump lists agent env keys; values appear only for allowlisted keys.
func envAllowlistDump() string {
	keys := agentEnvKeys()
	var s strings.Builder
	fmt.Fprintf(&s, "# Agent environment (TFO*). Values shown only for a safe allowlist.\n")
	for _, k := range keys {
		if _, ok := envValueAllowlist[k]; ok {
			fmt.Fprintf(&s, "%s=%s\n", k, os.Getenv(k))
		} else {
			fmt.Fprintf(&s, "%s=%s\n", k, redactedToken)
		}
	}
	if len(keys) == 0 {
		fmt.Fprintf(&s, "# (no TFO* env vars set)\n")
	}
	return s.String()
}

// inContainer reports a best-effort container detection.
func inContainer() bool {
	if fileExists("/.dockerenv") {
		return true
	}
	// #nosec G304 -- fixed, well-known cgroup path (not user input).
	data, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(data)
	return strings.Contains(s, "docker") || strings.Contains(s, "kubepods") || strings.Contains(s, "containerd")
}

// tailFile returns up to max bytes from the end of path, starting at a line
// boundary where possible.
func tailFile(path string, max int64) ([]byte, error) {
	// #nosec G304 -- path is the operator's own configured log file.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	start := int64(0)
	if size > max {
		start = size - max
	}
	if _, err := f.Seek(start, 0); err != nil {
		return nil, err
	}
	buf, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if start > 0 {
		if nl := strings.IndexByte(string(buf), '\n'); nl >= 0 && nl+1 < len(buf) {
			buf = buf[nl+1:]
		}
	}
	return buf, nil
}
