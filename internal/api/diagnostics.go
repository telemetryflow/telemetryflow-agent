// Package api — the authenticated runtime diagnostics endpoint.
//
// GET /api/v1/diagnostics returns a secret-free snapshot of the running agent's
// runtime: process/lifecycle info, Go runtime.MemStats, and a NON-destructive
// snapshot of per-exporter selfstat counters. It is the source the `tfo-agent
// flare` command scrapes for its runtime/memstats.json and selfstat/exporters.json
// sections (which it cannot gather out-of-process). The route is behind the
// agent API auth middleware; it does not require supervisor mode (memstats and
// exporter stats are available regardless of it).
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package api

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/telemetryflow/telemetryflow-agent/internal/selfstat"
)

// exporterStatPrefix is the selfstat name prefix (and its label key) used by
// internal/selfstat.ForExporter. The diagnostics endpoint groups snapshot
// entries by the "exporter" label into one object per exporter.
const (
	exporterStatPrefix = "exporter."
	exporterLabelKey   = "exporter"
)

// DiagnosticsResponse is the body of GET /api/v1/diagnostics.
type DiagnosticsResponse struct {
	GeneratedAt string             `json:"generated_at"`
	Process     ProcessInfo        `json:"process"`
	Lifecycle   *LifecycleInfo     `json:"lifecycle,omitempty"`
	MemStats    MemStatsInfo       `json:"memstats"`
	Exporters   []ExporterSnapshot `json:"exporters"`
}

// ProcessInfo is secret-free process/lifecycle info.
type ProcessInfo struct {
	Running      bool   `json:"running"`
	StartedUnix  int64  `json:"started_unix,omitempty"`
	UptimeMs     int64  `json:"uptime_ms"`
	PID          int    `json:"pid"`
	GoVersion    string `json:"go_version"`
	NumGoroutine int    `json:"num_goroutine"`
	NumCPU       int    `json:"num_cpu"`
	GOMAXPROCS   int    `json:"gomaxprocs"`
}

// MemStatsInfo is a curated subset of runtime.MemStats (bytes/counters only —
// no pointers, no secrets).
type MemStatsInfo struct {
	AllocBytes      uint64 `json:"alloc_bytes"`
	TotalAllocBytes uint64 `json:"total_alloc_bytes"`
	SysBytes        uint64 `json:"sys_bytes"`
	HeapAllocBytes  uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes    uint64 `json:"heap_sys_bytes"`
	HeapInuseBytes  uint64 `json:"heap_inuse_bytes"`
	HeapObjects     uint64 `json:"heap_objects"`
	StackInuseBytes uint64 `json:"stack_inuse_bytes"`
	NumGC           uint32 `json:"num_gc"`
	GCPauseTotalNs  uint64 `json:"gc_pause_total_ns"`
	LastGCUnixNano  uint64 `json:"last_gc_unix_nano"`
}

// ExporterSnapshot groups one exporter's selfstat counters by short stat name
// (the "exporter." prefix stripped).
type ExporterSnapshot struct {
	Name  string           `json:"name"`
	Stats map[string]int64 `json:"stats"`
}

// handleDiagnostics serves GET /api/v1/diagnostics.
func (s *Server) handleDiagnostics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	proc := ProcessInfo{
		PID:          os.Getpid(),
		GoVersion:    runtime.Version(),
		NumGoroutine: runtime.NumGoroutine(),
		NumCPU:       runtime.NumCPU(),
		GOMAXPROCS:   runtime.GOMAXPROCS(0),
	}
	var lifecycle *LifecycleInfo
	if s.agent != nil {
		st := s.agent.Stats()
		proc.Running = st.Running
		proc.StartedUnix = st.Started
		proc.UptimeMs = st.UptimeMs
		li := s.agent.Lifecycle()
		lifecycle = &li
	}

	resp := DiagnosticsResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Process:     proc,
		Lifecycle:   lifecycle,
		MemStats:    toMemStatsInfo(&ms),
		Exporters:   exporterSnapshots(),
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// toMemStatsInfo copies the curated MemStats subset.
func toMemStatsInfo(ms *runtime.MemStats) MemStatsInfo {
	return MemStatsInfo{
		AllocBytes:      ms.Alloc,
		TotalAllocBytes: ms.TotalAlloc,
		SysBytes:        ms.Sys,
		HeapAllocBytes:  ms.HeapAlloc,
		HeapSysBytes:    ms.HeapSys,
		HeapInuseBytes:  ms.HeapInuse,
		HeapObjects:     ms.HeapObjects,
		StackInuseBytes: ms.StackInuse,
		NumGC:           ms.NumGC,
		GCPauseTotalNs:  ms.PauseTotalNs,
		LastGCUnixNano:  ms.LastGC,
	}
}

// exporterSnapshots groups the non-destructive selfstat snapshot into one
// object per exporter, keyed by the "exporter" label, with each stat's name
// shortened by stripping the "exporter." prefix. Exporters are returned in a
// deterministic (name-sorted) order.
func exporterSnapshots() []ExporterSnapshot {
	byExporter := map[string]map[string]int64{}
	for _, st := range selfstat.Snapshot() {
		if !strings.HasPrefix(st.Name, exporterStatPrefix) {
			continue
		}
		name := st.Labels[exporterLabelKey]
		if name == "" {
			continue
		}
		short := strings.TrimPrefix(st.Name, exporterStatPrefix)
		if byExporter[name] == nil {
			byExporter[name] = map[string]int64{}
		}
		byExporter[name][short] = st.Value
	}

	names := make([]string, 0, len(byExporter))
	for n := range byExporter {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]ExporterSnapshot, 0, len(names))
	for _, n := range names {
		out = append(out, ExporterSnapshot{Name: n, Stats: byExporter[n]})
	}
	return out
}
