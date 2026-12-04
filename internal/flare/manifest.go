// Manifest types for the flare diagnostic bundle index (manifest.json).
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"encoding/json"
	"sort"
	"time"
)

// Manifest is the index written as manifest.json at the root of every flare.
// It is deterministic: entries are sorted by path so flares diff cleanly.
type Manifest struct {
	SchemaVersion string         `json:"schema_version"`
	Product       string         `json:"product"`
	AgentVersion  string         `json:"agent_version"`
	GitCommit     string         `json:"git_commit"`
	Hostname      string         `json:"hostname"`
	CreatedAt     string         `json:"created_at"`
	Incident      string         `json:"incident,omitempty"`
	RedactLevel   string         `json:"redact_level"`
	Window        string         `json:"window,omitempty"`
	Files         []FileEntry    `json:"files"`
	Gate          GateResult     `json:"gate"`
	Totals        ManifestTotals `json:"totals"`
}

// FileEntry describes one file in the bundle.
type FileEntry struct {
	Path       string   `json:"path"`
	Source     string   `json:"source"`
	Bytes      int64    `json:"bytes"`
	Redactions int      `json:"redactions"`
	Scanned    bool     `json:"scanned"`
	Notes      []string `json:"notes,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// GateResult records the outcome of the final fail-closed scan gate.
type GateResult struct {
	Passed       bool     `json:"passed"`
	FilesScanned int      `json:"files_scanned"`
	Findings     []string `json:"findings,omitempty"` // "path: pattern[,pattern]" — never the value
}

// ManifestTotals summarises the bundle.
type ManifestTotals struct {
	Files      int `json:"files"`
	Redactions int `json:"redactions"`
	Errors     int `json:"errors"`
}

const manifestSchemaVersion = "1"

// newManifest seeds a manifest with run metadata.
func newManifest(agentVersion, gitCommit, product, hostname, incident string, redact RedactLevel, window string, now time.Time) *Manifest {
	return &Manifest{
		SchemaVersion: manifestSchemaVersion,
		Product:       product,
		AgentVersion:  agentVersion,
		GitCommit:     gitCommit,
		Hostname:      hostname,
		CreatedAt:     now.UTC().Format(time.RFC3339),
		Incident:      incident,
		RedactLevel:   string(redact),
		Window:        window,
	}
}

// add appends a file entry.
func (m *Manifest) add(e FileEntry) {
	m.Files = append(m.Files, e)
}

// finalize sorts entries and computes totals. Call once, after the gate runs.
func (m *Manifest) finalize() {
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	t := ManifestTotals{Files: len(m.Files)}
	for _, f := range m.Files {
		t.Redactions += f.Redactions
		if f.Error != "" {
			t.Errors++
		}
	}
	m.Totals = t
}

// marshal renders the manifest as stable, indented JSON.
func (m *Manifest) marshal() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}
