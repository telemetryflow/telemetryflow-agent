// Package flare exposes unexported symbols for external test packages.
//
// This mirrors the repo-wide convention (see internal/collector/*/exports.go):
// white-box tests live under tests/ as external `flare_test` packages and reach
// internals only through the explicitly-named `…ForTest` surface declared here.
// Everything below is pure plumbing — it adds no behaviour and simply re-exports
// existing functions/consts or forwards to unexported methods.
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

package flare

import (
	"context"
	"os"
)

// Re-exported constants (test surface).
const (
	RedactedTokenForTest                = redactedToken
	BundleFileModeForTest   os.FileMode = bundleFileMode
	KeyIDHeaderNameForTest              = keyIDHeaderName
	KeySecretHdrNameForTest             = keySecretHdrName
)

// Re-exported unexported functions as function values (test surface).
var (
	SafeRelForTest             = safeRel
	NewManifestForTest         = newManifest
	ZipDirForTest              = zipDir
	DefaultOutputNameForTest   = defaultOutputName
	IsSensitiveKeyForTest      = isSensitiveKey
	ParseUploadResponseForTest = parseUploadResponse
	TailFileForTest            = tailFile
	SchemeDefaultPortForTest   = schemeDefaultPort
	EnvAllowlistDumpForTest    = envAllowlistDump
)

// AddFileForTest forwards to Manifest.add so external tests can stage entries.
func (m *Manifest) AddFileForTest(e FileEntry) { m.add(e) }

// FinalizeForTest forwards to Manifest.finalize (sort + totals).
func (m *Manifest) FinalizeForTest() { m.finalize() }

// RedactorForTest returns the Builder's configured redactor.
func (b *Builder) RedactorForTest() *Redactor { return b.rd }

// RunGateForTest forwards to the unexported fail-closed scan gate.
func (b *Builder) RunGateForTest(staging string, man *Manifest) (GateResult, error) {
	return b.runGate(staging, man)
}

// SectionWriterForTest wraps the unexported *sectionWriter so external test
// packages can drive section collectors and read its notes without naming or
// touching internal types/fields.
type SectionWriterForTest struct{ sw *sectionWriter }

// NewSectionWriterForTest builds a section writer rooted under stagingDir.
func NewSectionWriterForTest(stagingDir, name string, rd *Redactor, man *Manifest) (*SectionWriterForTest, error) {
	sw, err := newSectionWriter(stagingDir, name, rd, man)
	if err != nil {
		return nil, err
	}
	return &SectionWriterForTest{sw: sw}, nil
}

// File forwards to sectionWriter.File (redacted write under the section dir).
func (s *SectionWriterForTest) File(name string, kind ContentKind, source string, content []byte) error {
	return s.sw.File(name, kind, source, content)
}

// Notes exposes the writer's accumulated notes.
func (s *SectionWriterForTest) Notes() []string { return s.sw.notes }

// Builder section-collector forwarders (each wraps the unexported method so the
// external test need not name *sectionWriter).
func (b *Builder) CollectHealthForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectHealth(ctx, s.sw)
}

func (b *Builder) CollectSelfMetricsForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectSelfMetrics(ctx, s.sw)
}

func (b *Builder) CollectConnectivityForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectConnectivity(ctx, s.sw)
}

func (b *Builder) CollectLogsForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectLogs(ctx, s.sw)
}

func (b *Builder) CollectPprofForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectPprof(ctx, s.sw)
}

func (b *Builder) CollectIntegrationsForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectIntegrations(ctx, s.sw)
}

func (b *Builder) CollectRuntimeForTest(ctx context.Context, s *SectionWriterForTest) error {
	return b.collectRuntime(ctx, s.sw)
}
