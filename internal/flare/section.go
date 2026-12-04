// Section plumbing: the redaction-funnelling writer and bundle layout rules.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ContentKind selects how content is redacted before it lands in the bundle.
type ContentKind int

const (
	// KindYAML routes content through the structural YAML redactor.
	KindYAML ContentKind = iota
	// KindText / KindJSON / KindProm route through the text scrubber.
	KindText
	KindJSON
	KindProm
	// KindBinary is written verbatim (e.g. pprof) and is NOT text-scanned by
	// the gate; it is only ever produced for opt-in sections.
	KindBinary
)

const (
	stagingDirMode = 0o700
	sectionDirMode = 0o700
	bundleFileMode = 0o600
)

// section is one unit of the bundle. Collect writes files via the supplied
// sectionWriter; a returned error is recorded in the manifest but does not
// abort sibling sections. optional sections run only when explicitly included.
type section struct {
	name     string
	optional bool
	collect  func(ctx context.Context, w *sectionWriter) error
}

// sectionWriter funnels every byte a section writes through redaction and
// records a manifest entry per file. It roots all writes under root/<name> and
// refuses path traversal in file names.
type sectionWriter struct {
	name  string
	root  string // staging/<section>
	rd    *Redactor
	man   *Manifest
	notes []string
}

func newSectionWriter(stagingDir, name string, rd *Redactor, man *Manifest) (*sectionWriter, error) {
	dir := filepath.Join(stagingDir, name)
	if err := os.MkdirAll(dir, sectionDirMode); err != nil {
		return nil, fmt.Errorf("create section dir %q: %w", name, err)
	}
	return &sectionWriter{name: name, root: dir, rd: rd, man: man}, nil
}

// File writes content as <section>/<name>, redacting it according to kind, and
// records a manifest entry. name may contain forward-slash subdirectories but
// never a traversal (".." or absolute).
func (w *sectionWriter) File(name string, kind ContentKind, source string, content []byte) error {
	clean, err := safeRel(name)
	if err != nil {
		return err
	}

	redacted, n := w.redact(kind, content)
	rel := path.Join(w.name, clean)

	dst := filepath.Join(w.root, filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(dst), sectionDirMode); err != nil {
		return fmt.Errorf("mkdir for %q: %w", rel, err)
	}
	// #nosec G703 G304 -- dst is w.root (a private per-run MkdirTemp staging
	// directory) joined with a name already validated by safeRel: absolute
	// paths, ".." and any traversal are rejected, so dst cannot escape w.root.
	if err := os.WriteFile(dst, redacted, bundleFileMode); err != nil {
		return fmt.Errorf("write %q: %w", rel, err)
	}

	w.man.add(FileEntry{
		Path:       rel,
		Source:     source,
		Bytes:      int64(len(redacted)),
		Redactions: n,
		Scanned:    kind != KindBinary,
		Notes:      w.drainNotes(),
	})
	return nil
}

// redact applies the right transform for the content kind.
func (w *sectionWriter) redact(kind ContentKind, content []byte) ([]byte, int) {
	switch kind {
	case KindYAML:
		return w.rd.RedactYAML(content)
	case KindBinary:
		return content, 0
	default:
		return w.rd.ScrubText(content)
	}
}

// Note records a non-fatal note attached to the next File written, or — if no
// file follows — surfaced on a synthetic entry by the builder.
func (w *sectionWriter) Note(format string, args ...any) {
	w.notes = append(w.notes, fmt.Sprintf(format, args...))
}

func (w *sectionWriter) drainNotes() []string {
	if len(w.notes) == 0 {
		return nil
	}
	out := w.notes
	w.notes = nil
	return out
}

// safeRel validates a slash-separated relative path used as a bundle file name.
func safeRel(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" {
		return "", fmt.Errorf("empty file name")
	}
	if strings.HasPrefix(n, "/") || strings.HasPrefix(n, "\\") {
		return "", fmt.Errorf("absolute file name not allowed: %q", name)
	}
	clean := path.Clean(n)
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("path traversal not allowed: %q", name)
	}
	return clean, nil
}
