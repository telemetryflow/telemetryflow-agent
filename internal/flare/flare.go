// Builder orchestrates flare collection, redaction, the fail-closed gate and
// archiving.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/telemetryflow/telemetryflow-agent/internal/config"
	"github.com/telemetryflow/telemetryflow-agent/internal/version"
	"go.uber.org/zap"
)

const (
	// defaultMaxBytes caps the total staged size before archiving (~50 MiB).
	defaultMaxBytes = int64(50 << 20)
	// defaultLocalHost is the loopback host used to scrape the running agent.
	defaultLocalHost = "127.0.0.1"
	// liveScrapeTimeout bounds every HTTP scrape of the local agent.
	liveScrapeTimeout = 10 * time.Second
)

// Options configure a Builder. Zero values are replaced with safe defaults in
// NewBuilder; Now and HTTPClient are injectable for tests.
type Options struct {
	ConfigFile  string
	Since       time.Duration
	Incident    string
	Includes    map[string]bool
	Excludes    map[string]bool
	RedactLevel RedactLevel
	MaxBytes    int64
	LocalHost   string
	HTTPClient  *http.Client
	Now         func() time.Time
}

// Option mutates Options.
type Option func(*Options)

// WithConfigFile sets the explicit config path ("" => search standard locations).
func WithConfigFile(p string) Option { return func(o *Options) { o.ConfigFile = p } }

// WithSince sets the time window for time-bounded sections.
func WithSince(d time.Duration) Option { return func(o *Options) { o.Since = d } }

// WithIncident tags the flare with an incident/case id for IRM correlation.
func WithIncident(id string) Option { return func(o *Options) { o.Incident = id } }

// WithIncludes opts optional sections in (e.g. "pprof").
func WithIncludes(names ...string) Option {
	return func(o *Options) {
		o.Includes = toSet(names)
	}
}

// WithExcludes drops named sections from the default set.
func WithExcludes(names ...string) Option {
	return func(o *Options) {
		o.Excludes = toSet(names)
	}
}

// WithRedactLevel sets the redaction level (strict | standard). It can never be
// set to "off".
func WithRedactLevel(l RedactLevel) Option { return func(o *Options) { o.RedactLevel = l } }

// WithHTTPClient injects the HTTP client used for live scrapes (tests).
func WithHTTPClient(c *http.Client) Option { return func(o *Options) { o.HTTPClient = c } }

// WithLocalHost overrides the loopback host used for live scrapes (tests).
func WithLocalHost(h string) Option { return func(o *Options) { o.LocalHost = h } }

// WithClock injects the clock (tests).
func WithClock(now func() time.Time) Option { return func(o *Options) { o.Now = now } }

// WithMaxBytes overrides the staged size cap.
func WithMaxBytes(n int64) Option { return func(o *Options) { o.MaxBytes = n } }

// Builder assembles sections, redacts, runs the fail-closed gate and writes the
// archive. Construct it with NewBuilder.
type Builder struct {
	cfg    *config.Config
	opts   Options
	rd     *Redactor
	client *http.Client
	logger *zap.Logger
	runLog []string

	// Memoized diagnostics scrape: several sections (selfstat, runtime,
	// connectivity, health) read /api/v1/diagnostics; it is fetched at most once
	// per build. diagDone guards the cache; diagNote explains unavailability.
	diagDone bool
	diagDoc  *diagnosticsDoc
	diagNote string
}

// NewBuilder returns a Builder for cfg. cfg may be nil (offline/degraded flare);
// sections that need it degrade gracefully and note it in the manifest.
func NewBuilder(cfg *config.Config, logger *zap.Logger, opts ...Option) *Builder {
	o := Options{}
	for _, opt := range opts {
		opt(&o)
	}
	if o.RedactLevel != RedactStandard {
		o.RedactLevel = RedactStrict
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = defaultMaxBytes
	}
	if o.LocalHost == "" {
		o.LocalHost = defaultLocalHost
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	client := o.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: liveScrapeTimeout}
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Builder{
		cfg:    cfg,
		opts:   o,
		rd:     NewRedactor(o.RedactLevel),
		client: client,
		logger: logger,
	}
}

// Result describes a written flare.
type Result struct {
	Path     string    `json:"path"`
	Bytes    int64     `json:"bytes"`
	SHA256   string    `json:"sha256"`
	Manifest *Manifest `json:"-"`
}

// Build runs every enabled section, redacts output, runs the final fail-closed
// gate, writes manifest.json, and archives the bundle to outPath. On a gate
// failure (a surviving secret) it returns an error and writes NO archive.
func (b *Builder) Build(ctx context.Context, outPath string) (*Result, error) {
	now := b.opts.Now()
	man := newManifest(version.Version, version.GitCommit, version.ProductName,
		b.hostname(), b.opts.Incident, b.opts.RedactLevel, b.windowString(), now)

	staging, err := os.MkdirTemp("", "tfo-flare-")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	// #nosec G302 -- staging is a DIRECTORY; 0700 (owner rwx) is the correct
	// minimal mode (the execute bit is required to traverse it) and it is never
	// group/other-accessible. os.MkdirTemp already creates it 0700; this is a
	// defensive re-assert.
	if err := os.Chmod(staging, stagingDirMode); err != nil {
		_ = os.RemoveAll(staging)
		return nil, fmt.Errorf("secure staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(staging) }()

	b.logRun("flare build started (incident=%q redact=%s)", b.opts.Incident, b.opts.RedactLevel)
	for _, s := range b.sections() {
		if b.skip(s) {
			b.logRun("section %q skipped", s.name)
			continue
		}
		if err := b.runSection(ctx, staging, s, man); err != nil {
			return nil, err
		}
		total, terr := totalBytes(staging)
		if terr == nil && total > b.opts.MaxBytes {
			return nil, fmt.Errorf("flare exceeded max size %d bytes (collected %d); narrow with --since or --exclude",
				b.opts.MaxBytes, total)
		}
	}

	// Write the run log BEFORE the gate so its own contents are redaction-scanned
	// along with every other file.
	if err := b.writeRunLog(staging, man); err != nil {
		return nil, err
	}

	// Final fail-closed gate before anything is archived.
	gate, gateErr := b.runGate(staging, man)
	man.Gate = gate
	man.finalize()
	if gateErr != nil {
		return nil, gateErr
	}

	manBytes, err := man.marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(staging, "manifest.json"), manBytes, bundleFileMode); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}

	size, sha, err := zipDir(staging, outPath)
	if err != nil {
		return nil, err
	}
	return &Result{Path: outPath, Bytes: size, SHA256: sha, Manifest: man}, nil
}

// runSection executes one section and records its outcome in the manifest.
func (b *Builder) runSection(ctx context.Context, staging string, s section, man *Manifest) error {
	sw, err := newSectionWriter(staging, s.name, b.rd, man)
	if err != nil {
		man.add(FileEntry{Path: s.name + "/", Source: "section", Error: err.Error()})
		b.logRun("section %q writer error: %s", s.name, err.Error())
		return nil
	}
	cerr := s.collect(ctx, sw)
	notes := sw.drainNotes()
	if cerr != nil || len(notes) > 0 {
		e := FileEntry{Path: s.name + "/", Source: "section", Notes: notes}
		if cerr != nil {
			e.Error = cerr.Error()
			b.logger.Debug("flare section error", zap.String("section", s.name), zap.Error(cerr))
		}
		man.add(e)
	}
	switch {
	case cerr != nil:
		b.logRun("section %q error: %s", s.name, cerr.Error())
	case len(notes) > 0:
		b.logRun("section %q ok (%d note(s))", s.name, len(notes))
	default:
		b.logRun("section %q ok", s.name)
	}
	return nil
}

// logRun appends a timestamped line to the in-memory run log. The log is
// flushed to metadata/flare.log by writeRunLog before the redaction gate runs.
func (b *Builder) logRun(format string, args ...any) {
	ts := b.opts.Now().UTC().Format(time.RFC3339)
	b.runLog = append(b.runLog, ts+" "+fmt.Sprintf(format, args...))
}

// writeRunLog flushes the accumulated run log to metadata/flare.log. It is
// written through a sectionWriter so it is redacted and gate-scanned like any
// other collected file.
func (b *Builder) writeRunLog(staging string, man *Manifest) error {
	b.logRun("flare build finished; %d section(s) processed", len(b.sections()))
	sw, err := newSectionWriter(staging, "metadata", b.rd, man)
	if err != nil {
		return fmt.Errorf("run-log writer: %w", err)
	}
	content := []byte(strings.Join(b.runLog, "\n") + "\n")
	if err := sw.File("flare.log", KindText, "builder", content); err != nil {
		return fmt.Errorf("write flare.log: %w", err)
	}
	for _, n := range sw.drainNotes() {
		man.add(FileEntry{Path: "metadata/", Source: "section", Notes: []string{n}})
	}
	return nil
}

// runGate re-scans every text file in staging for surviving secrets.
func (b *Builder) runGate(staging string, man *Manifest) (GateResult, error) {
	binary := map[string]struct{}{}
	for _, f := range man.Files {
		if !f.Scanned {
			binary[f.Path] = struct{}{}
		}
	}

	files, err := collectFiles(staging)
	if err != nil {
		return GateResult{}, err
	}
	g := GateResult{Passed: true}
	for _, rel := range files {
		if _, skip := binary[rel]; skip {
			continue
		}
		full := filepath.Join(staging, filepath.FromSlash(rel))
		// #nosec G304 -- 'full' is a file flare itself just wrote under its
		// private MkdirTemp staging dir.
		data, rerr := os.ReadFile(filepath.Clean(full))
		if rerr != nil {
			return GateResult{}, fmt.Errorf("gate read %q: %w", rel, rerr)
		}
		g.FilesScanned++
		if hits := b.rd.Scan(data); len(hits) > 0 {
			g.Passed = false
			g.Findings = append(g.Findings, rel+": "+strings.Join(hits, ","))
		}
	}
	if !g.Passed {
		return g, redactError(g.Findings)
	}
	return g, nil
}

// sections returns the ordered section set. Collector bodies live in the
// sections_*.go files.
func (b *Builder) sections() []section {
	return []section{
		{name: "metadata", collect: b.collectMetadata},
		{name: "config", collect: b.collectConfig},
		{name: "integrations", collect: b.collectIntegrations},
		{name: "host", collect: b.collectHost},
		{name: "buffer", collect: b.collectBuffer},
		{name: "logs", collect: b.collectLogs},
		{name: "health", collect: b.collectHealth},
		{name: "selfstat", collect: b.collectSelfMetrics},
		{name: "connectivity", collect: b.collectConnectivity},
		{name: "runtime", collect: b.collectRuntime},
		{name: "pprof", optional: true, collect: b.collectPprof},
	}
}

// skip reports whether a section is excluded or an un-included optional.
func (b *Builder) skip(s section) bool {
	if b.opts.Excludes[s.name] {
		return true
	}
	if s.optional && !b.opts.Includes[s.name] {
		return true
	}
	return false
}

// hostname resolves the agent hostname for metadata and the file name.
func (b *Builder) hostname() string {
	if b.cfg != nil && strings.TrimSpace(b.cfg.Agent.Hostname) != "" {
		return b.cfg.Agent.Hostname
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "agent"
}

// windowString renders the --since window for the manifest.
func (b *Builder) windowString() string {
	if b.opts.Since <= 0 {
		return ""
	}
	return b.opts.Since.String()
}

// DefaultOutputPath returns the default archive path in dir for this builder.
func (b *Builder) DefaultOutputPath(dir string) string {
	ts := b.opts.Now().UTC().Format("20060102T150405Z")
	return filepath.Join(dir, defaultOutputName(b.hostname(), ts))
}

func toSet(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n != "" {
			m[n] = true
		}
	}
	return m
}
