// Package autoflare auto-captures a redacted diagnostic flare when the
// supervisor reports a collector crash-looping. It is opt-in
// (supervisor.auto_flare.enabled), rate-limited, and disk-bounded so a crash
// loop can never fill the disk with bundles. The actual bundle build + the
// fail-closed redaction gate live in internal/flare; this package only decides
// WHEN to build one and prunes old archives.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package autoflare

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/telemetryflow/telemetryflow-agent/internal/collector"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"github.com/telemetryflow/telemetryflow-agent/internal/selfstat"
)

// Defaults for a zero/invalid Config field.
const (
	defaultFailureThreshold = 5
	defaultMinInterval      = 15 * time.Minute
	defaultMaxRetained      = 5
	defaultCheckInterval    = 30 * time.Second
	archivePrefix           = "tfo-agent-autoflare-"
	stagingDirMode          = 0o700
)

// Config controls crash-loop auto-flare. Zero fields take the package defaults.
type Config struct {
	FailureThreshold int           // per-collector FailureCount that triggers
	MinInterval      time.Duration // rate limit between captures
	MaxRetained      int           // archives kept on disk (oldest pruned)
	OutputDir        string        // where archives are written
}

// StatesFunc returns the current collector statuses (agent.CollectorStates).
type StatesFunc func() []collector.CollectorStatus

// BuildFunc builds a redacted flare for the given incident to outPath. It is
// injected so the monitor need not know how a Builder is constructed, and so
// tests can drive it without a real agent.
type BuildFunc func(ctx context.Context, outPath, incident string) (*flare.Result, error)

// Monitor watches collector states and captures a flare on a crash loop.
type Monitor struct {
	cfg      Config
	states   StatesFunc
	build    BuildFunc
	hostname string
	logger   *zap.Logger
	now      func() time.Time
	tick     time.Duration

	lastFlare time.Time

	cBuilt      selfstat.Stat
	cBytes      selfstat.Stat
	cRedactions selfstat.Stat
	cGateFail   selfstat.Stat
	cErrors     selfstat.Stat
}

// Option customises a Monitor (tests inject a clock and a fast tick).
type Option func(*Monitor)

// WithClock injects the clock.
func WithClock(now func() time.Time) Option { return func(m *Monitor) { m.now = now } }

// WithCheckInterval sets how often collector states are polled.
func WithCheckInterval(d time.Duration) Option { return func(m *Monitor) { m.tick = d } }

// New builds a Monitor. states and build are required; logger may be nil.
func New(cfg Config, states StatesFunc, build BuildFunc, hostname string, logger *zap.Logger, opts ...Option) *Monitor {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaultFailureThreshold
	}
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = defaultMinInterval
	}
	if cfg.MaxRetained <= 0 {
		cfg.MaxRetained = defaultMaxRetained
	}
	if strings.TrimSpace(cfg.OutputDir) == "" {
		cfg.OutputDir = filepath.Join(os.TempDir(), "tfo-agent-flares")
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	m := &Monitor{
		cfg:         cfg,
		states:      states,
		build:       build,
		hostname:    hostname,
		logger:      logger.Named("autoflare"),
		now:         time.Now,
		tick:        defaultCheckInterval,
		cBuilt:      selfstat.RegisterStat("flare.auto_built", nil),
		cBytes:      selfstat.RegisterStat("flare.auto_bytes", nil),
		cRedactions: selfstat.RegisterStat("flare.auto_redactions", nil),
		cGateFail:   selfstat.RegisterStat("flare.auto_gate_failures", nil),
		cErrors:     selfstat.RegisterStat("flare.auto_errors", nil),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Run polls collector states until ctx is cancelled, capturing a flare when a
// collector crosses the failure threshold and the rate limit allows.
func (m *Monitor) Run(ctx context.Context) error {
	m.logger.Info("crash-loop auto-flare enabled",
		zap.Int("failure_threshold", m.cfg.FailureThreshold),
		zap.Duration("min_interval", m.cfg.MinInterval),
		zap.Int("max_retained", m.cfg.MaxRetained),
		zap.String("output_dir", m.cfg.OutputDir),
	)
	t := time.NewTicker(m.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			m.Check(ctx)
		}
	}
}

// Check runs one evaluation: if a collector is at/over the failure threshold and
// the rate limit allows, it captures a flare. Exported for tests.
func (m *Monitor) Check(ctx context.Context) {
	worst, name := 0, ""
	for _, s := range m.states() {
		if s.FailureCount > worst {
			worst, name = s.FailureCount, s.Name
		}
	}
	if worst < m.cfg.FailureThreshold {
		return
	}
	if !m.lastFlare.IsZero() && m.now().Sub(m.lastFlare) < m.cfg.MinInterval {
		return
	}
	m.capture(ctx, name, worst)
}

// capture builds one flare and prunes old archives. lastFlare is set BEFORE the
// build so a slow or failing build still consumes the rate-limit window (no
// per-tick retry storm).
func (m *Monitor) capture(ctx context.Context, collectorName string, failures int) {
	m.lastFlare = m.now()

	if err := os.MkdirAll(m.cfg.OutputDir, stagingDirMode); err != nil {
		m.cErrors.Incr(1)
		m.logger.Warn("auto-flare: cannot create output dir", zap.String("dir", m.cfg.OutputDir), zap.Error(err))
		return
	}
	ts := m.now().UTC().Format("20060102T150405Z")
	out := filepath.Join(m.cfg.OutputDir, fmt.Sprintf("%s%s-%s.zip", archivePrefix, m.hostname, ts))
	incident := fmt.Sprintf("crashloop:%s:failures=%d", collectorName, failures)

	res, err := m.build(ctx, out, incident)
	if err != nil {
		if errors.Is(err, flare.ErrGate) {
			m.cGateFail.Incr(1)
			m.logger.Error("auto-flare: redaction gate failed; no archive written", zap.Error(err))
		} else {
			m.cErrors.Incr(1)
			m.logger.Error("auto-flare: build failed", zap.Error(err))
		}
		return
	}

	m.cBuilt.Incr(1)
	m.cBytes.Incr(res.Bytes)
	if res.Manifest != nil {
		m.cRedactions.Incr(int64(res.Manifest.Totals.Redactions))
	}
	m.logger.Warn("auto-flare captured for crash-looping collector",
		zap.String("collector", collectorName),
		zap.Int("failures", failures),
		zap.String("path", res.Path),
		zap.Int64("bytes", res.Bytes),
	)
	m.prune()
}

// prune deletes the oldest auto-flare archives beyond MaxRetained.
func (m *Monitor) prune() {
	entries, err := os.ReadDir(m.cfg.OutputDir)
	if err != nil {
		return
	}
	var archives []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasPrefix(n, archivePrefix) && strings.HasSuffix(n, ".zip") {
			archives = append(archives, n)
		}
	}
	if len(archives) <= m.cfg.MaxRetained {
		return
	}
	// The timestamp in the name sorts chronologically; oldest first.
	sort.Strings(archives)
	for _, old := range archives[:len(archives)-m.cfg.MaxRetained] {
		p := filepath.Join(m.cfg.OutputDir, old)
		if err := os.Remove(p); err != nil {
			m.logger.Debug("auto-flare: prune failed", zap.String("path", p), zap.Error(err))
		}
	}
}
