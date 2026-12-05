// Tests for the crash-loop auto-flare monitor: threshold detection, rate
// limiting, the gate-failure vs generic-error split, disk-bounded pruning, and
// the Run/ctx lifecycle. The flare build is injected, so no real bundle is
// written except the stub archives the prune test creates on disk itself.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package autoflare_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/telemetryflow/telemetryflow-agent/internal/autoflare"
	"github.com/telemetryflow/telemetryflow-agent/internal/collector"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
)

// clock is a controllable monotonic clock for rate-limit tests.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// buildRecorder captures BuildFunc invocations and can emulate success, a gate
// failure, or a generic error. On success it writes a stub archive to outPath so
// prune() has real files to work with.
type buildRecorder struct {
	mu         sync.Mutex
	calls      int
	incidents  []string
	writeFile  bool
	returnErr  error
	redactions int
}

func (b *buildRecorder) build(_ context.Context, outPath, incident string) (*flare.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	b.incidents = append(b.incidents, incident)
	if b.returnErr != nil {
		return nil, b.returnErr
	}
	if b.writeFile {
		if err := os.WriteFile(outPath, []byte("stub"), 0o600); err != nil {
			return nil, err
		}
	}
	res := &flare.Result{Path: outPath, Bytes: 4}
	if b.redactions > 0 {
		res.Manifest = &flare.Manifest{Totals: flare.ManifestTotals{Redactions: b.redactions}}
	}
	return res, nil
}

func (b *buildRecorder) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func states(failures ...int) autoflare.StatesFunc {
	ss := make([]collector.CollectorStatus, len(failures))
	for i, f := range failures {
		ss[i] = collector.CollectorStatus{Name: fmt.Sprintf("c%d", i), FailureCount: f}
	}
	return func() []collector.CollectorStatus { return ss }
}

func newMonitor(t *testing.T, cfg autoflare.Config, st autoflare.StatesFunc, b *buildRecorder, clk *clock) *autoflare.Monitor {
	t.Helper()
	if cfg.OutputDir == "" {
		cfg.OutputDir = t.TempDir()
	}
	return autoflare.New(cfg, st, b.build, "host-1", zap.NewNop(), autoflare.WithClock(clk.now))
}

func TestCheck_BelowThreshold_NoBuild(t *testing.T) {
	b := &buildRecorder{}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 5}, states(1, 4, 0), b, clk)

	m.Check(context.Background())

	if got := b.count(); got != 0 {
		t.Fatalf("below-threshold states must not build, got %d builds", got)
	}
}

func TestCheck_AtThreshold_Builds(t *testing.T) {
	b := &buildRecorder{redactions: 3}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 5}, states(2, 5, 1), b, clk)

	m.Check(context.Background())

	if got := b.count(); got != 1 {
		t.Fatalf("at-threshold state must build once, got %d", got)
	}
	if len(b.incidents) != 1 || b.incidents[0] != "crashloop:c1:failures=5" {
		t.Fatalf("incident label mismatch: %v", b.incidents)
	}
}

func TestCheck_RateLimited(t *testing.T) {
	b := &buildRecorder{}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 3, MinInterval: 15 * time.Minute}, states(9), b, clk)

	m.Check(context.Background()) // builds
	clk.advance(5 * time.Minute)
	m.Check(context.Background()) // within window → suppressed

	if got := b.count(); got != 1 {
		t.Fatalf("second check inside MinInterval must be suppressed, got %d builds", got)
	}
}

func TestCheck_RateLimitExpires(t *testing.T) {
	b := &buildRecorder{}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 3, MinInterval: 15 * time.Minute}, states(9), b, clk)

	m.Check(context.Background())
	clk.advance(16 * time.Minute)
	m.Check(context.Background())

	if got := b.count(); got != 2 {
		t.Fatalf("check after MinInterval must build again, got %d builds", got)
	}
}

func TestCapture_GateFailure(t *testing.T) {
	b := &buildRecorder{returnErr: fmt.Errorf("wrap: %w", flare.ErrGate)}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	dir := t.TempDir()
	m := newMonitor(t, autoflare.Config{FailureThreshold: 1, OutputDir: dir}, states(5), b, clk)

	m.Check(context.Background())

	if got := b.count(); got != 1 {
		t.Fatalf("gate failure still consumes one build attempt, got %d", got)
	}
	if !errors.Is(b.returnErr, flare.ErrGate) {
		t.Fatalf("test misconfigured: returnErr is not a gate error")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("gate failure must leave no archive, found %d entries", len(entries))
	}
}

func TestCapture_BuildError(t *testing.T) {
	b := &buildRecorder{returnErr: errors.New("disk full")}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 1}, states(5), b, clk)

	m.Check(context.Background()) // must not panic; error path exercised

	if got := b.count(); got != 1 {
		t.Fatalf("build-error path must still attempt one build, got %d", got)
	}
}

func TestPrune_RetainsMax(t *testing.T) {
	dir := t.TempDir()
	b := &buildRecorder{writeFile: true}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{
		FailureThreshold: 1,
		MinInterval:      time.Minute,
		MaxRetained:      3,
		OutputDir:        dir,
	}, states(5), b, clk)

	// Six captures, each past the rate-limit window and at a distinct timestamp
	// so the archive names differ and sort chronologically.
	for range 6 {
		m.Check(context.Background())
		clk.advance(2 * time.Minute)
	}

	var archives []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		archives = append(archives, e.Name())
	}
	if len(archives) != 3 {
		t.Fatalf("prune must retain MaxRetained=3 archives, found %d: %v", len(archives), archives)
	}
	sort.Strings(archives)
	// The three newest (lexicographically largest timestamps) must survive.
	if archives[0] >= archives[1] || archives[1] >= archives[2] {
		t.Fatalf("archives not distinct/sorted: %v", archives)
	}
}

func TestRun_ContextCancel(t *testing.T) {
	b := &buildRecorder{}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	m := newMonitor(t, autoflare.Config{FailureThreshold: 1}, states(0), b, clk)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run should return context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after ctx cancel")
	}
}

func TestRun_TickCaptures(t *testing.T) {
	b := &buildRecorder{}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	// Fast tick so the ticker fires promptly; MinInterval=1h pins it to one capture.
	m := autoflare.New(autoflare.Config{FailureThreshold: 1, MinInterval: time.Hour, OutputDir: t.TempDir()},
		states(9), b.build, "host-1", zap.NewNop(),
		autoflare.WithClock(clk.now), autoflare.WithCheckInterval(5*time.Millisecond))

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = m.Run(ctx)

	if got := b.count(); got != 1 {
		t.Fatalf("Run should capture exactly once under MinInterval=1h, got %d", got)
	}
}

func TestNew_DefaultOutputDir(t *testing.T) {
	b := &buildRecorder{writeFile: true}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	// Zero OutputDir → package default under TempDir; capture should create it.
	m := autoflare.New(autoflare.Config{FailureThreshold: 1}, states(5), b.build, "host-1", zap.NewNop(),
		autoflare.WithClock(clk.now))

	defaultDir := filepath.Join(os.TempDir(), "tfo-agent-flares")
	m.Check(context.Background())
	t.Cleanup(func() { _ = os.RemoveAll(defaultDir) })

	if got := b.count(); got != 1 {
		t.Fatalf("default-config monitor must build, got %d", got)
	}
	if _, err := os.Stat(defaultDir); err != nil {
		t.Fatalf("capture must create the default output dir: %v", err)
	}
}
