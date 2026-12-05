// Tests for flare archive, section-path safety and manifest helpers.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSafeRel(t *testing.T) {
	ok := []string{"a.txt", "sub/b.json", "x/y/z.prom"}
	for _, n := range ok {
		if _, err := flare.SafeRelForTest(n); err != nil {
			t.Errorf("flare.SafeRelForTest(%q) unexpected error: %v", n, err)
		}
	}
	bad := []string{"", "/etc/passwd", "../escape", "a/../../b", "\\windows"}
	for _, n := range bad {
		if _, err := flare.SafeRelForTest(n); err == nil {
			t.Errorf("flare.SafeRelForTest(%q) should have been rejected", n)
		}
	}
}

func TestSectionWriterRejectsTraversal(t *testing.T) {
	staging := t.TempDir()
	man := flare.NewManifestForTest("v", "c", "p", "h", "", flare.RedactStrict, "", time.Now())
	sw, err := flare.NewSectionWriterForTest(staging, "config", flare.NewRedactor(flare.RedactStrict), man)
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.File("../../escape.txt", flare.KindText, "test", []byte("x")); err == nil {
		t.Fatal("expected traversal rejection")
	}
	// A legitimate write lands under the section dir with the right mode.
	if err := sw.File("ok.txt", flare.KindText, "test", []byte("hello")); err != nil {
		t.Fatalf("legit write failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(staging, "config", "ok.txt"))
	if err != nil {
		t.Fatalf("stat written file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != flare.BundleFileModeForTest {
		t.Errorf("file mode = %o, want %o", perm, flare.BundleFileModeForTest)
	}
}

func TestZipDirRoundTrip(t *testing.T) {
	src := t.TempDir()
	mustWrite(t, filepath.Join(src, "a.txt"), "alpha")
	mustWrite(t, filepath.Join(src, "sub", "b.txt"), "bravo")

	out := filepath.Join(t.TempDir(), "out.zip")
	size, sha, err := flare.ZipDirForTest(src, out)
	if err != nil {
		t.Fatalf("flare.ZipDirForTest: %v", err)
	}
	if size <= 0 || len(sha) != 64 {
		t.Fatalf("bad size/sha: %d %q", size, sha)
	}
	// Archive mode must be 0600.
	info, _ := os.Stat(out)
	if info.Mode().Perm() != flare.BundleFileModeForTest {
		t.Errorf("archive mode = %o, want %o", info.Mode().Perm(), flare.BundleFileModeForTest)
	}

	// Determinism: same inputs -> same digest.
	out2 := filepath.Join(t.TempDir(), "out2.zip")
	_, sha2, err := flare.ZipDirForTest(src, out2)
	if err != nil {
		t.Fatalf("flare.ZipDirForTest 2: %v", err)
	}
	if sha != sha2 {
		t.Errorf("zip not deterministic: %q vs %q", sha, sha2)
	}
}

func TestDefaultOutputName(t *testing.T) {
	name := flare.DefaultOutputNameForTest("web 01/prod", "20261205T120000Z")
	want := "tfo-agent-flare-web-01-prod-20261205T120000Z.zip"
	if name != want {
		t.Errorf("flare.DefaultOutputNameForTest = %q, want %q", name, want)
	}
	if got := flare.DefaultOutputNameForTest("", "T"); got != "tfo-agent-flare-agent-T.zip" {
		t.Errorf("empty host name = %q", got)
	}
}

func TestManifestFinalizeSortsAndTotals(t *testing.T) {
	m := flare.NewManifestForTest("v", "c", "p", "h", "", flare.RedactStrict, "1h", time.Now())
	m.AddFileForTest(flare.FileEntry{Path: "z/last.txt", Redactions: 1})
	m.AddFileForTest(flare.FileEntry{Path: "a/first.txt", Redactions: 2, Error: "boom"})
	m.FinalizeForTest()

	if m.Files[0].Path != "a/first.txt" || m.Files[1].Path != "z/last.txt" {
		t.Errorf("files not sorted: %+v", m.Files)
	}
	if m.Totals.Files != 2 || m.Totals.Redactions != 3 || m.Totals.Errors != 1 {
		t.Errorf("totals wrong: %+v", m.Totals)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
