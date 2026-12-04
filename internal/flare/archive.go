// Zip archive writer and output-path helpers for the flare bundle.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// zipDir writes every regular file under srcDir into a zip archive at dstPath
// (mode 0600) and returns the archive size and its lowercase hex SHA-256.
//
// Entry names are the slash-separated paths relative to srcDir. All names come
// from flare's own section writers (validated by safeRel), so no traversal or
// absolute path can reach the archive; entries are sorted for determinism.
func zipDir(srcDir, dstPath string) (size int64, sha string, err error) {
	files, err := collectFiles(srcDir)
	if err != nil {
		return 0, "", err
	}

	// #nosec G304 -- dstPath is the operator-chosen flare output path.
	out, err := os.OpenFile(filepath.Clean(dstPath), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, bundleFileMode)
	if err != nil {
		return 0, "", fmt.Errorf("create archive: %w", err)
	}
	hasher := sha256.New()
	zw := zip.NewWriter(io.MultiWriter(out, hasher))

	writeErr := func() error {
		for _, rel := range files {
			if err := addZipEntry(zw, srcDir, rel); err != nil {
				return err
			}
		}
		return nil
	}()

	// Close the zip writer first (flushes the central directory), then the file.
	if cerr := zw.Close(); cerr != nil && writeErr == nil {
		writeErr = fmt.Errorf("finalise archive: %w", cerr)
	}
	if cerr := out.Close(); cerr != nil && writeErr == nil {
		writeErr = fmt.Errorf("close archive: %w", cerr)
	}
	if writeErr != nil {
		_ = os.Remove(dstPath)
		return 0, "", writeErr
	}

	info, err := os.Stat(dstPath)
	if err != nil {
		return 0, "", fmt.Errorf("stat archive: %w", err)
	}
	return info.Size(), hex.EncodeToString(hasher.Sum(nil)), nil
}

// addZipEntry copies one file into the archive under its relative name.
func addZipEntry(zw *zip.Writer, srcDir, rel string) error {
	full := filepath.Join(srcDir, filepath.FromSlash(rel))
	// #nosec G304 -- 'full' is srcDir (a MkdirTemp staging dir) joined with a
	// name produced and validated by flare's own section writers.
	f, err := os.Open(filepath.Clean(full))
	if err != nil {
		return fmt.Errorf("open %q: %w", rel, err)
	}
	defer func() { _ = f.Close() }()

	hdr := &zip.FileHeader{Name: rel, Method: zip.Deflate}
	hdr.SetMode(bundleFileMode)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return fmt.Errorf("zip header %q: %w", rel, err)
	}
	if _, err := io.Copy(w, f); err != nil {
		return fmt.Errorf("zip copy %q: %w", rel, err)
	}
	return nil
}

// collectFiles returns the sorted slash-relative paths of every regular file
// under root.
func collectFiles(root string) ([]string, error) {
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk staging: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// totalBytes sums the sizes of regular files under root.
func totalBytes(root string) (int64, error) {
	var total int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

// defaultOutputName builds the default archive file name for a host at a time.
func defaultOutputName(hostname, ts string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if h == "" {
		h = "agent"
	}
	h = sanitizeFileToken(h)
	return fmt.Sprintf("tfo-agent-flare-%s-%s.zip", h, ts)
}

// sanitizeFileToken keeps a token safe for use in a file name.
func sanitizeFileToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}
