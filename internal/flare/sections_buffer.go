// Flare section: on-disk buffer state (size, item ages) for the agent's
// disk-backed export buffer.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// bufferState is the snapshot written to buffer/buffer-state.json.
type bufferState struct {
	Enabled       bool   `json:"enabled"`
	Path          string `json:"path"`
	MaxSizeMB     int64  `json:"max_size_mb"`
	Exists        bool   `json:"exists"`
	FileCount     int    `json:"file_count"`
	TotalBytes    int64  `json:"total_bytes"`
	OldestAgeSecs int64  `json:"oldest_item_age_seconds,omitempty"`
	NewestAgeSecs int64  `json:"newest_item_age_seconds,omitempty"`
}

// collectBuffer inspects the disk-backed buffer directory without reading the
// buffered telemetry itself (only file metadata is used).
func (b *Builder) collectBuffer(_ context.Context, w *sectionWriter) error {
	if b.cfg == nil || b.cfg.Buffer.Path == "" {
		w.Note("no buffer path configured (buffer.path empty)")
		return nil
	}
	bs := bufferState{
		Enabled:   b.cfg.Buffer.Enabled,
		Path:      b.cfg.Buffer.Path,
		MaxSizeMB: b.cfg.Buffer.MaxSizeMB,
	}

	info, err := os.Stat(b.cfg.Buffer.Path)
	if err != nil || !info.IsDir() {
		w.Note("buffer path %q not present or not a directory", b.cfg.Buffer.Path)
	} else {
		bs.Exists = true
		now := b.opts.Now()
		var oldest, newest time.Time
		walkErr := filepath.Walk(b.cfg.Buffer.Path, func(_ string, fi os.FileInfo, werr error) error {
			if werr != nil {
				return werr
			}
			if fi.IsDir() {
				return nil
			}
			bs.FileCount++
			bs.TotalBytes += fi.Size()
			mt := fi.ModTime()
			if oldest.IsZero() || mt.Before(oldest) {
				oldest = mt
			}
			if mt.After(newest) {
				newest = mt
			}
			return nil
		})
		if walkErr != nil {
			w.Note("error walking buffer dir: %v", walkErr)
		}
		if !oldest.IsZero() {
			bs.OldestAgeSecs = int64(now.Sub(oldest).Seconds())
			bs.NewestAgeSecs = int64(now.Sub(newest).Seconds())
		}
	}

	buf, err := json.MarshalIndent(bs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal buffer state: %w", err)
	}
	return w.File("buffer-state.json", KindJSON, b.cfg.Buffer.Path, buf)
}
