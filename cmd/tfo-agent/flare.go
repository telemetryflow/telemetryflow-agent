// The flare command: collect a redacted diagnostic bundle for agent diagnosis
// and Incident Response Management (IRM). See docs/FLARE.md.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/telemetryflow/telemetryflow-agent/internal/config"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"github.com/telemetryflow/telemetryflow-agent/internal/version"
)

// flareCmd returns the flare command — collect a redacted diagnostic bundle for
// agent diagnosis and Incident Response Management (IRM). See docs/FLARE.md.
func flareCmd() *cobra.Command {
	var (
		output      string
		incident    string
		since       time.Duration
		includes    []string
		excludes    []string
		upload      bool
		uploadURL   string
		redactLevel string
		assumeYes   bool
		jsonOut     bool
	)

	cmd := &cobra.Command{
		Use:   "flare",
		Short: "Collect a redacted diagnostic bundle for support and incident response",
		Long: `Collect a single, redacted diagnostic bundle (configuration, host and
runtime state, buffer/health/connectivity diagnostics and the agent's own
self-metrics) into one archive for diagnosis and Incident Response Management.

Secrets never reach the bundle: the raw config is captured without resolving
@{store:key}/${VAR} references, all text is scrubbed, and a fail-closed scan
gate aborts the flare if any secret-shaped value survives.

Examples:
  tfo-agent flare
  tfo-agent flare --incident INC-4821 --since 30m
  tfo-agent flare --incident INC-4821 --upload
  tfo-agent flare --include pprof --exclude logs -o /tmp/flare.zip`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runFlare(cmd, flareParams{
				output:      output,
				incident:    incident,
				since:       since,
				includes:    includes,
				excludes:    excludes,
				upload:      upload,
				uploadURL:   uploadURL,
				redactLevel: redactLevel,
				assumeYes:   assumeYes,
				jsonOut:     jsonOut,
			})
		},
	}

	f := cmd.Flags()
	f.StringVarP(&output, "output", "o", "", "archive path (default: ./tfo-agent-flare-<host>-<ts>.zip)")
	f.StringVar(&incident, "incident", "", "incident/case id to stamp into the flare (IRM correlation)")
	f.DurationVar(&since, "since", time.Hour, "time window for time-bounded sections (e.g. logs)")
	f.StringArrayVar(&includes, "include", nil, "opt-in sections to add (repeatable; e.g. pprof)")
	f.StringArrayVar(&excludes, "exclude", nil, "sections to drop (repeatable; e.g. logs)")
	f.BoolVar(&upload, "upload", false, "upload the flare to the platform after building (asks for confirmation)")
	f.StringVar(&uploadURL, "upload-path", "", "override the platform IRM intake path (provisional contract)")
	f.StringVar(&redactLevel, "redact-level", "strict", "redaction level: strict or standard (never off)")
	f.BoolVarP(&assumeYes, "yes", "y", false, "skip confirmation prompts (automation)")
	f.BoolVar(&jsonOut, "json", false, "print the result as JSON (implies --yes)")

	return cmd
}

type flareParams struct {
	output      string
	incident    string
	since       time.Duration
	includes    []string
	excludes    []string
	upload      bool
	uploadURL   string
	redactLevel string
	assumeYes   bool
	jsonOut     bool
}

// runFlare orchestrates config load, bundle build, optional upload, and output.
func runFlare(cmd *cobra.Command, p flareParams) error {
	out := cmd.OutOrStdout()

	// Startup banner — same as `tfo-agent` / `tfo-agent start`. Human output
	// only; --json must stay a clean, parseable document.
	if !p.jsonOut {
		_, _ = fmt.Fprint(out, version.Banner())
	}

	// Config is optional: a flare is useful precisely when the agent won't
	// start. A load failure degrades to a nil config (sections note it).
	cfg, cfgErr := config.NewLoader().Load(cfgFile)
	if cfgErr != nil {
		cfg = nil
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: config did not load (%v); building a degraded flare\n", cfgErr)
	}

	level := flare.RedactStrict
	if strings.EqualFold(p.redactLevel, "standard") {
		level = flare.RedactStandard
	}

	builder := flare.NewBuilder(cfg, flareLogger(),
		flare.WithConfigFile(cfgFile),
		flare.WithIncident(p.incident),
		flare.WithSince(p.since),
		flare.WithIncludes(p.includes...),
		flare.WithExcludes(p.excludes...),
		flare.WithRedactLevel(level),
	)

	outPath := p.output
	if outPath == "" {
		outPath = builder.DefaultOutputPath(".")
	}

	assumeYes := p.assumeYes || p.jsonOut
	if !assumeYes {
		_, _ = fmt.Fprintf(out, "TelemetryFlow Agent — Flare\n")
		_, _ = fmt.Fprintf(out, "  redaction: %s\n  output:    %s\n", level, outPath)
		if p.incident != "" {
			_, _ = fmt.Fprintf(out, "  incident:  %s\n", p.incident)
		}
		if !confirm(cmd, "Build this diagnostic bundle?") {
			return fmt.Errorf("aborted")
		}
	}

	ctx := context.Background()
	result, err := builder.Build(ctx, outPath)
	if err != nil {
		return err
	}

	if p.upload {
		if err := doUpload(cmd, cfg, result, p, assumeYes); err != nil {
			return err
		}
	}

	return printResult(out, result, p.jsonOut)
}

// doUpload confirms and performs the IRM upload.
func doUpload(cmd *cobra.Command, cfg *config.Config, result *flare.Result, p flareParams, assumeYes bool) error {
	if cfg == nil {
		return fmt.Errorf("upload: no config loaded; cannot resolve platform endpoint or ingestion key")
	}
	backend := cfg.GetBackendEndpoint()
	if !assumeYes && !confirm(cmd, fmt.Sprintf("Upload %s to %s?", result.Path, backend)) {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "upload skipped; flare kept locally at %s\n", result.Path)
		return nil
	}

	var opts []flare.UploaderOption
	if p.uploadURL != "" {
		opts = append(opts, flare.WithUploadPath(p.uploadURL))
	}
	uploader := flare.NewUploader(backend, cfg.GetEffectiveAPIKeyID(), cfg.GetEffectiveAPIKeySecret(),
		cfg.GetEffectiveTimeout(), opts...)

	resp, err := uploader.Upload(context.Background(), result, p.incident, cfg.Agent.Hostname)
	if err != nil {
		return err
	}
	ref := resp.ReferenceID
	if ref == "" {
		ref = "(no reference id returned)"
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "uploaded to platform IRM: reference=%s\n", ref)
	return nil
}

// printResult prints the human or JSON summary.
func printResult(out writer, result *flare.Result, jsonOut bool) error {
	if jsonOut {
		payload := map[string]any{
			"path":         result.Path,
			"bytes":        result.Bytes,
			"sha256":       result.SHA256,
			"gate_passed":  result.Manifest.Gate.Passed,
			"files":        result.Manifest.Totals.Files,
			"redactions":   result.Manifest.Totals.Redactions,
			"section_errs": result.Manifest.Totals.Errors,
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	_, _ = fmt.Fprintf(out, "\nFlare written: %s  (%d bytes)\n", result.Path, result.Bytes)
	_, _ = fmt.Fprintf(out, "  sha256:      %s\n", result.SHA256)
	_, _ = fmt.Fprintf(out, "  files:       %d  (redactions: %d, section errors: %d)\n",
		result.Manifest.Totals.Files, result.Manifest.Totals.Redactions, result.Manifest.Totals.Errors)
	_, _ = fmt.Fprintf(out, "  gate:        %s\n", gateLabel(result.Manifest.Gate.Passed))
	return nil
}

// writer is the minimal io.Writer the printer needs.
type writer interface{ Write([]byte) (int, error) }

// confirm asks a y/N question on the command's IO.
func confirm(cmd *cobra.Command, question string) bool {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s [y/N]: ", question)
	scanner := bufio.NewScanner(cmd.InOrStdin())
	if !scanner.Scan() {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(scanner.Text()))
	return ans == "y" || ans == "yes"
}

// flareLogger returns a logger honouring the global --log-level, else silent.
func flareLogger() *zap.Logger {
	if logLevel == "debug" {
		if lg, err := initLogger(config.LoggingConfig{Level: logLevel, Format: logFormat}); err == nil {
			return lg
		}
	}
	return zap.NewNop()
}

func gateLabel(passed bool) string {
	if passed {
		return "PASS (0 findings)"
	}
	return "FAIL"
}
