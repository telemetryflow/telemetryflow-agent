// TelemetryFlow Agent - config env-expansion tests.
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package config

import (
	"os"
	"testing"
)

// TestExpandEnvWithDefault verifies that config env-interpolation honors the
// POSIX ${VAR:-default} form. Plain os.ExpandEnv does NOT: it treats the entire
// "VAR:-default" string as the variable name, so the default is lost AND a set
// variable is never matched. The shipped configs rely on ${VAR:-default} for the
// OTLP endpoint, backend endpoint, and the HTTP-only logs endpoint (:4318) — if
// the default is dropped, logs fall back to the gRPC :4317 host and ingestion fails.
func TestExpandEnvWithDefault(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		envKey string // "" means set no env var
		envVal string
		want   string
	}{
		{
			name:  "default used when var unset",
			input: "${TFO_TEST_ENDPOINT:-https://api.telemetryflow.id:4317}",
			want:  "https://api.telemetryflow.id:4317",
		},
		{
			name:   "env value wins over default when set",
			input:  "${TFO_TEST_ENDPOINT:-https://api.telemetryflow.id:4317}",
			envKey: "TFO_TEST_ENDPOINT",
			envVal: "https://tfo-collector:4317",
			want:   "https://tfo-collector:4317",
		},
		{
			name:  "logs HTTP :4318 default survives (the core ingestion fix)",
			input: "${TFO_TEST_LOGS:-https://api.telemetryflow.id:4318/v2/logs}",
			want:  "https://api.telemetryflow.id:4318/v2/logs",
		},
		{
			name:   "logs override to in-cluster collector",
			input:  "${TFO_TEST_LOGS:-https://api.telemetryflow.id:4318/v2/logs}",
			envKey: "TFO_TEST_LOGS",
			envVal: "https://tfo-collector:4318/v2/logs",
			want:   "https://tfo-collector:4318/v2/logs",
		},
		{
			name:   "empty env falls back to default",
			input:  "${TFO_TEST_EMPTY:-fallback}",
			envKey: "TFO_TEST_EMPTY",
			envVal: "",
			want:   "fallback",
		},
		{
			name:   "plain ${VAR} still expands when set",
			input:  "${TFO_TEST_PLAIN}",
			envKey: "TFO_TEST_PLAIN",
			envVal: "value",
			want:   "value",
		},
		{
			name:  "plain ${VAR} unset expands to empty",
			input: "${TFO_TEST_PLAIN_UNSET}",
			want:  "",
		},
		{
			name:   "bare $VAR still expands",
			input:  "$TFO_TEST_BARE/suffix",
			envKey: "TFO_TEST_BARE",
			envVal: "pre",
			want:   "pre/suffix",
		},
		{
			name:  "literal text with no vars is unchanged",
			input: "plain-value-no-vars",
			want:  "plain-value-no-vars",
		},
		{
			name:  "default containing colons (URL) is preserved",
			input: "${TFO_TEST_URL:-grpc://host:4317/path:keep}",
			want:  "grpc://host:4317/path:keep",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Ensure a clean slate for the keys this case touches.
			os.Unsetenv("TFO_TEST_ENDPOINT")
			os.Unsetenv("TFO_TEST_LOGS")
			os.Unsetenv("TFO_TEST_EMPTY")
			os.Unsetenv("TFO_TEST_PLAIN")
			os.Unsetenv("TFO_TEST_PLAIN_UNSET")
			os.Unsetenv("TFO_TEST_BARE")
			os.Unsetenv("TFO_TEST_URL")
			if tt.envKey != "" {
				t.Setenv(tt.envKey, tt.envVal)
			}
			if got := expandEnvWithDefault(tt.input); got != tt.want {
				t.Errorf("expandEnvWithDefault(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
