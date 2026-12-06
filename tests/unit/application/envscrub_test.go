// Package application_test contains unit tests for CLI command wiring,
// configuration bootstrap, and the application entry point.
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
package application_test

import (
	"os"
	"strings"
	"testing"
)

// TestMain makes the configuration tests in this package hermetic.
//
// The agent config loader uses viper AutomaticEnv (prefix TFOAGENT) together
// with explicit TELEMETRYFLOW_* bindings, so any such variable exported in a
// developer's shell (for example when running the agent locally against a real
// collector) would override built-in defaults and even explicit file values.
// Tests that assert those defaults/file values via Load("") would then fail
// only on machines where the variable happens to be set. Scrubbing the ambient
// environment before the suite runs keeps the assertions deterministic.
//
// Per-test overrides via t.Setenv are unaffected: they are applied after this
// scrub and restored automatically when the test finishes.
func TestMain(m *testing.M) {
	scrubTelemetryFlowEnv()
	os.Exit(m.Run())
}

// scrubTelemetryFlowEnv unsets every environment variable the agent config
// loader can consume by convention (TELEMETRYFLOW* explicit binds and TFOAGENT*
// AutomaticEnv), leaving the rest of the environment intact.
func scrubTelemetryFlowEnv() {
	for _, kv := range os.Environ() {
		name, _, found := strings.Cut(kv, "=")
		if !found {
			continue
		}
		if strings.HasPrefix(name, "TELEMETRYFLOW") || strings.HasPrefix(name, "TFOAGENT") {
			_ = os.Unsetenv(name)
		}
	}
}
