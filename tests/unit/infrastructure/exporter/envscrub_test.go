// Package exporter_test — hermetic environment setup for the exporter output
// unit tests.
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
package exporter_test

import (
	"os"
	"strings"
	"testing"
)

// TestMain makes the exporter unit tests hermetic against the developer's
// ambient AWS environment.
//
// The CloudWatch output's Connect() calls aws config.LoadDefaultConfig, which
// reads AWS_PROFILE and the shared ~/.aws/config and credentials files. On a
// workstation configured for real AWS accounts — especially SSO profiles whose
// cached token has expired — that load returns an error, so the otherwise
// offline TestCloudWatch_Connect_AuthModes fails only on those machines while
// passing in CI and on clean shells.
//
// To keep the assertion deterministic we strip every AWS_* variable, redirect
// the shared-config and credentials file paths to os.DevNull so no real profile
// is read, and disable the EC2 instance-metadata service so the SDK never
// reaches out over the network. LoadDefaultConfig then resolves to empty,
// well-formed defaults and Connect() builds its client without error.
//
// This only shapes the test process. Production Connect() still honors the
// operator's ambient AWS configuration exactly as before.
func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		if name, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, "AWS_") {
			_ = os.Unsetenv(name)
		}
	}
	_ = os.Setenv("AWS_CONFIG_FILE", os.DevNull)
	_ = os.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	_ = os.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	os.Exit(m.Run())
}
