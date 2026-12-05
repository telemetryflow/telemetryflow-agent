// Tests for the flare redaction pipeline and the fail-closed scan gate.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"fmt"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"strings"
	"testing"
)

func TestScrubText(t *testing.T) {
	r := flare.NewRedactor(flare.RedactStrict)
	tests := []struct {
		name       string
		in         string
		mustNotHas []string
		mustHas    []string
	}{
		{
			name:       "platform secret",
			in:         "key=tfs_abc123DEF456ghi",
			mustNotHas: []string{"tfs_abc123DEF456ghi"},
			mustHas:    []string{flare.RedactedTokenForTest},
		},
		{
			name:       "platform key id",
			in:         "id=tfk_0099887766aa",
			mustNotHas: []string{"tfk_0099887766aa"},
		},
		{
			name:       "uri credentials masked, host kept",
			in:         "postgres://admin:s3cr3tPass@db.internal:5432/app",
			mustNotHas: []string{"s3cr3tPass", "admin:"},
			mustHas:    []string{"db.internal:5432", flare.RedactedTokenForTest},
		},
		{
			name:       "jwt",
			in:         "auth eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT",
			mustNotHas: []string{"SflKxwRJSMeKKF2QT"},
		},
		{
			name:       "authorization bearer",
			in:         "Authorization: Bearer abcDEF123456xyz",
			mustNotHas: []string{"abcDEF123456xyz"},
		},
		{
			name:       "aws access key",
			in:         "AKIAIOSFODNN7EXAMPLE and more",
			mustNotHas: []string{"AKIAIOSFODNN7EXAMPLE"},
		},
		{
			name:    "benign text untouched",
			in:      "endpoint=collector:4317 compression=gzip level=info",
			mustHas: []string{"collector:4317", "gzip", "info"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := r.ScrubText([]byte(tc.in))
			got := string(out)
			for _, s := range tc.mustNotHas {
				if strings.Contains(got, s) {
					t.Errorf("scrubbed output still contains secret %q: %q", s, got)
				}
			}
			for _, s := range tc.mustHas {
				if !strings.Contains(got, s) {
					t.Errorf("scrubbed output missing expected %q: %q", s, got)
				}
			}
		})
	}
}

func TestRedactYAML(t *testing.T) {
	raw := `telemetryflow:
  endpoint: collector:4317
  api_key_id: tfk_abc123456
  api_key_secret: tfs_supersecretvalue123
  password: hunter2pass
collectors:
  postgresql:
    uri: postgres://user:p4ssw0rd@db:5432/app
    enabled: true
items:
  - token: topsecrettoken123
  - name: ok
# trailing comment with tfs_leakedsecret999
`
	r := flare.NewRedactor(flare.RedactStrict)
	out, n := r.RedactYAML([]byte(raw))
	got := string(out)

	mustNotHave := []string{
		"tfs_supersecretvalue123",
		"hunter2pass",
		"p4ssw0rd",
		"topsecrettoken123",
		"tfs_leakedsecret999",
		"tfk_abc123456",
	}
	for _, s := range mustNotHave {
		if strings.Contains(got, s) {
			t.Errorf("redacted YAML still contains secret %q\n---\n%s", s, got)
		}
	}
	// Non-secret structure must survive.
	for _, s := range []string{"collector:4317", "db:5432", flare.RedactedTokenForTest, "enabled"} {
		if !strings.Contains(got, s) {
			t.Errorf("redacted YAML missing expected %q\n---\n%s", s, got)
		}
	}
	if n == 0 {
		t.Error("expected a non-zero redaction count")
	}
	// The gate must find nothing in the redacted output.
	if hits := r.Scan(out); len(hits) != 0 {
		t.Errorf("gate found secrets in redacted output: %v", hits)
	}
}

func TestRedactYAML_MalformedFallsBackToScrub(t *testing.T) {
	raw := "this: is: not: valid: yaml: [oops tfs_leakedsecretabc123\n"
	r := flare.NewRedactor(flare.RedactStrict)
	out, _ := r.RedactYAML([]byte(raw))
	if strings.Contains(string(out), "tfs_leakedsecretabc123") {
		t.Errorf("malformed YAML path leaked secret: %s", out)
	}
	if hits := r.Scan(out); len(hits) != 0 {
		t.Errorf("gate found secrets after malformed fallback: %v", hits)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{
		"password", "api_key", "api_key_id", "api_key_secret", "api_secret",
		"session_token", "bearer_token", "token", "passphrase", "private_key",
		"push_api_key_secret", "platform_api_key_secret", "access_key", "secret_key",
		"PASSWORD", "Api_Key_Secret",
	}
	for _, k := range sensitive {
		if !flare.IsSensitiveKeyForTest(k) {
			t.Errorf("expected %q to be sensitive", k)
		}
	}
	// Paths and benign keys must NOT be treated as secrets.
	notSensitive := []string{
		"cert_file", "key_file", "private_key_file", "public_key_file",
		"endpoint", "uri", "url", "hostname", "enabled", "port", "key_path",
	}
	for _, k := range notSensitive {
		if flare.IsSensitiveKeyForTest(k) {
			t.Errorf("did not expect %q to be treated as a secret key", k)
		}
	}
}

func TestScanGateDetectsRealSecrets(t *testing.T) {
	r := flare.NewRedactor(flare.RedactStrict)
	cases := map[string]string{
		"platform-secret": "tfs_abc123def456ghi",
		"pem-private-key": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJB\n-----END RSA PRIVATE KEY-----",
		"uri-credentials": "mysql://root:toor@127.0.0.1:3306/db",
		"jwt":             "eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSMeK",
	}
	for want, in := range cases {
		hits := r.Scan([]byte(in))
		if len(hits) == 0 {
			t.Errorf("gate missed %s in %q", want, in)
			continue
		}
		found := false
		for _, h := range hits {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Errorf("gate for %q returned %v, expected to include %q", in, hits, want)
		}
	}
}

// TestRedactionFuzz injects secret-shaped values under many keys and asserts the
// gate finds nothing after redaction — the highest-value safety property.
func TestRedactionFuzz(t *testing.T) {
	r := flare.NewRedactor(flare.RedactStrict)
	secrets := []string{
		"tfs_" + strings.Repeat("a1B2", 6),
		"-----BEGIN EC PRIVATE KEY-----\n" + strings.Repeat("MIIB0wIBA", 3) + "\n-----END EC PRIVATE KEY-----",
		"redis://user:" + strings.Repeat("p", 12) + "@cache:6379",
		"eyJhbGciOi.eyJzdWIiIx." + strings.Repeat("Zz09", 4),
		"AKIA" + strings.Repeat("Q", 16),
	}
	keys := []string{"password", "api_key_secret", "token", "note", "description", "uri", "label"}

	for i, secret := range secrets {
		for _, key := range keys {
			doc := fmt.Sprintf("root:\n  %s: %q\n  list:\n    - %q\n", key, secret, secret)
			out, _ := r.RedactYAML([]byte(doc))
			if hits := r.Scan(out); len(hits) != 0 {
				t.Errorf("fuzz[%d] key=%s: gate found %v after redaction\n---\n%s", i, key, hits, out)
			}
		}
	}
}
