// Package flare builds an on-demand, redacted diagnostic bundle for the agent
// (see docs/FLARE.md). A flare packages configuration (secret-free), host and
// runtime state, buffer/health/connectivity diagnostics and the agent's own
// self-metrics into a single archive for diagnosis and Incident Response
// Management (IRM).
//
// Security invariants (enforced here and in Builder.Build):
//   - The raw on-disk config is captured verbatim; @{store:key} and ${VAR}
//     references are NEVER resolved, so no real secret is ever materialised.
//   - Every text byte written into the bundle is scrubbed by the Redactor.
//   - A final fail-closed scan gate re-scans the whole staging tree; if any
//     secret-shaped value survives, NO archive is written.
package flare

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// redactedToken is the placeholder substituted for every redacted value.
const redactedToken = "***REDACTED***"

// RedactLevel controls how aggressively free text is scrubbed.
type RedactLevel string

const (
	// RedactStrict is the default: field denylist + all value scrubbers.
	RedactStrict RedactLevel = "strict"
	// RedactStandard applies the same denylist and the high-confidence value
	// scrubbers but omits the broad high-entropy heuristic. It never emits
	// less-safe output than a missing level would.
	RedactStandard RedactLevel = "standard"
)

// sensitiveKeySuffixes matches a config key (its final path segment, lower-cased)
// by suffix. Chosen from the real config structs: every *_secret, *_password,
// *_token, api_key, etc. NOTE: cert/key *file* fields are deliberately absent —
// they are paths, captured as-is and never dereferenced.
var sensitiveKeySuffixes = []string{
	"password",
	"passphrase",
	"secret", // api_key_secret, api_secret, push_api_key_secret, platform_api_key_secret, client_secret
	"token",  // token, session_token, bearer_token
	"api_key",
	"apikey",
	"access_key",
	"secret_key",
	"private_key",
	"credentials",
	"credential",
}

// sensitiveKeyExact matches keys that do not fit a suffix rule.
var sensitiveKeyExact = map[string]struct{}{
	"api_key_id": {}, // tfk_… identifier — redacted to match the 1.3.7 decision not to log key material
	"keyid":      {},
	"auth":       {},
}

// Value scrubbers. Each masks a secret-shaped substring regardless of which
// field or log line it appears in, so a secret that leaked into free text is
// caught even when the field denylist cannot see it.
var (
	// tfk_/tfs_ platform keys.
	reTFKey = regexp.MustCompile(`tf[ks]_[A-Za-z0-9._\-]{6,}`)
	// credentials embedded in a URI/DSN: scheme://user:PASSWORD@host. The whole
	// userinfo is masked (group 1 keeps only "scheme://") so no "user:pass@"
	// shape — which the gate would flag — survives, while the host is kept.
	reURICreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)[^\s:@/]*:[^\s@/]+@`)
	// PEM private key blocks.
	rePEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// JWT-shaped tokens (three base64url segments).
	reJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}`)
	// Authorization: Bearer <token> / Basic <token>.
	reBearer = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}`)
	// Common cloud access-key id shapes (AWS AKIA/ASIA, Google AIza).
	reCloudKey = regexp.MustCompile(`\b((AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_\-]{20,})\b`)
	// Broad high-entropy fallback (strict only): long base64/hex runs that look
	// like keys. Applied conservatively to reduce false positives on IDs/hashes.
	reHighEntropy = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
)

// gateScanners are the patterns the final fail-closed gate treats as a surviving
// secret. They are deliberately narrower than the scrubbers: they must match a
// TRUE secret (not an identifier), so the gate does not trip on a benign value.
var gateScanners = []struct {
	name string
	re   *regexp.Regexp
}{
	{"platform-secret", regexp.MustCompile(`tfs_[A-Za-z0-9._\-]{6,}`)},
	{"uri-credentials", reURICreds},
	{"pem-private-key", rePEM},
	{"jwt", reJWT},
	{"authorization-header", reBearer},
	{"cloud-access-key", reCloudKey},
}

// Redactor applies field- and value-level redaction and the final scan gate.
type Redactor struct {
	level RedactLevel
}

// NewRedactor returns a Redactor for the given level (defaults to strict).
func NewRedactor(level RedactLevel) *Redactor {
	if level != RedactStandard {
		level = RedactStrict
	}
	return &Redactor{level: level}
}

// ScrubText masks secret-shaped substrings in arbitrary text (logs, summaries,
// JSON, Prometheus exposition). It is idempotent. Returns the scrubbed text and
// the number of substitutions made.
func (r *Redactor) ScrubText(in []byte) ([]byte, int) {
	s := string(in)
	n := 0
	apply := func(re *regexp.Regexp, repl string) {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			out := re.ReplaceAllString(m, repl)
			if out != m {
				n++
			}
			return out
		})
	}
	// Order matters: PEM and URI-creds before the broad entropy rule.
	apply(rePEM, redactedToken)
	apply(reURICreds, "${1}"+redactedToken+"@")
	apply(reJWT, redactedToken)
	apply(reBearer, "$1 "+redactedToken)
	apply(reTFKey, redactedToken)
	apply(reCloudKey, redactedToken)
	if r.level == RedactStrict {
		apply(reHighEntropy, redactedToken)
	}
	return []byte(s), n
}

// RedactYAML redacts a raw YAML config document: sensitive keys become the
// placeholder (preserving structure, order and comments), scalar string values
// are scrubbed, and the marshalled result is scrubbed once more (covering
// comments). If the input does not parse as YAML, it degrades to a pure text
// scrub so unparsed bytes are never emitted unredacted. Returns the redacted
// document and the number of redactions applied.
func (r *Redactor) RedactYAML(in []byte) ([]byte, int) {
	var doc yaml.Node
	if err := yaml.Unmarshal(in, &doc); err != nil {
		// Malformed config: never emit raw. Fall back to text scrub and prepend
		// a machine-visible note.
		scrubbed, n := r.ScrubText(in)
		note := []byte("# NOTE: config did not parse as YAML; emitted text-scrubbed only\n")
		return append(note, scrubbed...), n
	}
	n := r.redactNode(&doc)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		scrubbed, m := r.ScrubText(in)
		return scrubbed, n + m
	}
	// Second pass over the marshalled form catches secrets hiding in comments.
	scrubbed, m := r.ScrubText(out)
	return scrubbed, n + m
}

// redactNode walks a yaml.Node tree in place.
func (r *Redactor) redactNode(n *yaml.Node) int {
	count := 0
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			count += r.redactNode(c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			val := n.Content[i+1]
			if isSensitiveKey(key.Value) {
				redactValueNode(val)
				count++
				continue
			}
			count += r.redactNode(val)
		}
	case yaml.ScalarNode:
		if n.Tag == "!!str" || n.Tag == "" {
			scrubbed, m := r.ScrubText([]byte(n.Value))
			if m > 0 {
				n.Value = string(scrubbed)
				n.Tag = "!!str"
				count += m
			}
		}
	}
	return count
}

// redactValueNode replaces any node (scalar, map or sequence) with a redacted
// scalar, dropping its children and any comments on them.
func redactValueNode(n *yaml.Node) {
	n.Kind = yaml.ScalarNode
	n.Tag = "!!str"
	n.Value = redactedToken
	n.Content = nil
	n.Style = 0
	n.LineComment = ""
	n.HeadComment = ""
	n.FootComment = ""
}

// isSensitiveKey reports whether a config key denotes credential material.
func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if _, ok := sensitiveKeyExact[k]; ok {
		return true
	}
	for _, suf := range sensitiveKeySuffixes {
		if k == suf || strings.HasSuffix(k, "_"+suf) || strings.HasSuffix(k, suf) {
			return true
		}
	}
	return false
}

// Scan reports which gate patterns, if any, match the given bytes. A non-empty
// result from the final gate means redaction failed and the flare must not be
// written. Findings are pattern names only — never the matched secret.
func (r *Redactor) Scan(b []byte) []string {
	var hits []string
	for _, g := range gateScanners {
		if g.re.Match(b) {
			hits = append(hits, g.name)
		}
	}
	return hits
}

// ErrGate marks a fail-closed redaction-gate abort. Callers that build flares
// programmatically (e.g. crash-loop auto-flare) can test for it with
// errors.Is(err, flare.ErrGate) to count gate failures distinctly.
var ErrGate = errors.New("flare redaction gate failed")

// redactError summarises a gate failure without leaking any offending value.
// findings are "path: pattern[,pattern]" strings — pattern names only. It wraps
// ErrGate so callers can classify it.
func redactError(findings []string) error {
	return fmt.Errorf("%w: secret-shaped content in %d file(s): %s; no archive written",
		ErrGate, len(findings), strings.Join(findings, "; "))
}
