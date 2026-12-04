# TelemetryFlow Agent Flare — Design & Plan

- **Version:** 1.4.0
- **Status:** 🟢 Implemented (Phases 1, 2, 4) — `tfo-agent flare` is available. IRM upload (Phase 3) targets a provisional platform contract; crash-loop auto-flare (Phase 5) is not yet built.
- **Last Updated:** December 2026
- **Owner:** TFO-Agent Maintainers
- **Related:** [TROUBLESHOOTING.md](TROUBLESHOOTING.md) · [CONFIGURATION.md](CONFIGURATION.md) · [COMMANDS.md](COMMANDS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [SUPERVISOR.md](SUPERVISOR.md)

> **Status update.** This feature is now implemented in `internal/flare` and the
> `tfo-agent flare` command (Phases 1, 2 and 4). The IRM upload path (§7 and §9
> Phase 3) targets a **provisional** platform intake contract (see §12) and the
> crash-loop auto-flare (§9 Phase 5) is not yet built. The design below remains
> the reference for the feature.

---

## 1. Overview

A **flare** is a single, self-contained diagnostic bundle that the agent
produces on demand. It packages everything an engineer needs to diagnose a
misbehaving agent — configuration (secret-free), recent logs, the agent's own
health and self-metrics, buffer and connectivity state, and host/runtime
details — into one redacted archive that can be attached to a support request
or an incident.

Diagnostic-bundle commands of this kind are an established pattern in the
observability-agent space. TFO-Agent's version is built around two first-class
goals that the platform already treats as central (the binary describes itself
as an _"Observability & Incident Response Management (IRM) Platform"_ agent):

1. **Diagnosis** — collapse the manual, error-prone "send me your config and
   logs" loop into one reproducible command.
2. **IRM** — make a flare a first-class incident artifact: attachable to an
   incident, correlatable by a case/incident id, and optionally uploaded to the
   platform's Incident Response surface.

### Why now

Today, diagnosing a field issue means asking an operator to hand-copy
`config show` output, `tail` a log file, `curl` the health/metrics endpoints,
and describe their buffer/connectivity state — see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
That is slow, inconsistent, and **dangerous**: an operator who pastes a raw
config leaks `tfk_…`/`tfs_…` ingestion keys, database passwords, Vault tokens,
and cloud credentials. The agent already invested in *not* logging key material
(CodeQL #429/#430, 1.3.7); a flare must uphold the same bar by construction.

---

## 2. Goals & Non-Goals

### Goals

- **One command, one artifact.** `tfo-agent flare` → a single
  `tfo-agent-flare-<host>-<ts>.zip`.
- **Secret-free by construction.** No credential material ever reaches the
  bundle. Redaction is the default and cannot be silently disabled.
- **Works running or stopped.** Useful whether the agent is live (rich runtime
  state) or crash-looping (config + last logs + host info from disk).
- **Grounded in real internals.** Pulls from the packages that already exist:
  `config`, `selfstat`, `buffer`, `secret`, `exporter`, `version`, the health
  (`:13133`) and self-metrics (`:8888`) endpoints.
- **IRM-aware.** Optional `--incident <id>` tagging and authenticated upload to
  the platform, reusing the agent's existing ingestion credentials.
- **Deterministic & bounded.** Stable layout, capped total/section size, safe
  to run on a constrained edge host.

### Non-Goals

- **Not** a continuous or scheduled exporter — a flare is an on-demand snapshot.
  (Continuous self-telemetry is already `selfstat` → OTLP.)
- **Not** a remote-exec or config-mutation channel. Flare is read-only; it never
  changes agent state.
- **Not** a secret exfiltration path. It never resolves `@{store:key}`
  references and never reads credential files.
- **Not** a replacement for platform-side telemetry; it complements it when the
  pipeline itself is the thing that's broken.

---

## 3. User Experience (CLI)

`flare` joins the existing Cobra command set
(`start`, `version`, `config`, `deploy`, `rum-proxy`) as a new top-level
command. It honors the global `--config`, `--log-level`, `--log-format` flags.

```bash
# Simplest: collect everything collectable, write a redacted zip to CWD.
tfo-agent flare

# Point at a specific config (same resolution as other commands).
tfo-agent flare --config /etc/tfo-agent/tfo-agent.yaml

# Tag the flare to an incident for IRM correlation.
tfo-agent flare --incident INC-4821

# Collect AND upload to the platform (prompts for confirmation first).
tfo-agent flare --incident INC-4821 --upload

# Scope it down / up.
tfo-agent flare --since 30m                 # only logs/metrics from last 30m
tfo-agent flare --include pprof             # opt-in heavy sections
tfo-agent flare --exclude logs              # drop a section entirely
tfo-agent flare --output /tmp/flare.zip     # explicit path

# CI / automation: no prompts, no upload, print the path as JSON.
tfo-agent flare --yes --json
```

### Proposed flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `--output`, `-o` | `./tfo-agent-flare-<host>-<ts>.zip` | Archive path. |
| `--incident` | _(none)_ | Incident/case id, stamped into the manifest for IRM. |
| `--since` | `1h` | Time window for logs and time-bounded sections. |
| `--include` | _(none)_ | Opt-in heavy sections (e.g. `pprof`, `goroutines`). |
| `--exclude` | _(none)_ | Drop named sections from the default set. |
| `--upload` | `false` | Upload to the platform after building (requires confirmation). |
| `--redact-level` | `strict` | `strict` (default) or `standard`; **never** `off`. |
| `--yes`, `-y` | `false` | Skip the interactive confirmation (automation). |
| `--json` | `false` | Emit a machine-readable result (path, size, manifest digest). |

### Confirmation & consent

Interactively, `flare` prints a summary of what it gathered, the redaction
level, and the output path **before** writing — and, for `--upload`, an explicit
y/N prompt naming the destination, because upload sends local operational data
to an external service. `--yes` is required to bypass this in automation.

---

## 4. What's in a Flare

Everything below is sourced from components that already exist in the tree. Each
item is one entry in a `manifest.json` describing what was collected, its source,
whether it was redacted, and any collection error (a failed section degrades
gracefully — it is noted in the manifest, it does not abort the flare).

```
tfo-agent-flare-web01-20261205T120000Z.zip
├── manifest.json                 # index: sections, sources, sizes, redactions, errors
├── metadata/
│   ├── version.json              # internal/version: version, gitCommit, buildTime, go, os/arch
│   ├── incident.txt              # --incident value (if any)
│   └── flare.log                 # the flare run's own log (what it did)
├── config/
│   ├── config.redacted.yaml      # RAW on-disk config, secrets masked (NOT resolved)
│   ├── effective-summary.txt     # config show output (already secret-free)
│   └── sources.txt               # which files/paths/env the loader used
├── health/
│   ├── healthz.json              # GET :13133/  (liveness/readiness snapshot)
│   └── status.json               # agent lifecycle: uptime, reload count, last SIGHUP
├── selfstat/
│   ├── self-metrics.prom         # GET :8888/metrics (agent's own Prometheus metrics)
│   ├── collectors.json           # selfstat.ForCollector: per-collector counts/errors/latency
│   └── exporters.json            # selfstat.ForExporter: export success/fail, retry, latency
├── buffer/
│   └── buffer-state.json         # disk buffer: path, max_size_mb, used, oldest/newest item age
├── connectivity/
│   ├── endpoint-probe.json       # DNS + TCP + TLS handshake to the OTLP/backend endpoint
│   └── heartbeat.json            # last heartbeat result, consecutive failures
├── integrations/
│   └── inventory.json            # enabled collectors/integrations (names + enabled flags only)
├── runtime/                      # live agent only
│   ├── goroutines.txt            # goroutine dump (opt-in via --include)
│   ├── memstats.json             # runtime.MemStats
│   └── pprof/                    # heap/cpu profiles (opt-in via --include pprof)
└── host/
    ├── system-info.json          # OS, kernel, cpu/mem, container/k8s hints (see SYSTEM-INFO.md)
    └── env-allowlist.txt         # ONLY TFO_* non-secret env keys, values redacted
```

### Running vs. stopped

| Section | Agent running | Agent stopped / crash-looping |
| --- | --- | --- |
| config, version, host, buffer-on-disk | ✅ | ✅ (read from disk) |
| health, status, self-metrics, connectivity (live) | ✅ | ⚠️ endpoint unreachable → noted in manifest; a fresh connectivity probe is still run standalone |
| goroutines, memstats, pprof | ✅ (opt-in) | ❌ (no live process) |

When the agent is down, `flare` runs standalone: it still parses the config,
reads the on-disk buffer directory and the last rotated log file, performs a
fresh connectivity probe to the configured endpoint, and gathers host info — so
a flare is useful precisely when the agent won't start.

---

## 5. Redaction & Secret Safety (the core of the design)

This is the part that must be right. The config surface carries **dozens** of
secret-bearing fields across every DB/cloud/integration collector. A flare that
dumps config naively would be a credential leak. Three principles:

### 5.1 Capture raw, never resolved

Config loading applies `${VAR}` env expansion and `@{store:key}` secret
resolution (env / file / HashiCorp Vault stores — see `internal/secret` and
[CONFIGURATION.md](CONFIGURATION.md)). The flare captures the **raw bytes
as written on disk**, with `@{store:key}` and `${VAR}` references left intact
and unresolved. The flare process **never constructs a `secret.Resolver`** and
therefore can never materialize a real secret value into the bundle.

### 5.2 Mask by field, scrub by value

On top of raw capture, two complementary passes:

- **Field denylist (structural).** Any config key whose `mapstructure` tag is in
  the denylist is replaced with `"***REDACTED***"`. Seed list (from the current
  config structs):

  ```
  api_key            api_key_secret        api_secret
  password           token                 session_token
  bearer_token       push_api_key_secret   platform_api_key_secret
  passphrase         private_key           (+ any *_secret / *_password / *_token)
  ```

- **Value scrubber (lexical).** A second pass over *all* text sections
  (logs, summaries, env) masks anything that *looks* like a secret regardless of
  where it sits: `tfk_…`/`tfs_…` key prefixes, `user:pass@host` credentials
  embedded in a `uri`/DSN, PEM blocks (`-----BEGIN … PRIVATE KEY-----`),
  JWT-shaped tokens, and long high-entropy strings. This catches secrets that
  leaked into a log line, which the field denylist cannot see.

### 5.3 Paths, not contents

`cert_file`, `key_file`, `private_key_file`, `public_key_file` are **file
paths**. The flare records the *path* (useful for diagnosis) and **never reads
the file**. Key/cert material is out of scope entirely.

### 5.4 Environment allowlist

Only `TFO_*` (and other agent-owned prefixes) environment **keys** are listed,
and their **values are redacted** unless the key is on a short non-secret
allowlist (e.g. `TFO_LOG_LEVEL`, `TFO_HOSTNAME`). The process environment is
never dumped wholesale.

### 5.5 Belt-and-suspenders

- **Final scan gate.** Before the archive is finalized, a verification pass
  re-scans every file with the value scrubber. If a known secret pattern
  survives, the flare **fails closed** (no archive written) and reports which
  section tripped it — a flare is never shipped "probably clean".
- **Golden + fuzz tests.** Redaction has golden-file tests (known config →
  known redacted output) and fuzz tests that inject secret-shaped values into
  every section and assert zero survive. This is the single highest-value test
  surface in the feature.
- **Deterministic.** Same inputs → byte-stable manifest (sorted keys, fixed
  section order), so flares diff cleanly across time.

---

## 6. Architecture

A new `internal/flare` package, built from small single-purpose collectors
behind one narrow interface (per the repo's Go conventions: _accept interfaces,
return structs; small interfaces; functional options_).

```go
// Section is one unit of the bundle. Small, independently testable, and
// allowed to fail without aborting the flare.
type Section interface {
    // Name is the bundle subtree this section writes into (e.g. "config").
    Name() string
    // Collect gathers the section into w. A returned error is recorded in the
    // manifest; it does not abort sibling sections.
    Collect(ctx context.Context, w SectionWriter) error
}

// Builder assembles sections, runs the redaction gate, and writes the archive.
// Constructed with functional options (WithSince, WithIncident, WithIncludes…).
func NewBuilder(cfg *config.Config, opts ...Option) *Builder
```

- **Section registry.** Each section (config, selfstat, buffer, health,
  connectivity, host, runtime…) registers itself; `--include`/`--exclude` filter
  the set. Adding a section later is additive and local.
- **Redaction is a pipeline stage, not per-section.** Sections write through a
  `SectionWriter` that funnels all bytes through the redactor, so a new section
  cannot forget to redact.
- **Live vs. disk sources.** Live sections hit the in-process agent or its
  `:13133`/`:8888` endpoints; disk sections read config/buffer/logs directly.
  A section declares which mode(s) it supports and is skipped (with a manifest
  note) when its source is unavailable.
- **Archive.** `zip` by default (portable, streamable), `manifest.json` written
  last so it reflects actual outcomes. Total size capped (default ~50 MB); logs
  and pprof are the only large sections and are windowed/opt-in.

```mermaid
graph TB
    CLI["tfo-agent flare (Cobra)"] --> B[flare.Builder]
    B --> REG[Section Registry]
    REG --> S1[config]
    REG --> S2[selfstat]
    REG --> S3[buffer]
    REG --> S4[health / status]
    REG --> S5[connectivity]
    REG --> S6[host / runtime]
    S1 --> RED{{Redaction Pipeline}}
    S2 --> RED
    S3 --> RED
    S4 --> RED
    S5 --> RED
    S6 --> RED
    RED --> GATE{{Final secret-scan gate}}
    GATE -->|clean| ZIP[zip + manifest.json]
    GATE -->|secret found| FAIL[fail closed, no archive]
    ZIP --> OUT[local file]
    ZIP -. --upload .-> UP[Platform IRM upload]

    style RED fill:#FFE082,stroke:#F57C00
    style GATE fill:#EF9A9A,stroke:#C62828
    style ZIP fill:#81C784,stroke:#388E3C
```

---

## 7. Delivery & Transport

- **Local file (default).** The flare is written to disk and its path printed.
  This is the only behavior without `--upload`. Air-gapped environments stop
  here and move the file manually.
- **Authenticated upload (`--upload`).** Reuses the agent's existing ingestion
  credentials (`tfk_…`/`tfs_…`, the same auth as `deploy`/heartbeat) to POST the
  archive to a platform IRM endpoint, returning a reference id to attach to the
  incident. Upload requires interactive confirmation (or `--yes`) because it
  sends operational data off-box.
- **Size & backpressure.** Upload streams the archive; oversized flares are
  rejected locally with guidance to narrow `--since`/`--exclude` rather than
  silently truncating.

---

## 8. IRM Workflow (diagnosis → incident)

```mermaid
sequenceDiagram
    participant Op as Operator / SRE
    participant Agent as tfo-agent
    participant IRM as Platform IRM

    Op->>Agent: tfo-agent flare --incident INC-4821 --upload
    Agent->>Agent: Collect sections (config/selfstat/buffer/health/…)
    Agent->>Agent: Redact + final secret-scan gate
    Agent->>IRM: Upload redacted archive (tfk_/tfs_ auth)
    IRM-->>Agent: flare reference id
    Agent-->>Op: Local path + reference id
    Op->>IRM: Attach reference to incident INC-4821
    Note over IRM: Responders open the flare beside the incident timeline
```

A flare stamped with `--incident` carries that id in its manifest, so when it is
uploaded it can be auto-associated with the incident in the platform's IRM
surface and sit alongside the incident timeline for responders.

---

## 9. Implementation Plan

Phased so each step is independently shippable and reviewable. TDD throughout
(write the redaction tests first — see [DEVELOPMENT.md](DEVELOPMENT.md) and the
repo's 80 % coverage gate).

### Phase 1 — MVP: local, offline-capable, secret-safe

- `internal/flare` package: `Builder`, `Section`, registry, zip writer,
  `manifest.json`.
- Sections: `config` (raw redacted + effective summary + sources), `version`,
  `host/system-info`, `buffer-state`, `env-allowlist`.
- **Full redaction pipeline + final scan gate + golden/fuzz tests.**
- `tfo-agent flare` command with `--output`, `--since`, `--exclude`, `--yes`,
  `--json`. No network, no live-process dependency.

### Phase 2 — Live agent state

- Sections: `health`/`status` (`:13133`), `selfstat` self-metrics (`:8888` +
  in-process `selfstat.AllMetrics()`), `connectivity` probe, `heartbeat`.
- Running-vs-stopped detection and graceful degradation.

### Phase 3 — IRM: incident tagging + upload

- `--incident`, `--upload`; platform IRM upload endpoint client (reuse
  `deploy`-style auth); confirmation/consent flow; reference-id return.

### Phase 4 — Deep runtime (opt-in)

- `--include goroutines|pprof|memstats`; heap/CPU profiles, goroutine dumps,
  `runtime.MemStats`. Strictly opt-in and windowed.

### Phase 5 — Polish

- Supervisor hook (optional: a flare auto-captured on crash-loop detection, see
  [SUPERVISOR.md](SUPERVISOR.md)).
- `flare`'s own `selfstat` counters (flares built, bytes, redactions,
  gate-failures).
- Docs: flip this file to _Available_, add a `flare` section to
  [COMMANDS.md](COMMANDS.md) and a "generate a flare" step to
  [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

---

## 10. Testing Plan

| Layer | What | How |
| --- | --- | --- |
| **Redaction (critical)** | No secret in any section, ever | Golden files + fuzz injection into every section; `-race`; assert fail-closed gate |
| Unit | Each `Section.Collect`, manifest shape, size caps, `--include/--exclude` | Table-driven `go test`, temp dirs/fakes |
| Unit | CLI flag wiring, confirmation/consent, `--json` output | Cobra command tests |
| Integration | Build a real flare from a sample config; open the zip; assert layout + redaction | `tests/integration` |
| Integration | Running-agent sections against a fake `:13133`/`:8888` | httptest servers |
| Negative | Stopped agent, unreadable buffer, Vault store configured (must NOT be dereferenced) | Fault injection |

Coverage target: the repo's 80 % floor, with redaction at effectively 100 % of
branches. (Platform CI enforces the gate; see [[tfo-agent-coverage]] context.)

---

## 11. Security Considerations

- **Secrets:** covered in [§5](#5-redaction--secret-safety-the-core-of-the-design).
  The non-negotiable invariants: never resolve `@{store:key}`, never read
  key/cert files, fail closed if the final scan finds a secret.
- **Upload is consent-gated** and off by default; it sends operational data
  off-box and is treated like any outbound publish.
- **File permissions:** the archive is written `0600`; the temp build dir is
  per-run and removed on exit (including on error).
- **No privilege escalation:** flare runs as the agent's non-root user
  (UID 10001) and only reads what the agent can already read.
- **gosec clean:** archive extraction paths, file modes, and temp handling must
  pass `gosec` (zip-slip-safe writer, no predictable temp names).

---

## 12. Open Questions

1. **Archive format** — `zip` (chosen for portability) vs `tar.gz` (smaller,
   native to Linux tooling). Proposal: `zip`.
2. **Default size cap** — 50 MB proposed; confirm against real edge limits.
3. **Upload endpoint** — a **proposed** platform-side IRM intake contract now
   exists: `POST /api/v2/irm/flares`, ingestion-key authenticated, multipart
   (`flare` + `sha256`/`hostname`/`incident`), `data.reference_id` response. See
   the platform repo `docs/api-reference/irm-flare-ingest.md`. It matches the
   path and fields the agent already sends; `--upload` stays marked provisional
   until the backend implements that controller/table and the contract is
   ratified.
4. **Crash-loop auto-flare** (Phase 5) — valuable for IRM, but must be rate-
   limited and disk-bounded so a crash loop can't fill the disk with flares.
5. **k8s UX** — `kubectl exec <pod> -- tfo-agent flare` then `kubectl cp`, or a
   platform-initiated collect? Phase 1 supports the former for free.

---

## 13. Appendix — Example

```console
$ tfo-agent flare --incident INC-4821 --since 30m
TelemetryFlow Agent — Flare
Collecting diagnostic bundle (redaction: strict, window: 30m)…
  ✓ config            (redacted: 37 fields, 2 uris)
  ✓ version
  ✓ host/system-info
  ✓ selfstat          (12 collectors, 2 exporters)
  ✓ buffer-state      (used 4.2MB / 100MB, oldest 38s)
  ✓ health/status     (:13133 ok, uptime 6h12m)
  ✓ connectivity      (DNS ok, TCP ok, TLS ok — 41ms)
  ⚠ runtime/pprof     (skipped — opt-in via --include pprof)
Final secret-scan gate: PASS (0 findings)

Flare written: ./tfo-agent-flare-web01-20261205T120000Z.zip  (1.8 MB)
Incident:      INC-4821   (run again with --upload to attach to the platform)
```

---

**Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.**
