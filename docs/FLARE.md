# TelemetryFlow Agent Flare — Design & Plan

- **Version:** 1.4.0
- **Status:** 🟢 Phases 1, 2, 4, 5 & 6 complete · 🟡 Phase 3 provisional. `tfo-agent flare` is available and secret-safe; see §9 for the exact per-phase state.
- **Last Updated:** December 2026
- **Owner:** TFO-Agent Maintainers
- **Related:** [TROUBLESHOOTING.md](TROUBLESHOOTING.md) · [CONFIGURATION.md](CONFIGURATION.md) · [COMMANDS.md](COMMANDS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [SUPERVISOR.md](SUPERVISOR.md)

> **Status update (accurate as of this revision).** `internal/flare` and the
> `tfo-agent flare` command are implemented and the redaction/fail-closed gate is
> in force. **Done:** the full Phase 1 MVP; all of Phase 2 (the live `health`
> scrape with a normalized `status.json` carrying reload lifecycle, `selfstat`
> self-metrics, per-collector `collectors.json`, per-exporter `exporters.json`,
> the `connectivity` probe, `connectivity/heartbeat.json`, a secret-free
> `integrations/inventory.json`, and the run log `metadata/flare.log`); all of
> Phase 4 (`runtime/memstats.json`, and opt-in `pprof/` goroutine + heap
> profiles); and all of Phase 6 — the authenticated agent diagnostics endpoint
> (`GET /api/v1/diagnostics`: MemStats, process/uptime, reload lifecycle,
> heartbeat state, per-exporter selfstat), a non-destructive `selfstat.Snapshot()`,
> and the opt-in `net/http/pprof` mount (`agent_api.enable_pprof`, behind auth);
> and all of Phase 5 — opt-in crash-loop auto-flare (`supervisor.auto_flare`,
> rate-limited and disk-bounded) plus the `flare.auto_*` self-counters.
> **Outstanding:** only the IRM upload path (§7, §9 Phase 3) is wired but targets
> a **provisional** platform intake contract (§12); the live CPU profile is
> omitted by design (it blocks for a sampling window). The design below remains
> the reference; §4 marks each file ✅ implemented or ⏳ planned.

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
  `config`, `selfstat`, `buffer`, `secret`, `exporter`, `version`, the agent HTTP
  API (`/api/v1/health`, `/api/v1/collectors` — default `:8889`) and the
  self-metrics (`:8888`) endpoint.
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

Legend: ✅ implemented · ⏳ planned (needs the Phase 6 diagnostics endpoint or is
not yet built).

```
tfo-agent-flare-web01-20261205T120000Z.zip
├── manifest.json                 # ✅ index: sections, sources, sizes, redactions, errors
├── metadata/
│   ├── version.json              # ✅ internal/version: version, gitCommit, buildTime, go, os/arch
│   ├── incident.txt              # ✅ --incident value (if any)
│   └── flare.log                 # ✅ the flare run's own log (per-section outcomes)
├── config/
│   ├── config.redacted.yaml      # ✅ RAW on-disk config, secrets masked (NOT resolved)
│   ├── effective-summary.txt     # ✅ config show output (already secret-free)
│   └── sources.txt               # ✅ which files/paths/env the loader used
├── health/
│   ├── healthz.meta.json         # ✅ GET <agent_api>/api/v1/health — scrape result (status, timing)
│   ├── healthz.body.json         # ✅ raw health response body
│   └── status.json               # ✅ normalized: scraped_at, reachable, status_code + merged body
│                                 #    + lifecycle (reload_count, last_reload) from /api/v1/diagnostics
├── selfstat/
│   ├── self-metrics.prom         # ✅ GET :8888/metrics (agent's own Prometheus metrics)
│   ├── collectors.json           # ✅ GET <agent_api>/api/v1/collectors (authenticated) — per-collector state
│   └── exporters.json            # ✅ per-exporter selfstat via GET <agent_api>/api/v1/diagnostics (authenticated)
├── buffer/
│   └── buffer-state.json         # ✅ disk buffer: path, max_size_mb, used, oldest/newest item age
├── connectivity/
│   ├── endpoint-probe.json       # ✅ DNS + TCP + TLS handshake to the OTLP/backend endpoint
│   └── heartbeat.json            # ✅ last heartbeat result (sent/error/counts) via /api/v1/diagnostics
├── integrations/
│   └── inventory.json            # ✅ enabled collectors/integrations (names + enabled flags only)
├── pprof/                        # live agent, opt-in via --include pprof (requires agent_api.enable_pprof)
│   ├── goroutines.txt            # ✅ goroutine dump
│   └── heap.pprof                # ✅ heap profile (binary). CPU profile omitted (blocks for a sampling window)
├── runtime/
│   └── memstats.json             # ✅ runtime.MemStats + process/uptime via GET <agent_api>/api/v1/diagnostics
└── host/
    ├── system-info.json          # ✅ OS, kernel, cpu/mem, container/k8s hints (see SYSTEM-INFO.md)
    └── env-allowlist.txt         # ✅ ONLY TFO_* non-secret env keys, values redacted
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
- **Live vs. disk sources.** Live sections hit the agent HTTP API (`:8889`) or
  the self-metrics (`:8888`) endpoint; disk sections read config/buffer/logs
  directly.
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

### Phase 1 — MVP: local, offline-capable, secret-safe ✅ **DONE**

- `internal/flare` package: `Builder`, `Section`, registry, zip writer,
  `manifest.json`.
- Sections: `config` (raw redacted + effective summary + sources), `version`,
  `host/system-info`, `buffer-state`, `env-allowlist`, `integrations/inventory`
  (secret-free collector/integration enumeration), `metadata/flare.log`.
- **Full redaction pipeline + final scan gate + golden/fuzz tests.**
- `tfo-agent flare` command with `--output`, `--since`, `--exclude`, `--yes`,
  `--json`. No network, no live-process dependency.

### Phase 2 — Live agent state 🟢 **DONE**

- `health` scrape (`GET /api/v1/health` on the agent API, default `:8889`) with a
  normalized `status.json` that also carries the reload lifecycle (`reload_count`,
  `last_reload_unix`) from the diagnostics endpoint.
- `selfstat` self-metrics (`GET :8888/metrics`); per-collector state
  (`GET /api/v1/collectors`, authenticated); per-exporter selfstat
  (`exporters.json`, via the diagnostics endpoint).
- `connectivity` probe (DNS/TCP/TLS) plus `connectivity/heartbeat.json` (last
  sent, last error, success/error counts, running).
- Running-vs-stopped graceful degradation: when the agent API is unreachable or
  absent, each live section writes a manifest note instead of failing.

### Phase 3 — IRM: incident tagging + upload 🟡 **PROVISIONAL**

- ✅ `--incident`, `--upload`, the multipart upload client (reuses `deploy`-style
  `tfk_`/`tfs_` auth), confirmation/consent flow, and reference-id handling are
  implemented in `internal/flare/upload.go`.
- ⏳ The target intake contract (`POST /api/v2/irm/flares`) is **provisional**
  (§12) until the platform ships the controller/table and the contract is
  ratified.

### Phase 4 — Deep runtime (opt-in) 🟢 **DONE**

- `runtime/memstats.json`: Go `runtime.MemStats` plus process/lifecycle info
  (uptime, started, pid, go version, goroutine count), via the diagnostics
  endpoint (`GET /api/v1/diagnostics`).
- `--include pprof` captures `pprof/goroutines.txt` and `pprof/heap.pprof` when
  the agent has pprof mounted (`agent_api.enable_pprof=true`); otherwise it
  degrades to a manifest note.
- The live **CPU** profile is intentionally omitted: it blocks for a sampling
  window (default 30s), which is unsuitable for an on-demand flare. Capture it
  directly with `go tool pprof` against the agent API if needed.

### Phase 5 — Polish 🟢 **DONE**

- **Crash-loop auto-flare** (`internal/autoflare`, wired in `agent.Run`): an
  opt-in monitor (`supervisor.auto_flare.enabled`, default **false**) that polls
  collector states and auto-captures a redacted flare when any collector's
  `FailureCount` crosses `failure_threshold` (default 5). It is:
  - **Rate-limited** — at most one capture per `min_interval` (default 15m); the
    rate-limit window is consumed _before_ the build, so a failing or slow build
    cannot trigger a per-tick retry storm.
  - **Disk-bounded** — only the newest `max_retained` archives (default 5) are
    kept under `output_dir` (default the OS temp dir / `tfo-agent-flares`); older
    `tfo-agent-autoflare-*.zip` files are pruned after each capture.
  - **Fail-closed** — it reuses the same `internal/flare` builder and redaction
    gate, so a gate failure writes **no** archive (counted separately via
    `errors.Is(err, flare.ErrGate)`).
  - Supervisor-only: the monitor starts only when a collector manager is present.
    See [SUPERVISOR.md](SUPERVISOR.md).
- **`flare` self-counters** (`internal/autoflare`): `flare.auto_built`,
  `flare.auto_bytes`, `flare.auto_redactions`, `flare.auto_gate_failures`,
  `flare.auto_errors` — emitted through `selfstat` so auto-flare activity is
  observable in the agent's own metrics. (Counters live in the long-running
  agent, not the one-shot CLI.)
- Docs: this file is _Available_; `flare` is documented in
  [COMMANDS.md](COMMANDS.md) and a "generate a flare" step is in
  [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

### Phase 6 — Agent diagnostics endpoint 🟢 **DONE**

The flare CLI runs **out-of-process** — it can only read what the running agent
exposes over HTTP plus what is on disk. This phase added the authenticated
agent-side surface that unblocks every live section above.

- **`GET /api/v1/diagnostics`** (`internal/api/diagnostics.go`), behind the
  existing auth middleware (not supervisor-gated), returning a secret-free
  snapshot: `runtime.MemStats`, process info (uptime, started, pid, go version,
  goroutine count), the reload lifecycle (`reload_count`, `last_reload_unix`),
  heartbeat state (last sent, last error, success/error counts), and a
  per-exporter selfstat snapshot.
- **`selfstat.Snapshot()`** — a non-destructive read that does NOT clear
  `TimingStat` accumulators, so the endpoint cannot perturb the regular
  `AllMetrics` collector tick. Reload counters live on the agent
  (`ReloadConfig` increments them); heartbeat state comes from
  `exporter.Heartbeat.Stats()`.
- **Opt-in `net/http/pprof` mount** (`agent_api.enable_pprof`, default false)
  on the agent API's own mux behind the same auth — a heap/goroutine dump is a
  sensitive surface, so it is strictly opt-in.
- The flare `health`, `selfstat`, `connectivity`, `runtime` and `pprof` sections
  consume these, degrading to a manifest note when the endpoint is absent (older
  agent) or the API is disabled. The diagnostics scrape is memoized — fetched at
  most once per flare and shared across sections.

---

## 10. Testing Plan

| Layer | What | How |
| --- | --- | --- |
| **Redaction (critical)** | No secret in any section, ever | Golden files + fuzz injection into every section; `-race`; assert fail-closed gate |
| Unit | Each `Section.Collect`, manifest shape, size caps, `--include/--exclude` | Table-driven `go test`, temp dirs/fakes |
| Unit | CLI flag wiring, confirmation/consent, `--json` output | Cobra command tests |
| Integration | Build a real flare from a sample config; open the zip; assert layout + redaction | `tests/integration` |
| Integration | Running-agent sections against a fake agent API (`:8889`)/`:8888` | httptest servers |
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
4. **Crash-loop auto-flare** (Phase 5) — ✅ **resolved**: implemented in
   `internal/autoflare` as an opt-in, rate-limited, disk-bounded monitor so a
   crash loop can't fill the disk with flares. See §9 Phase 5.
5. **k8s UX** — `kubectl exec <pod> -- tfo-agent flare` then `kubectl cp`, or a
   platform-initiated collect? Phase 1 supports the former for free.

---

## 13. Appendix — Example

> Illustrative of the end state. Today's output includes every live section
> (heartbeat, reload/SIGHUP lifecycle, heap/goroutine pprof when
> `agent_api.enable_pprof` is set); only the live **CPU** profile is omitted by
> design (it blocks for a sampling window).

```console
$ tfo-agent flare --incident INC-4821 --since 30m
TelemetryFlow Agent — Flare
Collecting diagnostic bundle (redaction: strict, window: 30m)…
  ✓ config            (redacted: 37 fields, 2 uris)
  ✓ version
  ✓ host/system-info
  ✓ selfstat          (12 collectors, 2 exporters)
  ✓ buffer-state      (used 4.2MB / 100MB, oldest 38s)
  ✓ health/status     (/api/v1/health ok)
  ✓ connectivity      (DNS ok, TCP ok, TLS ok — 41ms)
  ⚠ runtime/pprof     (skipped — opt-in via --include pprof)
Final secret-scan gate: PASS (0 findings)

Flare written: ./tfo-agent-flare-web01-20261205T120000Z.zip  (1.8 MB)
Incident:      INC-4821   (run again with --upload to attach to the platform)
```

---

**Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.**
