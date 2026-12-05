<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://github.com/telemetryflow/.github/raw/main/docs/assets/tfo-logo-agent-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://github.com/telemetryflow/.github/raw/main/docs/assets/tfo-logo-agent-light.svg">
    <img src="https://github.com/telemetryflow/.github/raw/main/docs/assets/tfo-logo-agent-light.svg" alt="TelemetryFlow Logo" width="80%">
  </picture>

  <h3>TelemetryFlow Agent (OTEL Agent)</h3>

[![Version](https://img.shields.io/badge/Version-1.3.8-orange.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://golang.org/)
[![OTEL SDK](https://img.shields.io/badge/OpenTelemetry_SDK-1.48.0-blueviolet)](https://opentelemetry.io/)
[![Coverage](https://img.shields.io/badge/Coverage-91.3%25-green.svg)](CHANGELOG.md)
[![OpenTelemetry](https://img.shields.io/badge/OTLP-100%25%20Compliant-success?logo=opentelemetry)](https://opentelemetry.io/)

</div>

---

# Changelog

All notable changes to TelemetryFlow Agent will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.1/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_Nothing unreleased — the flare work below shipped in 1.3.8._

## [1.3.8] - 2026-12-05

### Added

- **`tfo-agent flare` — redacted diagnostic bundle for diagnosis & IRM.** A new
  command collects a single archive (config, host/runtime, buffer, health,
  self-metrics, connectivity, opt-in pprof) for support and incident response.
  Secret-safe by construction: the raw config is captured **without resolving
  `@{store:key}`/`${VAR}` references**, all text is scrubbed (platform keys, URI
  credentials, PEM private keys, JWT/bearer tokens, cloud access keys) and a
  **fail-closed scan gate** aborts the flare (writing no archive) if any
  secret-shaped value survives. Works whether the agent is running (scrapes the
  local health and Prometheus self-metrics endpoints) or stopped (reading config
  and disk, plus a fresh connectivity probe). Optional, consent-gated `--upload` posts the
  flare to the platform IRM intake, reusing the agent's ingestion-key auth. New
  `internal/flare` package + `cmd/tfo-agent flare`; gosec/staticcheck clean, 81%
  unit coverage including redaction golden/fuzz tests. Design: [docs/FLARE.md](docs/FLARE.md).
- **Startup banner on `tfo-agent flare`.** The command now prints the same
  `version.Banner()` as `tfo-agent`/`tfo-agent start` at the top of its human
  output (suppressed under `--json`, which stays a clean, parseable document).
- **`tfo-agent flare` — new live & inventory sections.** The bundle now also
  captures: `integrations/inventory.json` (a secret-free enumeration of enabled
  collectors and integrations — names and `enabled` flags only, custom
  integrations counted; works offline, so it is present even when the agent will
  not start); `selfstat/collectors.json` (per-collector state via the
  authenticated `GET /api/v1/collectors`); `health/status.json` (a normalized
  `scraped_at`/`reachable`/`status_code` summary with the parsed health body
  merged in, written even when the agent API is unreachable); and
  `metadata/flare.log` (the flare run's own per-section outcome log, written
  before the redaction gate so it is scanned like every other file).
- **Agent diagnostics endpoint `GET /api/v1/diagnostics`.** A new authenticated
  agent-API route (behind the existing API-key middleware; not supervisor-gated)
  returns a secret-free runtime snapshot: a curated `runtime.MemStats` subset,
  process info (uptime, started, pid, Go version, goroutine count), the reload
  lifecycle (`reload_count`, `last_reload_unix`), heartbeat state (last sent,
  last error, success/error counts), and a per-exporter `selfstat` snapshot. It
  is the source `tfo-agent flare` scrapes for its `runtime/memstats.json`,
  `selfstat/exporters.json`, `connectivity/heartbeat.json`, and the
  `health/status.json` lifecycle fields — none of which it can gather
  out-of-process.
- **`tfo-agent flare` — the remaining live sections.** `connectivity/heartbeat.json`
  (heartbeat last-sent/error/counts), `health/status.json` enriched with the
  reload lifecycle, and, with `--include pprof`, `pprof/heap.pprof` alongside
  `pprof/goroutines.txt`. The diagnostics scrape is memoized — fetched at most
  once per flare and shared across sections. This completes flare Phases 2, 4
  and 6.
- **Opt-in pprof mount (`agent_api.enable_pprof`, default `false`).** When set,
  `net/http/pprof` is mounted on the agent API's own mux behind the same API-key
  auth (`/debug/pprof/…`), so `--include pprof` can collect heap/goroutine
  profiles from a running agent. Off by default because a heap dump is a
  sensitive surface. The live CPU profile is intentionally not collected by the
  flare (it blocks for a sampling window).
- **`selfstat.Snapshot()` — non-destructive stats read.** A point-in-time view of
  all counters and timing averages that, unlike `AllMetrics()`, does **not** clear
  `TimingStat` accumulators — so the diagnostics endpoint can be read out-of-band
  without stealing samples from the regular self-metrics collector tick.
- **Reload lifecycle counters on the agent.** `ReloadConfig` (SIGHUP or API) now
  tracks a reload count and last-reload time, surfaced via the diagnostics
  endpoint.
- **Crash-loop auto-flare (`supervisor.auto_flare`, opt-in, default `false`).** A
  new `internal/autoflare` monitor (wired into `agent.Run`, supervisor-only)
  polls collector states and auto-captures a redacted flare when any collector's
  `FailureCount` crosses `failure_threshold` (default 5). It is rate-limited
  (`min_interval`, default 15m; the window is consumed before the build to block
  per-tick retry storms), disk-bounded (`max_retained` newest archives kept under
  `output_dir`, older pruned), and fail-closed — it reuses the `internal/flare`
  redaction gate, so a gate failure (`errors.Is(err, flare.ErrGate)`) writes no
  archive and is counted separately. This completes flare Phase 5.
- **`flare.auto_*` self-metrics.** `flare.auto_built`, `flare.auto_bytes`,
  `flare.auto_redactions`, `flare.auto_gate_failures` and `flare.auto_errors`
  make auto-flare activity observable through `selfstat`.

### Changed

- Version bump **1.3.7 → 1.3.8**; `internal/version` `OTELSDKVersion`
  `1.47.0 → 1.48.0`; helm `appVersion` `1.3.7 → 1.3.8` (chart `1.1.3 → 1.1.4`),
  image tags, `.env.example`, all badges, and the `docs/` version/SDK headers
  updated in lockstep.
- **`internal/flare` `scrape` is now header-aware (`scrapeHdr`)** so authenticated
  agent-API endpoints (`/api/v1/collectors`, `/api/v1/diagnostics`, `/debug/pprof`)
  can be scraped with the configured API key id; the key is never written to the
  bundle. Live sections degrade to a manifest note (never a fatal error) when the
  agent API is disabled, unreachable, returns non-200, or is too old to serve an
  endpoint.
- **`docs/FLARE.md` status updated to an honest per-phase breakdown** — Phases
  1, 2, 4, 5 and 6 complete; Phase 3 provisional (IRM upload contract) — with
  each bundle file marked implemented/planned.

### Security

- **Upgraded the OpenTelemetry Go SDK `1.47.0 → 1.48.0`** across every
  `go.opentelemetry.io/otel*` module — core/`sdk`/`trace`/`metric`/`log` and the
  OTLP **trace**/**metric** exporters to `v1.48.0`, and the OTLP **log**
  exporters (`otlploggrpc`/`otlploghttp`) `v0.23.0 → v0.24.0`. This clears
  advisory
  **[GHSA-g3pw-h497-xqr9](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-g3pw-h497-xqr9)**:
  the OTLP exporters (all of which this agent uses) could previously leak
  credential material and raw endpoints into *diagnostic/error output* when a
  header, endpoint, timeout, compression, sampler or resource-attribute
  environment variable was malformed — `1.48.0` redacts those values. The one
  upstream ⚠️ breaking change — an `http(s)://` scheme in
  `OTEL_EXPORTER_OTLP_ENDPOINT` now takes precedence over
  `OTEL_EXPORTER_OTLP_INSECURE` — does **not** affect this agent: it configures
  insecure transport programmatically via `WithInsecure()` (which still wins over
  env vars) and never reads the `*_INSECURE` env var. `go build/vet/test ./...`
  green and `govulncheck ./...` remains **No vulnerabilities found**. `go mod
  tidy` also pulled transitive bumps (gRPC `1.83.2 → 1.85.0`, `golang.org/x/*`,
  and the new `go.opentelemetry.io/proto/slim/otlp`, which drops the
  grpc/grpc-gateway dependencies from the HTTP log/metric exporters).
- **Bumped the Go toolchain directive `go1.26.3` → `go1.26.11`** (aligning with
  the operator baseline), clearing the Go standard-library advisories that
  `govulncheck ./...` previously reported — the module now reports *No
  vulnerabilities found*. These were patch-level stdlib issues (fixed in
  go1.26.6+), module-wide and not specific to the agent code.
- **Mitigated libyaml unbounded recursion-depth DoS** (CVE-2026-44842, severity
  UNKNOWN / no published CVSS; Trivy image-scan alert #615). libyaml's YAML
  parser placed no cap on collection nesting depth, so deeply-nested input could
  exhaust the stack. Debian trixie still ships the vulnerable `libyaml-0-2`
  0.2.5-2; the runtime image now pins **`libyaml-0-2=0.2.7-1` from Debian sid**,
  which carries the upstream fix (commit `51843fe`, the configurable collection
  recursion-depth cap first tagged `0.2.6-rc.1`). The pin's sole dependency is
  `libc6` (≥ 2.17, satisfied by trixie's 2.41), so it drags in **0 side-effect
  upgrades** — mirroring the existing `libssh2-1t64` sid pin. libyaml is linked
  **only** by the bundled Fluent Bit binary; the Go agent is `CGO_ENABLED=0`
  (fully static) and parses YAML with the pure-Go `yaml.v3`, so it never calls
  the C library, and Fluent Bit parses only operator-supplied config — there is
  no remote/ingest path to the parser. Trivy still flags the package against
  trixie's advisory (`FixedVersion=None` there) until the fix reaches trixie via
  point release, so CVE-2026-44842 is documented and suppressed in
  `.trivyignore`. **Remove the sid pin and the suppression once trixie carries a
  fixed libyaml** (likely backported as `0.2.5-2+deb13uN`, so this pin must be
  reviewed by hand — it will not auto-fail the build the way the libssh2 pin
  does).

## [1.3.7] - 2026-11-22

### Security

- **Patched OTEL-Go `AttributeValueLengthLimit` bypass** (CVE-2026-128085 /
  GHSA-q7gw-24fr-5p69, moderate). Valid U+FFFD replacement runes were skipped by
  the counting-based truncation fast path, so `AttributeValueLengthLimit` (and the
  log `WithAttributeValueLengthLimit`) could be fully bypassed — a value of N
  U+FFFD runes was stored verbatim regardless of the limit. Fixed by bumping the
  OpenTelemetry Go SDK **1.46.0 → 1.47.0**, which also **stabilised the log
  signal**: `go.opentelemetry.io/otel/log` + `otel/sdk/log` `v0.22.0 → v1.47.0`,
  and the `otlplog` exporters (`otlploggrpc`/`otlploghttp`) `→ v0.23.0`. Affected
  modules flagged by Dependabot (#34 `otel/sdk/log`, #35 `otel/sdk`, #36
  `otel/trace`) are now ≥ the fixed `1.47.0`. `go build ./...` +
  `go test ./internal/...` green; `go mod verify` clean. (Also clears the Trivy
  binary-scan alerts #611/#612/#613 on the next image build.)
- **Fixed clear-text logging of credential material** (CodeQL #429/#430, high) in
  `internal/agent/logAuthConfig`. The startup "API client credentials" log line
  (and the incomplete-credentials warning) previously included the first 8 chars
  of the API key ID. It now logs a short, non-reversible **SHA-256 fingerprint**
  (`api_key_fingerprint`) instead — operators can still correlate which key is in
  use, but no key material (not even a prefix) reaches the logs; the secret was
  never logged.

### Changed

- Version bump **1.3.6 → 1.3.7**; `internal/version` OTEL SDK string
  `1.46.0 → 1.47.0`; helm `appVersion`, image tags, `.env.example`,
  docker-compose and docs updated to match.

## [1.3.6] - 2026-11-21

### Added

- **Deployment reporting (`tfo-agent deploy`)** — report a software deployment to
  the TelemetryFlow platform (Operations → Deployments). The agent POSTs a
  canonical deployment record (service, version, status, provider, commit, actor,
  url, timings) to `/api/v2/deployments`, authenticated by the agent's existing
  ingestion key (`X-TelemetryFlow-Key-ID` / `-Key-Secret`) — tenant/project are
  resolved server-side. Endpoint + key fall back to the agent config when flags
  are omitted, so any pipeline already running `tfo-agent` can report deploys
  without a separate CLI. New `internal/deploy` package (`Reporter`, `Validate`)
  with table-driven + httptest coverage; illegal status/provider and missing
  service/version are rejected client-side before any request.
- **RUM ingestion edge (`tfo-agent rum-proxy`)** — a local Real User Monitoring
  edge. Browsers running `@telemetryflow/rum-web` beacon OTLP/JSON to the agent's
  `/v1/rum/traces` and `/v1/rum/metrics`; the agent forwards each beacon (body +
  public key + Origin, transparently) to the platform RUM edge and relays the
  response (incl. rate-limit headers). The platform performs the authoritative
  public-key + origin-allowlist auth; the agent adds a local origin allowlist
  (defense-in-depth), CORS preflight, a 2 MiB body cap, and hop-by-hop header
  stripping. New `internal/rum` package with httptest coverage.

### Changed

- Version bumped to **1.3.6** (source of truth `internal/version`), helm chart
  `appVersion` 1.3.6 / chart `1.1.3`, and image tags in the k8s manifests,
  docker-compose, example configs and release workflows.

### Security

- Bumped `golang.org/x/net` → **0.62.0** and `golang.org/x/mod` → **0.41.0** to
  patch HIGH-severity transitive CVEs (trivy `fs --scanners vuln` clean).

## [1.3.5] - 2026-10-04

Database-collector version-compatibility release: the PostgreSQL, MySQL, MSSQL,
MongoDB and TimescaleDB collectors now run across a wide span of server versions
without errored/dropped metrics. Server version is detected once and cached per
instance (no per-cycle version queries). No breaking changes.

### Fixed

- **PostgreSQL collector — PG 14→18 compatibility.** `pg_stat_bgwriter`
  checkpoint columns moved to `pg_stat_checkpointer` (PG17), `pg_stat_wal`
  write/sync columns moved to `pg_stat_io` (PG18), and
  `pg_stat_progress_vacuum.max_dead_tuples`/`num_dead_tuples` became
  `max_dead_tuple_bytes`/`num_dead_item_ids` (PG17). These raised
  `column does not exist` on PG18, silently dropping bgwriter/WAL/vacuum
  self-monitoring metrics. Added version-aware SQL builders keyed on the cached
  `server_version_num`. Applies to both the instance and RDS collectors.
- **MySQL collector.** `SELECT VERSION()` was re-queried every collection cycle;
  it is now detected once and cached per instance (matching PostgreSQL/MSSQL).
  Replication metrics now read the MySQL 8.4 column names
  (`Replica_IO_Running`/`Replica_SQL_Running`/`Seconds_Behind_Source`) alongside
  the legacy `Slave_*`/`Seconds_Behind_Master`, so lag/io/sql survive the
  `SHOW REPLICA STATUS` rename.
- **MongoDB collector.** Admission-ticket metrics now read
  `serverStatus().queues.execution` (MongoDB 7.0+) and fall back to
  `wiredTiger.concurrentTransactions` (< 7.0).
- **TimescaleDB collector.** The removed
  `timescaledb_information.compressed_hypertable_stats` view falls back to the
  `hypertable_compression_stats()` function on modern TimescaleDB 2.x.
- **MSSQL collector.** `max_dop`/`max_grant_kb` (`sys.dm_exec_query_stats`) are
  absent on SQL Server 2016 RTM (added in 2016 SP1) and errored the query-stats
  batch there; the unused `max_dop` was dropped from the instance query and the
  QAN query retries with literal `0`s on column error.

### Changed

- Helm chart (`telemetryflow-agent`) bumped to `1.1.2`; `appVersion` `1.3.5`.


## [1.3.4] - 2026-09-22

Stability & dependency-alignment release: heartbeat reliability fix, OTEL SDK
and gopsutil dependency updates, documentation version corrections. No
breaking changes.

### Added

- Startup auth diagnostics: the agent now logs the active backend endpoint,
  a masked API key ID, and whether the key came from the config file or the
  `TELEMETRYFLOW_API_KEY_ID` environment variable — and warns loudly when
  credentials are empty (e.g. unexpanded `${TELEMETRYFLOW_API_KEY_ID}`
  placeholder) instead of surfacing the problem as heartbeat 401s.

### Changed

- **OpenTelemetry SDK v1.44.0 → v1.46.0** (latest, 2026-08-25) with the full
  exporter module set aligned: `otlpmetricgrpc`/`otlpmetrichttp` v1.44.0 →
  v1.46.0, `otlploghttp` v0.20.0 → v0.22.0, `otlploggrpc`/`sdk/log`/`log`
  v0.21.0 → v0.22.0. The previous partial bump left `go build ./...` broken
  (`otlploghttp` v0.20.0 is incompatible with otel core ≥ v1.45.0).
- **gopsutil v3.24.5 → v4.26.8** (latest). `host.SensorsTemperatures` moved to
  the `sensors` package (`nodeexporter/thermal.go`).
- Helm chart bumped to `1.1.1`; `appVersion` `1.3.4`.

### Fixed

- **Heartbeat never reached the backend on hosts with slow system-info
  collection** (e.g. macOS): the request timeout context was created *before*
  local `GetSystemInfoStatic()` collection, which can take 6–25s (per-process
  sysctl scan + blocking CPU sample). The deadline expired during collection
  and every heartbeat failed with `context deadline exceeded`, leaving the
  agent invisible/offline on the platform (version shown as `v0.0.0`). System
  info is now collected under its own 15s budget *before* the request timeout
  is armed; on budget expiry the heartbeat is still sent without system info
  and the background collection fills the cache for the next beat.
- System-info collection performance: the per-process status/thread scan
  (2 sysctl calls per PID) is now bounded by a 2s budget, and the total CPU
  usage sample switched from a blocking 1s `cpu.Percent(time.Second, …)` to
  the non-blocking package-level diff.
- `NewKubernetesCollectorForTest` did not initialize `podNetCounters`, causing
  a nil-map panic in `collectPodDiskNetwork` when the fake kubelet summary
  returned pod network stats.
- Corrected OTEL SDK version references across README, CONTRIBUTING, SECURITY,
  CODE_OF_CONDUCT, docs, Makefile, Dockerfile, docker-compose, and
  `internal/version` (`OTELSDKVersion`): they claimed a nonexistent v1.47.0.
  The Version History table now reflects the SDK actually shipped per release
  (1.3.x → v1.44.0, 1.2.0/1.1.10 → v1.43.0, 1.1.9 → v1.40.0) and includes the
  previously missing 1.3.3 row. README no longer claims SDK-version alignment
  with TFO-Go-SDK (currently v1.43.0).

## [1.3.3] - 2026-09-15

Kubernetes observability release: Helm release discovery and opt-in
Cilium/Hubble pod-to-pod network-flow ingestion. No breaking changes; new
behavior is off by default.

### Added

- **Helm release collector** — discovers Helm v3 releases from
  `helm.sh/release.v1` secrets (base64→gzip→JSON decode, newest revision per
  release) and ships them in the cluster-sync payload as `helm_releases`
  (name, namespace, chart, version, app version, status, revision, updated,
  notes). Emits `k8s.helm.release.count` per namespace. Feeds the platform's
  Helm Releases page (`k8s_helm_releases`).
- **Kubernetes network-flow ingestion (Cilium/Hubble)** —
  `NetworkFlowSubscriber` subscribes to the Hubble Relay `Observer.GetFlows`
  stream, maps each flow to a pod-to-pod `NetworkFlowRecord`
  (source/dest namespace/pod/labels/IP, L4 protocol/ports, verdict, L7
  HTTP status / DNS query, direction) and exports batches to the platform's
  `POST /api/v2/monitoring/network-map/k8s/flows`. This powers the Service
  Traffic Map and Traffic Analysis pages.
  - **Feature-flagged, OFF by default**: gated by
    `collectors.ebpf.cilium.enabled` **and** the new
    `collectors.ebpf.cilium.flow_export` (both must be true). Requires Cilium
    with Hubble Relay on the cluster. When disabled, no exporter or
    subscription is created — behavior is unchanged.
  - Adds `github.com/cilium/cilium` (observer/flow gRPC API). Non-Linux builds
    use a no-op stub so all platforms still compile.

### Changed

- Helm chart bumped to `1.1.0` (new `ebpf.cilium` values block); `appVersion`
  `1.3.3`.

## [1.3.2] - 2026-08-29

Stability release fixing the retry-buffer memory leak and CPU saturation
introduced in 1.3.1 (RCA-20260828-001 — node agents OOM-crash-looped
under backend errors). No feature changes.

### Fixed

- **Kubernetes sync retry sent an empty request body** —
  `pkg/api.RequestWithGzip` built a single `*http.Request` outside its
  retry loop, so after the first attempt failed every retry re-sent an
  already-drained body and net/http aborted with
  `http: ContentLength=N with Body length 0` (observed in staging when
  the backend was overloaded). The retry loop could never succeed even
  after the backend recovered. Each attempt now builds a fresh request
  from the compressed payload; response bodies are also closed
  per-attempt instead of accumulating defers inside the loop.

- **Retry-buffer memory leak + CPU saturation (RCA-20260828-001)** — the
  disk-backed retry buffer introduced in 1.3.1 caused node agents to
  OOM-crash-loop (heap 280→472 MiB climbing, CPU pinned at its limit) when
  the OTLP backend returned errors:
  - `internal/buffer`: `MaxSizeMB` was only ever computed from a
    *successful* disk flush, so a persistently failing flush (read-only
    filesystem) grew the in-memory entry list without bound. A new
    `max_entries` cap (default 100) bounds retention regardless of flush
    outcome, and is also applied to entries loaded from a legacy
    `buffer.json` on startup.
  - `buffer_retry_sink` drain loop: failed entries were re-persisted and
    immediately re-popped in a tight `for { Pop(50) }` loop with zero
    backoff. The drain now exports at most one failed entry per retry
    tick (stop-on-first-failure circuit breaker) and re-persists it once
    at the back of the queue.
  - `MaxRetries` was never effective on the disk path because the retry
    counter was read from `buffer.Entry.Retries`, which `Push` always
    zeroes — the counter now lives in (and is read from) the entry
    payload, so over-limit entries are dropped.
  - In-memory fallback queue is now bounded by total buffered metrics
    (25,000) in addition to the 100-entry cap (previously ~100 entries ×
    ~5k metrics ≈ 250 MiB of retention was possible).
  - New config knobs: `buffer.max_entries`, `buffer.max_retries`,
    `buffer.retry_interval`.

### Security

- **2026-08-29 Trivy alert batch cleared** (Docker Hub alerts #355–#364,
  duplicated across the `main` and `1.3.2` image tags):
  - **Removed `libsqlite3-0` + `liblastlog2-2` from the runtime image** —
    clears the SQLite 3.46.1 source-snapshot buffer-overflow finding.
    Newer `debian:trixie-slim` point releases ship `liblastlog2-2`, which
    hard-depends on `libsqlite3-0`; the old silent-fail purge line never
    removed it. Both are now force-removed via dpkg (lastlog2 only serves
    PAM login tooling that never runs in this container).
  - `golang.org/x/crypto` v0.54.0 → **v0.55.0** — clears GO-2026-6303
    (source-address critical option not enforced for non-public-key auth
    callbacks in `x/crypto/ssh`). Test-only dependency (verified via
    `go list -deps`: not linked into the production binary — flagged via
    embedded buildinfo metadata).
  - `modernc.org/sqlite` v1.23.1 → **v1.57.0** (SQLite 3.41-era snapshot →
    3.53.3) — test-only dependency of the `sql_generic` unit tests, bumped
    as hygiene so no SQLite advisory appears via any channel.
  - glibc findings against `libc6` 2.41-12+deb13u3 (strfmon
    right-justification padding overflow, SHIFT_JISX0213 non-progress DoS,
    `,ccs=` empty string, CVE-2026-80489): no fixed version exists in any
    Debian release (trixie's deb13u3 is the newest; sid 2.43-4 still
    vulnerable) and glibc cannot be pinned or purged — suppressed in
    `.trivyignore` with reachability analysis (the Go agent never calls
    `strfmon`/`iconv`/`fopen(ccs=)`; Fluent Bit is UTF-8 only, no locale
    monetary formatting).

## [1.3.1] - 2026-08-24

Security-patch release on top of `1.3.0`. No feature or configuration
changes — existing 1.3.0 configurations and deployments work unchanged;
only the container image contents change.

### Security

- **Runtime image minimization — 2026-08 Trivy alert batch cleared**
  (Docker Hub alerts #332–#354). Debian trixie shipped no fixed
  packages for this batch (`fix_deferred` / no DSA), so a rebuild alone
  could not clear the findings. Dependency analysis (ELF `DT_NEEDED` of
  `fluent-bit`, `apt-cache rdepends`, dpkg force-remove simulation)
  proved the runtime only ever executes `tfo-agent`, `fluent-bit`, and
  optionally `journalctl` — so the following packages are now removed
  from the image after all package operations complete:
  - `perl-base` + `apt` (and the sqv / debian-archive-keyring /
    libapt-pkg7.0 / liblz4-1 / libseccomp2 / libxxhash0 chain), purged
    with `--allow-remove-essential --auto-remove` — clears HIGH
    **CVE-2026-57433** (Storable DoS) plus the perl-module CVE family
    previously mitigated by stripping module files by hand
    (alerts #351, #352 and predecessors).
  - `openssl` CLI + `openssl-provider-legacy`, force-removed after
    `ca-certificates` hashes are generated — clears the CLI/provider
    instances of openssl **CVE-2026-14456** (QUIC server unbounded
    memory growth) reported in alerts #341/#347/#349.
  - `tar`, force-removed as the final dpkg operation — clears
    **CVE-2026-18477** (TOCTOU in incremental dumpdir rename) and
    **CVE-2026-18508** (`--one-top-level` hardlink path escape)
    (alerts #353, #354).
  - `libstdc++6` is marked manual before the purge — Fluent Bit links
    it and apt's auto-remove would otherwise remove it and break
    Fluent Bit (exit status 127).
- **CVEs without an upstream fix** (hard dependency chains, cannot be
  removed from the image) are now documented in `.trivyignore` with
  reachability analysis: libssl3t64 CVE-2026-14456 (QUIC *server* API
  never used), libssh2 CVE-2026-58050/58051/66032/66033/66034/66035
  (SCP/SFTP only; agent and Fluent Bit use HTTP/TLS exclusively),
  glibc CVE-2026-6368/6791 (wordexp/tilde-expansion paths never
  invoked), libsystemd0/libudev1 CVE-2026-15059/16742 (systemd-homed
  and PID 1 components not shipped; non-root UID 10001 + nologin),
  libp11-kit0 CVE-2026-18938 (32-bit-only overflow; images are
  amd64/arm64 only), libcurl CVE-2026-8458, libsqlite3-0
  CVE-2026-50812/50813 (no SQLite driver in the Go build).
  `trivy image --ignorefile .trivyignore` is now clean (0 findings).
- Removed a never-expanding `krb5-{lib,multidev}` brace-glob line from
  the runtime stage (dash `/bin/sh` does not support brace expansion);
  the full `dist-upgrade` already covers those packages.

### Removed

- `apt`, `dpkg` metadata archives, and `tar` are no longer available
  inside the running container. WARNING: derived images can no longer
  run `apt-get` on top of this base — install extra packages in a
  separate earlier layer or use a custom Dockerfile stage.

## [1.3.0-dev] - 2026-07-25

The `1.3.0` release is the first cut of the multi-milestone roadmap that
closes the Telegraf capability gap documented in
`telemetryflow-platform-monolith/docs/tfo-agent-roadmap/`. This dev tag
tracks M1 (Foundation), M2 (Network Monitoring), M3 (Logs &
Self-Observation), M4 (Database & Application), and M5 (Multi-Output)
milestones. All features are opt-in via the
new `collectors.*` config keys — existing 1.2.x configurations continue
to work unchanged.

### Added — M1 Foundation

- **Plugin system (`internal/plugin/`)** — typed plugin contracts
  (`Collector`, `ServiceCollector`, `StreamingProcessor`, `SyncProcessor`,
  `Aggregator`, `Output`, `Parser`, `Serializer`, `SecretStore`) with
  capability mixins (`Initializer`, `PluginWithID`, `StatefulPlugin`,
  `ProbePlugin`, `ParserPlugin`, `SerializerPlugin`), self-registration
  via `init()`, channel-based `Accumulator`, and a `CollectorAdapter`
  that wraps the existing `collector.Collector` interface so legacy
  collectors work via the new registry without rewrite.
- **Disk-backed retry buffer wired** — the previously-unused
  `internal/buffer/` (371 lines, complete but never instantiated) is
  now wired between `MetricForwarder` and the OTLP sink via
  `internal/exporter/buffer_retry_sink.go`. Backend outages no longer
  drop metrics. Opt-in via `buffer.enabled: true`.
- **Processor pipeline engine (`internal/pipeline/`)** — channel-based
  DAG topology: `inputs → pre-aggregator processors → aggregators →
  post-aggregator processors → outputs`, with configurable
  backpressure policies (`block` / `drop_oldest` / `drop_newest`).
- **7 foundation processors** under `internal/processor/`:
  `filter` (rule-based keep/drop by name regex + tag presence/value),
  `drop`, `keep`, `rename`, `converter` (float rounding),
  `enum` (value mapping with default), `defaults` (default tag values).
- **Starlark processor** (`internal/processor/starlark/`) — Turing-
  complete escape hatch via embedded Starlark (`go.starlark.net`).
  Scripts define `apply(metric)` returning dict / None / list for
  passthrough / drop / fan-out. Failures fall through to the original
  metric so user scripts cannot lose data.
- **Secret management (`internal/secret/`)** — `@{store:key}` resolver
  with 3 backends: `env` (os.Getenv), `file` (JSON map),
  `vault` (HashiCorp Vault KV-v2 over net/http, no SDK dependency).
  Resolver order: `${VAR}` (os.ExpandEnv) → `@{store:key}`.
- **Persister (`internal/persister/`)** — atomic JSON state persistence
  for `StatefulPlugin` across restarts. Opt-in via
  `persister.enabled: true`. Wired into agent lifecycle (`Load()` before
  collectors start, `Store()` at shutdown, periodic `StartSaveLoop`).
  First consumer: M3 log tail offset (forthcoming).
- **Self-observability layer (`internal/selfstat/`)** — pre-registered
  agent-level globals (metrics written/rejected/dropped, gather errors,
  buffer size/limit, version info) plus `ForCollector()` and
  `ForExporter()` helpers that emit per-plugin stats. Atomic-based
  counters and mutex-guarded timing averages; race-clean.
- **Config migration framework (`internal/migration/`)** — registry
  for versioned schema upgrades between releases. First migration:
  `1.2.0 → 1.3.0 tls_skip_verify_rename` (extracts the inline migration
  previously living in `config/loader.go`). Wired into the loader as a
  three-stage preprocess pipeline: `ApplyLatest → os.ExpandEnv →
  secret.Resolver`.
- **Error taxonomy** — `FatalError` (non-recoverable startup failure),
  `StartupError{Retry, Partial}` (recoverable), `PartialWriteError`
  (per-metric accept/reject from `Output.Write`).
- **`StartupBehavior` constants** for `startup_error_behavior`
  (`error` / `retry` / `ignore` / `probe`).

### Added — M2 Network Monitoring

Eight new collectors under `internal/collector/`, all opt-in:

- **`ping`** — ICMP probe via `golang.org/x/net/icmp`. Supports both
  privileged (raw socket, root) and unprivileged (UDP, Linux sysctl
  `net.ipv4.ping_group_range`) modes with automatic fallback. Emits
  rtt_min/avg/max/stddev_ms, packets_sent/received, loss_percent, ttl,
  state per target.
- **`dns`** — DNS query probe via `github.com/miekg/dns`. Supports
  A/AAAA/TXT/MX/NS/CNAME/PTR. Emits query_time_ms, result_code,
  records_returned, state per (server × query).
- **`tcp_probe`** — TCP/UDP port probe (stdlib only). Emits
  connect_time_ms, response_time_ms, state, string_found per target.
- **`http_probe`** — HTTP synthetic check (stdlib only). Emits
  response_time_ms, status_code, content_length, state, tls_days_remaining,
  tls_valid, redirect_count, string_found per target.
- **`snmp`** — SNMP v1/v2c/v3 polling via `github.com/gosnmp/gosnmp`.
  Scalar GET + table WALK with ASN.1 → gauge/counter conversion. Emits
  `network.snmp.<field_name>` per agent × field plus `state` per agent.
- **`netflow`** — NetFlow v5 listener (stdlib parser). v9/IPFIX do
  header-only inspection today; aggregate counters only (no per-flow
  metrics yet) to avoid metric explosion. Emits packets_received_total,
  flows_received_total, bytes_received_total, parse_errors_total,
  packets_by_version per cycle.
- **`syslog_listener`** — syslog receiver via
  `github.com/leodido/go-syslog/v4`. Supports RFC 3164 / RFC 5424 / Cisco
  formats over UDP / TCP / Unix. Emits aggregate counters
  (messages_received_total, parse_errors_total, bytes_received_total,
  messages_by_severity, messages_by_facility) per cycle.
- **`sflow`** — sFlow v5 listener (stdlib parser). Header + sample
  envelope decoding; detailed sample-body decoding deferred. Emits
  packets_received_total, samples_received_total, bytes_received_total,
  parse_errors_total, samples_by_format per cycle.

All 8 are wired into `agent.NewWithConfigFile` and the central
`CollectorConfig` struct.

### Added — M4 Database & Application Collectors

Ten new collectors under `internal/collector/`, all opt-in:

- **`nginx`** — stub_status scraper (stdlib HTTP). Emits 7 `web.nginx.*`
  metrics (connections_active/accepted/handled, requests,
  reading/writing/waiting).
- **`apache`** — server-status scraper (stdlib HTTP). Emits 9
  `web.apache.*` metrics + per-state `scoreboard_*` gauges.
- **`haproxy`** — CSV stats scraper (stdlib HTTP). Emits 12
  `proxy.haproxy.*` metrics per row (frontend/backend/server) with
  pxname/svname/type labels.
- **`influxdb`** — `/debug/vars` JSON scraper (stdlib HTTP). Walks
  subsystem JSON and emits `db.influxdb.<subsystem>.<field>` for each
  numeric leaf.
- **`elasticsearch`** — cluster + node stats scraper. Emits
  `db.elasticsearch.*` (cluster_status, shards, per-node heap/docs/
  search/indexing counters).
- **`opensearch`** — mirror of elasticsearch collector for the AWS
  fork. Emits `db.opensearch.*`.
- **`couchbase`** — `/pools/default` cluster + node + bucket stats.
  Emits `db.couchbase.*` (cluster RAM/HDD, per-node mem/cpu,
  per-bucket ops/disk/item_count).
- **`vault`** — HashiCorp Vault `/v1/sys/metrics` Prometheus-format
  scraper. Re-emits all Vault metrics under `vault.*` namespace with
  X-Vault-Token / Namespace header support.
- **`sql_generic`** — runs user-defined SQL against any `database/sql`
  driver. Emits one metric per row using `value_column` for the value
  and `label_columns` for labels. Supports PostgreSQL, MySQL, SQLite,
  SQL Server, etc.
- **`pgbouncer`** — `SHOW STATS` + `SHOW POOLS` via pgx. Emits 12
  `db.pgbouncer.*` metrics (transactions, queries, bytes, wait time,
  per-pool client/server connection counts).

All 10 wired into `agent.NewWithConfigFile` and `CollectorConfig`.

### Added — M5 Multi-Output

Six new output plugins under `internal/exporter/`, all registered via
`plugin.MustAddOutput`:

- **`prometheus_remote_write`** (P0 fix) — proper implementation using
  `prompb.WriteRequest` protobuf + snappy block compression. Previous
  stub used text format and was rejected by Mimir/Cortex/Thanos.
  Supports basic/bearer auth, Mimir tenant header, batch chunking.
- **OTLP gRPC exporter wired** — `OTLPMetricGRPCBridge` mirrors the
  HTTP bridge using `otlpmetricgrpc`. Selected via
  `exporter.otlp.protocol: grpc`. HTTP remains the default.
- **`file`** — writes metrics to local file in JSON / InfluxDB line
  protocol / Prometheus text format. Lumberjack-style rotation with
  gzip compression, MaxBackups, MaxAgeDays.
- **`kafka`** — produces metrics to a Kafka topic via `IBM/sarama`.
  Three formats: json, otlp_proto (OTLP protobuf), prometheus_rw.
  SASL/TLS auth, snappy/gzip/lz4/zstd compression, configurable acks.
- **`loki`** — pushes log records to Grafana Loki. Stream grouping by
  label set, Go-template label expansion, multi-tenant (X-Scope-OrgID),
  batch + interval flush.
- **`cloudwatch`** — AWS CloudWatch PutMetricData via SDK v2. Name
  sanitization, 30-dimension cap, unit mapping, IAM-role fallback,
  optional STS assume-role.
- **`datadog`** — Datadog Metrics v2 intake via plain HTTP.
  US/EU/US3/Gov site selection, type mapping, sorted tags.

### Added — M3 Final Piece

- **Selfstat counters wired** into `MetricForwarder` (metrics gathered
  / written / errors) and `BufferRetrySink` (dropped on overflow).
  `agent.go` exposes `AgentBufferSize` / `AgentBufferLimit` via a 30s
  ticker. Counters now reflect real activity instead of staying zero.

### Added — M3 Logs & Self-Observability

- **4 log parser processors** under `internal/processor/`:
  - `multiline` — aggregate continuation lines (stack traces) via
    regex + `StreamKey` grouping + timeout flush.
  - `grok_parser` — `%{PATTERN:name}` syntax with self-contained RE2
    translator (18 common patterns: TIMESTAMP_ISO8601, LOGLEVEL,
    GREEDYDATA, IP, etc.); no external grok library needed.
  - `json_parser` — dotted-path `TagKeys` extraction + numeric
    `ValueKey` coercion. Invalid JSON passes through unchanged.
  - `regex_parser` — Go RE2 with named captures → labels; configurable
    drop-vs-forward on no-match.
- **`tail_sampling` processor** — probabilistic + policy-based sampling
  for high-volume metrics. Policies (`always` / `probabilistic` /
  `drop`) with name regex + label filters. Deterministic FNV-1a hash
  of (name + sorted labels) ensures the same series always yields the
  same decision.
- **`log_to_metric` processor** — extracts metrics from log lines.
  Counter (always increments on regex match) or gauge (value from
  capture group). Tag-from-group extraction. Original log forwarded
  unchanged so the log path stays intact.
- **`internalstats` collector** — emits the M1 selfstat registry into
  the normal metric pipeline under the Telegraf-compatible name
  `internal`. Snapshot of `selfstat.AllMetrics()` per Collect cycle.
- **OTLPLogBridge** (`internal/exporter/otlp_log_bridge.go`) — the
  logs equivalent of `OTLPMetricBridge`. Forwards `LogCollector`
  output via OTLP HTTP `/v1/logs` with gzip + batching + severity
  mapping (TRACE=1, DEBUG=5, INFO=9, WARN=13, ERROR=17, FATAL=21).
  Wired into `agent.NewWithConfigFile`: native log collector's
  `SetLogCallback` is now connected to the bridge's `Emit`.
- **Tail offset persistence** — `LogCollector` now implements
  `plugin.StatefulPlugin`. File tailer offsets (path + inode + offset)
  survive agent restarts via the persister framework. Inode mismatch
  (file rotation) safely falls back to EOF with a warning.
- **Grafana dashboard** (`deploy/grafana/tfo-agent-self-observability.json`)
  — 15-panel dashboard covering Overview (gather/write/drop rates +
  version), Throughput (gather/write/error rate graphs), Buffer
  (size/limit/usage), and Collector Health (state table + per-
  collector gather time + errors). 30s refresh, three templating
  variables ($datasource, $collector, $exporter).

### Fixed — Redis & Valkey Collector Audit

- **`db.redis.version_info` always emitted 0** — `ToFloat("7.2.5")`
  returned 0. Replaced with three separate gauges
  (`db.redis.version_major` / `_minor` / `_patch`) parsed from the
  semver string. Same fix mirrored to `db.valkey.*`.
- **`CollectLatency` config field was dead** — declared in
  `RedisInstanceConfig` but never read. Now implements
  `LATENCY LATEST` polling gated by the flag. Emits
  `db.redis.latency_ms{event=...}` + `db.redis.latency_max_ms`.
  Added to `ValkeyInstanceConfig` for parity (`db.valkey.latency_*`).
- **Cluster metrics missing** — docstring claimed `CLUSTER NODES`
  support but the code never called it. Now reads `cluster_enabled`
  from INFO and, when cluster mode is on, queries `CLUSTER INFO` and
  emits `db.{redis,valkey}.cluster_enabled`, `.cluster_state`,
  `.cluster_slots_assigned`, `.cluster_slots_ok`.
- **`client.go` docstring corrected** to match reality
  ("INFO, commandstats, keyspace, optional latency, optional cluster").
- **InfoInterval default** added to `DefaultConfig()` for both Redis
  and Valkey so `tfo-agent config show` exposes it.

### Fixed — Process

- **Test centralization** — moved 18 `_test.go` files out of `internal/`
  into the project-standard `tests/unit/{domain,infrastructure}/` tree
  with external `<name>_test` packages. `internal/` is now clean of
  test files. Matches the existing convention used by 200+ centralized
  test files.

### Added — Documentation

- `docs/collectors/REDIS.md` — comprehensive Redis collector reference
  (403 lines): configuration, full metrics table by category (Server,
  Clients, Memory, Keyspace, Commands, Replication, Persistence,
  Cluster, Latency), labels reference, TLS guidance, multi-instance
  example, TFO dashboard integration, troubleshooting, Telegraf
  comparison.
- `docs/collectors/VALKEY.md` — same comprehensive reference for the
  Valkey collector (392 lines). Calls out that Telegraf has no native
  Valkey input — this is a tfo-agent unique capability.
- `tests/integration/redis_valkey_test.go` — testcontainers-based
  integration tests (Redis 7-alpine + Valkey 7.2-alpine). Three tests:
  real-instance metric assertions, auth-required flow, namespace
  isolation (no `db.redis.*` bleed-through from Valkey).

### Added — Tests

- **18 centralized test packages** added covering M1+M2+M3 work:
  - `tests/unit/domain/processor/{filter,drop,keep,converter,enum,
    defaults,starlark,multiline,grok_parser,json_parser,regex_parser,
    tail_sampling}/`
  - `tests/unit/domain/collector/{ping,dns,tcp_probe,http_probe,snmp,
    netflow,syslog_listener,sflow,internalstats}/`
  - `tests/unit/domain/internal/{pipeline,persister,selfstat,secret}/`
  - `tests/unit/infrastructure/{exporter,migration}/`
- All packages pass `go test -count=1 -race`.
- 11 new tests added to existing `tests/unit/domain/internal/collector/
  {redis,valkey}/` for the cluster/latency/version bug fixes.

### Changed

- **Version bump**: 1.2.2 → 1.3.0-dev (M1 + M2 + M3 + M4 + M5
  development tag).
- **Dependency additions**: `go.starlark.net` (Starlark processor),
  `github.com/miekg/dns` (DNS collector), `github.com/gosnmp/gosnmp`
  (SNMP collector), `github.com/leodido/go-syslog/v4` (syslog listener),
  `github.com/testcontainers/testcontainers-go` (integration tests).
  `golang.org/x/net` promoted from indirect to direct (ping collector).

### Compatibility

- A 1.2.x config works unchanged on 1.3.0-dev. Empty `pipeline:` section
  means no processors; all new collectors default to `enabled: false`;
  the buffer, persister, secret resolver, and migration framework are
  no-ops when their respective config keys are unset.
- The previously-inline `insecure_skip_verify → tls_skip_verify` rename
  is now handled by the migration framework package
  (`internal/migration/v1_3/`). No user action required.

## [1.2.2] - 2026-07-21

### Added

- **SNMP industry-standard interface monitoring**: The SNMP integration now ships standard IF-MIB defaults out of the box. Scalars (`sysDescr`, `sysUpTime`, `sysName`, UCD CPU/memory) are polled via GET, and the `ifTable` (`1.3.6.1.2.1.2.2`) plus `ifXTable` (`1.3.6.1.2.1.31.1.1.1`) are walked so **64-bit HC octet counters** (`ifHCInOctets`/`ifHCOutOctets`), `ifName`, `ifHighSpeed`, oper status, errors and discards are collected without manual OID mapping. Each interface row carries an `index` tag feeding the platform's per-interface utilization view.
- **Tests**: Added unit-test suites raising coverage of previously-untested packages — SNMP integration helpers, the DB collectors `aurora` (95.9%), `mssql` (95.4%), `rds_postgresql` (95.4%), `cockroachdb` (95.0%), `sqlite3` (78.5%), plus `internal/api` (96.1%), `internal/receiver/remotewrite` (96.6%), `internal/collector/log` (95.9%), `internal/config` (98.2%), and `internal/exporter` (95.5%).

### Fixed

- **SNMP health check (critical)**: `Health()` previously used a UDP `DialTimeout` which — because UDP is connectionless — always reported every target as reachable. It now issues a real SNMP GET for `sysUpTime.0`; a target is counted reachable only if it actually answers SNMP. Probes run concurrently with a short bounded timeout.
- **SNMPv3 privacy**: Privacy (encryption) parameters are now applied via an `AuthPriv` bitmask test instead of an exact equality check, so encryption is correctly enabled whenever `security_level: authPriv` is requested.
- **SNMP robustness**: Guard against a nil connection on close (avoids a panic on partial connect), warn when the community string defaults to `public`, poll targets concurrently so one slow device no longer blocks the whole scrape, honor the client's `MaxOids` limit for GET batching, and unwind in-flight I/O on context cancellation.

### Security

- **Fluent Bit upgraded 4.2.3 → 5.0.9** (latest stable). The Fluent Bit binary itself scans clean; the runtime image `telemetryflow/telemetryflow-agent:1.2.2` scans **clean at CRITICAL/HIGH/MEDIUM** and the Go binary reports 0 vulnerabilities.
- **Evaluated CVE suppressions**: Documented and suppressed non-reachable core-OS CVEs surfaced by the 5.0.9 image scan — `perl-base` (CVE-2026-13221, CVE-2026-57432), `util-linux`/`libblkid` (CVE-2026-53615), `gzip` (CVE-2026-41992/41991), `libacl1`/`libattr1` (CVE-2026-54369/54370/54371), `libcurl` (multiple), `libp11-kit0`, `libnghttp2-14`. Each cannot be purged, runs under the non-root agent (UID 10001), and does not exercise the vulnerable code paths. See `.trivyignore` for per-CVE rationale.

### Changed

- **Version bump**: 1.2.1 → 1.2.2

## [1.2.1] - 2026-06-16

### Added

- **`telemetryflow.backend_endpoint` config field**: Separate URL for the TFO Platform backend API (heartbeat, QAN export, agent registration). When unset, falls back to `telemetryflow.endpoint` for backward compatibility. This resolves the fundamental issue where the OTLP collector endpoint (`telemetryflow.endpoint`, typically port 4317) was being used for REST API calls (heartbeat to `/monitoring/agents/{id}/heartbeat`), causing context-canceled errors.
  - New env var: `TELEMETRYFLOW_BACKEND_ENDPOINT` (default: `http://localhost:3000/api/v2`)
  - New getter: `Config.GetBackendEndpoint()` — prefers `backend_endpoint`, falls back to `endpoint`, then `api.endpoint`
  - Agent API client (heartbeat, QAN, registration) now uses `GetBackendEndpoint()` instead of `GetEffectiveEndpoint()`
  - OTLP exporter continues using `GetEffectiveEndpoint()` / `GetOTLPEndpoint()` (unchanged)
- **Cache collectors**: Redis, Valkey, and Memcached collectors monitoring cache instances over their native protocols. No external client libraries required.
  - `internal/collector/redis/` — RESP INFO + commandstats under `db.redis.*`
  - `internal/collector/valkey/` — RESP INFO (reuses redis client) under `db.valkey.*`
  - `internal/collector/memcache/` — TCP stats + optional slabs under `db.memcache.*`
- **Queueing collectors**: RabbitMQ, Apache Kafka, and Confluent Kafka.
  - `internal/collector/rabbitmq/` — Management HTTP API (`/api/overview`, `/api/nodes`, `/api/queues`) under `queue.rabbitmq.*`
  - `internal/collector/kafka/` — JMX Prometheus exporter scrape under `queue.kafka.*`
  - `internal/collector/confluent_kafka/` — Confluent Metrics API query under `queue.confluent_kafka.*`
- **Messaging collectors**: NATS and Google Cloud Pub/Sub.
  - `internal/collector/nats/` — HTTP monitoring (`/varz`, `/connz`, `/routez`, `/subsz`, `/jsz`) under `messaging.nats.*`
  - `internal/collector/pubsub/` — Cloud Monitoring API with service-account JWT auth (stdlib RS256, no Google client SDK) under `messaging.pubsub.*`
- **Config types & defaults**: Added `NATSCollectorConfig`/`NATSInstanceConfig` and `PubSubCollectorConfig`/`PubSubInstanceConfig`. Added `Tags` to `MySQLCollectorConfig` for QAN label propagation.
- **Config files**: New `configs/collectors-{redis,valkey,memcache,rabbitmq,kafka,confluent-kafka,nats,pubsub}.yaml` plus matching sections (disabled by default) in `configs/tfo-agent.yaml`.
- **Tests**: Unit tests for all five queueing/messaging collectors (`Build*Metric`, lifecycle, no-instances, interface conformance); Pub/Sub JWT-signer coverage.

### Fixed

- **QAN exporter auth headers (critical)**: Auth headers used wrong names (`X-TelemetryFlow-Key-Secret`) and the API key ID header was missing entirely. Corrected to `X-API-Key-ID` and `X-API-Key-Secret` matching the platform's API middleware.
- **Heartbeat hitting OTLP collector port (critical)**: The heartbeat API client was initialized with `cfg.GetEffectiveEndpoint()` (the OTLP collector endpoint, e.g. `localhost:4317`) instead of the platform backend API (e.g. `localhost:3000`). Fixed by introducing `backend_endpoint` and `GetBackendEndpoint()`.
- **Config loader simplified**: Loader now searches only for `tfo-agent.yaml` (removed `config.yaml`, `config.yml`, `tfo-agent.yml` fallbacks). Canonical config file is `configs/tfo-agent.yaml`.
- **Aurora QAN (#1)**: Implemented the Aurora QAN collector wrapping RDS Performance Insights (previously a stub returning no data).
- **MySQL QAN labels (#2)**: Tags from `MySQLCollectorConfig` are now propagated onto QAN buckets.
- **QueryTimeP99 (#3)**: Populated from the MySQL performance-schema histogram; other engines upper-bound p99 with max execution time.
- **QAN cross-DB filter (#4)**: PostgreSQL / TimescaleDB / RDSPostgreSQL QAN queries now filter to the target database (previously leaked cross-DB rows).
- **QAN ordering (#5)**: Top queries are now ranked by per-cycle delta rather than cumulative counters, so the busiest queries of the moment surface first.
- **QAN validation (#6)**: `ValidateQAN` now requires an endpoint when QAN is enabled, failing fast instead of emitting context-canceled errors at runtime.
- **Dead AgentType constants (#7)**: Removed unused `AgentTypeSlowLog` / `AgentTypeMongoLog` / `AgentTypeQueryStore` constants.

### Security

- **CVE-2026-54411 (MEDIUM)**: linux-pam vulnerability (GHSA #229-232) affecting libpam-modules, libpam-modules-bin, libpam-runtime, libpam0g. PAM cannot be purged (required by login/system authentication). Agent runs as non-root (UID 10001) with `nologin` shell — PAM is never invoked. Suppressed in `.trivyignore`.
- **CVE-2026-12087 (MEDIUM)**: perl-Socket information disclosure via out-of-bounds read (GHSA #233). Perl Socket module stripped from Docker image at build time — no runtime impact. Suppressed in `.trivyignore`.
- **CVE-2026-48961 (MEDIUM)**: perl-IO-Compress denial of service in zipdetails. IO::Compress module already stripped from Docker image. Suppressed in `.trivyignore`.
- **util-linux CVEs (GHSA #234-269)**: libblkid Integer Overflow (dos.c), mount(8) TOCTOU (hook_owner.c, Target Path Redirection), LIBMOUNT_FORCE_MOUNT2 nosuid/noexec bypass. All require local SUID `mount(8)` access — agent runs as non-root. Suppressed in `.trivyignore` with justification.
- **Dockerfile**: Expanded Perl module stripping to include Socket module (`/usr/lib/*/perl/auto/Socket`, `/usr/share/perl/5.*/Socket*`) and Perl 5.x IO::Compress/IO::Uncompress variants.

### Changed

- **Config file consolidation**: The agent loads exactly one config file — `configs/tfo-agent.yaml`. No other config file names are searched. The `--config` / `-c` flag still allows explicit override.
- **`configs/tfo-agent.yaml`**: `telemetryflow.endpoint` default changed from `http://localhost:3000/api/v2` to `http://localhost:4317` (OTLP collector). Added `telemetryflow.backend_endpoint` with default `http://localhost:3000/api/v2` (platform backend API). Added `TELEMETRYFLOW_PROTOCOL` env var override.
- **Version bump**: 1.2.0 → 1.2.1

## [1.2.0] - 2026-06-15

### Added

- **Supervisor Mode (Phase 1 — PMM-inspired infrastructure)**: Optional CollectorManager with per-collector FSM, exponential backoff with jitter, diff-based config reload, and status reporting. Disabled by default via `supervisor.enabled: false` — zero overhead when off. Enable with `supervisor.enabled: true` in YAML.
- **Config Hot Reload**: SIGHUP-triggered runtime configuration reload when `supervisor.hot_reload: true` is set. Re-reads the YAML config from disk without restarting the agent.
- **CollectorFSM**: Per-collector finite state machine tracking states (New → Starting → Running → Stopping → Stopped, with Failed and Backoff for error recovery). Configurable max retries, backoff durations, and multiplier.
- **Supervisor Prometheus metrics**: `tfo_agent_supervisor_collectors` (gauge by state) and `tfo_agent_supervisor_collector_restarts_total` (counter by collector) registered in the self-observability registry.
- **Heartbeat collector states**: When `supervisor.status_report: true`, heartbeat payloads include live collector states (name, state, started_at, last_error, failure_count) in `collectorStates` field.
- **Agent API supervisor endpoints**: New `GET /api/v1/collectors` (collector states), `POST /api/v1/reload` (trigger config reload), and enhanced `GET /api/v1/health` (includes agent_running status). Available when `agent_api.enabled: true` — no longer requires K8s collector.
- **97.3% test coverage** on `internal/collector` package with 42 unit tests (backoff, FSM, diff, manager, collector builders).
- **QAN (Query Analytics) Data Path (Phase 2 — PMM-inspired)**: Separate data path from OTLP metrics for high-cardinality per-query analytics. Disabled by default via `qan.enabled: false` — zero overhead when off.
  - **`internal/qan/`** package: `QANCollector` interface (sibling to `collector.Collector`), `QANForwarder` (periodic delta-cached collection loop), `QANExporter` (batched HTTP JSON push to `/api/v2/qan/collect` with retry/backoff).
  - **QAN collectors**: PostgreSQL (`pg_stat_statements`), MySQL (`performance_schema.events_statements_summary_by_digest`), MongoDB (`system.profile` aggregation pipeline), MSSQL (`sys.dm_exec_query_stats`), CockroachDB (`crdb_internal.node_statement_statistics`), TimescaleDB (`pg_stat_statements`), RDS PostgreSQL (`pg_stat_statements` with TLS). Each uses SHA-256 fingerprinting and agent-side delta calculation.
  - **Rich data model**: `QANMetricsBucket` carries `{cnt, sum, min, max, p99}` per metric + DB-specific sub-structs (`PostgreSQLQANMetrics`, `MySQLQANMetrics`, `MongoDBQANMetrics`, `MSSQLQANMetrics`, `CockroachDBQANMetrics`).
  - **Per-DB feature flags**: `qan.collectors.*` config section with boolean flags for each DB type (`postgresql`, `mysql`, `mongodb`, `mssql`, `cockroachdb`, `timescaledb`, `rds_postgresql`, `aurora`). All default to `true`.
  - **Config**: `qan.enabled`, `qan.interval` (60s default), `qan.endpoint`, `qan.api_key_id`/`api_key_secret`, `qan.batch_size` (100), `qan.flush_interval` (10s), `qan.timeout` (30s), `qan.max_retry_attempts` (3), `qan.top_queries_limit` (200), `qan.collectors.*` (per-DB flags).
  - **29 unit tests** covering forwarder (start/stop, collect-and-forward, skip-not-running, error continuation, nil sink, stats), exporter (collect/flush, auto-flush on batch size, retry on failure, retry exhaustion, auth headers, periodic flush, default config), and types (JSON round-trip, omitempty, constants, default config, API key secret redaction).

### Fixed

- **OTLP metric export pipeline (critical)**: Collectors were calling `Collect()` and discarding the results — metrics never reached the OTLP exporter or Prometheus bridge. Added `MetricForwarder` (`internal/exporter/metric_forwarder.go`) that periodically collects from all running collectors and forwards `[]collector.Metric` to both the OTLP HTTP bridge and Prometheus bridge. The forwarder is auto-wired in `agent.New()` when collectors are present, uses the system collector's interval, and starts/stops with the agent lifecycle. Both `OTLPMetricBridge` and `MetricsBridge` are now live instead of dead code.
- **DB collector metric data loss (critical)**: All 7 database collectors (PostgreSQL, MySQL, MongoDB, MSSQL, CockroachDB, TimescaleDB, SQLite3) had internal ticker loops that called `collectAll*()` helpers (query analytics, schema/table stats, index stats, chunk/job metrics, integrity checks) and **discarded the results**. These metric families were collected but never exported. Fixed by merging `collectAll*()` calls into `Collect()` so the forwarder exports them. Removed redundant internal tickers from `Start()` — the forwarder now drives all collection.
- **Infrastructure collector double-collection**: System, node_exporter, cAdvisor, Docker, eBPF, and Kubernetes collectors had internal `Start()` ticker loops that called `Collect()` and discarded results, causing double API/HTTP calls per cycle and corrupted rate/delta calculations (e.g. `prevCounters`/`lastStats` consumed twice). Removed internal tickers — `Start()` now only manages lifecycle (subprocess, BPF programs, connections). The forwarder is the sole collection driver.
- **Aurora duplicate metric export**: Aurora collector had both a push path (internal buffer + flush ticker to custom endpoint) and a poll path (`Collect()` → forwarder). CloudWatch metrics were exported twice. Removed internal metrics/PI/push tickers. PI metrics are now folded into `Collect()`. Topology sync ticker retained.
- **RDS PostgreSQL duplicate metric export**: Same push/poll duplication as Aurora. Activity, query analytics, and table stats were pushed via `reporter.Submit()` AND returned by `Collect()` for the forwarder. Removed internal tickers, folded query analytics and table stats into `Collect()`.
- **Heartbeat 404 error**: `GetEffectiveEndpoint()` now prefers `api.endpoint` (`TELEMETRYFLOW_API_ENDPOINT`) over `telemetryflow.endpoint` when explicitly set, allowing heartbeat to target the backend API while OTLP export continues using the collector
- **Config priority**: `GetEffectiveAPIKeyID()` and `GetEffectiveAPIKeySecret()` now prefer `api.*` values when set, falling back to `telemetryflow.*`
- **Dockerfile**: Restored `libssh2-1t64` — `libcurl4t64` depends on it and its removal broke Fluent Bit (exit status 127)
- **Default config**: Removed default `api.endpoint` value (`http://localhost:3100`) so it only activates when explicitly configured via env var or YAML
- **Go module fix**: Added `replace` directive for `github.com/go-openapi/testify/v2` → v2.0.2 to work around upstream broken test dependency (`assert/yaml` package missing) that blocked `go mod tidy`
- **OTLP endpoint URL construction (critical)**: `GetEffectiveEndpoint()` returns a full URL (e.g. `http://tfo-collector:4318`), but `otlpmetrichttp.WithEndpoint()` expects `host:port` only — the OTLP SDK was receiving malformed endpoint strings, causing all metric export to silently fail. Added `Config.GetOTLPEndpoint(signalType)` (`internal/config/config.go`) that uses `net/url` to parse per-signal endpoint overrides into `host:port` + `/path` components. The agent now correctly calls `WithEndpoint(host)` + `WithURLPath(path)`, supporting both simple host:port endpoints and full-URL overrides (e.g. `http://tfo-collector:4318/v1/metrics`).
- **OTLP aggregation type mismatch (critical)**: `buildAggregation()` returned pointer types (`*metricdata.Gauge[float64]`, `*metricdata.Sum[float64]`) but the OTel SDK v1.43.0 OTLP transform pipeline type-switches on **value** types (`metricdata.Gauge[float64]`, `metricdata.Sum[float64]`). Go type switches do not match `*T` against `T`, so every single metric — system, DB, log — failed with `unknown aggregation: *metricdata.Gauge[float64]` / `*metricdata.Sum[float64]` and was dropped. Fixed by returning value types instead of pointers. Also corrected counter temporality from `DeltaTemporality` to `CumulativeTemporality` — collectors report cumulative totals (e.g. total bytes sent since process start), not per-interval deltas.
- **Metric forwarder visibility (critical)**: Successful OTLP exports logged at `Debug` level, making it impossible to verify metrics were flowing at production log levels. Changed to `Info` level with cumulative totals (`total_exports`, `total_metrics`). Also added `Debug`-level log when all collectors return empty metrics (with running collector count) for diagnostics.
- **Prometheus bridge label cardinality panic (critical)**: `MetricsBridge.UpdateMetrics()` derived label names from whichever metric arrived first for a given metric name. When a subsequent metric of the same name arrived with different label cardinality (e.g. one Kubernetes pod reports a `node` label and another does not), `GaugeVec.With()` panicked with `inconsistent label cardinality: expected N label values but got M`, crashing the agent. Fixed by: (1) tracking canonical (sorted) label names per metric name, (2) normalizing all incoming labels to match the canonical set before calling `.With()` — missing labels are padded with `""`, extra labels are dropped. The first metric's label set becomes canonical for each metric name.
- **Lint compliance (20 issues → 0)**: Fixed all `make lint` findings — `errcheck` (3: wrapped `cursor.Close`/`rows.Close`/`f.Stop` in `defer func() { _ = ... }()`), `staticcheck` (1: removed empty branch), `unused` (16: deleted dead code across 6 collectors — Aurora `push.go`, MySQL QAN `sumBytesSent`, PostgreSQL QAN `version`, RDS PostgreSQL `collectAllActivity`/`submitMetrics`/`convertMetrics`, TimescaleDB `collectAllHypertables`, buffer fields).

### Security

- **CVE-2026-42151 (HIGH)**: Prometheus Azure OAuth client secret disclosure via config API — upgraded `github.com/prometheus/prometheus` v0.310.0 → v0.311.3
- **CVE-2026-42154 (HIGH)**: Prometheus DoS via uncontrolled memory allocation in remote read — upgraded `github.com/prometheus/prometheus` to v0.311.3
- **CVE-2026-40179 (MEDIUM)**: Prometheus stored XSS via metric names and label values — upgraded `github.com/prometheus/prometheus` to v0.311.3
- **CVE-2026-44903 (MEDIUM)**: Prometheus open-source monitoring system vulnerability — upgraded `github.com/prometheus/prometheus` to v0.311.3
- **GO-2026-5026 (MEDIUM)**: Punycode IDNA label bypass — upgraded `golang.org/x/net` v0.53.0 → v0.55.0
- **CVE-2026-7598 (HIGH)**: libssh2 integer overflow via large username/password — patched via `dist-upgrade` in Dockerfile
- **CVE-2026-42010 (CRITICAL)**: GnuTLS authentication bypass via NUL character in username — patched via `dist-upgrade`
- **CVE-2026-33845 (CRITICAL)**: GnuTLS DoS via DTLS zero-length fragment — patched via `dist-upgrade`
- **CVE-2026-11822 (HIGH)**: SQLite memory corruption before 3.53.2 in `libsqlite3-0` (transitive dependency via `liblastlog2-2`). Agent builds with `CGO_ENABLED=0` and has no SQLite Go driver — library is never called. Best-effort purge attempted in Dockerfile; CVE suppressed in `.trivyignore`.
- **CVE-2026-11824 (HIGH)**: SQLite heap-based buffer overflow before 3.53.2 in `libsqlite3-0` (same transitive dependency). Same justification as CVE-2026-11822.
- **CVE-2026-5435 (MEDIUM)**: glibc out-of-bounds write via TSIG record — patched via `dist-upgrade`
- **CVE-2026-6238 (MEDIUM)**: glibc crash via crafted DNS response — patched via `dist-upgrade`
- **CVE-2026-6276 (HIGH)**: curl/libcurl cookie leak with custom Host header — patched via `dist-upgrade`
- **Dockerfile OS hardening**: `dist-upgrade` applies all available Debian trixie-security patches at build time. Vulnerable Perl modules (Archive::Tar, IO::Compress, IO::Uncompress, HTTP::Tiny) removed from image — no runtime impact. Added `.trivyignore` to suppress accepted findings (perl-base package version vs actual files, curl connection-reuse CVEs not applicable to agent's usage pattern)
- **CVE-2025-4270 (MEDIUM)**: HTTP::Tiny < 0.093 CRLF in HTTP response headers — module stripped from Docker image (GHSA alert #226)
- **CVE-2024-37370 (MEDIUM)**: krb5 integer underflow in `berval2tl_data()` leads to heap out-of-bounds read — krb5 is transitive dependency (libsasl2/libcurl), agent does not use Kerberos auth; added to `.trivyignore` pending Debian trixie patch (GHSA alerts #222-225)
- **CVE-2024-37371 (MEDIUM)**: krb5 integer underflow variant — same as above, transitive dependency not directly used
- **Dockerfile**: Added `DEBIAN_FRONTEND=noninteractive` to suppress debconf warnings during package installation
- **Kubernetes RBAC hardening** (`deploy/kubernetes/rbac.yaml`):
  - Split `secrets` into separate rule with `list` verb only (was `get, list, watch`) — agent only counts per-namespace, never reads values
  - Split `nodes/proxy` into separate rule with `get` verb only — scoped to minimal kubelet proxy access
- **Kubernetes security context hardening** (`deploy/kubernetes/daemonset.yaml`, `deployment-k8s.yaml`):
  - Added `seccompProfile: RuntimeDefault` to all pod and container security contexts
  - Added `runAsGroup: 65534` to all non-root containers and init containers
  - Added `runAsNonRoot: true` at pod level in deployment-k8s.yaml
  - Added resource limits (`cpu: 10m-50m`, `memory: 16-32Mi`) to `wait-for-backend` init containers in both manifests
- **Verified zero vulnerabilities in called code** using `govulncheck` and zero Go module vulnerabilities using `trivy fs` (Trivy v0.70.0). Remaining K8s manifest findings are by-design (hostPath, SYS_PTRACE, secrets list, nodes/proxy — all required for node-level monitoring agent functionality)

### Changed

- **Collector lifecycle architecture**: All 15 collectors (system, nodeexporter, cadvisor, docker, ebpf, kubernetes, postgresql, mysql, mongodb, mssql, cockroachdb, timescaledb, sqlite3, aurora, rds_postgresql) refactored. `Start()` now only manages lifecycle (init connections, load BPF programs, topology sync). `Collect()` is the sole data-path method, polled by the `MetricForwarder`. This eliminates dual collection loops, rate corruption from double `prevCounters` reads, and silent metric data loss.
- **Dockerfile**: Switched `apt-get upgrade` to `apt-get dist-upgrade` for comprehensive security patching; added `autoremove --purge` cleanup
- **Version Bump**: Updated version from 1.1.10 to 1.2.0 across all files

## [1.1.10] - 2026-04-28

### Added

- **Amazon Aurora Collector** (`internal/collector/aurora/`): Cloud-native Aurora database monitoring via AWS SDK
  - CloudWatch metrics collection using batch `GetMetricData` API with configurable batch size (default 500)
  - Automatic cluster topology discovery via RDS `DescribeDBClusters` and `DescribeDBInstances` APIs
  - Performance Insights data collection for PI-enabled instances (db.load, db.sql, db.wait_event, os metrics)
  - Multi-cluster support with per-cluster AWS credential configuration
  - IAM role assumption for cross-account monitoring via STS
  - Exponential backoff with throttling detection for all AWS API calls
  - Push-based metric export to TFO Platform `/api/v2/db-monitoring/aurora/metrics/ingest` endpoint
  - Configurable collection intervals: CloudWatch (60s), topology (300s), PI (60s), push flush (10s)
  - 60+ CloudWatch metric definitions across 9 categories: storage, replication, cache, latency, transactions, availability, backtrack, serverless, global, instance, volume
- **ClickHouse Collector** (`internal/collector/clickhouse/`): New collector for ClickHouse database instances
  - HTTP-based connection with JSONEachRow query format
  - TLS support with custom CA and client certificates
  - Configurable connect and query timeouts
  - Per-instance database and authentication support
- **MySQL/MariaDB Collector** (`internal/collector/mysql/`): Comprehensive MySQL and MariaDB database metrics collector
  - Global status and variables collection
  - InnoDB engine status parsing
  - Replication status monitoring (MySQL and MariaDB multi-source)
  - Galera cluster status
  - Query analytics via performance_schema
  - Schema metrics (table counts, sizes, index stats)
  - MariaDB-specific: Aria engine, ColumnStore, Spider, query cache, thread pool, user stats
  - Automatic flavor detection (MySQL, MariaDB, Percona)
  - Connection pooling with exponential backoff
- **TimescaleDB Test Exports** (`internal/collector/timescaledb/exports.go`): Exported wrappers for external test packages enabling unit tests to call `SafeDivExport`, `ParseFloatExport`, `MakeMetricExport`, `ResolveEnvVarsExport`, `CopyLabelsExport`, `NewConfigExport`, `InstanceLabelsExport`, `NewTsdbInstanceExport`
- **TimescaleDB Unit Tests** (`tests/unit/domain/collector/timescaledb/`): 14 unit tests migrated from internal package to external test package (`timescaledb_test`) following project test conventions

### Fixed

- **Aurora collector build errors**: Fixed 4 compilation errors in new Aurora collector
  - `collector.go`: Resolved `config` import name conflict between `aws-sdk-go-v2/config` and `internal/config` by aliasing AWS config import to `awsconfig`
  - `cloudwatch.go`: Fixed incorrect nil checks and pointer dereferences for CloudWatch `MetricDataResult.Values` (`[]float64`, not `[]*float64`) and `Timestamps` (`[]time.Time`, not `[]*time.Time`)
  - `performance_insights.go`: Fixed `MetricKeyDataPoints` field access — `DataPoints` is `[]DataPoint` (slice, not single field); consolidated dimension label logic for SQL and wait event groups
  - `topology.go`: Fixed `*bool` type mismatch for `MultiAZ`/`StorageEncrypted` using `aws.ToBool()`; fixed `clusterInfoChanged` method receiver from `state` to `c`
- **Lint compliance across all DB collectors**: Fixed all errcheck, govet, ineffassign, staticcheck, and unused warnings
  - **errcheck** (16 fixes): All unchecked `Close()`, `Body.Close()`, `Disconnect()`, `rows.Close()` return values now properly handled with `defer func() { _ = ... }()` pattern across aurora, mongodb, mssql, postgresql, sqlite3
  - **govet** (1 fix): Corrected `%d` format verb for `sql.NullInt64` args in mssql `agentjobs.go` — changed to `%v`
  - **ineffassign** (2 fixes): Removed unused `metricName` variable in aurora/cloudwatch.go; fixed `caPaths` initialization in postgresql/rds_postgres.go
  - **staticcheck** (1 fix): Removed empty `if cluster.DBClusterParameterGroup != nil {}` branch in aurora/topology.go
  - **unused** (19 fixes): Removed unused `backoffDuration`/`lastError` fields from aurora `clusterState`; added `var _ =` suppression for reserved-but-unused functions in cockroachdb, mssql, timescaledb; added `//nolint:unused` for timescaledb snapshot types; removed unused `prevTime` field from sqlite3 `sqliteDatabase`
- **Go 1.26.3 security update**: Updated toolchain from `go1.26.2` to `go1.26.3` to address 4 standard library vulnerabilities
  - GO-2026-4982: XSS via meta content URL escaping in `html/template`
  - GO-2026-4980: Escaper bypass leading to XSS in `html/template`
  - GO-2026-4971: Panic in `net.Dial` and `net.LookupPort` when handling NUL byte on Windows
  - GO-2026-4918: Infinite loop in HTTP/2 transport with bad `SETTINGS_MAX_FRAME_SIZE` in `net/http`
- **OTel exporter alignment**: Upgraded 3 lagging OTel Go SDK exporter packages to latest v1.43.0/v0.19.0
  - `otlpmetricgrpc` v1.40.0 → v1.43.0
  - `otlptracegrpc` v1.40.0 → v1.43.0
  - `otlploggrpc` v0.16.0 → v0.19.0
- **MSSQL exports.go staticcheck conflict**: Changed `nil` context to `context.TODO()` to resolve conflicting staticcheck auto-fix suggestions
- **Test file migration**: Moved co-located test files to `tests/` directory structure
  - `internal/collector/timescaledb/timescaledb_test.go` → `tests/unit/domain/collector/timescaledb/timescaledb_test.go`
  - `internal/collector/mysql/percona_test.go` removed (superseded by existing `tests/unit/domain/collector/mysql/percona_test.go`)

## [1.1.9] - 2026-03-20

### Added

- **K8s Network Resources Collector** (`internal/collector/kubernetes/`): New sub-collectors for Services, Endpoints, and Ingresses
  - `services.go`: Collects Service state — type, ClusterIP, external IPs, ports, selector, endpoint count; aggregates `k8s.service.count` per namespace and type (ClusterIP, NodePort, LoadBalancer, ExternalName)
  - Pre-fetches all Endpoints resources for efficient correlation; tracks ready/not-ready addresses, ports, and protocols via `k8s.endpoint.count`, `k8s.endpoint.total`
  - `ingresses.go`: Collects Ingress rules, TLS configuration, load balancer IPs; detects Ingress class via `IngressClassName` or annotation fallback; parses HTTP paths with path types (Exact, Prefix, ImplementationSpecific); returns `k8s.ingress.rule_count`, `k8s.ingress.tls_enabled`, `k8s.ingress.count`
  - New data types: `ServiceState`, `ServicePort`, `EndpointState`, `EndpointSubset`, `EndpointAddress`, `EndpointPort`, `IngressState`, `IngressRule`, `IngressPath`, `IngressTLS`
  - Configurable via `collectors.kubernetes.services: true`
- **API Server Metrics Scraper** (`internal/collector/kubernetes/apiserver.go`): Scrapes kube-apiserver `/metrics` endpoint via Kubernetes API proxy
  - Parses Prometheus text exposition format; extracts request totals by HTTP code and verb, average latency, error rates (5xx), per-instance CPU/memory usage, work queue depth
  - New data types: `ApiServerMetrics`, `ApiServerInstanceMetrics`
  - Metrics captured: `apiserver_request_total`, `apiserver_request_duration_seconds`, `process_cpu_seconds_total`, `process_resident_memory_bytes`, `workqueue_depth`
- **CoreDNS Metrics Collector** (`internal/collector/kubernetes/coredns.go`): Multi-strategy CoreDNS metrics discovery and collection
  - Strategy 1: Direct pod IP scraping at `http://<podIP>:9153/metrics`; Strategy 2: Kubernetes API server proxy fallback; Strategy 3: Direct service DNS resolution
  - Supports all K8s distributions via multiple label selectors: `k8s-app=kube-dns`, `app.kubernetes.io/name=coredns`, `app.kubernetes.io/name=rke2-coredns`
  - Aggregates from multiple CoreDNS pods; returns `CoreDNSMetrics`: health status, pod count, requests/sec, cache hit rate, avg duration, requests by rcode, upstream requests/sec, error rate, CPU/memory usage
  - Configurable via `collectors.kubernetes.coredns_metrics: true` and `coredns_service` (auto-discovered via pod labels when empty)
- **Fluent Bit Bundled in Docker Image** (`Dockerfile`): Multi-stage build copies `fluent-bit` binary (~15MB) from official `fluent/fluent-bit:4.2.3` image into the agent container
  - No external sidecar or binary installation needed — `fluent-bit` available at `/usr/local/bin/fluent-bit`
  - Enabled by default for K8S deployments (`fluent_bit.enabled: true` in K8S configs, Helm values, manifests)
  - Docker Compose / VM deployments default to `enabled: false` (native log collector used)
  - `/tmp/tfo-agent-fluentbit/` directory pre-created for config generation and storage buffering
- **Fluent Bit Subprocess Collector** (`internal/collector/fluentbit/`): Production-grade log collection via embedded Fluent Bit, replacing the native file tailer when enabled
  - `collector.go`: Implements `collector.Collector` interface — manages Fluent Bit lifecycle, auto-restart on crash, self-monitoring metrics
  - `generator.go`: Dynamic config generation — converts TFO-Agent YAML to `fluent-bit.conf` with INPUT (tail, systemd, K8s containers), FILTER (kubernetes metadata, multiline), OUTPUT (OpenTelemetry to TFO Platform)
  - `process.go`: Subprocess manager — spawns `fluent-bit -c <config>` with `daemon off`, SIGTERM graceful shutdown, health check via `/api/v1/health`, circular stderr buffer for diagnostics
  - `parsers.go`: Built-in parser definitions — Docker JSON, CRI regex, syslog-rfc5424/3164, multiline parsers for Java stack traces, Python tracebacks, Go panics
  - Mutual exclusion: `fluent_bit.enabled=true` replaces native `logs` collector; falls back to native if binary not found
  - K8s auto-detection: Automatically enables kubernetes filter + `/var/log/containers/*.log` when `KUBERNETES_SERVICE_HOST` env is set
  - Configurable via `collectors.fluent_bit` YAML section: binary_path, tail paths, systemd units, K8s metadata enrichment, storage buffering, health check, restart policy
  - Self-monitoring metrics: `tfo.fluentbit.running`, `tfo.fluentbit.pid`, `tfo.fluentbit.restart_count`, `tfo.fluentbit.uptime_seconds`, `tfo.fluentbit.healthy`
- **K8s Node Log Collection** (`internal/collector/kubernetes/node_logs.go`): New collector that retrieves kubelet, kube-proxy, and containerd logs from every K8s node
  - Uses K8s API server node proxy endpoint: `GET /api/v1/nodes/{name}/proxy/logs/{source}.log`
  - Configurable via `node_logs: true`, `node_logs_tail_lines: 200`, `node_log_sources: [kubelet, kube-proxy, containerd]`
  - Collected log lines included in cluster sync payload (`node_logs` field in `ClusterState`)
  - Backend stores in dedicated `kubernetes_node_logs` ClickHouse table (7-day TTL) + dual-write to unified `logs` table (30-day TTL)
- **VM File & Journald Log Collector** (`internal/collector/log/`): Full implementation of the previously-stubbed `LogCollectorConfig`
  - `collector.go`: Main `LogCollector` implementing `collector.Collector` interface — orchestrates file tailers and journald, exports via OTLP callback
  - `tail.go`: `FileTailer` engine — tails log files from EOF, handles rotation (truncation/inode change), supports glob path expansion
  - `journald_linux.go`: Systemd journal follower via `journalctl --follow --output=json` with unit and priority filtering
  - `journald_stub.go`: No-op stub for non-Linux platforms
  - `inode_unix.go` / `inode_windows.go`: Platform-specific inode detection for log rotation
  - Enhanced `LogCollectorConfig`: `interval`, `max_line_size`, `batch_size`, `multiline_pattern`, nested `journald { enabled, units, priorities }`
  - Self-monitoring metrics: `tfo.log_collector.lines_total`, `tfo.log_collector.bytes_total`
  - Include/exclude regex pattern filtering applied at collection time (before buffering)
- **Extended K8s Metrics Config Fields** (`collectors.kubernetes`): Five new config fields enabling TFO Agent to replace Prometheus, kube-state-metrics, and cAdvisor as external dependencies
  - `apiserver_metrics: true` — Scrape kube-apiserver `/metrics` endpoint for request rates, latency, error rates, work queue depth, CPU/memory usage
  - `coredns_metrics: true` — Scrape CoreDNS `/metrics` endpoint for DNS request rates, cache hit rates, duration p99, upstream requests, error rates
  - `coredns_service` — CoreDNS service address (default: `coredns.kube-system.svc.cluster.local:9153`)
  - `container_extended_metrics: true` — Collect per-container CPU throttling, memory working set, and OOM kill detection via Kubelet `/stats/summary` and cAdvisor
  - `pv_io_stats: true` — Collect PersistentVolume usage, IOPS, and throughput from Kubelet volume stats API
- **K8s Container CPU Throttle Metrics** (`internal/collector/kubernetes/cadvisor_throttle.go`): Kubernetes collector now fetches CPU throttle data directly from cAdvisor via the API server proxy (`/api/v1/nodes/{name}/proxy/metrics/cadvisor`)
  - Parses `container_cpu_cfs_throttled_seconds_total` from Prometheus text format per node
  - Emits `k8s.pod.container.cpu_throttled` (Counter, unit: sec) with `cluster`, `namespace`, `pod`, `node`, `container` labels
  - Populates `CPUThrottled` field in `ContainerState` sync payload — platform backend stores as `k8s.pod.container.cpu_throttled` in ClickHouse
  - No standalone cAdvisor collector configuration required — built into the Kubernetes collector's pod collection cycle
  - New types: `CAdvisorProxyFunc`, `containerThrottleKey`; new functions: `newCAdvisorProxyFetcher`, `fetchCPUThrottleMap`, `parseCPUThrottleMetrics`
  - Skips infrastructure containers (POD/pause) and empty identifiers
- **cAdvisor TLS & Auth Support** (`internal/collector/cadvisor/cadvisor.go`): cAdvisor collector now supports HTTPS kubelet endpoints
  - `InsecureSkipVerify` config field to skip TLS certificate verification for self-signed kubelet certs
  - `BearerTokenPath` config field for custom ServiceAccount token path (auto-detected from standard K8s mount if empty)
  - Auto-reads bearer token from `/var/run/secrets/kubernetes.io/serviceaccount/token` for kubelet authentication
- **RBAC Updates** (`deploy/helm/`, `deploy/kubernetes/`): Added missing permissions for new collectors
  - `pods/log` — required for pod log collection
  - `poddisruptionbudgets` (policy API group) — required for PDB collector
  - `endpointslices` (discovery.k8s.io) — replaces deprecated v1 Endpoints
  - `/metrics/cadvisor` non-resource URL — required for cAdvisor scraping
  - `services`, `endpoints` (core) — required for network resources collector
  - `ingresses` (networking.k8s.io) — required for Ingress collector
  - `nodes/metrics`, `nodes/stats`, `nodes/proxy` — required for kubelet summary API and Prometheus metrics scraping
  - `events.k8s.io` — required for new events API

- **Prometheus Remote Write Receiver (`internal/receiver/remotewrite/`)**: New push-based ingestion path accepting Prometheus `remote_write` traffic directly
  - `receiver.go`: HTTP server lifecycle with graceful start/stop and configurable port
  - `handler.go`: HTTP request handler — snappy decompression + protobuf decode, content-type validation
  - `decoder.go`: `DecodeWriteRequest` converts raw HTTP body (snappy + protobuf `WriteRequest`) to `prompb.WriteRequest`
  - `converter.go`: `ConvertTimeSeries` maps each `prompb.TimeSeries` to `[]collector.Metric`; extracts `__name__` as metric name, sanitizes all other labels
  - `metrics.go`: Prometheus instrumentation counters for requests, bytes, timeseries, errors per receiver instance
  - `config.go`: `RemoteWriteReceiverConfig` struct (Enabled, Port) mapping to `collectors.remote_write_receiver` config section
  - Property-based tests (`converter_pbt_test.go`) validating label preservation, name extraction, and missing-name error path
- **KSM Gap Sub-collectors** (`collectors.kubernetes`): Five new fields filling coverage gaps left by kube-state-metrics
  - `resource_quotas: true` — ResourceQuota hard/used per namespace
  - `limit_ranges: true` — LimitRange default/max constraints per namespace
  - `pod_conditions: true` — Per-pod condition status (Ready, PodScheduled, ContainersReady, etc.)
  - `node_taints: true` — Node taint inventory (key, effect, value)
  - `workload_generations: true` — Deployment/StatefulSet observed vs desired generation drift
- **`collectors.remote_write_receiver` config section**: Added to all config files (`tfo-agent.yaml`, `tfo-agent.default.yaml`, `tfo-agent-one-for-all.yaml`), default: `enabled: false`, `port: 9091`
- **Apache License 2.0 headers**: Full license boilerplate + package documentation added to all 187 `.go` files across all packages; property-based test files previously missing headers now covered
- **K8s NetworkPolicy Collector** (`internal/collector/kubernetes/network_policies.go`): Full NetworkPolicy resource collection with ingress/egress rule detail
  - Gathers all NetworkPolicy resources across namespaces; respects `shouldCollectNamespace` filter
  - Extracts policy types (Ingress/Egress), pod selectors, ingress/egress rule counts
  - Parses ingress rules: ports (protocol, port), peers (podSelector, namespaceSelector, IPBlock with CIDR and except ranges)
  - Parses egress rules: same structure as ingress — ports + to-peers with full IPBlock support
  - Emits `k8s.networkpolicy.count` gauge metric per namespace with cluster label
  - New data types: `NetworkPolicyState`, `NetworkPolicyRule`, `NetworkPolicyPort`, `NetworkPolicyPeer`, `NetworkPolicyIPBlock`
  - Added to `ClusterState.NetworkPolicies` for sync to TFO Platform
  - Configurable via `collectors.kubernetes.network_policies: true`
- **Network Flow Exporter** (`internal/exporter/network_flows.go`): New exporter that batches and sends pod-to-pod network flow events to the TFO Platform
  - `NetworkFlowRecord` struct aligned with Cilium Hubble flow model: source/target namespace, pod, IP, port, labels, protocol, direction, verdict, bytes/packets, retransmits, RTT, HTTP status code, DNS query, external flag
  - `NetworkFlowExporter` with thread-safe buffer, periodic flush loop (default: 10s), configurable max batch size (default: 500)
  - POSTs `NetworkFlowBatch` to `/api/v2/monitoring/network-map/k8s/flows` with API key authentication headers
  - Graceful shutdown with final flush of remaining buffered flows
- **Ingress Collector Separated** (`internal/collector/kubernetes/ingresses.go`): Extracted Ingress collection into its own file for clarity
  - Previously inlined; now a standalone `collectIngresses()` function returning `([]Metric, []IngressState, error)`
  - Collects alongside Services since they share networking context
- **Services Collector Enhanced** (`internal/collector/kubernetes/services.go`): Expanded to return full `EndpointState` objects alongside `ServiceState`
  - `collectServices()` signature changed from `→ (metrics, []ServiceState, error)` to `→ (metrics, []ServiceState, []EndpointState, error)`
  - Pre-fetched endpoints now produce full `EndpointSubset` with ready/not-ready addresses, node names, target refs, and ports
  - Services now include `ServicePort` detail (name, protocol, port, target_port, node_port), external IPs from both spec and LoadBalancer status
  - Added describe-level fields: `SessionAffinity`, `ExternalTrafficPolicy`, `HealthCheckNodePort`, `LoadBalancerSourceRanges`
- **Node Network Metrics Expanded** (`internal/collector/kubernetes/nodes.go`): Three new node-level network metrics from Kubelet summary
  - `k8s.node.network.receive_bytes` (Counter) — network bytes received per node
  - `k8s.node.network.transmit_bytes` (Counter) — network bytes transmitted per node
  - `k8s.node.network.receive_drop_total` (Counter) — network receive errors/drops per node
  - Also now tracks `totalRxDrop` and `totalTxDrop` across all node interfaces
- **Pod QoS & Status Metrics** (`internal/collector/kubernetes/pods.go`): Two new pod-level metrics
  - `k8s.pod.qos_class` (Gauge, label: `qos_class`) — exposes pod QoS class (Guaranteed, Burstable, BestEffort)
  - `k8s.pod.status_reason` (Gauge, label: `reason`) — exposes pod status reason when present (Evicted, NodeLost, etc.)
- **Test Exports** (`internal/collector/kubernetes/exports.go`): New file exposing internal parse functions for unit testing
  - `ParseApiServerMetricsExported()`, `ParseCoreDNSMetricsExported()`, `ParsePromLineExported()` — test-only wrappers
- **K8s Unit Tests** (`tests/unit/domain/kubernetes/`): Four new test files for recently added sub-collectors
  - `apiserver_test.go` — API Server metrics parser validation
  - `coredns_test.go` — CoreDNS metrics parser validation
  - `ingresses_test.go` — Ingress collection with rules, TLS, LoadBalancer IPs
  - `services_test.go` — Service + Endpoint collection with describe-level fields
- **Container Build Script** (`run-container.sh`): New unified container build/run script (221 lines) replacing the previous `run-build-container.sh`

### Added (2026-03-28)

- **Cloud Instance Metadata (IMDS) Collection** (`internal/collector/system/host.go`): `detectCloudMetadata()` now queries each cloud provider's Instance Metadata Service to populate `instanceType`, `instanceID`, `region`, and `zone` — previously only the provider name was detected, leaving all other fields empty (`unknown` in the UI)
  - **AWS EC2**: IMDSv2 token-based auth with IMDSv1 fallback; queries `169.254.169.254/latest/meta-data/` for instance-id, instance-type, placement/availability-zone; derives region from zone
  - **GCP Compute Engine**: Queries `metadata.google.internal/computeMetadata/v1/instance/` with `Metadata-Flavor: Google` header; parses fully-qualified machine-type and zone paths (e.g. `projects/123/machineTypes/e2-medium` → `e2-medium`)
  - **Azure VM**: Queries `169.254.169.254/metadata/instance?api-version=2021-02-01` with `Metadata: true` header; extracts vmId, vmSize, location, zone from JSON response
  - **Alibaba Cloud ECS**: Queries unique IMDS IP `100.100.100.200/latest/meta-data/` for instance-id, instance-type, region-id, zone-id; env var fallback via `ALIBABA_CLOUD_REGION_ID` / `ALICLOUD_REGION`
  - **Huawei Cloud ECS**: Queries OpenStack-compatible `169.254.169.254/openstack/latest/meta_data.json`; extracts uuid, `meta.metering.instance_type`, availability_zone; derives region from zone; env var fallback via `HUAWEICLOUD_REGION`
  - **DigitalOcean Droplet**: Queries `169.254.169.254/metadata/v1/` for id, size (slug e.g. `s-2vcpu-4gb`), region; env var detection via `DIGITALOCEAN_TOKEN` / `DO_REGION`
  - All IMDS queries use a dedicated 2-second timeout HTTP client to avoid blocking on non-cloud nodes
  - Cloud detection via DMI filesystem markers (`/sys/class/dmi/id/product_name`, `sys_vendor`) with `TELEMETRYFLOW_HOST_ROOT` container mount prefix support
  - New helper functions: `imdsGet()`, `fetchAWSIMDS()`, `fetchGCPIMDS()`, `fetchAzureIMDS()`, `fetchAlibabaIMDS()`, `fetchHuaweiIMDS()`, `fetchDigitalOceanIMDS()`

### Fixed

- **Default endpoint config** (`configs/tfo-agent.yaml`): Corrected default `TELEMETRYFLOW_ENDPOINT` from `http://localhost:3000/api/v2/monitoring` to `http://localhost:3000/api/v2` — aligns with all Kubernetes Helm templates, Docker Compose, and platform config files which consistently use `/api/v2` as base URL. Agent API paths already include `/monitoring/` prefix, so the previous default caused double `/monitoring` when using the built-in fallback
- **Config env var expansion** (`internal/config/loader.go`): Viper-based config loader now calls `os.ExpandEnv()` on YAML content before parsing, resolving `${VAR}` placeholders in config values (e.g., `${NODE_IP}` in cAdvisor endpoint). Previously, env var references in config values were passed as literal strings, causing URL parse failures
- **cAdvisor kubelet HTTPS** (`internal/collector/cadvisor/cadvisor.go`): HTTP client now respects `insecure_skip_verify` config and includes ServiceAccount bearer token in requests. Previously, HTTPS kubelet endpoints failed with `x509: certificate signed by unknown authority` and `403 Forbidden`
- **cAdvisor Prometheus parser** (`internal/collector/cadvisor/cadvisor.go`): Switched to `LegacyValidation` parser to support traditional `container_*` and `machine_*` metric names; optional `metric_names` allowlist for selective collection
- **CoreDNS autodetect path** (`internal/collector/kubernetes/coredns.go`): Multi-strategy discovery resolves CoreDNS pods across distributions (vanilla, EKS, GKE, AKS, RKE2, k3s) using multiple label selectors; falls back gracefully through pod IP → API proxy → service DNS strategies
- **eBPF build constraints**: Restored `//go:build linux` and `//go:build !linux` constraints to all 9 eBPF package files after bulk header replacement had stripped them
  - `types.go`, `gen.go`, `loader.go`, `helpers.go`, `config_linux.go`, `linux.go`, `hubble_linux.go` → `//go:build linux`
  - `linux_other.go`, `hubble_other.go` → `//go:build !linux`
- **Node network rx drop not synced** (`internal/collector/kubernetes/nodes.go`): `NodeState.NetworkRxDrop` field was declared but never populated during collection — now assigned from `totalRxDrop` alongside `NetworkRxBytes` and `NetworkTxBytes` in the Kubelet summary scrape loop
- **PV I/O stats missing namespace** (`internal/collector/kubernetes/storage.go`): `PVIOStats` now includes `Namespace` from the PV's `ClaimRef`, enabling the platform backend to filter and group PV I/O data per namespace in dashboards and alerting rules

### Changed

- **Helm chart path**: Renamed `deploy/helm/tfo-agent/` → `deploy/helm/telemetryflow-agent/` for naming consistency with other TelemetryFlow Helm charts
- **Platform monolith configs** (`config/tfo-agent/`): All three deployment configs (`tfo-agent.yaml`, `tfo-agent.k8s.yaml`, `tfo-agent.container.yaml`) updated with KSM gap fields and `remote_write_receiver` section
- **All config files updated** (`configs/`, `deploy/`): Added extended K8s metrics fields (`apiserver_metrics`, `coredns_metrics`, `container_extended_metrics`, `pv_io_stats`) to all config variants — `configs/tfo-agent.yaml`, `configs/tfo-agent.default.yaml`, `configs/tfo-agent-one-for-all.yaml`, `deploy/helm/values.yaml`, `deploy/helm/values-one-for-all.yaml`, `deploy/kubernetes/configmap.yaml`
- **K8s config**: Added `network_policies: true` to all config files under `collectors.kubernetes`
- **`ClusterState` type**: Added `NetworkPolicies []NetworkPolicyState` field for platform sync
- **`NodeState` type**: Added `NetworkRxDrop *uint64` field for cumulative network receive drops/errors from Kubelet summary
- **`PVIOStats` type**: Added `Namespace string` field sourced from PV ClaimRef for per-namespace filtering
- **RBAC ClusterRole**: Added `networkpolicies` (networking.k8s.io) resource permission for NetworkPolicy collector

### Dependencies

- `google.golang.org/grpc`: Bumped from v1.79.1 to v1.79.3

## [1.1.8] - 2026-03-09

### Added

- **Stable Agent Identity (`internal/agent/identity.go`)**: Agent ID is now deterministic across restarts and container rebuilds via UUIDv5 fingerprinting — no more phantom duplicate agents after pod rollouts
  - **Priority chain**: explicit `TELEMETRYFLOW_ID` / `agent.id` config → UUIDv5 fingerprint → random UUIDv4 fallback (with warning)
  - **Fingerprint components**: `NODE_NAME` (Kubernetes Downward API, highest priority) + OS `HostID` (`/etc/machine-id` on Linux, hardware UUID on macOS) + hostname — joined and hashed with a fixed TelemetryFlow namespace UUID
  - Same agent UUID is produced on every restart as long as the underlying host/node identity is unchanged
  - Logs `Derived stable agent ID from host fingerprint` with component labels for observability
- **Kubernetes Provider Detection (`internal/collector/system/host.go`)**: Host collector now detects the Kubernetes distribution/provider and exposes it in `SystemInfo`
  - New `detectK8sProvider()` function covers all 15 provider types matching `K8sProviderEnum` on the platform backend
  - **Managed cloud**: `eks` (AWS), `gke` (GCP), `aks` (Azure), `ack` (Alibaba Cloud), `cce` (Huawei Cloud) — detected from cloud-injected environment variables
  - **OpenShift variants** (priority order): `microshift` → `openshift` → `okd` — detected via env vars and host filesystem paths
  - **Lightweight/local distributions**: `k3s`, `rancher` (RKE/RKE2), `minikube`, `kind` — detected via `CATTLE_*` env vars and `/var/lib/rancher/*` host paths
  - **Platform distributions**: `kubesphere` — detected via `KUBESPHERE_NAMESPACE` env var
  - **Generic fallback**: `self-managed` when `KUBERNETES_SERVICE_HOST` is set but no specific distribution is identified
  - Host filesystem paths checked both directly and under `TELEMETRYFLOW_HOST_ROOT` prefix — detection works correctly inside DaemonSet containers
  - Returns `(false, "")` when not running in a Kubernetes environment at all
  - New `IsKubernetes bool` and `K8sProvider string` fields added to `collector.SystemInfo` struct
- **HPA Sub-collector (`collectors.kubernetes.hpa: true`)**: HorizontalPodAutoscaler monitoring
  - 5 new metrics: `k8s.hpa.min_replicas`, `k8s.hpa.max_replicas`, `k8s.hpa.current_replicas`, `k8s.hpa.desired_replicas`, `k8s.hpa.condition`
  - Condition types: `AbleToScale`, `ScalingActive`, `ScalingLimited` — emitted as `1` (True) / `0` (False/Unknown)
  - Labels: `namespace`, `hpa`, `target_kind`, `target_name`
- **PDB Sub-collector (`collectors.kubernetes.pdb: true`)**: PodDisruptionBudget health monitoring
  - 4 new metrics: `k8s.pdb.pods_healthy`, `k8s.pdb.pods_desired`, `k8s.pdb.disruptions_allowed`, `k8s.pdb.expected_pods`
  - Labels: `namespace`, `pdb`
  - RBAC: `policy` apiGroup with `poddisruptionbudgets` resource added to ClusterRole
- **Pod Log Collection (`collectors.kubernetes.pod_logs: true`)**: Tail-based container log collection from the Kubernetes API
  - Collects last N lines (`pod_logs_tail_lines`, default 100) per running container per cycle
  - Optional namespace allowlist via `pod_logs_namespaces` (empty = same as `namespace_filter`)
  - Emits `PodLogEntry` records: `timestamp`, `namespace`, `pod`, `container`, `log_line`
  - Respects the existing `namespace_filter` / `exclude_namespaces` config
- **Kubelet `/stats/summary` Expansion**: Extended Kubelet summary scraping with container-level and node-level data
  - **Container ephemeral storage**: `k8s.pod.container.ephemeral_storage.usage` and `k8s.pod.container.ephemeral_storage.limit` (bytes)
  - **Container memory working set**: `k8s.pod.container.memory.working_set` (bytes, matches `kubectl top`)
  - **Node-level network I/O** via Kubelet summary: namespace-level `k8s.network.rx_bytes` / `k8s.network.tx_bytes` (existing `network: true` flag)
- **Collector Documentation (`docs/collectors/`)**: 17 new reference documents covering every collector and sub-collector
  - Kubernetes: NODES, PODS, DEPLOYMENTS, WORKLOADS, STORAGE, NETWORK, HPA, PDB, EVENTS, RESOURCE-COUNTS, POD-LOGS
  - Host: NODE-EXPORTER (50+ metrics), SYSTEM (14 metrics + SystemInfo heartbeat fields)
  - Container: DOCKER (24 metrics), CADVISOR (Prometheus scraper)
  - Kernel: EBPF (20 metrics, 7 sub-collectors)
  - `README.md` index with data source table and metric naming conventions

### Changed

- **`internal/agent/agent.go`**: Replaced inline `uuid.New()` call with `ResolveAgentID(cfg.Agent.ID, cfg.Agent.Hostname, logger)` from the new identity module
- **`deploy/kubernetes/daemonset.yaml`**: Added `HOST_PROC`, `HOST_ETC`, `HOST_SYS`, `HOST_VAR`, `HOST_RUN` environment variables so that `gopsutil` reads `/etc/machine-id` and other identity files from the **host node** rather than the container image — required for a stable `HostID` in the fingerprint
- **Config files updated** — all YAML configs now include `hpa`, `pdb`, `pod_logs`, `pod_logs_tail_lines`, `pod_logs_namespaces` under `collectors.kubernetes`:
  - `configs/tfo-agent.yaml`
  - `configs/tfo-agent.default.yaml`
  - `deploy/helm/tfo-agent/values.yaml` (both `config` and `kubernetes.config` sections)
- **RBAC ClusterRole** (`deploy/helm/tfo-agent/templates/clusterrole.yaml`): Added `policy` apiGroup rule for `poddisruptionbudgets` (required by PDB sub-collector)

### Fixed

- **Duplicate `SyncKubernetesState` declaration**: Removed stale method from `pkg/api/client.go` (path-based, no gzip) that conflicted with the purpose-built declaration in `pkg/api/kubernetes.go`
- **`KubernetesSyncClient` interface mismatch**: Updated `pkg/api/kubernetes.go` `SyncKubernetesState` signature from `(ctx, state interface{})` to `(ctx, clusterID string, payload interface{})`, matching the `exporter.KubernetesSyncClient` interface and the `sendSync` call in `internal/exporter/kubernetes_sync.go`; path now built as `/monitoring/kubernetes/clusters/{clusterID}/sync` with gzip encoding

### Security

- **Go toolchain upgraded 1.25 → 1.26** (`Dockerfile`, `go.mod`): addresses two Go `crypto/x509` vulnerabilities in the stdlib fixed in Go 1.26
  - **CVE-2026-27138** (UNKNOWN): certificate chain verification could panic when a certificate contained certain malformed fields
  - **CVE-2026-27137** (UNKNOWN): certificate chain containing a crafted certificate could trigger incorrect verification behaviour
- **zlib upgraded to 1.3.2-r0** via `apk upgrade --no-cache` in the runtime Alpine stage (already present): addresses two zlib vulnerabilities fixed in Alpine package `zlib 1.3.2-r0`
  - **CVE-2026-22184** (CRITICAL): arbitrary code execution via buffer overflow in the `untgz` utility
  - **CVE-2026-27171** (MEDIUM): denial of service via infinite loop in CRC32 combine functions

## [1.1.6] - 2026-02-21

### Changed

- **Go Version**: Upgraded to Go 1.25.7 (via gvm), updated `golangci-lint` to v2.10.1 for compatibility
- **OpenTelemetry SDK**: Bumped to v1.40.0

### Fixed

- **Lint — proper build tags (no `//nolint`)**: All eBPF/Hubble code that is Linux-only now carries explicit `//go:build linux` / `//go:build !linux` constraints instead of suppression comments
  - `internal/collector/ebpf/types.go` — added `//go:build linux` (BPF map structs)
  - `internal/collector/ebpf/helpers.go` — added `//go:build linux` (syscall/TCP state name maps)
  - `internal/collector/ebpf/config.go` — removed `shouldIncludeProcess`; moved to new `config_linux.go`
  - `internal/collector/ebpf/hubble_linux.go` — full `hubbleClient` implementation (linux-only)
  - `internal/collector/ebpf/hubble_other.go` — minimal stub for non-Linux builds
- **errcheck**: All unchecked `Close()` / `Body.Close()` calls wrapped with `_ =` or `defer func() { _ = ... }()` across cadvisor, docker, ebpf collectors and prometheus server test
- **staticcheck**: Replaced deprecated `fake.NewSimpleClientset` with `fake.NewClientset` in `tests/mocks/kubernetes_client.go`

## [1.1.5] - 2026-02-19

### Added

- **Docker Container Metrics Collector**: Native Docker Engine API collector replacing cAdvisor dependency
  - Uses Docker SDK (`github.com/docker/docker`) with `ContainerStatsOneShot` for per-container metrics
  - **CPU**: `container.cpu.usage_percent`, `container.cpu.usage_total`, `container.cpu.user`, `container.cpu.kernel`, `container.cpu.online_cpus`, `container.cpu.throttled_periods`, `container.cpu.throttled_time`
  - **Memory**: `container.memory.usage`, `container.memory.working_set` (usage - inactive_file), `container.memory.limit`, `container.memory.max_usage`, `container.memory.rss`, `container.memory.cache`, `container.memory.usage_percent`
  - **Network**: Per-interface `container.network.{rx,tx}_{bytes,packets,errors,dropped}`
  - **Disk I/O**: `container.diskio.{read,write}_{bytes,ops}`
  - **PIDs**: `container.pids.current`
  - **State Summary**: `container.state.{running,stopped,paused,restarting,total}`
  - Container filtering with regex include/exclude patterns
  - Labels per metric: `container_id`, `container_name`, `image`, `status`
  - CPU delta tracking for accurate percentage calculation
- **cAdvisor Prometheus Scraper Collector**: Scrapes container metrics from cAdvisor's `/metrics` endpoint
  - Parses Prometheus text format using `prometheus/common/expfmt`
  - Collects `container_*` and `machine_*` metric families by default
  - Supports all Prometheus types: counter, gauge, histogram, summary, untyped
  - Optional `metric_names` allowlist for selective collection
  - Custom labels injection from config
  - Configurable endpoint, metrics path, timeout, and interval
- **Tags and Labels Propagation**: Agent tags and custom labels now included in heartbeat and OTLP exports
  - `tags` and `labels` fields added to heartbeat payload
  - Tags/labels exported as OTEL resource attributes

### Fixed

- **CPU Usage on macOS**: Removed `omitempty` from float64 fields in `SystemInfoPayload` that caused valid 0.0 values (CPU idle, iowait, steal, etc.) to be dropped from JSON serialization, resulting in "NaN %" display in dashboard

### Changed

- **Alphabetical Ordering**: All collectors in `config.go`, `agent.go`, and `tfo-agent.yaml` are now sorted alphabetically (cAdvisor → Docker → eBPF → Kubernetes → Logs → Node Exporter → Process → System)

### Dependencies

- Added `github.com/docker/docker v27.5.1+incompatible` for Docker Engine API

## [1.1.4] - 2026-02-11

### Added

- **eBPF Collector**: Full kernel-level metrics collector using `cilium/ebpf` library
  - 6 BPF C programs: syscalls, network, file I/O, scheduler, memory, TCP state transitions
  - 7 sub-collectors individually togglable via config flags
  - 28 metrics across syscall tracing, TCP/UDP monitoring, VFS I/O, scheduler analysis, memory page faults, and TCP state lifecycle
  - Process filtering with regex include/exclude patterns
  - Platform-safe: returns empty metrics on non-Linux (build-tagged stubs)
  - `bpf2go` code generation directives for CI compilation
  - Syscall name mapping (60+ Linux amd64 syscalls) and TCP state name mapping (12 states)
- **Cilium Hubble Integration**: gRPC client for Cilium Hubble Relay
  - L3/L4 network flow metrics
  - L7 protocol visibility (HTTP, DNS)
  - Network policy verdict and drop metrics
  - Mutual TLS support for production Cilium clusters
  - 6 Hubble metrics: flows, drops, policy_verdicts, http_requests, dns_queries, l7_errors
- **eBPF Configuration**: Full config support under `collectors.ebpf`
  - YAML config with sub-collector toggles, process filters, buffer sizes, BTF/pin paths
  - Environment variables: `TELEMETRYFLOW_EBPF_ENABLED`, `TELEMETRYFLOW_EBPF_BTF_PATH`, `TELEMETRYFLOW_EBPF_PIN_PATH`
  - Cilium sub-config with Hubble address, TLS, and collection toggles
- **eBPF Unit Tests**: 34 tests covering collector lifecycle, config validation, metric structures
  - `tests/unit/domain/ebpf/` with 4 test files
  - Config validation (sample_rate, buffer sizes, process filters, Cilium config)
  - Metric structure verification for all 28 metric types
  - Platform-aware tests (Linux vs non-Linux)
- **eBPF Documentation**: 6 documents in `docs/integrations/eBPF/`
  - Architecture with mermaid diagrams showing kernel/userspace data flow
  - Full YAML configuration reference with tuning guide
  - Complete metric catalog with PromQL examples
  - BPF C program design: map strategy, tracepoint details, CO-RE support
  - Cilium Hubble integration guide
  - Operations guide: requirements, deployment, troubleshooting, security
- **Makefile Targets**: Added `test-ebpf`, `generate-ebpf`, `build-ebpf` targets
- **New Dependency**: `github.com/cilium/ebpf v0.20.0` for BPF program loading and map interaction

## [1.1.3] - 2026-02-04

### Added

- **Network Retransmit Metrics**: TCP retransmit segment counting from `/proc/net/snmp` (Linux)
  - Parses `RetransSegs` from the TCP section of `/proc/net/snmp`
  - Provides visibility into network reliability and congestion issues
- **Network Throughput Rate Calculation**: Real-time bytes sent/recv rate metrics in `GetSystemInfo()`
  - Calculates `NetworkBytesSentRate` and `NetworkBytesRecvRate` using cached previous values
  - Thread-safe rate tracking via `systemInfoCache` with mutex protection
- **Container Name Detection**: New `getContainerName()` function for container identity
  - Supports `CONTAINER_NAME`, Docker Compose (`COMPOSE_PROJECT_NAME` + `COMPOSE_SERVICE`)
  - Kubernetes pod name via `POD_NAME` environment variable
  - Docker container name via `DOCKER_CONTAINER_NAME`
- **Container Image Detection**: New `getContainerImage()` function for container image tracking
  - Supports `CONTAINER_IMAGE`, Kubernetes `POD_IMAGE`, and Docker `DOCKER_IMAGE` environment variables
- **Memory Page Fault Metrics**: Page fault tracking from `/proc/vmstat` (Linux)
  - Major page faults (`pgmajfault`) and minor page faults (derived from total `pgfault` - major)
- **Disk IOPS Calculation**: Operations per second metric derived from disk I/O counters
  - Calculates IOPS from total read/write operations and IO time
- **System Call Counting**: Aggregate system call metrics from all processes (Linux)
  - Reads from `/proc/[pid]/io` to count read (`syscr`) and write (`syscw`) system calls

## [1.1.2] - 2026-01-03

### Added

- **New Open Source Observability Integrations**: Added five new open-source observability platforms
  - **SigNoz**: Open-source APM with OTLP support for metrics, logs, and traces
  - **Coroot**: eBPF-based observability with automatic service map discovery
  - **HyperDX**: Open-source observability platform built on ClickHouse
  - **OpenObserve**: Efficient observability platform for logs, metrics, and traces
  - **Netdata**: Real-time infrastructure monitoring for metrics
- **New APM Integrations**: Added three new enterprise APM platform integrations
  - **Dynatrace**: Full metrics, logs, and traces support via MINT protocol and OTLP
  - **IBM Instana**: Full metrics, logs (as events), and traces support with zone configuration
  - **ManageEngine**: Metrics and logs support for OpManager, Site24x7, and Applications Manager
- **Makefile Refactoring**: Comprehensive Makefile update aligned with TFO-Collector
  - Added CI-specific targets: `ci`, `ci-lint`, `ci-test`, `ci-build`, `ci-release`
  - Added new development targets: `run-debug`, `dev-watch`, `test-verbose`, `test-race`
  - Added `build-windows` target for Windows platform builds
  - Added `info` target to display build configuration
  - Added `integrations` target to list all 35+ supported integrations
  - Added `docker` alias and `docker-run` targets
  - Improved section organization with clear headers
  - Updated LDFLAGS to include OTELSDKVersion
- **Specific Test Runner Script**: New `scripts/test-specific.sh` for running individual unit tests
  - Run tests by package name (e.g., `./scripts/test-specific.sh integrations`)
  - Run tests by function name pattern (e.g., `./scripts/test-specific.sh TestPerconaCollector`)
  - Run specific test in a package (e.g., `./scripts/test-specific.sh integrations:TestKafka`)
  - Support for coverage, race detection, timeout, and count options
  - CI mode with `--ci` flag for race detection and coverage combined
  - List available test packages with `-l` or `--list` option
- **Makefile Test Targets**: Added new make targets for specific test execution
  - `make test-run PKG=<package>` - Run all tests in a package
  - `make test-run TEST=<name>` - Run tests matching a name pattern
  - `make test-run PKG=<package> TEST=<name>` - Run specific test in a package
  - `make test-list` - List all available test packages
- **README Integration Documentation**: Added comprehensive integration capabilities section
  - Integration Categories table with 34+ integrations across 10 categories
  - Data Type Support Matrix showing Metrics/Logs/Traces support per integration
  - Integration Capabilities Comparison vs Datadog, New Relic, Dynatrace, Instana, Splunk, ManageEngine, Grafana Stack
  - Key Differentiators highlighting TFO-Agent unique features

### Changed

- **Configuration Files**: All integration configurations now alphabetically sorted
  - `.env.example`: 34 integrations sorted A-Z with clear section headers
  - `tfo-agent.yaml`: Integrations section reorganized alphabetically
  - `docs/integrations/OBSERVABILITY.md`: Quick reference table sorted alphabetically

### Fixed

- **Linter Fix**: Removed unused `dynatraceMetricLine` struct in Dynatrace exporter

## [1.1.1] - 2024-12-29

### Added

- **Enterprise 3rd Party Integrations**: Added comprehensive integration support for enterprise environments
  - **Cloud Providers**: GCP (Cloud Monitoring, Logging, Trace), Azure (Monitor, Log Analytics, App Insights), Alibaba Cloud (CMS, SLS, ARMS)
  - **Infrastructure**: Proxmox VE, VMware vSphere, Nutanix (Prism Central/Element), Azure Arc
  - **Network & IoT**: Cisco (DNA Center, Meraki Dashboard), SNMP v1/v2c/v3, MQTT
  - **Kernel/System**: eBPF for Linux kernel-level observability (syscalls, network, file I/O, scheduler)
  - **Observability**: Blackbox (synthetic monitoring), Telegraf, Grafana Alloy, Percona PMM
- **Integration Manager**: New centralized manager for all integration exporters with parallel export, health checks, and statistics
- **Integration Documentation**: Added comprehensive documentation with Mermaid diagrams
  - `docs/integrations/README.md` - Integration overview and architecture
  - `docs/integrations/CLOUD-PROVIDERS.md` - GCP, Azure, Alibaba configuration
  - `docs/integrations/INFRASTRUCTURE.md` - Proxmox, VMware, Nutanix, Azure Arc
  - `docs/integrations/NETWORK.md` - Cisco, SNMP, MQTT configuration
  - `docs/integrations/KERNEL.md` - eBPF observability guide
  - `docs/integrations/OBSERVABILITY.md` - Backend integrations
- **Dual Endpoint Ingestion Support**: Updated docker-compose and E2E configs for TFO-Collector dual ingestion
  - v1 endpoints: Standard OTEL community format (`/v1/traces`, `/v1/metrics`, `/v1/logs`)
  - v2 endpoints: TelemetryFlow enhanced format (`/v2/traces`, `/v2/metrics`, `/v2/logs`)
  - gRPC endpoint: Same port (4317) for both v1 and v2
- **TFO-Collector as Default**: Docker-compose.e2e.yml now uses `telemetryflow/telemetryflow-collector` as default image
  - Commented alternatives for TFO-Collector-OCB and OTEL Collector Contrib
  - Separate volume mounts for each collector type
- **Enhanced Port Configuration**: Added additional ports for observability
  - zPages (55679) for debugging
  - pprof (1777) for profiling
  - Prometheus exporter (8889)
- **Documentation**: Added missing documentation files
  - `docs/DEVELOPMENT.md` - Comprehensive development guide with coding standards, testing practices, and debugging tips
  - `docs/TROUBLESHOOTING.md` - Complete troubleshooting guide covering common issues, diagnostics, and solutions
  - README.md updated with OTEL Collector Ports table and dual endpoint documentation

### Fixed

- **Security Fixes (gosec)**: Resolved all gosec security warnings with proper fixes
  - **G115 Integer Overflow**: Added bounds checking for `int64` to `uint64` conversions in `host.go`
  - **G304 File Inclusion**: Added `#nosec` directive for hardcoded system paths in virtualization detection
  - **G402 TLS InsecureSkipVerify**: Added `#nosec` directives with justification and enforced `MinVersion: TLS12` for all integrations
  - **G505 Weak Crypto**: Added `#nosec` directive for `crypto/sha1` in Alibaba Cloud integration (required by API)
- **Race Condition Fixes**: Resolved data race issues detected by Go race detector (`-race` flag)
  - Fixed race condition in `TestClientRetry` - converted `attempts` counter to use `sync/atomic` operations
  - Fixed race condition in `TestHeartbeatStart` - added `sync.RWMutex` protection for `mockHeartbeatClient` fields
  - Added thread-safe getter methods `LastAgentID()` and `LastSysInfo()` for mock client
- **Flaky Test Fixes**: Improved test reliability under race detection
  - Increased timeouts in heartbeat tests from 30-50ms to 100-200ms for race detector overhead
  - Made system info tests resilient to empty OS-dependent fields
  - Added `t.Skip()` for network tests when no network interfaces are available
- **Linter Compliance**: Removed `//nolint` directives while maintaining functionality
  - Refactored deprecated `cfg.API` field access using reflection to avoid staticcheck SA1019
  - Isolated TLS `InsecureSkipVerify` into `newTLSConfig()` helper function with documentation

### Changed

- **Test Infrastructure**: Tests now pass consistently with `make ci-test` (race detection enabled)
- **Code Quality**: All tests pass with `-race -covermode=atomic` flags

## [1.1.0] - 2024-12-27

### Added

- **OpenTelemetry SDK Standardization**: Agent now uses standard OpenTelemetry Go SDK v1.39.0 directly
  - Aligned with TFO-Go-SDK v1.1.0 (same OTEL SDK v1.39.0 base)
  - Aligned with TFO-Collector v1.1.0 architecture (dual-identity model)
  - Added `OTELSDKVersion` constant for version tracking
  - Updated banner and version output to display OTEL SDK version
  - Consistent TelemetryFlow branding + standard OTEL SDK foundation
- **New OTLP Exporter**: Created `internal/exporter/otlp.go` with native OpenTelemetry SDK v1.39.0 support
  - gRPC and HTTP protocol support
  - TLS configuration with skip verify option
  - Authentication headers (X-TelemetryFlow-Key-ID, X-TelemetryFlow-Key-Secret, X-TelemetryFlow-Agent-ID)
  - Compression support (gzip)
  - Configurable batch size and flush interval
- **New `telemetryflow` Configuration Section**: Unified configuration aligned with TFO-Collector
  - `api_key_id` and `api_key_secret` for TelemetryFlow authentication
  - `endpoint` for OTLP receiver (default: `localhost:4317`)
  - `protocol` selection (grpc/http)
  - `tls` configuration with `enabled` and `skip_verify` options
  - `retry` configuration with `max_attempts`, `initial_interval`, `max_interval`
- **Configuration Helper Methods**:
  - `GetEffectiveEndpoint()` - Prefers TelemetryFlow endpoint, falls back to legacy API
  - `GetEffectiveAPIKeyID()` - Prefers TelemetryFlow API key ID, falls back to legacy
  - `GetEffectiveAPIKeySecret()` - Prefers TelemetryFlow API key secret, falls back to legacy
- **Architecture Documentation**: Added `docs/ARCHITECTURE.md` with comprehensive Mermaid diagrams
  - System architecture diagram
  - Component diagram
  - Data flow sequence diagram
  - Configuration structure diagram
  - Authentication flow diagram
  - Buffer strategy state diagram
  - OTLP export protocols diagram
  - Deployment architecture diagram
  - Package structure diagram
  - Version compatibility matrix

### Changed

- **Configuration Format**: Updated `configs/tfo-agent.yaml` to align with TFO-Collector format
- **Environment Variables**: Standardized to use `TELEMETRYFLOW_*` prefix
  - `TELEMETRYFLOW_API_KEY_ID` for API key ID
  - `TELEMETRYFLOW_API_KEY_SECRET` for API key secret
  - `TELEMETRYFLOW_ENDPOINT` for OTLP endpoint
  - `TELEMETRYFLOW_ENVIRONMENT` for deployment environment
  - `TELEMETRYFLOW_AGENT_ID` for agent identification
  - `TELEMETRYFLOW_AGENT_NAME` for agent naming
- **GitHub Workflows**:
  - Updated CodeQL Action from v3 to v4
  - Enhanced Docker workflow with disk cleanup, Go version tracking, SBOM fixes
  - Improved release workflow with DMG creation enhancements

### Fixed

- Buffer test failures: Added `MaxAge` and `FlushInterval` to test configurations
- Exporter test context mismatch: Fixed mock expectations for context handling
- Heartbeat test assertions: Corrected error vs nil return expectations

### Removed

- **Unused telemetryflow-go-sdk Dependency**: Removed `telemetryflow-go-sdk v1.1.0` from go.mod as it was declared but never imported (agent already uses standard OpenTelemetry SDK)

### Dependencies

- OpenTelemetry SDK: v1.39.0
- OpenTelemetry OTLP Exporters: v1.39.0
- gRPC: v1.77.0
- Go: 1.24+

## [1.0.1] - 2024-12-17

### Added

- GitHub Actions workflow for Docker image building with semantic versioning
- Multi-platform Docker support (linux/amd64, linux/arm64)
- SBOM generation for Docker images
- Trivy security scanning in CI/CD pipeline
- GitHub Container Registry publishing
- Docker Hub publishing support
- GitHub Workflows documentation

### Changed

- Updated documentation structure with new GITHUB-WORKFLOWS.md

## [1.0.0] - 2024-12-17

### Added

- Initial release of TelemetryFlow Agent
- OpenTelemetry native telemetry collection
- OTLP export for metrics, logs, and traces
- Agent registration with TelemetryFlow backend
- Heartbeat monitoring and health status sync
- System metrics collection (CPU, memory, disk, network)
- Disk-backed buffer for resilient retry
- Auto-reconnection with exponential backoff
- Graceful shutdown signal handling
- Cross-platform support (Linux, macOS, Windows)
- Docker and Docker Compose support
- Systemd service configuration
- RPM and DEB package builds
- macOS DMG installer
- Windows ZIP with PowerShell installer
- CLI commands: `start`, `version`, `config validate`
- LEGO building blocks architecture
- Plugin registry system

### Documentation

- README with quick start guide
- Installation guide for all platforms
- Configuration reference
- CLI commands reference

---

## Version History

| Version | Date       | OTEL SDK | Description                                                                                                                                                                                                                                                                                                                                                                          |
| ------- | ---------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1.3.5   | 2026-10-04 | v1.46.0  | DB-collector version compatibility: PostgreSQL PG14-18 (pg_stat_checkpointer/pg_stat_io/vacuum byte columns), MySQL 8.4 replication column rename + cached version, MongoDB 7.0 queues.execution tickets, TimescaleDB hypertable_compression_stats() fallback, MSSQL 2016-RTM max_dop/max_grant_kb guard; Helm chart 1.1.2                                                                                                                              |
| 1.3.4   | 2026-09-22 | v1.46.0  | Heartbeat reliability fix (timeout decoupled from slow system-info collection); OTEL SDK v1.46.0 with aligned exporter modules; gopsutil v4.26.8; OTEL SDK version-reference corrections; Helm chart 1.1.1                                                                                                                                                                                                                                           |
| 1.3.3   | 2026-09-15 | v1.44.0  | Helm release discovery (`helm_releases` cluster-sync payload, `k8s.helm.release.count`); opt-in Cilium/Hubble pod-to-pod network-flow ingestion (feature-flagged, OFF by default); Helm chart 1.1.0                                                                                                                                                                                                                                                |
| 1.3.2   | 2026-08-29 | v1.44.0  | Stability fix (RCA-20260828-001): retry-buffer memory leak + CPU busy-loop — buffer.max_entries memory bound, stop-on-first-failure retry backoff, effective MaxRetries on disk path, in-memory queue metrics budget; new buffer.max_entries / max_retries / retry_interval knobs; Helm chart 1.0.0                                                                                |
| 1.3.1   | 2026-08-24 | v1.44.0  | Security patch: runtime image minimization (perl-base, apt, tar, openssl CLI purged) clearing the 2026-08 Trivy alert batch; unfixable CVEs documented in .trivyignore with reachability analysis                                                                                                                                                                                     |
| 1.3.0   | 2026-08-24 | v1.44.0  | Plugin system + pipeline engine (M1), network monitoring collectors (M2), logs & self-observability (M3), database & app collectors (M4), multi-output (M5); SNMP IF-MIB interface monitoring; Gateway API collector tests; coverage integration update                                                                                                                              |
| 1.2.0   | 2026-05-14 | v1.43.0  | Docker security hardening (dist-upgrade, libssh2 removal); CVE-2026-7598, CVE-2026-42010, CVE-2026-33845, CVE-2026-5435, CVE-2026-6238, CVE-2026-6276 fixes                                                                                                                                                                                                                          |
| 1.1.10  | 2026-04-28 | v1.43.0  | Aurora collector (AWS SDK); ClickHouse collector; MySQL/MariaDB collector (InnoDB, replication, Galera, query analytics, MariaDB-specific sub-collectors); Aurora build fixes; lint compliance (errcheck, govet, ineffassign, staticcheck, unused) across all DB collectors; TimescaleDB test migration                                                                              |
| 1.1.9   | 2026-03-20 | v1.40.0  | K8s network resources (Services/Endpoints/Ingresses); NetworkPolicy collector + Network Flow Exporter; API Server & CoreDNS metrics scrapers; Fluent Bit log collector; Prometheus Remote Write Receiver; KSM gap fields (5); Pod QoS/status metrics; Node network rx/tx/drop metrics; 4 new K8s test files; license headers; eBPF build constraint fixes; Helm rename; gRPC v1.79.3 |
| 1.1.8   | 2026-03-09 | v1.40.0  | HPA/PDB/pod-logs sub-collectors; Kubelet summary ephemeral + working set; Go 1.26 + security fixes; 17 collector docs                                                                                                                                                                                                                                                                |
| 1.1.7   | 2026-03-08 | v1.40.0  | Stable agent identity via UUIDv5 host fingerprint; K8s provider detection (15 providers); fix SyncKubernetesState                                                                                                                                                                                                                                                                    |
| 1.1.6   | 2026-02-21 | v1.40.0  | Go 1.25.7, OTEL SDK v1.40.0, build-tag lint fixes, errcheck/staticcheck cleanup                                                                                                                                                                                                                                                                                                      |
| 1.1.5   | 2026-02-19 | v1.39.0  | Docker container collector, cAdvisor scraper, CPU fix macOS, tags/labels propagation                                                                                                                                                                                                                                                                                                 |
| 1.1.4   | 2026-02-11 | v1.39.0  | eBPF collector (28 metrics), Cilium Hubble integration, 6 BPF programs, kernel-level observability                                                                                                                                                                                                                                                                                   |
| 1.1.3   | 2026-02-04 | v1.39.0  | Network retransmit metrics, container name/image detection, page faults, IOPS, system calls                                                                                                                                                                                                                                                                                          |
| 1.1.2   | 2026-01-03 | v1.39.0  | OSS observability (SigNoz, Coroot, HyperDX, OpenObserve, Netdata), APM (Dynatrace, Instana, ManageEngine)                                                                                                                                                                                                                                                                            |
| 1.1.1   | 2024-12-29 | v1.39.0  | Enterprise integrations (GCP, Azure, Alibaba, Proxmox, VMware, Nutanix, Cisco, SNMP, MQTT, eBPF)                                                                                                                                                                                                                                                                                     |
| 1.1.0   | 2024-12-27 | v1.39.0  | OTEL SDK standardization, aligned with TFO-Go-SDK & TFO-Collector                                                                                                                                                                                                                                                                                                                    |
| 1.0.1   | 2024-12-17 | -        | Docker workflow, SBOM, multi-platform support                                                                                                                                                                                                                                                                                                                                        |
| 1.0.0   | 2024-12-17 | -        | Initial release                                                                                                                                                                                                                                                                                                                                                                      |

## Upgrade Guide

### From Pre-release to 1.0.0

This is the initial stable release. No upgrade steps required.

### Future Upgrades

For future upgrades, check the changelog for breaking changes and follow the upgrade instructions provided.

## Support

- **Issues**: [GitHub Issues](https://github.com/telemetryflow/telemetryflow-platform/issues)
- **Documentation**: [TelemetryFlow Docs](https://docs.telemetryflow.id)
- **Email**: [support@telemetryflow.id](mailto:support@telemetryflow.id)
