// Flare sections: live scrapes of the running agent (health, self-metrics,
// optional pprof) and endpoint connectivity probes.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAgentAPIPort        = 8889
	defaultPromPort            = 8888
	defaultPromPath            = "/metrics"
	maxScrapeBodyBytes         = 4 << 20 // 4 MiB
	connectDialTimeout         = 5 * time.Second
	defaultHealthEndpoint      = "/api/v1/health"
	defaultCollectorsEndpoint  = "/api/v1/collectors"
	defaultDiagnosticsEndpoint = "/api/v1/diagnostics"
)

// httpResult records the outcome of one local scrape.
type httpResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	BodyBytes  int    `json:"body_bytes,omitempty"`
	Error      string `json:"error,omitempty"`
}

// statusSummary is a normalized, machine-readable view of the health scrape:
// always written (even on failure) so an operator can see at a glance whether
// the agent API answered. The parsed health body, when valid JSON, is merged in
// under "health".
type statusSummary struct {
	ScrapedAt  string           `json:"scraped_at"`
	Endpoint   string           `json:"endpoint"`
	Reachable  bool             `json:"reachable"`
	StatusCode int              `json:"status_code,omitempty"`
	Error      string           `json:"error,omitempty"`
	Health     any              `json:"health,omitempty"`
	Lifecycle  *statusLifecycle `json:"lifecycle,omitempty"`
}

// statusLifecycle is the reload-lifecycle subset folded into status.json from
// the diagnostics endpoint (heartbeat lives in connectivity/heartbeat.json).
type statusLifecycle struct {
	ReloadCount    int64 `json:"reload_count"`
	LastReloadUnix int64 `json:"last_reload_unix,omitempty"`
}

// collectHealth scrapes the agent's HTTP health endpoint and writes both the
// raw scrape (meta + body) and a normalized status.json.
func (b *Builder) collectHealth(ctx context.Context, w *sectionWriter) error {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		w.Note("agent HTTP API disabled (agent_api.enabled=false); no health endpoint to scrape")
		return nil
	}
	port := b.cfg.AgentAPI.Port
	if port == 0 {
		port = defaultAgentAPIPort
	}
	u := b.localURL(port, defaultHealthEndpoint)
	body, res := b.scrape(ctx, u)
	meta, _ := json.MarshalIndent(res, "", "  ")
	if err := w.File("healthz.meta.json", KindJSON, u, meta); err != nil {
		return err
	}

	summary := statusSummary{
		ScrapedAt:  b.opts.Now().UTC().Format(time.RFC3339),
		Endpoint:   u,
		Reachable:  res.Error == "" && res.StatusCode == http.StatusOK,
		StatusCode: res.StatusCode,
		Error:      res.Error,
	}
	if len(body) > 0 {
		if err := w.File("healthz.body.json", KindJSON, u, body); err != nil {
			return err
		}
		var parsed any
		if json.Unmarshal(body, &parsed) == nil {
			summary.Health = parsed
		}
	}
	if res.Error != "" {
		w.Note("health scrape failed: %s", res.Error)
	}

	// Best-effort lifecycle enrichment from the diagnostics endpoint (reload
	// count + last reload). Heartbeat state is written separately as
	// connectivity/heartbeat.json. Silent: health already notes its own state.
	if doc := b.diagnostics(ctx); doc != nil && len(doc.Lifecycle) > 0 {
		var lc lifecycleDoc
		if json.Unmarshal(doc.Lifecycle, &lc) == nil {
			summary.Lifecycle = &statusLifecycle{
				ReloadCount:    lc.ReloadCount,
				LastReloadUnix: lc.LastReloadUnix,
			}
		}
	}

	statusBuf, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal status summary: %w", err)
	}
	return w.File("status.json", KindJSON, u, statusBuf)
}

// collectSelfMetrics scrapes the agent's own Prometheus /metrics endpoint and,
// independently, the authenticated /api/v1/collectors endpoint for per-collector
// state. The two sources are gated separately: the prom endpoint depends on the
// Prometheus server being enabled, collector state only on the agent HTTP API.
func (b *Builder) collectSelfMetrics(ctx context.Context, w *sectionWriter) error {
	b.collectCollectorStates(ctx, w)

	if b.cfg == nil || !b.cfg.PrometheusServer.Enabled {
		w.Note("prometheus self-metrics server disabled (prometheus_server.enabled=false)")
		return nil
	}
	port := b.cfg.PrometheusServer.Port
	if port == 0 {
		port = defaultPromPort
	}
	path := b.cfg.PrometheusServer.Path
	if strings.TrimSpace(path) == "" {
		path = defaultPromPath
	}
	u := b.localURL(port, path)
	body, res := b.scrape(ctx, u)
	if res.Error != "" {
		w.Note("self-metrics scrape failed: %s", res.Error)
		return nil
	}
	return w.File("self-metrics.prom", KindProm, u, body)
}

// collectCollectorStates scrapes the authenticated /api/v1/collectors endpoint
// and writes collectors.json. Failures are recorded as notes, never as a fatal
// section error — the agent may be running without supervisor mode (503) or the
// API may be disabled. The API key id, when configured, is sent so the request
// passes auth; the key is never written to the bundle.
func (b *Builder) collectCollectorStates(ctx context.Context, w *sectionWriter) {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		w.Note("agent HTTP API disabled; cannot collect per-collector state")
		return
	}
	port := b.cfg.AgentAPI.Port
	if port == 0 {
		port = defaultAgentAPIPort
	}
	u := b.localURL(port, defaultCollectorsEndpoint)
	hdr := map[string]string{}
	if key := strings.TrimSpace(b.cfg.AgentAPI.APIKey); key != "" {
		hdr[keyIDHeaderName] = key
	}
	body, res := b.scrapeHdr(ctx, u, hdr)
	if res.Error != "" {
		w.Note("collector-state scrape failed: %s", res.Error)
		return
	}
	if res.StatusCode != http.StatusOK {
		w.Note("collector-state endpoint returned HTTP %d (supervisor mode or auth may be required)", res.StatusCode)
		return
	}
	if err := w.File("collectors.json", KindJSON, u, body); err != nil {
		w.Note("write collectors.json failed: %s", err.Error())
	}

	// Per-exporter selfstat comes from the diagnostics endpoint; the agent
	// cannot expose it any other way out-of-process.
	if doc, ok := b.scrapeDiagnostics(ctx, w); ok && len(doc.Exporters) > 0 {
		out, err := json.MarshalIndent(map[string]any{
			"generated_at": doc.GeneratedAt,
			"exporters":    doc.Exporters,
		}, "", "  ")
		if err != nil {
			w.Note("marshal exporters.json failed: %s", err.Error())
			return
		}
		if err := w.File("exporters.json", KindJSON, "diagnostics", out); err != nil {
			w.Note("write exporters.json failed: %s", err.Error())
		}
	}
}

// diagnosticsDoc is the subset of GET /api/v1/diagnostics the flare splits into
// its runtime, selfstat, connectivity and health sections. RawMessage keeps it
// forward-compatible with new fields the agent may add.
type diagnosticsDoc struct {
	GeneratedAt string          `json:"generated_at"`
	Process     json.RawMessage `json:"process"`
	Lifecycle   json.RawMessage `json:"lifecycle"`
	MemStats    json.RawMessage `json:"memstats"`
	Exporters   json.RawMessage `json:"exporters"`
}

// scrapeDiagnostics returns the (memoized) parsed diagnostics document. The
// endpoint is fetched at most once per build; every section that needs it shares
// the result. Unavailability (API disabled, unreachable, non-200, old agent
// without the endpoint) is reported as a note on the calling section's writer
// and returns ok=false — never a fatal section error.
func (b *Builder) scrapeDiagnostics(ctx context.Context, w *sectionWriter) (*diagnosticsDoc, bool) {
	doc := b.diagnostics(ctx)
	if doc == nil {
		if b.diagNote != "" {
			w.Note("%s", b.diagNote)
		}
		return nil, false
	}
	return doc, true
}

// diagnostics returns the memoized diagnostics document (nil if unavailable)
// WITHOUT emitting a note — for sections that enrich best-effort (e.g. health's
// status.json) and already explain their own unavailability.
func (b *Builder) diagnostics(ctx context.Context) *diagnosticsDoc {
	if !b.diagDone {
		b.diagDone = true
		b.diagDoc, b.diagNote = b.fetchDiagnostics(ctx)
	}
	return b.diagDoc
}

// lifecycleDoc is the parsed /api/v1/diagnostics "lifecycle" block.
type lifecycleDoc struct {
	ReloadCount    int64           `json:"reload_count"`
	LastReloadUnix int64           `json:"last_reload_unix"`
	Heartbeat      json.RawMessage `json:"heartbeat"`
}

// fetchDiagnostics performs the one-time diagnostics scrape. It returns the
// parsed document, or nil and a human-readable reason it is unavailable. The
// agent API key id, when configured, is sent; it is never written to the bundle.
func (b *Builder) fetchDiagnostics(ctx context.Context) (*diagnosticsDoc, string) {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		return nil, "agent HTTP API disabled; cannot collect runtime diagnostics"
	}
	port := b.cfg.AgentAPI.Port
	if port == 0 {
		port = defaultAgentAPIPort
	}
	u := b.localURL(port, defaultDiagnosticsEndpoint)
	hdr := map[string]string{}
	if key := strings.TrimSpace(b.cfg.AgentAPI.APIKey); key != "" {
		hdr[keyIDHeaderName] = key
	}
	body, res := b.scrapeHdr(ctx, u, hdr)
	if res.Error != "" {
		return nil, fmt.Sprintf("diagnostics scrape failed: %s", res.Error)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("diagnostics endpoint returned HTTP %d (requires an agent version that serves %s)", res.StatusCode, defaultDiagnosticsEndpoint)
	}
	var doc diagnosticsDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Sprintf("diagnostics response not valid JSON: %s", err.Error())
	}
	return &doc, ""
}

// collectRuntime writes runtime/memstats.json from the diagnostics endpoint:
// Go runtime.MemStats plus process/lifecycle info (uptime, started, goroutines,
// pid, go version). It needs the running agent; offline it degrades to a note.
func (b *Builder) collectRuntime(ctx context.Context, w *sectionWriter) error {
	doc, ok := b.scrapeDiagnostics(ctx, w)
	if !ok {
		return nil
	}
	out, err := json.MarshalIndent(map[string]any{
		"generated_at": doc.GeneratedAt,
		"process":      doc.Process,
		"memstats":     doc.MemStats,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal runtime diagnostics: %w", err)
	}
	return w.File("memstats.json", KindJSON, "diagnostics", out)
}

// collectConnectivity probes DNS + TCP + TLS reachability to the export targets.
func (b *Builder) collectConnectivity(ctx context.Context, w *sectionWriter) error {
	if b.cfg == nil {
		w.Note("no config loaded; cannot determine endpoints to probe")
		return nil
	}
	targets := uniqueNonEmpty(b.cfg.GetEffectiveEndpoint(), b.cfg.GetBackendEndpoint())
	if len(targets) == 0 {
		w.Note("no OTLP/backend endpoint configured")
		return nil
	}
	probes := make([]connProbe, 0, len(targets))
	for _, t := range targets {
		probes = append(probes, b.probe(ctx, t))
	}
	buf, err := json.MarshalIndent(probes, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal probes: %w", err)
	}
	if err := w.File("endpoint-probe.json", KindJSON, "net probe", buf); err != nil {
		return err
	}

	// Heartbeat state (last sent, last error, success/error counts) comes from
	// the diagnostics endpoint; it reflects backend reachability, so it belongs
	// with connectivity.
	if doc, ok := b.scrapeDiagnostics(ctx, w); ok && len(doc.Lifecycle) > 0 {
		var lc lifecycleDoc
		if json.Unmarshal(doc.Lifecycle, &lc) == nil && len(lc.Heartbeat) > 0 {
			out, merr := json.MarshalIndent(map[string]any{
				"generated_at": doc.GeneratedAt,
				"heartbeat":    lc.Heartbeat,
			}, "", "  ")
			if merr != nil {
				w.Note("marshal heartbeat.json failed: %s", merr.Error())
				return nil
			}
			if werr := w.File("heartbeat.json", KindJSON, "diagnostics", out); werr != nil {
				w.Note("write heartbeat.json failed: %s", werr.Error())
			}
		}
	}
	return nil
}

// collectPprof is opt-in (--include pprof). It scrapes the agent's pprof
// endpoints when they are mounted (agent_api.enable_pprof=true): a text
// goroutine dump and a binary heap profile. Both require the agent API key id
// when one is configured. The CPU profile is intentionally skipped — it blocks
// for a sampling window (default 30s) and is unsuitable for an on-demand flare.
func (b *Builder) collectPprof(ctx context.Context, w *sectionWriter) error {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		w.Note("pprof requested but agent HTTP API is disabled; no pprof endpoint available")
		return nil
	}
	port := b.cfg.AgentAPI.Port
	if port == 0 {
		port = defaultAgentAPIPort
	}
	hdr := map[string]string{}
	if key := strings.TrimSpace(b.cfg.AgentAPI.APIKey); key != "" {
		hdr[keyIDHeaderName] = key
	}

	// Goroutine dump (text).
	gu := b.localURL(port, "/debug/pprof/goroutine?debug=1")
	body, res := b.scrapeHdr(ctx, gu, hdr)
	if res.Error != "" || res.StatusCode != http.StatusOK {
		w.Note("pprof endpoint not available (%s); set agent_api.enable_pprof=true to collect profiles", pprofWhy(res))
		return nil
	}
	if err := w.File("goroutines.txt", KindText, gu, body); err != nil {
		return err
	}

	// Heap profile (binary protobuf — written verbatim, never text-scanned).
	hu := b.localURL(port, "/debug/pprof/heap")
	heap, hres := b.scrapeHdr(ctx, hu, hdr)
	if hres.Error != "" || hres.StatusCode != http.StatusOK {
		w.Note("heap profile unavailable (%s)", pprofWhy(hres))
		return nil
	}
	return w.File("heap.pprof", KindBinary, hu, heap)
}

// connProbe is one endpoint reachability result.
type connProbe struct {
	Target     string   `json:"target"`
	Host       string   `json:"host"`
	Port       string   `json:"port"`
	Scheme     string   `json:"scheme"`
	DNSAddrs   []string `json:"dns_addrs,omitempty"`
	DNSError   string   `json:"dns_error,omitempty"`
	TCPConnect string   `json:"tcp_connect"`
	TCPError   string   `json:"tcp_error,omitempty"`
	TLS        string   `json:"tls,omitempty"`
	TLSError   string   `json:"tls_error,omitempty"`
	CertExpiry string   `json:"cert_expiry,omitempty"`
}

// probe runs DNS + TCP + (for https) a verifying TLS handshake against target.
func (b *Builder) probe(ctx context.Context, target string) connProbe {
	p := connProbe{Target: target, TCPConnect: "skipped"}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		p.TCPError = fmt.Sprintf("unparseable endpoint: %v", err)
		return p
	}
	p.Scheme = u.Scheme
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = schemeDefaultPort(u.Scheme)
	}
	p.Host, p.Port = host, port

	if addrs, derr := net.DefaultResolver.LookupHost(ctx, host); derr != nil {
		p.DNSError = derr.Error()
	} else {
		p.DNSAddrs = addrs
	}

	addr := net.JoinHostPort(host, port)
	d := net.Dialer{Timeout: connectDialTimeout}
	conn, terr := d.DialContext(ctx, "tcp", addr)
	if terr != nil {
		p.TCPConnect = "failed"
		p.TCPError = terr.Error()
		return p
	}
	p.TCPConnect = "ok"
	_ = conn.Close()

	if u.Scheme == "https" {
		b.tlsProbe(&p, host, addr)
	}
	return p
}

// tlsProbe performs a certificate-verifying TLS handshake and records the
// outcome. Verification is NEVER disabled — a bad certificate is reported as an
// error, which is exactly what a diagnostic wants to surface.
func (b *Builder) tlsProbe(p *connProbe, host, addr string) {
	dialer := &net.Dialer{Timeout: connectDialTimeout}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	tc, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		p.TLS = "failed"
		p.TLSError = err.Error()
		return
	}
	defer func() { _ = tc.Close() }()
	p.TLS = "ok"
	if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
		p.CertExpiry = certs[0].NotAfter.UTC().Format(time.RFC3339)
	}
}

// scrape performs a bounded GET and returns the (capped) body and a result.
func (b *Builder) scrape(ctx context.Context, rawURL string) ([]byte, httpResult) {
	return b.scrapeHdr(ctx, rawURL, nil)
}

// scrapeHdr is scrape with optional request headers (e.g. the agent API key id
// for authenticated endpoints). Header values are never written to the bundle.
func (b *Builder) scrapeHdr(ctx context.Context, rawURL string, headers map[string]string) ([]byte, httpResult) {
	res := httpResult{URL: rawURL}
	start := time.Now()
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		res.Error = err.Error()
		return nil, res
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// #nosec G107 -- rawURL is built from the operator's local agent config
	// (loopback host + configured port); it is not user/network input.
	resp, err := b.client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return nil, res
	}
	defer func() { _ = resp.Body.Close() }()
	res.StatusCode = resp.StatusCode

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxScrapeBodyBytes))
	if err != nil {
		res.Error = err.Error()
		return nil, res
	}
	res.BodyBytes = len(body)
	return body, res
}

// localURL builds a loopback URL for a local agent endpoint.
func (b *Builder) localURL(port int, pathAndQuery string) string {
	p := pathAndQuery
	q := ""
	if before, after, ok := strings.Cut(pathAndQuery, "?"); ok {
		p, q = before, after
	}
	u := url.URL{
		Scheme:   "http",
		Host:     net.JoinHostPort(b.opts.LocalHost, strconv.Itoa(port)),
		Path:     p,
		RawQuery: q,
	}
	return u.String()
}

func schemeDefaultPort(scheme string) string {
	switch scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return "4317"
	}
}

func uniqueNonEmpty(in ...string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func pprofWhy(res httpResult) string {
	if res.Error != "" {
		return res.Error
	}
	return "HTTP " + strconv.Itoa(res.StatusCode)
}
