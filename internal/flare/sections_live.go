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
	ScrapedAt  string `json:"scraped_at"`
	Endpoint   string `json:"endpoint"`
	Reachable  bool   `json:"reachable"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
	Health     any    `json:"health,omitempty"`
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
	w.Note("richer lifecycle fields (uptime, last reload, SIGHUP time) are not exposed by the agent API yet")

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
// its runtime and selfstat sections. RawMessage keeps it forward-compatible
// with new fields the agent may add.
type diagnosticsDoc struct {
	GeneratedAt string          `json:"generated_at"`
	Process     json.RawMessage `json:"process"`
	MemStats    json.RawMessage `json:"memstats"`
	Exporters   json.RawMessage `json:"exporters"`
}

// scrapeDiagnostics fetches the authenticated runtime diagnostics endpoint and
// parses it. Unavailability (API disabled, unreachable, non-200, old agent
// without the endpoint) is reported as a note and returns ok=false — never a
// fatal section error. The agent API key id, when configured, is sent; it is
// never written to the bundle.
func (b *Builder) scrapeDiagnostics(ctx context.Context, w *sectionWriter) (*diagnosticsDoc, bool) {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		w.Note("agent HTTP API disabled; cannot collect runtime diagnostics")
		return nil, false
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
		w.Note("diagnostics scrape failed: %s", res.Error)
		return nil, false
	}
	if res.StatusCode != http.StatusOK {
		w.Note("diagnostics endpoint returned HTTP %d (requires an agent version that serves %s)", res.StatusCode, defaultDiagnosticsEndpoint)
		return nil, false
	}
	var doc diagnosticsDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		w.Note("diagnostics response not valid JSON: %s", err.Error())
		return nil, false
	}
	return &doc, true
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
	return w.File("endpoint-probe.json", KindJSON, "net probe", buf)
}

// collectPprof is opt-in; it scrapes the agent's pprof endpoint if one exists.
func (b *Builder) collectPprof(ctx context.Context, w *sectionWriter) error {
	if b.cfg == nil || !b.cfg.AgentAPI.Enabled {
		w.Note("pprof requested but agent HTTP API is disabled; no pprof endpoint available")
		return nil
	}
	port := b.cfg.AgentAPI.Port
	if port == 0 {
		port = defaultAgentAPIPort
	}
	u := b.localURL(port, "/debug/pprof/goroutine?debug=1")
	body, res := b.scrape(ctx, u)
	if res.Error != "" || res.StatusCode != http.StatusOK {
		w.Note("pprof endpoint not available (%s); enable net/http/pprof on the agent API to collect profiles", pprofWhy(res))
		return nil
	}
	return w.File("goroutines.txt", KindText, u, body)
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
