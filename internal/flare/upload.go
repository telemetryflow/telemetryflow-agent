// IRM upload client: streams a built flare to the platform intake, reusing the
// agent's ingestion-key auth.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// keyIDHeaderName / keySecretHdrName mirror internal/deploy so the IRM
	// upload reuses the agent's existing ingestion-key auth scheme.
	keyIDHeaderName  = "X-TelemetryFlow-Key-ID"
	keySecretHdrName = "X-TelemetryFlow-Key-Secret"

	// irmFlarePath is the platform IRM intake path. PROVISIONAL: the platform
	// contract is not finalised (see docs/FLARE.md §12). Override with
	// NewUploader's baseURL + WithUploadPath when the contract lands.
	irmFlarePath = "/api/v2/irm/flares"

	defaultUploadTimeout = 60 * time.Second
)

// Uploader posts a built flare to the platform IRM intake, authenticated with
// the agent's ingestion key.
type Uploader struct {
	baseURL   string
	path      string
	keyID     string
	keySecret string
	client    *http.Client
}

// UploaderOption configures an Uploader.
type UploaderOption func(*Uploader)

// WithUploadHTTPClient injects the HTTP client (tests).
func WithUploadHTTPClient(c *http.Client) UploaderOption {
	return func(u *Uploader) { u.client = c }
}

// WithUploadPath overrides the intake path (provisional contract).
func WithUploadPath(p string) UploaderOption {
	return func(u *Uploader) {
		if strings.TrimSpace(p) != "" {
			u.path = p
		}
	}
}

// NewUploader builds an Uploader. baseURL is the platform backend
// (e.g. https://ingest.telemetryflow.id); keyID/keySecret are the ingestion key.
func NewUploader(baseURL, keyID, keySecret string, timeout time.Duration, opts ...UploaderOption) *Uploader {
	if timeout <= 0 {
		timeout = defaultUploadTimeout
	}
	u := &Uploader{
		baseURL:   strings.TrimRight(baseURL, "/"),
		path:      irmFlarePath,
		keyID:     keyID,
		keySecret: keySecret,
		client:    &http.Client{Timeout: timeout},
	}
	for _, opt := range opts {
		opt(u)
	}
	return u
}

// UploadResponse is the parsed intake response. ReferenceID is extracted
// best-effort from common envelope shapes.
type UploadResponse struct {
	ReferenceID string `json:"reference_id"`
	StatusCode  int    `json:"-"`
}

// Upload streams the archive at result.Path to the IRM intake as multipart form
// data, attaching the incident id, sha256 and hostname as fields.
func (u *Uploader) Upload(ctx context.Context, result *Result, incident, hostname string) (*UploadResponse, error) {
	if u.baseURL == "" {
		return nil, fmt.Errorf("upload: no platform backend endpoint configured")
	}
	if u.keyID == "" || u.keySecret == "" {
		return nil, fmt.Errorf("upload: ingestion key (api_key_id/api_key_secret) not configured")
	}

	body, contentType, err := buildMultipart(result, incident, hostname)
	if err != nil {
		return nil, err
	}

	endpoint := u.baseURL + u.path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("upload: build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(keyIDHeaderName, u.keyID)
	req.Header.Set(keySecretHdrName, u.keySecret)

	// #nosec G107 -- endpoint is derived from the operator's configured platform
	// backend; not user/network input.
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upload: platform returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return parseUploadResponse(respBody, resp.StatusCode), nil
}

// buildMultipart assembles the multipart body for the archive and fields.
func buildMultipart(result *Result, incident, hostname string) (io.Reader, string, error) {
	// #nosec G304 -- result.Path is the flare archive this process just wrote.
	f, err := os.Open(filepath.Clean(result.Path))
	if err != nil {
		return nil, "", fmt.Errorf("upload: open archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	part, err := mw.CreateFormFile("flare", filepath.Base(result.Path))
	if err != nil {
		return nil, "", fmt.Errorf("upload: form file: %w", err)
	}
	if _, err := io.Copy(part, f); err != nil {
		return nil, "", fmt.Errorf("upload: copy archive: %w", err)
	}
	fields := map[string]string{
		"sha256":   result.SHA256,
		"hostname": hostname,
	}
	if incident != "" {
		fields["incident"] = incident
	}
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			return nil, "", fmt.Errorf("upload: write field %q: %w", k, err)
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", fmt.Errorf("upload: finalise multipart: %w", err)
	}
	return &buf, mw.FormDataContentType(), nil
}

// parseUploadResponse extracts a reference id from common envelope shapes:
// {"reference_id":...}, {"id":...} or {"data":{"id"|"reference_id":...}}.
func parseUploadResponse(body []byte, status int) *UploadResponse {
	out := &UploadResponse{StatusCode: status}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(body, &generic); err != nil {
		return out
	}
	if id := firstStringField(generic, "reference_id", "id", "flare_id"); id != "" {
		out.ReferenceID = id
		return out
	}
	if data, ok := generic["data"]; ok {
		var inner map[string]json.RawMessage
		if err := json.Unmarshal(data, &inner); err == nil {
			out.ReferenceID = firstStringField(inner, "reference_id", "id", "flare_id")
		}
	}
	return out
}

func firstStringField(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && s != "" {
			return s
		}
	}
	return ""
}
