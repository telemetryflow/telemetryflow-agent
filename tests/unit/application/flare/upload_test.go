// Tests for the IRM flare upload client.
//
// TelemetryFlow Agent - AI-Powered Observability & Incident Response Management (IRM) Platform
// Copyright (c) 2024-2026 Telemetri Data Indonesia. All rights reserved.
package flare_test

import (
	"context"
	"github.com/telemetryflow/telemetryflow-agent/internal/flare"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTempArchive(t *testing.T) *flare.Result {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "flare.zip")
	if err := os.WriteFile(p, []byte("PK\x03\x04 fake archive bytes"), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	return &flare.Result{Path: p, Bytes: 10, SHA256: "deadbeef"}
}

func TestUpload_Success(t *testing.T) {
	var gotKeyID, gotKeySecret, gotIncident, gotSHA, gotFileName string
	var gotFileBytes int64

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKeyID = r.Header.Get(flare.KeyIDHeaderNameForTest)
		gotKeySecret = r.Header.Get(flare.KeySecretHdrNameForTest)
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotIncident = r.FormValue("incident")
		gotSHA = r.FormValue("sha256")
		if f, hdr, err := r.FormFile("flare"); err == nil {
			defer func() { _ = f.Close() }()
			gotFileName = hdr.Filename
			b, _ := io.ReadAll(f)
			gotFileBytes = int64(len(b))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"reference_id":"FLR-123"}`))
	}))
	defer ts.Close()

	u := flare.NewUploader(ts.URL, "tfk_id1", "tfs_secret1", 5*time.Second,
		flare.WithUploadHTTPClient(ts.Client()), flare.WithUploadPath("/intake"))
	res := writeTempArchive(t)

	resp, err := u.Upload(context.Background(), res, "INC-9", "host1")
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if resp.ReferenceID != "FLR-123" {
		t.Errorf("reference id = %q, want FLR-123", resp.ReferenceID)
	}
	if gotKeyID != "tfk_id1" || gotKeySecret != "tfs_secret1" {
		t.Errorf("auth headers not forwarded: id=%q secret=%q", gotKeyID, gotKeySecret)
	}
	if gotIncident != "INC-9" {
		t.Errorf("incident field = %q", gotIncident)
	}
	if gotSHA != "deadbeef" {
		t.Errorf("sha256 field = %q", gotSHA)
	}
	if gotFileName != "flare.zip" || gotFileBytes == 0 {
		t.Errorf("archive not uploaded: name=%q bytes=%d", gotFileName, gotFileBytes)
	}
}

func TestUpload_ServerError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer ts.Close()

	u := flare.NewUploader(ts.URL, "tfk", "tfs", 5*time.Second, flare.WithUploadHTTPClient(ts.Client()))
	if _, err := u.Upload(context.Background(), writeTempArchive(t), "", "h"); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

func TestUpload_MissingKey(t *testing.T) {
	u := flare.NewUploader("https://example.invalid", "", "", time.Second)
	if _, err := u.Upload(context.Background(), writeTempArchive(t), "", "h"); err == nil {
		t.Fatal("expected error when ingestion key is not configured")
	}
}

func TestParseUploadResponse_Shapes(t *testing.T) {
	cases := map[string]string{
		`{"reference_id":"A1"}`:          "A1",
		`{"id":"B2"}`:                    "B2",
		`{"data":{"reference_id":"C3"}}`: "C3",
		`{"data":{"flare_id":"D4"}}`:     "D4",
		`{"unrelated":true}`:             "",
		`not json`:                       "",
	}
	for body, want := range cases {
		got := flare.ParseUploadResponseForTest([]byte(body), 200)
		if got.ReferenceID != want {
			t.Errorf("flare.ParseUploadResponseForTest(%q) = %q, want %q", body, got.ReferenceID, want)
		}
	}
}
