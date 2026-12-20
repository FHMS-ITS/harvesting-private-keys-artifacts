package main

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"producer"
)

func pypiTestServer(t *testing.T, atts ...attestation) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)

	mux.HandleFunc("/simple/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/":
			writeJSON(t, w, map[string]any{"projects": []map[string]string{{"name": "proj"}}})
		case "/simple/proj/":
			writeJSON(t, w, map[string]any{"files": []map[string]string{
				{
					"filename":    "proj-1.0.tar.gz",
					"provenance":  srv.URL + "/integrity/proj/1.0/proj-1.0.tar.gz/provenance",
					"upload-time": "2024-06-05T12:00:00Z",
				},
				{"filename": "proj-1.0-noprov.whl"},
			}})
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/integrity/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, provenanceDoc{
			AttestationBundles: []struct {
				Attestations []attestation `json:"attestations"`
			}{{Attestations: atts}},
		})
	})
	t.Cleanup(srv.Close)
	return srv
}

func rsaAttestation(t *testing.T) attestation {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	att := attestation{}
	att.Envelope.Signature = base64.StdEncoding.EncodeToString([]byte("ignored"))
	att.Envelope.Statement = base64.StdEncoding.EncodeToString([]byte("ignored"))
	att.VerificationMaterial.Certificate = base64.StdEncoding.EncodeToString(selfSignedCert(t, &key.PublicKey, key))
	return att
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Fatal(err)
	}
}

func TestRunCrawl_endToEnd(t *testing.T) {
	att, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("statement"))
	srv := pypiTestServer(t, att)

	sink := &producer.RecordingSubmitSink{}
	var logw bytes.Buffer
	stats, err := runCrawl(context.Background(), crawlConfig{
		indexURL:   srv.URL,
		httpClient: srv.Client(),
		maxSigs:    100,
		sink:       sink,
		logw:       &logw,
	})
	if err != nil {
		t.Fatalf("runCrawl: %v", err)
	}
	if stats.projects != 1 || stats.filesWithProvenance != 1 || stats.attestations != 1 {
		t.Errorf("walk stats wrong: %+v", stats)
	}
	if stats.bundles != 1 || stats.signatures != 1 || stats.dropped != 0 || stats.skippedNonECDSA != 0 {
		t.Errorf("submit stats wrong: %+v", stats)
	}
	got := sink.Bundles()
	if len(got) != 1 {
		t.Fatalf("sink got %d bundles, want 1", len(got))
	}
	if got[0].Signatures[0].Metadata["artifact"] != "proj/1.0/proj-1.0.tar.gz" {
		t.Errorf("artifact = %q", got[0].Signatures[0].Metadata["artifact"])
	}
}

func TestRunCrawl_countsSkipsAndDrops(t *testing.T) {
	good, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("good"))
	tampered, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("orig"))
	tampered.Envelope.Statement = base64.StdEncoding.EncodeToString([]byte("tampered"))

	srv := pypiTestServer(t, good, rsaAttestation(t), rsaAttestation(t), tampered)
	sink := &producer.RecordingSubmitSink{}
	stats, err := runCrawl(context.Background(), crawlConfig{
		indexURL:   srv.URL,
		httpClient: srv.Client(),
		maxSigs:    100,
		sink:       sink,
		logw:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("runCrawl: %v", err)
	}
	if stats.attestations != 4 {
		t.Errorf("attestations = %d, want 4", stats.attestations)
	}
	if stats.skippedNonECDSA != 2 {
		t.Errorf("skippedNonECDSA = %d, want 2 (the RSA bundles)", stats.skippedNonECDSA)
	}
	if stats.dropped != 1 {
		t.Errorf("dropped = %d, want 1 (the verify-failure bundle)", stats.dropped)
	}
	if stats.bundles != 1 || stats.signatures != 1 || len(sink.Bundles()) != 1 {
		t.Errorf("only the good attestation should submit: bundles=%d signatures=%d sink=%d",
			stats.bundles, stats.signatures, len(sink.Bundles()))
	}
}

func TestRunCrawl_resumeSkipsCheckpointedProjects(t *testing.T) {
	att, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("s"))
	srv := pypiTestServer(t, att)
	stateDir := t.TempDir()

	if err := WriteProgress(stateDir, Progress{Version: progressVersion, LastProject: "proj"}); err != nil {
		t.Fatal(err)
	}
	sink := &producer.RecordingSubmitSink{}
	stats, err := runCrawl(context.Background(), crawlConfig{
		indexURL:   srv.URL,
		httpClient: srv.Client(),
		stateDir:   stateDir,
		maxSigs:    100,
		sink:       sink,
		logw:       &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("runCrawl: %v", err)
	}
	if stats.projects != 0 || stats.bundles != 0 {
		t.Errorf("checkpointed project should be skipped: %+v", stats)
	}
}

func TestRunCrawl_haltsOnIndexHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := runCrawl(context.Background(), crawlConfig{
		indexURL: srv.URL, httpClient: srv.Client(), maxSigs: 1, sink: &producer.RecordingSubmitSink{}, logw: &bytes.Buffer{},
	}); err == nil {
		t.Fatal("expected runCrawl to halt on a 500 from the index")
	}
}

func TestVersionFromProvenanceURL(t *testing.T) {
	good := "https://pypi.org/integrity/proj/1.2.3/proj-1.2.3.tar.gz/provenance"
	v, err := versionFromProvenanceURL(good)
	if err != nil || v != "1.2.3" {
		t.Fatalf("good URL: v=%q err=%v", v, err)
	}
	for _, bad := range []string{
		"https://pypi.org/simple/proj/",
		"https://example.com/integrity/proj",
		"/integrity/proj/1.0/file",
	} {
		if _, err := versionFromProvenanceURL(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if !strings.Contains(good, "integrity") {
		t.Fatal("fixture URL lost its integrity segment")
	}
}
