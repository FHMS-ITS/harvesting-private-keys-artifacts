package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"producer"
)

const (
	simpleAcceptHeader    = "application/vnd.pypi.simple.v1+json"
	integrityAcceptHeader = "application/vnd.pypi.integrity.v1+json"
)

type simpleIndex struct {
	Projects []struct {
		Name string `json:"name"`
	} `json:"projects"`
}

type simpleProject struct {
	Files []struct {
		Filename   string `json:"filename"`
		Provenance string `json:"provenance"`
		UploadTime string `json:"upload-time"`
	} `json:"files"`
}

type provenanceDoc struct {
	AttestationBundles []struct {
		Attestations []attestation `json:"attestations"`
	} `json:"attestation_bundles"`
}

type crawlStats struct {
	projects            int
	filesWithProvenance int
	attestations        int
	skippedNonECDSA     int
	dropped             int
	bundles             int
	signatures          int
}

type crawlConfig struct {
	indexURL   string
	httpClient *http.Client
	rateLimit  time.Duration
	stateDir   string
	maxSigs    int
	sink       producer.SubmitSink
	logw       io.Writer
}

func runCrawl(ctx context.Context, cfg crawlConfig) (crawlStats, error) {
	var stats crawlStats

	var prog Progress
	if cfg.stateDir != "" {
		loaded, ok, err := LoadProgress(cfg.stateDir)
		if err != nil {
			return stats, err
		}
		if ok {
			prog = loaded
		}
	}

	var index simpleIndex
	if err := cfg.getJSON(ctx, cfg.indexURL+"/simple/", simpleAcceptHeader, &index); err != nil {
		return stats, fmt.Errorf("runCrawl: fetch index: %w", err)
	}
	projects := make([]string, len(index.Projects))
	for i, p := range index.Projects {
		projects[i] = p.Name
	}
	projects = resumeAfter(projects, prog.LastProject)

	buf := producer.NewPubkeyBuffer(cfg.maxSigs, 0, func(b *bnv1.Bundle) error {
		if err := cfg.sink.Submit(ctx, b); err != nil {
			return fmt.Errorf("submit bundle (%d sigs): %w", len(b.Signatures), err)
		}
		stats.bundles++
		stats.signatures += len(b.Signatures)
		return nil
	})

	for _, project := range projects {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		if err := cfg.processProject(ctx, project, buf, &stats); err != nil {
			return stats, err
		}
		stats.projects++

		if err := buf.FlushAll(); err != nil {
			return stats, err
		}
		if cfg.stateDir != "" {
			prog.Version = progressVersion
			prog.LastProject = project
			if err := WriteProgress(cfg.stateDir, prog); err != nil {
				return stats, err
			}
		}
	}

	if err := buf.FlushAll(); err != nil {
		return stats, err
	}
	if err := cfg.sink.Close(); err != nil {
		return stats, fmt.Errorf("runCrawl: close sink: %w", err)
	}
	return stats, nil
}

func (cfg crawlConfig) processProject(ctx context.Context, project string, buf *producer.PubkeyBuffer, stats *crawlStats) error {
	var proj simpleProject
	url := cfg.indexURL + "/simple/" + project + "/"
	if err := cfg.getJSON(ctx, url, simpleAcceptHeader, &proj); err != nil {
		return fmt.Errorf("processProject %s: %w", project, err)
	}
	for _, f := range proj.Files {
		if f.Provenance == "" {
			continue
		}
		stats.filesWithProvenance++
		if err := cfg.processProvenance(ctx, project, f.Filename, f.Provenance, f.UploadTime, buf, stats); err != nil {
			return err
		}
	}
	return nil
}

func (cfg crawlConfig) processProvenance(ctx context.Context, project, filename, provURL, uploadTime string, buf *producer.PubkeyBuffer, stats *crawlStats) error {
	var doc provenanceDoc
	if err := cfg.getJSON(ctx, provURL, integrityAcceptHeader, &doc); err != nil {
		return fmt.Errorf("processProvenance %s/%s: %w", project, filename, err)
	}
	version, err := versionFromProvenanceURL(provURL)
	if err != nil {
		return fmt.Errorf("processProvenance %s/%s: %w", project, filename, err)
	}
	artifact := project + "/" + version + "/" + filename

	var ts int64
	if uploadTime != "" {
		parsed, perr := time.Parse(time.RFC3339, uploadTime)
		if perr != nil {
			fmt.Fprintf(cfg.logw, "pypi_extractor: %s: unparseable upload-time %q, omitting ts: %v\n", artifact, uploadTime, perr)
		} else {
			ts = parsed.Unix()
		}
	}

	for _, bundle := range doc.AttestationBundles {
		for _, att := range bundle.Attestations {
			stats.attestations++
			entry, ok, err := extractAttestation(att, artifact, ts)
			if err != nil {
				stats.dropped++
				fmt.Fprintf(cfg.logw, "pypi_extractor: %s: dropped: %v\n", artifact, err)
				continue
			}
			if !ok {
				stats.skippedNonECDSA++
				continue
			}
			if err := buf.Add(time.Time{}, entry); err != nil {
				return fmt.Errorf("processProvenance %s: %w", artifact, err)
			}
		}
	}
	return nil
}

func (cfg crawlConfig) getJSON(ctx context.Context, url, accept string, target any) error {
	if cfg.rateLimit > 0 {
		select {
		case <-time.After(cfg.rateLimit):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("getJSON: build request %s: %w", url, err)
	}
	req.Header.Set("Accept", accept)
	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("getJSON: GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("getJSON: GET %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return fmt.Errorf("getJSON: decode %s: %w", url, err)
	}
	return nil
}

func versionFromProvenanceURL(provURL string) (string, error) {
	segs := strings.Split(strings.Trim(provURL, "/"), "/")
	for i, s := range segs {
		if s == "integrity" && i+4 < len(segs) && segs[i+4] == "provenance" {
			return segs[i+2], nil
		}
	}
	return "", fmt.Errorf("versionFromProvenanceURL: %q does not match .../integrity/{project}/{version}/{filename}/provenance", provURL)
}
