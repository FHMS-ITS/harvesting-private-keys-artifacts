package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type RepositoryList []Repository

type Repository struct {
	Id       int64  `json:"id"`
	NodeId   string `json:"node_id"`
	FullName string `json:"full_name"`
	Fork     bool   `json:"fork"`
}

type GithubClient struct {
	token       string
	http        *http.Client
	maxAttempts int
	now         func() time.Time
	sleep       func(ctx context.Context, d time.Duration) error
}

func NewGithubClient(token string) *GithubClient {
	return &GithubClient{
		token:       token,
		http:        &http.Client{Timeout: 60 * time.Second},
		maxAttempts: 8,
		now:         time.Now,
		sleep:       sleepCtx,
	}
}

func (c *GithubClient) ListRepositoriesSince(ctx context.Context, since int64) (RepositoryList, error) {
	requestUrl, err := url.Parse("https://api.github.com/repositories")
	if err != nil {
		return nil, fmt.Errorf("parse repositories URL: %w", err)
	}
	if since >= 0 {
		q := requestUrl.Query()
		q.Set("since", strconv.FormatInt(since, 10))
		requestUrl.RawQuery = q.Encode()
	}

	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestUrl.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("create repositories request: %w", err)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

		resp, err := c.http.Do(req)
		if err != nil {
			if attempt+1 >= c.maxAttempts {
				return nil, fmt.Errorf("github request failed after %d attempts: %w", c.maxAttempts, err)
			}
			log.Printf("github request error (attempt %d): %v; backing off", attempt, err)
			if serr := c.sleep(ctx, defaultBackoff(attempt)); serr != nil {
				return nil, serr
			}
			continue
		}

		if resp.StatusCode == http.StatusOK {
			repos := RepositoryList{}
			decErr := json.NewDecoder(resp.Body).Decode(&repos)
			_ = resp.Body.Close()
			if decErr != nil {
				return nil, fmt.Errorf("decode repositories page: %w", decErr)
			}
			return repos, nil
		}

		delay, isRateLimit := rateLimitWait(resp.StatusCode, resp.Header, c.now())
		_ = resp.Body.Close()
		if isRateLimit {
			log.Printf("github rate limited (status %d); sleeping %s", resp.StatusCode, delay)
			if serr := c.sleep(ctx, delay); serr != nil {
				return nil, serr
			}
			continue
		}
		if resp.StatusCode >= 500 && attempt+1 < c.maxAttempts {
			log.Printf("github server error %d (attempt %d); backing off", resp.StatusCode, attempt)
			if serr := c.sleep(ctx, defaultBackoff(attempt)); serr != nil {
				return nil, serr
			}
			continue
		}
		return nil, fmt.Errorf("github repositories request returned status %d", resp.StatusCode)
	}
}

func rateLimitWait(statusCode int, header http.Header, now time.Time) (time.Duration, bool) {
	if statusCode != http.StatusForbidden && statusCode != http.StatusTooManyRequests {
		return 0, false
	}
	if ra := header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			return clampRateLimitDelay(time.Duration(secs) * time.Second), true
		}
	}
	if header.Get("X-RateLimit-Remaining") == "0" {
		if reset := header.Get("X-RateLimit-Reset"); reset != "" {
			if epoch, err := strconv.ParseInt(reset, 10, 64); err == nil {
				d := time.Unix(epoch, 0).Sub(now)
				if d < 0 {
					d = 0
				}
				return clampRateLimitDelay(d), true
			}
		}
	}
	return 0, false
}

func clampRateLimitDelay(d time.Duration) time.Duration {
	const (
		floor = 1 * time.Second
		ceil  = 1 * time.Hour
	)
	if d < floor {
		return floor
	}
	if d > ceil {
		return ceil
	}
	return d
}
