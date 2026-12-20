package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloneReposReEnqueuesTransientFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cloneChan := make(chan *RepoEntry, 4)
	processChan := make(chan *RepoEntry, 4)
	errChan := make(chan error, 1)
	cloneChan <- &RepoEntry{Id: 1, FullName: "octocat/repo"}

	var calls int32
	clone := func(fullName, workdir string) (string, error) {
		n := atomic.AddInt32(&calls, 1)
		if n >= 2 {
			cancel()
		}
		return "error: RPC failed; HTTP/2 stream 5 was reset", fmt.Errorf("clone failed")
	}
	cloneRepos(ctx, nil, cloneChan, processChan, errChan, clone, t.TempDir())

	if got := atomic.LoadInt32(&calls); got < 2 {
		t.Fatalf("expected the repo to be re-enqueued and retried (>=2 clone calls), got %d", got)
	}
	select {
	case err := <-errChan:
		t.Fatalf("a transient failure must not surface a fatal error: %v", err)
	default:
	}
}

func TestClassifyCloneError(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want cloneAction
	}{
		{"disk corruption", "fatal: ERROR: There is a problem with this repository on disk.", cloneCorrupt},
		{"repo corruption", "error: aborting due to possible repository corruption", cloneCorrupt},
		{"auth required", "fatal: could not read Username for 'https://github.com'", cloneCorrupt},
		{"missing objects", "fatal: remote did not send all necessary objects", cloneCorrupt},
		{"timeout", "fatal: unable to access: Connection timed out", cloneRetry},
		{"dns", "fatal: unable to access: Could not resolve host: github.com", cloneRetry},
		{"http2 framing", "error: RPC failed; Error in the HTTP2 framing layer", cloneRetry},
		{"http2 stream", "error: RPC failed; HTTP/2 stream 5 was reset", cloneRetry},
		{"http 408", "error: RPC failed; HTTP 408 curl 22", cloneRetry},
		{"gnutls", "fatal: unable to access: gnutls_handshake() failed", cloneRetry},
		{"unknown", "fatal: something nobody has seen before", cloneFatal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyCloneError(tc.out); got != tc.want {
				t.Fatalf("classifyCloneError(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

func TestRateLimitWait(t *testing.T) {
	now := time.Unix(1000, 0)

	t.Run("non-rate-limit status is fatal", func(t *testing.T) {
		_, retry := rateLimitWait(http.StatusInternalServerError, http.Header{}, now)
		if retry {
			t.Fatal("500 should not be treated as a rate limit")
		}
	})

	t.Run("403 without markers is fatal", func(t *testing.T) {
		_, retry := rateLimitWait(http.StatusForbidden, http.Header{}, now)
		if retry {
			t.Fatal("a bare 403 (auth/permission) must be fatal, not a rate limit")
		}
	})

	t.Run("Retry-After header", func(t *testing.T) {
		h := http.Header{"Retry-After": {"42"}}
		d, retry := rateLimitWait(http.StatusForbidden, h, now)
		if !retry || d != 42*time.Second {
			t.Fatalf("got (%v, %v), want (42s, true)", d, retry)
		}
	})

	t.Run("primary rate limit waits until reset", func(t *testing.T) {
		h := http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"1100"}}
		d, retry := rateLimitWait(http.StatusTooManyRequests, h, now)
		if !retry || d != 100*time.Second {
			t.Fatalf("got (%v, %v), want (100s, true)", d, retry)
		}
	})

	t.Run("reset in the past floors to 1s, not a busy loop", func(t *testing.T) {
		h := http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {"900"}}
		d, retry := rateLimitWait(http.StatusForbidden, h, now)
		if !retry || d != time.Second {
			t.Fatalf("got (%v, %v), want (1s, true)", d, retry)
		}
	})
}

func TestParseCatFileBatch(t *testing.T) {
	signed := []byte("tree 1111111111111111111111111111111111111111\n" +
		"author A U Thor <a@example.com> 1 +0000\n" +
		"committer A U Thor <a@example.com> 1 +0000\n" +
		"gpgsig -----BEGIN PGP SIGNATURE-----\n" +
		" abcd\n" +
		" -----END PGP SIGNATURE-----\n" +
		"\nsubject\n")
	unsigned := []byte("tree 2222222222222222222222222222222222222222\n" +
		"author A U Thor <a@example.com> 1 +0000\n" +
		"committer A U Thor <a@example.com> 1 +0000\n" +
		"\nplain commit\n")

	var stream bytes.Buffer
	writeObj := func(oid string, content []byte) {
		stream.WriteString(oid + " commit ")
		stream.WriteString(itoa(len(content)))
		stream.WriteByte('\n')
		stream.Write(content)
		stream.WriteByte('\n')
	}
	writeObj("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", signed)
	writeObj("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", unsigned)

	objs, err := parseCatFileBatch(stream.Bytes())
	if err != nil {
		t.Fatalf("parseCatFileBatch: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("got %d objects, want 2", len(objs))
	}
	if objs[0].Oid != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || objs[0].Type != "commit" {
		t.Fatalf("object 0 header wrong: %+v", objs[0])
	}
	if !bytes.Equal(objs[0].Content, signed) {
		t.Fatalf("object 0 content not preserved byte-for-byte")
	}
	if !commitHasSignature(objs[0].Content) {
		t.Fatal("signed commit not detected as signed")
	}
	if commitHasSignature(objs[1].Content) {
		t.Fatal("unsigned commit detected as signed")
	}
}

func TestParseCatFileBatchRejectsMalformed(t *testing.T) {
	cases := map[string][]byte{
		"no newline":    []byte("aaaa commit 5"),
		"bad size":      []byte("aaaa commit notanumber\n"),
		"truncated":     []byte("aaaa commit 100\nshort"),
		"missing field": []byte("aaaa commit\nx\n"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCatFileBatch(data); err == nil {
				t.Fatalf("expected error for %s, got nil", name)
			}
		})
	}
}

func TestCommitHasSignature(t *testing.T) {
	yes := [][]byte{
		[]byte("tree x\ncommitter y\ngpgsig -----BEGIN PGP SIGNATURE-----\n\nmsg"),
		[]byte("tree x\ncommitter y\ngpgsig-sha256 -----BEGIN PGP SIGNATURE-----\n\nmsg"),
		[]byte("gpgsig -----BEGIN SSH SIGNATURE-----\n\nmsg"),
	}
	for i, raw := range yes {
		if !commitHasSignature(raw) {
			t.Fatalf("case %d: expected signed", i)
		}
	}
	no := [][]byte{
		[]byte("tree x\nauthor a\ncommitter y\n\nplain message"),
		[]byte("tree x\ncommitter y\n\nthis commit mentions gpgsig in prose"),
	}
	for i, raw := range no {
		if commitHasSignature(raw) {
			t.Fatalf("case %d: expected unsigned", i)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
