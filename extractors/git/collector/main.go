package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

func Rmdir(path string) error {
	if _, err := os.Stat(path); err == nil {
		if err = os.RemoveAll(path); err != nil {
			return fmt.Errorf("failed to cleanup %s: %w", path, err)
		}
	}
	return nil
}

func Mkdir(path string) error {
	if err := os.Mkdir(path, 0o755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("failed to create local workspace: %w", err)
	}
	return nil
}

type cloneAction int

const (
	cloneRetry cloneAction = iota
	cloneCorrupt
	cloneFatal
)

func classifyCloneError(out string) cloneAction {
	switch {
	case strings.Contains(out, "ERROR: There is a problem with this repository on disk."),
		strings.Contains(out, "aborting due to possible repository corruption"),
		strings.Contains(out, "could not read Username"),
		strings.Contains(out, "remote did not send all necessary objects"):
		return cloneCorrupt
	case strings.Contains(out, "Connection timed out"),
		strings.Contains(out, "Could not resolve host"),
		strings.Contains(out, "unexpected disconnect"),
		strings.Contains(out, "Error in the HTTP2 framing layer"),
		strings.Contains(out, "HTTP/2 stream"),
		strings.Contains(out, "HTTP 408"),
		strings.Contains(out, "gnutls_handshake() failed"):
		return cloneRetry
	default:
		return cloneFatal
	}
}

func sendRepo(ctx context.Context, ch chan<- *RepoEntry, e *RepoEntry) bool {
	select {
	case ch <- e:
		return true
	case <-ctx.Done():
		return false
	}
}

func reportErr(ctx context.Context, errChan chan<- error, err error) {
	select {
	case errChan <- err:
	case <-ctx.Done():
	}
}

type cloneFunc func(fullName, workdir string) (string, error)

func cloneRepos(ctx context.Context, db *DbStore, cloneChan chan *RepoEntry, processChan chan<- *RepoEntry, errChan chan<- error, clone cloneFunc, workdir string) {
	for {
		var entry *RepoEntry
		select {
		case <-ctx.Done():
			return
		case entry = <-cloneChan:
		}
		if entry == nil {
			continue
		}
		repoPath := GetRepositoryPath(workdir, entry.FullName)
		_ = Rmdir(repoPath)
		out, err := clone(entry.FullName, workdir)
		if err == nil {
			if merr := db.MarkCloned(ctx, entry.Id); merr != nil {
				_ = Rmdir(repoPath)
				reportErr(ctx, errChan, fmt.Errorf("mark %s cloned: %w", entry.FullName, merr))
				return
			}
			log.Printf("cloned %s", entry.FullName)
			if !sendRepo(ctx, processChan, entry) {
				return
			}
			continue
		}
		_ = Rmdir(repoPath)
		switch classifyCloneError(out) {
		case cloneCorrupt:
			log.Printf("skipping %s: remote-side clone failure", entry.FullName)
			if merr := db.MarkCorrupted(ctx, entry.Id); merr != nil {
				reportErr(ctx, errChan, fmt.Errorf("mark %s corrupted: %w", entry.FullName, merr))
				return
			}
		case cloneRetry:
			log.Printf("retrying %s: transient clone failure", entry.FullName)
			if !sendRepo(ctx, cloneChan, entry) {
				return
			}
		case cloneFatal:
			reportErr(ctx, errChan, fmt.Errorf("clone %s: %w (output: %s)", entry.FullName, err, strings.TrimSpace(out)))
			return
		}
	}
}

func processRepos(ctx context.Context, db *DbStore, processChan <-chan *RepoEntry, errChan chan<- error, workdir string, keepCloned bool) {
	for {
		var entry *RepoEntry
		select {
		case <-ctx.Done():
			return
		case entry = <-processChan:
		}
		if entry == nil {
			continue
		}
		repoPath := GetRepositoryPath(workdir, entry.FullName)
		signed, commitCount, err := ReadSignedCommitsRaw(repoPath)
		if err != nil {
			reportErr(ctx, errChan, fmt.Errorf("scrape %s: %w", entry.FullName, err))
			return
		}
		if err = db.InsertSignedCommits(ctx, entry.Id, signed); err != nil {
			reportErr(ctx, errChan, fmt.Errorf("insert commits for %s: %w", entry.FullName, err))
			return
		}
		if err = db.MarkCompleted(ctx, entry.Id, commitCount, len(signed)); err != nil {
			reportErr(ctx, errChan, fmt.Errorf("mark %s completed: %w", entry.FullName, err))
			return
		}
		log.Printf("processed %s: %d commits, %d signed", entry.FullName, commitCount, len(signed))
		if !keepCloned {
			if err = Rmdir(repoPath); err != nil {
				reportErr(ctx, errChan, fmt.Errorf("cleanup %s: %w", entry.FullName, err))
				return
			}
		}
	}
}

func gatherRepos(ctx context.Context, db *DbStore, client *GithubClient, cloneChan chan<- *RepoEntry, errChan chan<- error) {
	since, err := db.GetLastRepoId(ctx)
	if err != nil {
		reportErr(ctx, errChan, fmt.Errorf("get last repo id: %w", err))
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		log.Printf("requesting repositories since id %d", since)
		repos, lerr := client.ListRepositoriesSince(ctx, since)
		if lerr != nil {
			reportErr(ctx, errChan, fmt.Errorf("list repositories since %d: %w", since, lerr))
			return
		}
		if len(repos) == 0 {
			log.Print("github returned no more repositories; gatherer done")
			return
		}
		inserted, ierr := db.InsertRepos(ctx, repos)
		if ierr != nil {
			reportErr(ctx, errChan, fmt.Errorf("insert repositories: %w", ierr))
			return
		}
		since = repos[len(repos)-1].Id
		log.Printf("gathered %d repositories (%d new); cursor now %d", len(repos), len(inserted), since)
		for _, repo := range inserted {
			if !sendRepo(ctx, cloneChan, repo) {
				return
			}
		}
	}
}

func main() {
	cloneWorkers := flagInt("CLONE_WORKERS", 8)
	processWorkers := flagInt("PROCESS_WORKERS", 8)
	workdir := flagStr("WORKDIR", "./repos")
	keepCloned := flagBool("KEEP_CLONED", false)

	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		log.Fatal("GITHUB_TOKEN environment variable not set")
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL environment variable not set")
	}

	if err := Mkdir(workdir); err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db := NewDbStore()
	if err := db.Open(ctx, dsn); err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()
	if err := db.CreateTables(ctx); err != nil {
		log.Fatalf("create tables: %v", err)
	}

	cloneChan := make(chan *RepoEntry, 1000)
	processChan := make(chan *RepoEntry, 1000)
	errChan := make(chan error, 1)

	var wg sync.WaitGroup
	for range cloneWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cloneRepos(ctx, db, cloneChan, processChan, errChan, CloneCommitsFromGithub, workdir)
		}()
	}
	for range processWorkers {
		wg.Add(1)
		go func() { defer wg.Done(); processRepos(ctx, db, processChan, errChan, workdir, keepCloned) }()
	}

	if err := enqueueResume(ctx, db, cloneChan, processChan, &wg); err != nil {
		stop()
		wg.Wait()
		log.Fatalf("resume: %v", err)
	}

	wg.Add(1)
	go func() { defer wg.Done(); gatherRepos(ctx, db, NewGithubClient(token), cloneChan, errChan) }()

	select {
	case err := <-errChan:
		stop()
		wg.Wait()
		log.Fatalf("collector aborted: %v", err)
	case <-ctx.Done():
		log.Print("interrupt received; draining workers")
		wg.Wait()
	}
}

func enqueueResume(ctx context.Context, db *DbStore, cloneChan, processChan chan<- *RepoEntry, wg *sync.WaitGroup) error {
	uncloned, err := db.GetUnclonedRepos(ctx)
	if err != nil {
		return err
	}
	unscraped, err := db.GetUnscrapedRepos(ctx)
	if err != nil {
		return err
	}
	log.Printf("resume: %d uncloned, %d unscraped repositories", len(uncloned), len(unscraped))
	wg.Add(2)
	go func() {
		defer wg.Done()
		for _, r := range uncloned {
			if !sendRepo(ctx, cloneChan, r) {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for _, r := range unscraped {
			if !sendRepo(ctx, processChan, r) {
				return
			}
		}
	}()
	return nil
}
