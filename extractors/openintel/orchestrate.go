package openintel

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/parquet-go/parquet-go"
	"golang.org/x/sync/errgroup"
)

type RunConfig struct {
	DataDir     string
	StateDir    string
	Dedup       bool
	Parallelism int
	Algos       map[int32]bool
	NewSink     func() (SubmitSink, error)
	Progress    io.Writer
}

func (c RunConfig) validate() error {
	if c.DataDir == "" {
		return fmt.Errorf("RunConfig: DataDir required")
	}
	if c.StateDir == "" {
		return fmt.Errorf("RunConfig: StateDir required")
	}
	if c.Parallelism < 1 {
		return fmt.Errorf("RunConfig: Parallelism must be >= 1, got %d", c.Parallelism)
	}
	if c.NewSink == nil {
		return fmt.Errorf("RunConfig: NewSink required")
	}
	return nil
}

type localFile struct {
	relPath string
	absPath string
	size    int64
	modNano int64
}

func Run(ctx context.Context, cfg RunConfig) (Stats, error) {
	if err := cfg.validate(); err != nil {
		return Stats{}, err
	}
	if err := ctx.Err(); err != nil {
		return Stats{}, err
	}
	info, err := os.Stat(cfg.DataDir)
	if err != nil {
		return Stats{}, fmt.Errorf("Run: data dir: %w", err)
	}
	if !info.IsDir() {
		return Stats{}, fmt.Errorf("Run: data dir %q is not a directory", cfg.DataDir)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return Stats{}, fmt.Errorf("Run: state dir: %w", err)
	}

	prog := newProgressState(cfg.Progress, time.Now())

	files, err := discoverLocal(cfg.DataDir)
	if err != nil {
		return Stats{}, err
	}

	groups, err := groupByDir(cfg.StateDir, files)
	if err != nil {
		return Stats{}, err
	}
	var todoFiles, skipped int
	var todoBytes int64
	var pending []fileGroup
	for _, g := range groups {
		skipped += len(g.all) - len(g.pending)
		if len(g.pending) == 0 {
			continue
		}
		todoFiles += len(g.pending)
		for _, f := range g.pending {
			todoBytes += f.size
		}
		pending = append(pending, g)
	}
	prog.root().discovered(todoFiles, todoBytes, skipped)

	if len(pending) == 0 {
		return newStats(), nil
	}

	workers := cfg.Parallelism
	if workers > len(pending) {
		workers = len(pending)
	}

	groupCh := make(chan fileGroup, len(pending))
	for _, g := range pending {
		groupCh <- g
	}
	close(groupCh)

	g, ectx := errgroup.WithContext(ctx)
	perWorker := make([]Stats, workers)
	for i := 0; i < workers; i++ {
		i := i
		g.Go(func() error {
			sink, err := cfg.NewSink()
			if err != nil {
				return fmt.Errorf("worker %d: new sink: %w", i, err)
			}
			submitter := newSubmitter(ectx, sink, defaultMaxSigsPerBundle)
			eng := newEngine(submitter.onSig, cfg.Dedup)
			eng.algos = cfg.Algos
			eng.prog = prog.newWorkerProgress(i+1, cfg.Parallelism)

			for grp := range groupCh {
				if err := ectx.Err(); err != nil {
					return err
				}
				eng.resetIndex()
				if err := indexGroup(ectx, eng, grp.all); err != nil {
					return err
				}
				for _, f := range grp.pending {
					if err := ectx.Err(); err != nil {
						return err
					}
					if err := processFile(ectx, eng, submitter, cfg.StateDir, f); err != nil {
						return err
					}
					eng.prog.verified(f.relPath, eng.stats)
				}
			}
			if err := submitter.close(); err != nil {
				return fmt.Errorf("worker %d: close: %w", i, err)
			}
			perWorker[i] = eng.stats
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return Stats{}, err
	}

	merged := newStats()
	for _, s := range perWorker {
		merged.merge(s)
	}
	return merged, nil
}

type fileGroup struct {
	dir     string
	all     []localFile
	pending []localFile
}

func groupByDir(stateDir string, files []localFile) ([]fileGroup, error) {
	var groups []fileGroup
	idx := map[string]int{}
	for _, f := range files {
		dir := filepath.Dir(f.relPath)
		gi, ok := idx[dir]
		if !ok {
			gi = len(groups)
			idx[dir] = gi
			groups = append(groups, fileGroup{dir: dir})
		}
		groups[gi].all = append(groups[gi].all, f)
		done, err := isDone(stateDir, f)
		if err != nil {
			return nil, fmt.Errorf("groupByDir: read done-marker: %w", err)
		}
		if !done {
			groups[gi].pending = append(groups[gi].pending, f)
		}
	}
	return groups, nil
}

func indexGroup(ctx context.Context, eng *engine, files []localFile) error {
	for _, f := range files {
		pf, closeFn, err := openParquetFile(f.absPath)
		if err != nil {
			return fmt.Errorf("indexGroup: open %q: %w", f.relPath, err)
		}
		err = eng.indexFile(ctx, pf)
		closeFn()
		if err != nil {
			return fmt.Errorf("indexGroup: index %q: %w", f.relPath, err)
		}
	}
	return nil
}

func discoverLocal(dataDir string) ([]localFile, error) {
	var out []localFile
	err := filepath.WalkDir(dataDir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".parquet") {
			return nil
		}
		fi, err := de.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dataDir, p)
		if err != nil {
			return err
		}
		out = append(out, localFile{
			relPath: rel,
			absPath: p,
			size:    fi.Size(),
			modNano: fi.ModTime().UnixNano(),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("discoverLocal: walk %q: %w", dataDir, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].relPath < out[j].relPath })
	return out, nil
}

func processFile(ctx context.Context, eng *engine, submitter *submitter, stateDir string, f localFile) error {
	pf, closeFn, err := openParquetFile(f.absPath)
	if err != nil {
		return fmt.Errorf("processFile: open %q: %w", f.relPath, err)
	}
	eng.prog.beginFile(f.relPath, pf.NumRows())
	if _, err := eng.verifyFile(ctx, pf); err != nil {
		closeFn()
		return fmt.Errorf("processFile: verify %q: %w", f.relPath, err)
	}
	closeFn()

	if err := submitter.checkpoint(); err != nil {
		return fmt.Errorf("processFile: checkpoint %q: %w", f.relPath, err)
	}
	if err := writeDoneMarker(stateDir, f); err != nil {
		return fmt.Errorf("processFile: mark done %q: %w", f.relPath, err)
	}
	return nil
}

func openParquetFile(path string) (*parquet.File, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if err := requireFdnsSchema(pf, path); err != nil {
		f.Close()
		return nil, nil, err
	}
	return pf, func() { f.Close() }, nil
}

var requiredFdnsColumns = []string{
	"response_type",
	"rrsig_signature",
	"dnskey_pk_eccgost_x",
	"dnskey_pk_eddsa_a",
}

func requireFdnsSchema(pf *parquet.File, path string) error {
	present := make(map[string]struct{})
	for _, fld := range pf.Schema().Fields() {
		present[fld.Name()] = struct{}{}
	}
	var missing []string
	for _, c := range requiredFdnsColumns {
		if _, ok := present[c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("openParquetFile: %q is not an OpenINTEL fdns file: missing required column(s) [%s] — refusing to process (an incompatible dataset such as rrsig_observations_summary must not be silently skipped and marked done)",
			path, strings.Join(missing, ", "))
	}
	return nil
}

func flattenRel(rel string) string {
	return strings.ReplaceAll(filepath.ToSlash(rel), "/", "_")
}

func doneMarkerPath(stateDir, relPath string) string {
	return filepath.Join(stateDir, flattenRel(relPath)+".done")
}

func markerContent(f localFile) string {
	return fmt.Sprintf("%d-%d", f.size, f.modNano)
}

func isDone(stateDir string, f localFile) (bool, error) {
	b, err := os.ReadFile(doneMarkerPath(stateDir, f.relPath))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) == markerContent(f), nil
}

func writeDoneMarker(stateDir string, f localFile) error {
	return os.WriteFile(doneMarkerPath(stateDir, f.relPath), []byte(markerContent(f)), 0o644)
}
