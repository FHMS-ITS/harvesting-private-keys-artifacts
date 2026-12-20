package backfill

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/vmihailenco/msgpack/v5"

	"bn/internal/skipset"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type SkipSetArgs struct {
	From  []string
	Curve v1.Curve
	Out   string
}

type SkipSetSummary struct {
	FilesRead        int
	Records          int64
	Signatures       int64
	MalformedRecords int64
	UniqueSignatures int
	OutPath          string
	OutBytes         int64
}

func validateSkipSetArgs(args SkipSetArgs) error {
	if len(args.From) == 0 {
		return errors.New("--from is required (one or more msgpack files)")
	}
	for _, f := range args.From {
		if f == "" {
			return errors.New("--from contains an empty path")
		}
	}
	if args.Curve == v1.Curve_CURVE_UNSPECIFIED {
		return errors.New("--curve is required (CURVE_UNSPECIFIED rejected)")
	}
	if args.Out == "" {
		return errors.New("--out is required")
	}
	return nil
}

func BuildSkipSet(ctx context.Context, args SkipSetArgs, log *slog.Logger) (SkipSetSummary, error) {
	if err := validateSkipSetArgs(args); err != nil {
		return SkipSetSummary{}, err
	}
	builder := skipset.NewSetBuilder()
	summary := SkipSetSummary{OutPath: args.Out}

	for _, path := range args.From {
		if err := foldFileIntoSet(ctx, path, args.Curve, builder, &summary, log); err != nil {
			return SkipSetSummary{}, err
		}
		summary.FilesRead++
	}

	if summary.Records > 0 && summary.Signatures == 0 {
		return SkipSetSummary{}, fmt.Errorf(
			"build-skip-set: %d records but 0 valid signatures — msgpack field encoding drift? refusing to write an empty set",
			summary.Records)
	}

	unique, err := writeSetFile(args.Out, builder)
	if err != nil {
		return SkipSetSummary{}, err
	}
	summary.UniqueSignatures = unique

	info, err := os.Stat(args.Out)
	if err != nil {
		return SkipSetSummary{}, fmt.Errorf("stat %s: %w", args.Out, err)
	}
	summary.OutBytes = info.Size()

	log.Info("skip-set build complete",
		"out", args.Out,
		"files", summary.FilesRead,
		"records", summary.Records,
		"signatures", summary.Signatures,
		"unique", summary.UniqueSignatures,
		"malformed_records", summary.MalformedRecords,
		"bytes", summary.OutBytes,
	)
	return summary, nil
}

func foldFileIntoSet(
	ctx context.Context,
	path string,
	curve v1.Curve,
	builder *skipset.SetBuilder,
	summary *SkipSetSummary,
	log *slog.Logger,
) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	cr := &countingReader{r: f}
	dec := msgpack.NewDecoder(bufio.NewReaderSize(cr, 16<<20))
	prog := newProgressTracker(info.Size(), log)

	for offset := 0; ; offset++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var record MsgpackRecord
		if err := dec.Decode(&record); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("decode %s record %d: %w", path, offset, err)
		}
		summary.Records++
		ids, ok := recordIdentities(record, curve)
		if !ok {
			summary.MalformedRecords++
			continue
		}
		for _, id := range ids {
			builder.Add(id)
		}
		summary.Signatures += int64(len(ids))
		prog.report(cr.n, int(summary.Records))
	}
	return nil
}

func recordIdentities(record MsgpackRecord, curve v1.Curve) ([][16]byte, bool) {
	if len(record.Q) == 0 || len(record.Sig) == 0 {
		return nil, false
	}
	q := compressPubkey(record.Q, curve)
	ids := make([][16]byte, 0, len(record.Sig))
	for _, sig := range record.Sig {
		id, err := skipset.IdentityHash(q, sig.R, sig.H)
		if err != nil {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func writeSetFile(out string, builder *skipset.SetBuilder) (count int, err error) {
	f, err := os.Create(out)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", out, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", out, cerr)
		}
	}()
	w := bufio.NewWriterSize(f, 16<<20)
	count, err = builder.WriteSorted(w)
	if err != nil {
		return 0, err
	}
	if err := w.Flush(); err != nil {
		return 0, fmt.Errorf("flush %s: %w", out, err)
	}
	return count, nil
}
