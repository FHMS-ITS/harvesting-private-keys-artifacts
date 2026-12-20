package openintel

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/parquet-go/parquet-go"
)

func openFixture(t *testing.T) *parquet.File {
	t.Helper()
	f, err := os.Open("testdata_small.parquet")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		t.Fatalf("parquet.OpenFile: %v", err)
	}
	return pf
}

func TestForEachRow_VisitsEveryRowInOrder(t *testing.T) {
	pf := openFixture(t)

	rows := 0
	transitions := 0
	prev := ""
	first := true
	err := forEachRow(pf, func(r *Row) error {
		rows++
		if first || r.QueryName != prev {
			transitions++
			prev = r.QueryName
			first = false
		}
		return nil
	})
	if err != nil {
		t.Fatalf("forEachRow: %v", err)
	}
	if int64(rows) != pf.NumRows() {
		t.Errorf("visited %d rows, file has %d", rows, pf.NumRows())
	}
	if transitions != 162 {
		t.Errorf("query_name runs = %d, want 162 (fixture is contiguous)", transitions)
	}
	t.Logf("rows=%d query_name runs=%d", rows, transitions)
}

func TestForEachRow_PropagatesCallbackError(t *testing.T) {
	pf := openFixture(t)

	sentinel := errors.New("stop here")
	calls := 0
	err := forEachRow(pf, func(*Row) error {
		calls++
		if calls == 3 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
	if calls != 3 {
		t.Errorf("callback ran %d times, want 3 (should stop on error)", calls)
	}
}

func readAllRows(t *testing.T, pf *parquet.File) []Row {
	t.Helper()
	r := parquet.NewGenericReader[Row](pf)
	defer r.Close()
	var out []Row
	buf := make([]Row, readBatch)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("readAllRows: %v", err)
		}
	}
	return out
}

func groupByQueryName(rows []Row) [][]Row {
	idx := map[string]int{}
	var blocks [][]Row
	for i := range rows {
		qn := rows[i].QueryName
		j, ok := idx[qn]
		if !ok {
			j = len(blocks)
			idx[qn] = j
			blocks = append(blocks, nil)
		}
		blocks[j] = append(blocks[j], rows[i])
	}
	return blocks
}

func writeTempParquet(t *testing.T, rows []Row) *parquet.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rows.parquet")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := parquet.NewGenericWriter[Row](f)
	if _, err := w.Write(rows); err != nil {
		t.Fatalf("write parquet: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rf.Close() })
	st, err := rf.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(rf, st.Size())
	if err != nil {
		t.Fatalf("open parquet: %v", err)
	}
	return pf
}
