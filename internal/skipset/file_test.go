package skipset

import (
	"bytes"
	"testing"
)

func id16(b byte) [16]byte {
	var x [16]byte
	for i := range x {
		x[i] = b
	}
	return x
}

func TestSetBuilderWriteReadRoundTrip(t *testing.T) {
	b := NewSetBuilder()
	b.Add(id16(0x03))
	b.Add(id16(0x01))
	b.Add(id16(0x03))
	b.Add(id16(0x02))

	var buf bytes.Buffer
	count, err := b.WriteSorted(&buf)
	if err != nil {
		t.Fatalf("WriteSorted: %v", err)
	}
	if count != 3 {
		t.Fatalf("unique count = %d, want 3", count)
	}

	got, err := ReadSet(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadSet: %v", err)
	}
	want := [][16]byte{id16(0x01), id16(0x02), id16(0x03)}
	if len(got) != len(want) {
		t.Fatalf("read %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d = %x, want %x", i, got[i], want[i])
		}
	}
}

func TestReadSetFailsLoud(t *testing.T) {
	var buf bytes.Buffer
	b := NewSetBuilder()
	b.Add(id16(0x01))
	b.Add(id16(0x02))
	if _, err := b.WriteSorted(&buf); err != nil {
		t.Fatalf("WriteSorted: %v", err)
	}
	valid := buf.Bytes()

	cases := map[string][]byte{
		"empty":          nil,
		"short header":   valid[:HeaderLen-1],
		"bad magic":      append([]byte("XXSKIP01"), valid[8:]...),
		"truncated body": valid[:len(valid)-1],
		"trailing byte":  append(bytes.Clone(valid), 0xff),
	}
	badWidth := bytes.Clone(valid)
	badWidth[12] = 15
	cases["bad entry width"] = badWidth
	badVer := bytes.Clone(valid)
	badVer[8] = 2
	cases["bad version"] = badVer

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadSet(bytes.NewReader(data)); err == nil {
				t.Fatalf("ReadSet(%s) = nil error, want fail-loud", name)
			}
		})
	}
}

func TestSetBuilderEmpty(t *testing.T) {
	var buf bytes.Buffer
	count, err := NewSetBuilder().WriteSorted(&buf)
	if err != nil {
		t.Fatalf("WriteSorted: %v", err)
	}
	if count != 0 {
		t.Fatalf("empty count = %d, want 0", count)
	}
	got, err := ReadSet(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadSet: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("read %d entries from empty set, want 0", len(got))
	}
}
