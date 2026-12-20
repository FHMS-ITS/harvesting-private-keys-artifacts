package skipset

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
)

const (
	Magic            = "BNSKIP01"
	Version   uint32 = 1
	HeaderLen        = 24
)

type SetBuilder struct {
	ids [][identityWidth]byte
}

func NewSetBuilder() *SetBuilder {
	return &SetBuilder{}
}

func (b *SetBuilder) Add(id [identityWidth]byte) {
	b.ids = append(b.ids, id)
}

func (b *SetBuilder) WriteSorted(w io.Writer) (int, error) {
	slices.SortFunc(b.ids, func(x, y [identityWidth]byte) int {
		return bytes.Compare(x[:], y[:])
	})
	b.ids = slices.CompactFunc(b.ids, func(x, y [identityWidth]byte) bool {
		return x == y
	})
	count := len(b.ids)

	var header [HeaderLen]byte
	copy(header[0:8], Magic)
	binary.LittleEndian.PutUint32(header[8:12], Version)
	binary.LittleEndian.PutUint32(header[12:16], identityWidth)
	binary.LittleEndian.PutUint64(header[16:24], uint64(count))
	if _, err := w.Write(header[:]); err != nil {
		return 0, fmt.Errorf("skipset: write header: %w", err)
	}
	for _, id := range b.ids {
		if _, err := w.Write(id[:]); err != nil {
			return 0, fmt.Errorf("skipset: write body: %w", err)
		}
	}
	return count, nil
}

func ReadSet(r io.Reader) ([][identityWidth]byte, error) {
	var header [HeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("skipset: read header: %w", err)
	}
	if string(header[0:8]) != Magic {
		return nil, fmt.Errorf("skipset: bad magic %q, want %q", header[0:8], Magic)
	}
	if v := binary.LittleEndian.Uint32(header[8:12]); v != Version {
		return nil, fmt.Errorf("skipset: unsupported version %d, want %d", v, Version)
	}
	if w := binary.LittleEndian.Uint32(header[12:16]); w != identityWidth {
		return nil, fmt.Errorf("skipset: entry width %d, want %d", w, identityWidth)
	}
	count := binary.LittleEndian.Uint64(header[16:24])
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("skipset: read body: %w", err)
	}
	if len(body)%identityWidth != 0 {
		return nil, fmt.Errorf("skipset: body length %d not a multiple of entry width %d", len(body), identityWidth)
	}
	if uint64(len(body)/identityWidth) != count {
		return nil, fmt.Errorf("skipset: body has %d entries, header count %d", len(body)/identityWidth, count)
	}
	out := make([][identityWidth]byte, count)
	for i := range out {
		copy(out[i][:], body[i*identityWidth:(i+1)*identityWidth])
	}
	return out, nil
}
