package corpus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const ManifestSchema = "bn.verify-case-manifest/v1"

type ManifestEntry struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type Manifest struct {
	Schema      string          `json:"schema"`
	Description string          `json:"description"`
	ExpectTotal int             `json:"expect_total"`
	Exclude     []ManifestEntry `json:"exclude"`
}

type manifestFile struct {
	Schema      string           `json:"schema"`
	Description string           `json:"description"`
	ExpectTotal int              `json:"expect_total"`
	Exclude     *[]ManifestEntry `json:"exclude"`
}

func LoadManifest(path string) (Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read case manifest: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f manifestFile
	if err := dec.Decode(&f); err != nil {
		return Manifest{}, fmt.Errorf("parse case manifest %s: %w", path, err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("case manifest %s: trailing data after the JSON object", path)
	}
	if f.Schema != ManifestSchema {
		return Manifest{}, fmt.Errorf("case manifest %s: schema %q, want %q", path, f.Schema, ManifestSchema)
	}
	if f.ExpectTotal < 1 {
		return Manifest{}, fmt.Errorf("case manifest %s: expect_total %d, want >= 1", path, f.ExpectTotal)
	}
	if f.Exclude == nil {
		return Manifest{}, fmt.Errorf("case manifest %s: missing \"exclude\" (use [] for none)", path)
	}
	seen := make(map[string]struct{}, len(*f.Exclude))
	for i, e := range *f.Exclude {
		if e.ID == "" {
			return Manifest{}, fmt.Errorf("case manifest %s: exclude[%d] has an empty id", path, i)
		}
		if e.Reason == "" {
			return Manifest{}, fmt.Errorf("case manifest %s: exclude %q has an empty reason", path, e.ID)
		}
		if _, dup := seen[e.ID]; dup {
			return Manifest{}, fmt.Errorf("case manifest %s: exclude %q listed twice", path, e.ID)
		}
		seen[e.ID] = struct{}{}
	}
	return Manifest{
		Schema:      f.Schema,
		Description: f.Description,
		ExpectTotal: f.ExpectTotal,
		Exclude:     *f.Exclude,
	}, nil
}

func (m Manifest) Apply(cases []*v1.VerifyCase) ([]*v1.VerifyCase, error) {
	excluded := make(map[string]bool, len(m.Exclude))
	for _, e := range m.Exclude {
		excluded[e.ID] = false
	}
	selected := make([]*v1.VerifyCase, 0, len(cases))
	for _, c := range cases {
		if _, ok := excluded[c.GetId()]; ok {
			excluded[c.GetId()] = true
			continue
		}
		selected = append(selected, c)
	}
	for _, e := range m.Exclude {
		if !excluded[e.ID] {
			return nil, fmt.Errorf("case manifest excludes %q, which is not in the corpus", e.ID)
		}
	}
	if len(selected) != m.ExpectTotal {
		return nil, fmt.Errorf("case manifest selects %d of %d cases, expect_total is %d",
			len(selected), len(cases), m.ExpectTotal)
	}
	return selected, nil
}

func SelectIDs(selected []*v1.VerifyCase, ids []string) ([]*v1.VerifyCase, error) {
	if len(ids) == 0 {
		return nil, errors.New("SelectIDs: no case ids given")
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		if _, dup := want[id]; dup {
			return nil, fmt.Errorf("case id %q given twice", id)
		}
		want[id] = false
	}
	out := make([]*v1.VerifyCase, 0, len(ids))
	for _, c := range selected {
		if _, ok := want[c.GetId()]; ok {
			want[c.GetId()] = true
			out = append(out, c)
		}
	}
	for _, id := range ids {
		if !want[id] {
			return nil, fmt.Errorf("case id %q is not in the manifest selection", id)
		}
	}
	return out, nil
}
