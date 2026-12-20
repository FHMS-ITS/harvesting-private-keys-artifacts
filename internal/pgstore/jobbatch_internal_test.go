package pgstore

import (
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func normalJob(id string, sigCount int) *v1.AttackJob {
	return &v1.AttackJob{
		JobId:  []byte(id),
		Pubkey: []byte{0x02, 0x01},
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "ethereum",
		Params: []*v1.AttackParam{{
			BiasType:            v1.BiasType_BIAS_TYPE_ZERO,
			BiasPosition:        1,
			BiasSize:            8,
			SignatureCount:      int32(sigCount),
			Reduction:           "flatter",
			WindowOffsets:       []uint32{0},
			WindowIngestOffsets: []uint32{0},
		}},
		Signatures: []*v1.EmbeddedSig{{R: []byte{1}, S: []byte{2}, MsgHash: []byte{3}}},
	}
}

func sweepJob(id string, sigCount, windows int) *v1.AttackJob {
	offsets := make([]uint32, windows)
	for i := range offsets {
		offsets[i] = uint32(i)
	}
	j := normalJob(id, sigCount)
	j.Params[0].WindowOffsets = offsets
	j.Params[0].WindowIngestOffsets = offsets
	return j
}

func fatJob(id string, sigCount, numSigs, sigBytes int) *v1.AttackJob {
	j := normalJob(id, sigCount)
	sigs := make([]*v1.EmbeddedSig, numSigs)
	pad := make([]byte, sigBytes)
	for i := range sigs {
		sigs[i] = &v1.EmbeddedSig{R: pad, S: pad, MsgHash: pad}
	}
	j.Signatures = sigs
	return j
}

func decodeBatches(t *testing.T, envelopes [][]byte) [][]string {
	t.Helper()
	var groups [][]string
	for _, env := range envelopes {
		var b v1.AttackJobBatch
		if err := proto.Unmarshal(env, &b); err != nil {
			t.Fatalf("unmarshal AttackJobBatch: %v", err)
		}
		if len(b.Jobs) == 0 {
			t.Fatalf("packed an empty AttackJobBatch envelope")
		}
		ids := make([]string, len(b.Jobs))
		for i, j := range b.Jobs {
			ids[i] = string(j.JobId)
		}
		groups = append(groups, ids)
	}
	return groups
}

func TestPackJobsNilReturnsNoEnvelopes(t *testing.T) {
	out, err := PackJobs(nil, 32, 1<<62, 16<<20)
	if err != nil {
		t.Fatalf("PackJobs(nil): %v", err)
	}
	if out != nil {
		t.Fatalf("PackJobs(nil) = %v, want nil (no empty envelope)", out)
	}
}

func TestPackJobsCountBound(t *testing.T) {
	jobs := []*v1.AttackJob{
		normalJob("a", 4), normalJob("b", 4), normalJob("c", 4),
		normalJob("d", 4), normalJob("e", 4),
	}
	out, err := PackJobs(jobs, 2, 1<<62, 16<<20)
	if err != nil {
		t.Fatalf("PackJobs: %v", err)
	}
	got := decodeBatches(t, out)
	want := [][]string{{"a", "b"}, {"c", "d"}, {"e"}}
	if !equalGroups(got, want) {
		t.Fatalf("count-bound grouping = %v, want %v", got, want)
	}
}

func TestPackJobsComputeBound(t *testing.T) {
	each := costUs(10)
	jobs := []*v1.AttackJob{normalJob("a", 10), normalJob("b", 10), normalJob("c", 10)}
	out, err := PackJobs(jobs, 32, each*2+each/2, 16<<20)
	if err != nil {
		t.Fatalf("PackJobs: %v", err)
	}
	got := decodeBatches(t, out)
	want := [][]string{{"a", "b"}, {"c"}}
	if !equalGroups(got, want) {
		t.Fatalf("compute-bound grouping = %v, want %v", got, want)
	}
}

func TestPackJobsByteBound(t *testing.T) {
	jobs := []*v1.AttackJob{
		fatJob("a", 4, 10, 100), fatJob("b", 4, 10, 100), fatJob("c", 4, 10, 100),
	}
	out, err := PackJobs(jobs, 32, 1<<62, 5<<10)
	if err != nil {
		t.Fatalf("PackJobs: %v", err)
	}
	got := decodeBatches(t, out)
	want := [][]string{{"a"}, {"b"}, {"c"}}
	if !equalGroups(got, want) {
		t.Fatalf("byte-bound grouping = %v, want %v", got, want)
	}
}

func TestPackJobsLoneOverBudgetShipsAlone(t *testing.T) {
	big := sweepJob("big", 10, 1000)
	small := normalJob("small", 4)
	out, err := PackJobs([]*v1.AttackJob{big, small}, 32, costUs(10), 16<<20)
	if err != nil {
		t.Fatalf("PackJobs: %v", err)
	}
	got := decodeBatches(t, out)
	want := [][]string{{"big"}, {"small"}}
	if !equalGroups(got, want) {
		t.Fatalf("lone-over-budget grouping = %v, want %v", got, want)
	}
}

func TestEstimateJobUs(t *testing.T) {
	n := &v1.AttackJob{Params: []*v1.AttackParam{
		{SignatureCount: 4, WindowOffsets: []uint32{0}, WindowIngestOffsets: []uint32{0}},
		{SignatureCount: 6, WindowOffsets: []uint32{0}, WindowIngestOffsets: []uint32{0}},
	}}
	if got, want := estimateJobUs(n), costUs(4)+costUs(6); got != want {
		t.Fatalf("estimateJobUs(normal 2-param) = %d, want %d", got, want)
	}
	sw := sweepJob("s", 10, 7)
	if got, want := estimateJobUs(sw), costUs(10)*7; got != want {
		t.Fatalf("estimateJobUs(sweep 7-window) = %d, want %d", got, want)
	}
}

func equalGroups(a, b [][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if a[i][j] != b[i][j] {
				return false
			}
		}
	}
	return true
}
