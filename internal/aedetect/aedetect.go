package aedetect

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

	"bn/internal/ingest/worker"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	"bn/internal/trivialcheck"
	"bn/internal/validate"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const DatasetSchema = "bn.ae.e2-dataset/v1"

const maxLineBytes = 16 << 20

type Source struct {
	Name       string `json:"name"`
	Normalized bool   `json:"normalized"`
}

type Key struct {
	ID     string
	Source Source
	Bundle *v1.Bundle
}

type Dataset struct {
	SHA256         string
	Seed           int64
	ConfigSHA256   string
	SmallNonceBits int
	Keys           []Key
}

type datasetHeader struct {
	Schema         string   `json:"schema"`
	Seed           *int64   `json:"seed"`
	Subset         string   `json:"subset"`
	ConfigSHA256   string   `json:"config_sha256"`
	SmallNonceBits int      `json:"small_nonce_bits"`
	Sources        []Source `json:"sources"`
	Keys           int      `json:"keys"`
}

type datasetSig struct {
	R              string            `json:"r"`
	S              string            `json:"s"`
	MsgHash        string            `json:"msg_hash"`
	Metadata       map[string]string `json:"metadata"`
	EddsaNonceHash string            `json:"eddsa_nonce_hash"`
}

type datasetKey struct {
	KeyID      string       `json:"key_id"`
	Curve      string       `json:"curve"`
	Algo       string       `json:"algo"`
	Source     string       `json:"source"`
	Pubkey     string       `json:"pubkey"`
	Signatures []datasetSig `json:"signatures"`
}

func decodeStrict(line []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data after JSON object")
	}
	return nil
}

func ParseCurve(name string) (v1.Curve, error) {
	c, ok := v1.Curve_value["CURVE_"+name]
	if !ok || v1.Curve(c) == v1.Curve_CURVE_UNSPECIFIED {
		return 0, fmt.Errorf("unknown curve %q", name)
	}
	return v1.Curve(c), nil
}

func ParseAlgo(name string) (v1.Algo, error) {
	a, ok := v1.Algo_value["ALGO_"+name]
	if !ok || v1.Algo(a) == v1.Algo_ALGO_UNSPECIFIED {
		return 0, fmt.Errorf("unknown algo %q", name)
	}
	return v1.Algo(a), nil
}

func decodeHex(field, s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return b, nil
}

func buildBundle(k datasetKey) (*v1.Bundle, error) {
	curve, err := ParseCurve(k.Curve)
	if err != nil {
		return nil, err
	}
	algo, err := ParseAlgo(k.Algo)
	if err != nil {
		return nil, err
	}
	pub, err := decodeHex("pubkey", k.Pubkey)
	if err != nil {
		return nil, err
	}
	sigs := make([]*v1.Signature, len(k.Signatures))
	for i, s := range k.Signatures {
		r, err := decodeHex(fmt.Sprintf("signature %d r", i), s.R)
		if err != nil {
			return nil, err
		}
		sv, err := decodeHex(fmt.Sprintf("signature %d s", i), s.S)
		if err != nil {
			return nil, err
		}
		h, err := decodeHex(fmt.Sprintf("signature %d msg_hash", i), s.MsgHash)
		if err != nil {
			return nil, err
		}
		sig := &v1.Signature{R: r, S: sv, MsgHash: h, Metadata: s.Metadata}
		if s.EddsaNonceHash != "" {
			if sig.EddsaNonceHash, err = hex.DecodeString(s.EddsaNonceHash); err != nil {
				return nil, fmt.Errorf("signature %d eddsa_nonce_hash: %w", i, err)
			}
		}
		sigs[i] = sig
	}
	return &v1.Bundle{Pubkey: pub, Curve: curve, Algo: algo, Source: k.Source, Signatures: sigs}, nil
}

func LoadDataset(path string) (*Dataset, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read dataset %s: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 1<<20), maxLineBytes)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("dataset %s: read header: %w", path, err)
		}
		return nil, fmt.Errorf("dataset %s: empty file", path)
	}
	var hdr datasetHeader
	if err := decodeStrict(sc.Bytes(), &hdr); err != nil {
		return nil, fmt.Errorf("dataset %s: header: %w", path, err)
	}
	if hdr.Schema != DatasetSchema {
		return nil, fmt.Errorf("dataset %s: schema %q, want %q", path, hdr.Schema, DatasetSchema)
	}
	if hdr.Seed == nil {
		return nil, fmt.Errorf("dataset %s: header seed is required", path)
	}
	if hdr.ConfigSHA256 == "" {
		return nil, fmt.Errorf("dataset %s: header config_sha256 is required", path)
	}
	if hdr.SmallNonceBits <= 0 {
		return nil, fmt.Errorf("dataset %s: header small_nonce_bits must be > 0", path)
	}
	if hdr.Keys <= 0 {
		return nil, fmt.Errorf("dataset %s: header keys must be > 0", path)
	}
	sources := make(map[string]Source, len(hdr.Sources))
	for _, s := range hdr.Sources {
		if s.Name == "" {
			return nil, fmt.Errorf("dataset %s: header source with empty name", path)
		}
		if _, dup := sources[s.Name]; dup {
			return nil, fmt.Errorf("dataset %s: duplicate header source %q", path, s.Name)
		}
		sources[s.Name] = s
	}
	ds := &Dataset{
		SHA256:         hex.EncodeToString(sum[:]),
		Seed:           *hdr.Seed,
		ConfigSHA256:   hdr.ConfigSHA256,
		SmallNonceBits: hdr.SmallNonceBits,
	}
	ids := make(map[string]struct{}, hdr.Keys)
	pubs := make(map[string]string, hdr.Keys)
	line := 1
	for sc.Scan() {
		line++
		var k datasetKey
		if err := decodeStrict(sc.Bytes(), &k); err != nil {
			return nil, fmt.Errorf("dataset %s line %d: %w", path, line, err)
		}
		if k.KeyID == "" {
			return nil, fmt.Errorf("dataset %s line %d: key_id is required", path, line)
		}
		if _, dup := ids[k.KeyID]; dup {
			return nil, fmt.Errorf("dataset %s line %d: duplicate key_id %q", path, line, k.KeyID)
		}
		ids[k.KeyID] = struct{}{}
		src, ok := sources[k.Source]
		if !ok {
			return nil, fmt.Errorf("dataset %s line %d: key %s: source %q not declared in the header", path, line, k.KeyID, k.Source)
		}
		b, err := buildBundle(k)
		if err != nil {
			return nil, fmt.Errorf("dataset %s line %d: key %s: %w", path, line, k.KeyID, err)
		}
		if err := validate.Full(b, true); err != nil {
			return nil, fmt.Errorf("dataset %s line %d: key %s: API boundary: %w", path, line, k.KeyID, err)
		}
		if err := validate.Structural(b); err != nil {
			return nil, fmt.Errorf("dataset %s line %d: key %s: queue boundary: %w", path, line, k.KeyID, err)
		}
		pk := fmt.Sprintf("%d/%d/%x", b.Curve, b.Algo, b.Pubkey)
		if other, dup := pubs[pk]; dup {
			return nil, fmt.Errorf("dataset %s line %d: key %s: pubkey already used by key %s", path, line, k.KeyID, other)
		}
		pubs[pk] = k.KeyID
		ds.Keys = append(ds.Keys, Key{ID: k.KeyID, Source: src, Bundle: b})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("dataset %s: read: %w", path, err)
	}
	if len(ds.Keys) != hdr.Keys {
		return nil, fmt.Errorf("dataset %s: header declares %d keys, file has %d", path, hdr.Keys, len(ds.Keys))
	}
	return ds, nil
}

func (ds *Dataset) Curves() []v1.Curve {
	seen := make(map[v1.Curve]struct{})
	var out []v1.Curve
	for _, k := range ds.Keys {
		if _, ok := seen[k.Bundle.Curve]; ok {
			continue
		}
		seen[k.Bundle.Curve] = struct{}{}
		out = append(out, k.Bundle.Curve)
	}
	return out
}

const maxComponentNodes = 4096

var seedBudget = reuse.InlineSeedBudget

type Finding struct {
	KeyID      string
	Detector   string
	PrivateKey []byte
}

type Summary struct {
	Keys                 int `json:"keys"`
	Signatures           int `json:"signatures"`
	BloomProbeHits       int `json:"bloom_probe_hits"`
	BloomConfirmed       int `json:"bloom_confirmed"`
	ReuseComponents      int `json:"reuse_components"`
	ReuseStuck           int `json:"reuse_stuck"`
	ReuseSkippedTooLarge int `json:"reuse_skipped_too_large"`
}

func ingestDetector(c pgstore.RecoveryCause) (string, error) {
	switch c {
	case pgstore.CauseKEqualD:
		return "ingest/k_eq_d", nil
	case pgstore.CauseNonceIsHash:
		return "ingest/k_eq_h", nil
	case pgstore.CauseKEqualQx:
		return "ingest/k_eq_qx", nil
	case pgstore.CauseKEqualQy:
		return "ingest/k_eq_qy", nil
	case pgstore.CauseDupNonce:
		return "ingest/dup_nonce", nil
	default:
		return "", fmt.Errorf("ingest check returned unexpected recovery cause %d", c)
	}
}

func reuseDetector(c pgstore.RecoveryCause) (string, error) {
	switch c {
	case pgstore.CauseDupNonce:
		return "reuse/dup_nonce", nil
	case pgstore.CauseSharedNonce:
		return "reuse/shared_nonce", nil
	default:
		return "", fmt.Errorf("reuse solve returned unexpected recovery cause %d", c)
	}
}

func DetectAlgebraic(ds *Dataset, b *Blooms, reuseDeadline time.Duration, log *slog.Logger) ([]Finding, Summary, error) {
	if reuseDeadline <= 0 {
		return nil, Summary{}, fmt.Errorf("reuse deadline must be > 0")
	}
	sum := Summary{Keys: len(ds.Keys)}
	store := &pgstore.Store{}
	store.UseSmallNonceBloom(
		func(c int16, r []byte) bool {
			hit := b.Probe(c, r)
			if hit {
				sum.BloomProbeHits++
			}
			return hit
		},
		func(c int16, r []byte) (uint64, bool, error) {
			k, found, err := b.Confirm(c, r)
			if found {
				sum.BloomConfirmed++
			}
			return k, found, err
		},
	)
	store.UseSmallNonceRecovery(smallnonce.RecoverFunc())

	var out []Finding
	known := make(map[string][]byte)
	for _, k := range ds.Keys {
		bd := k.Bundle
		sum.Signatures += len(bd.Signatures)
		eng, ok := trivialcheck.EngineFor(bd.Curve, bd.Algo, k.Source.Normalized)
		if !ok {
			return nil, Summary{}, fmt.Errorf("key %s: no trivialcheck engine for curve %s algo %s", k.ID, bd.Curve, bd.Algo)
		}
		recs, err := worker.AEDetectAtIngest(eng, bd.Pubkey, bd.Signatures)
		if err != nil {
			return nil, Summary{}, fmt.Errorf("key %s: ingest checks: %w", k.ID, err)
		}
		for _, r := range recs {
			det, err := ingestDetector(r.Cause)
			if err != nil {
				return nil, Summary{}, fmt.Errorf("key %s: %w", k.ID, err)
			}
			out = append(out, Finding{KeyID: k.ID, Detector: det, PrivateKey: r.Priv})
			if _, ok := known[k.ID]; !ok {
				known[k.ID] = r.Priv
			}
		}
		sigs := make([]pgstore.SigInsert, len(bd.Signatures))
		for i, s := range bd.Signatures {
			sigs[i] = pgstore.SigInsert{R: s.R, S: s.S, MsgHash: s.MsgHash, IngestSeq: int64(i)}
		}
		priv, _, err := store.AEInlineSmallNonce(pgstore.IngestUpdate{
			Pubkey:     bd.Pubkey,
			Source:     k.Source.Name,
			Curve:      bd.Curve,
			Algo:       bd.Algo,
			Normalized: k.Source.Normalized,
			Sigs:       sigs,
		})
		if err != nil {
			return nil, Summary{}, fmt.Errorf("key %s: inline small nonce: %w", k.ID, err)
		}
		if priv != nil {
			out = append(out, Finding{KeyID: k.ID, Detector: "ingest/small_nonce", PrivateKey: priv})
			if _, ok := known[k.ID]; !ok {
				known[k.ID] = priv
			}
		}
	}

	pubIdx, err := pubkeyIndex(ds)
	if err != nil {
		return nil, Summary{}, err
	}
	comps := BuildReuseComponents(ds, known)
	sum.ReuseComponents = len(comps)
	for ci, members := range comps {
		budget := seedBudget
		budget.Deadline = time.Now().Add(reuseDeadline)
		_, recs, stats, err := reuse.AESolveComponent(members, maxComponentNodes, budget, log)
		if err != nil {
			return nil, Summary{}, fmt.Errorf("reuse component %d (%d keys): %w", ci, componentKeyCount(members), err)
		}
		sum.ReuseStuck += stats.Stuck
		sum.ReuseSkippedTooLarge += stats.SkippedTooLarge
		for _, r := range recs {
			det, err := reuseDetector(r.Cause)
			if err != nil {
				return nil, Summary{}, fmt.Errorf("reuse component %d: %w", ci, err)
			}
			i, ok := pubIdx[string(r.Pubkey)]
			if !ok {
				return nil, Summary{}, fmt.Errorf("reuse component %d recovered pubkey %x that is not in the dataset", ci, r.Pubkey)
			}
			out = append(out, Finding{KeyID: ds.Keys[i].ID, Detector: det, PrivateKey: r.Privkey})
		}
	}
	if sum.ReuseStuck > 0 || sum.ReuseSkippedTooLarge > 0 {
		return out, sum, fmt.Errorf("reuse solver left work undone: stuck=%d skipped_too_large=%d", sum.ReuseStuck, sum.ReuseSkippedTooLarge)
	}
	return out, sum, nil
}

type loadedBloom struct {
	filter  *smallbloom.Filter
	confirm smallbloom.Confirmer
}

type Blooms struct {
	loaded map[int16]loadedBloom
}

func OpenBlooms(dir string, curves []v1.Curve, maxBits int, fp float64, log *slog.Logger) (*Blooms, error) {
	names := make(map[int16]string)
	for _, sc := range smallbloom.SupportedCurves() {
		names[sc.Curve] = sc.Name
	}
	b := &Blooms{loaded: make(map[int16]loadedBloom, len(curves))}
	for _, c := range curves {
		name, ok := names[int16(c)]
		if !ok {
			return nil, errors.Join(fmt.Errorf("curve %s has no small-nonce Bloom support", c), b.Close())
		}
		path := filepath.Join(dir, name+".bloom")
		filter, err := smallbloom.OpenExisting(smallbloom.Params{Curve: int16(c), MaxBits: maxBits, FP: fp, Path: path}, log)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("open small-nonce bloom %s: %w", path, err), b.Close())
		}
		confirm, err := smallbloom.NewConfirmer(int16(c), maxBits)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("small-nonce confirmer for %s: %w", name, err), filter.Close(), b.Close())
		}
		b.loaded[int16(c)] = loadedBloom{filter: filter, confirm: confirm}
	}
	return b, nil
}

func (b *Blooms) Probe(curve int16, r []byte) bool {
	lb, ok := b.loaded[curve]
	return ok && lb.filter.MayContainTwoSided(r)
}

func (b *Blooms) Confirm(curve int16, r []byte) (uint64, bool, error) {
	lb, ok := b.loaded[curve]
	if !ok {
		return 0, false, fmt.Errorf("small-nonce confirm invoked for curve %d with no loaded filter", curve)
	}
	return lb.confirm.Resolve(r)
}

func (b *Blooms) Close() error {
	var errs []error
	for c, lb := range b.loaded {
		if err := lb.filter.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close bloom for curve %d: %w", c, err))
		}
	}
	b.loaded = nil
	return errors.Join(errs...)
}

type nonceKey struct {
	curve int16
	r     string
}

type unionFind struct{ parent []int }

func (u *unionFind) find(x int) int {
	for u.parent[x] != x {
		u.parent[x] = u.parent[u.parent[x]]
		x = u.parent[x]
	}
	return x
}

func (u *unionFind) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[rb] = ra
	}
}

func BuildReuseComponents(ds *Dataset, known map[string][]byte) [][]pgstore.ReuseMember {
	counts := make(map[nonceKey]int)
	for _, k := range ds.Keys {
		for _, s := range k.Bundle.Signatures {
			counts[nonceKey{int16(k.Bundle.Curve), string(s.R)}]++
		}
	}
	nonceIdx := make(map[nonceKey]int)
	for nk, c := range counts {
		if c >= 2 {
			nonceIdx[nk] = len(ds.Keys) + len(nonceIdx)
		}
	}
	uf := &unionFind{parent: make([]int, len(ds.Keys)+len(nonceIdx))}
	for i := range uf.parent {
		uf.parent[i] = i
	}
	for i, k := range ds.Keys {
		for _, s := range k.Bundle.Signatures {
			if n, ok := nonceIdx[nonceKey{int16(k.Bundle.Curve), string(s.R)}]; ok {
				uf.union(i, n)
			}
		}
	}
	order := make(map[int]int)
	var comps [][]pgstore.ReuseMember
	for i, k := range ds.Keys {
		b := k.Bundle
		for _, s := range b.Signatures {
			n, ok := nonceIdx[nonceKey{int16(b.Curve), string(s.R)}]
			if !ok {
				continue
			}
			root := uf.find(n)
			ci, seen := order[root]
			if !seen {
				ci = len(comps)
				order[root] = ci
				comps = append(comps, nil)
			}
			comps[ci] = append(comps[ci], pgstore.ReuseMember{
				Curve:      int16(b.Curve),
				Algo:       int16(b.Algo),
				Normalized: k.Source.Normalized,
				R:          s.R,
				S:          s.S,
				MsgHash:    s.MsgHash,
				KeyID:      int64(i + 1),
				Pubkey:     b.Pubkey,
				Source:     k.Source.Name,
				KnownPriv:  known[k.ID],
			})
		}
	}
	return comps
}

func componentKeyCount(members []pgstore.ReuseMember) int {
	keys := make(map[int64]struct{})
	for _, m := range members {
		keys[m.KeyID] = struct{}{}
	}
	return len(keys)
}

func pubkeyIndex(ds *Dataset) (map[string]int, error) {
	idx := make(map[string]int, len(ds.Keys))
	for i, k := range ds.Keys {
		pk := string(k.Bundle.Pubkey)
		if _, dup := idx[pk]; dup {
			return nil, fmt.Errorf("pubkey %x appears on two dataset keys", k.Bundle.Pubkey)
		}
		idx[pk] = i
	}
	return idx, nil
}

type KeyJobs struct {
	KeyID       string
	LadderCells int
	LadderJobs  int
	Batch       []byte
}

func jobID(keyID string, count int) []byte {
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], uint32(count))
	h := sha256.Sum256(append([]byte(keyID), cnt[:]...))
	return h[:16]
}

func PlanLattice(ds *Dataset, cfg *params.Config) ([]KeyJobs, error) {
	if cfg == nil {
		return nil, fmt.Errorf("plan lattice: nil config")
	}
	store := &pgstore.Store{}
	store.UseConfigScheduler(cfg)
	out := make([]KeyJobs, 0, len(ds.Keys))
	for i, k := range ds.Keys {
		b := k.Bundle
		crosses, err := store.AEFormulaCrosses(b.Curve, b.Algo, k.Source.Name, k.Source.Normalized, int64(len(b.Signatures)))
		if err != nil {
			return nil, fmt.Errorf("key %s: crosses: %w", k.ID, err)
		}
		kj := KeyJobs{KeyID: k.ID, LadderJobs: len(crosses)}
		if len(crosses) == 0 {
			out = append(out, kj)
			continue
		}
		batch := &v1.AttackJobBatch{Jobs: make([]*v1.AttackJob, 0, len(crosses))}
		prev := 0
		for _, c := range crosses {
			if c.SignatureCount <= prev {
				return nil, fmt.Errorf("key %s: crosses not strictly ascending by count (%d after %d)", k.ID, c.SignatureCount, prev)
			}
			prev = c.SignatureCount
			if c.SignatureCount > len(b.Signatures) {
				return nil, fmt.Errorf("key %s: cross at count %d exceeds the key's %d signatures", k.ID, c.SignatureCount, len(b.Signatures))
			}
			oldest := make([]pgstore.SigRow, c.SignatureCount)
			for j, s := range b.Signatures[:c.SignatureCount] {
				oldest[j] = pgstore.SigRow{R: s.R, S: s.S, MsgHash: s.MsgHash}
			}
			job, err := pgstore.AEBuildEmbeddedOldestJob(b.Pubkey, b.Curve, b.Algo, k.Source.Name, c.Params, oldest, int64(i+1))
			if err != nil {
				return nil, fmt.Errorf("key %s: build job at count %d: %w", k.ID, c.SignatureCount, err)
			}
			job.JobId = jobID(k.ID, c.SignatureCount)
			batch.Jobs = append(batch.Jobs, job)
			kj.LadderCells += len(c.Params)
		}
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
		if err != nil {
			return nil, fmt.Errorf("key %s: marshal batch: %w", k.ID, err)
		}
		kj.Batch = raw
		out = append(out, kj)
	}
	return out, nil
}
