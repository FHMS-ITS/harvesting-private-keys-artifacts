package openintel

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/parquet-go/parquet-go"
	"github.com/zmap/dns"
)

type DropReason int

const (
	DropNoDNSKEY DropReason = iota
	DropKeytagMiss
	DropVerifyFailed
	DropReconstruct
	DropMissingRRset
	DropUnsupportedType
	DropDeferredNSEC
	DropDeferredNSEC3
	DropUnsupportedDNSKEYAlgo
)

type dropKey struct {
	typ    string
	reason DropReason
}

type Stats struct {
	TotalECCRRSIG   int
	Submitted       int
	Deduped         int
	SubmittedByType map[string]int
	SubmittedByAlgo map[int32]int
	DroppedByReason map[DropReason]int
	DroppedByType   map[dropKey]int

	DNSKEYIndexedByAlgo  map[int32]int
	DNSKEYSkippedNonECC  int
	DNSKEYReconstructErr int
}

func newStats() Stats {
	return Stats{
		SubmittedByType:     map[string]int{},
		SubmittedByAlgo:     map[int32]int{},
		DroppedByReason:     map[DropReason]int{},
		DroppedByType:       map[dropKey]int{},
		DNSKEYIndexedByAlgo: map[int32]int{},
	}
}

func (s *Stats) merge(o Stats) {
	s.TotalECCRRSIG += o.TotalECCRRSIG
	s.Submitted += o.Submitted
	s.Deduped += o.Deduped
	s.DNSKEYSkippedNonECC += o.DNSKEYSkippedNonECC
	s.DNSKEYReconstructErr += o.DNSKEYReconstructErr
	for k, v := range o.SubmittedByType {
		s.SubmittedByType[k] += v
	}
	for k, v := range o.SubmittedByAlgo {
		s.SubmittedByAlgo[k] += v
	}
	for k, v := range o.DroppedByReason {
		s.DroppedByReason[k] += v
	}
	for k, v := range o.DroppedByType {
		s.DroppedByType[k] += v
	}
	for k, v := range o.DNSKEYIndexedByAlgo {
		s.DNSKEYIndexedByAlgo[k] += v
	}
}

type engine struct {
	index map[string][]*dns.DNSKEY
	seen  map[[16]byte]struct{}
	onSig func(dns.SigResult, sigProvenance) error
	prog  *progress
	algos map[int32]bool
	stats Stats
}

func newEngine(onSig func(dns.SigResult, sigProvenance) error, dedup bool) *engine {
	e := &engine{
		index: map[string][]*dns.DNSKEY{},
		onSig: onSig,
		stats: newStats(),
	}
	if dedup {
		e.seen = map[[16]byte]struct{}{}
	}
	return e
}

func (e *engine) resetIndex() {
	e.index = map[string][]*dns.DNSKEY{}
}

func (e *engine) indexFile(ctx context.Context, pf *parquet.File) error {
	var rowsSeen int64
	return forEachDNSKEYRow(pf, func(dr *dnskeyRow) error {
		rowsSeen++
		if rowsSeen&0xFFFF == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if dr.ResponseType == "DNSKEY" {
			e.indexDNSKEYRow(dr)
		}
		return nil
	})
}

func (e *engine) verifyFile(ctx context.Context, pf *parquet.File) (Stats, error) {
	rrsets := map[rrsetKey][]dns.RR{}
	poison := map[rrsetKey]DropReason{}
	var rrsigs []Row
	var rowsSeen int64

	err := forEachRow(pf, func(r *Row) error {
		rowsSeen++
		switch {
		case r.ResponseType == "RRSIG":
			if isECCAlgorithm(r.RRSIGAlgorithm) && e.algoAllowed(r.RRSIGAlgorithm) {
				rrsigs = append(rrsigs, *r)
				e.stats.TotalECCRRSIG++
			}
		case r.ResponseType == "DNSKEY":
			e.addRecord(rrsets, poison, r)
		default:
			e.addRecord(rrsets, poison, r)
		}
		if rowsSeen&0xFFFF == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			e.prog.reading(rowsSeen, e.stats.TotalECCRRSIG)
		}
		return nil
	})
	if err != nil {
		return e.stats, err
	}

	e.prog.beginVerify(len(rrsigs))
	for i := range rrsigs {
		if i&0x3FFF == 0 {
			if err := ctx.Err(); err != nil {
				return e.stats, err
			}
			e.prog.verifying(i, len(rrsigs), e.stats.Submitted)
		}
		if err := e.processRRSIG(&rrsigs[i], rrsets, poison); err != nil {
			return e.stats, err
		}
	}
	return e.stats, nil
}

func (e *engine) run(ctx context.Context, pf *parquet.File) (Stats, error) {
	e.resetIndex()
	if err := e.indexFile(ctx, pf); err != nil {
		return e.stats, err
	}
	return e.verifyFile(ctx, pf)
}

func (e *engine) indexDNSKEYRow(dr *dnskeyRow) {
	k, err := buildDNSKEY(dns.Fqdn(dr.ResponseName), dns.TypeDNSKEY,
		dr.DNSKEYFlags, dr.DNSKEYProtocol, dr.DNSKEYAlgorithm,
		dr.DNSKEYEccX, dr.DNSKEYEccY, dr.DNSKEYEdDSAA)
	if err != nil {
		if errors.Is(err, errUnsupportedDNSKEYAlgo) {
			e.stats.DNSKEYSkippedNonECC++
		} else {
			e.stats.DNSKEYReconstructErr++
		}
		return
	}
	owner := canonicalName(dr.ResponseName)
	e.index[owner] = append(e.index[owner], k)
	e.stats.DNSKEYIndexedByAlgo[int32(k.Algorithm)]++
}

type rrsetKey struct {
	qname string
	name  string
	typ   string
}

func (e *engine) addRecord(rrsets map[rrsetKey][]dns.RR, poison map[rrsetKey]DropReason, r *Row) {
	key := rrsetKey{qname: canonicalName(r.QueryName), name: canonicalName(r.ResponseName), typ: r.ResponseType}
	rr, err := reconstructRR(*r)
	if err != nil {
		if _, seen := poison[key]; !seen {
			poison[key] = classifyReconstructErr(r.ResponseType, err)
		}
		return
	}
	rrsets[key] = append(rrsets[key], rr)
}

func (e *engine) processRRSIG(r *Row, rrsets map[rrsetKey][]dns.RR, poison map[rrsetKey]DropReason) error {
	tc := r.RRSIGTypeCovered

	var dk [16]byte
	if e.seen != nil {
		dk = dedupKey(r)
		if _, ok := e.seen[dk]; ok {
			e.stats.Deduped++
			return nil
		}
	}

	key := rrsetKey{qname: canonicalName(r.QueryName), name: canonicalName(r.ResponseName), typ: tc}
	set := rrsets[key]
	if len(set) == 0 {
		if reason, ok := poison[key]; ok {
			e.drop(reason, tc)
		} else {
			e.drop(DropMissingRRset, tc)
		}
		return nil
	}
	if reason, ok := poison[key]; ok {
		e.drop(reason, tc)
		return nil
	}

	sigs, err := candidateSignatures(*r)
	if err != nil {
		e.drop(DropReconstruct, tc)
		return nil
	}
	primary := sigs[0]
	for _, rr := range set {
		rr.Header().Ttl = primary.OrigTtl
	}

	keys := e.index[canonicalName(primary.SignerName)]
	if len(keys) == 0 {
		e.drop(DropNoDNSKEY, tc)
		return nil
	}
	var candKeys []*dns.DNSKEY
	seenPub := map[string]struct{}{}
	for _, k := range keys {
		if k.KeyTag() != primary.KeyTag {
			continue
		}
		if _, dup := seenPub[k.PublicKey]; dup {
			continue
		}
		seenPub[k.PublicKey] = struct{}{}
		candKeys = append(candKeys, k)
	}
	if len(candKeys) == 0 {
		e.drop(DropKeytagMiss, tc)
		return nil
	}

	var accepted dns.SigResult
	nVerified := 0
	for _, k := range candKeys {
		for _, sig := range sigs {
			if sr, ok := e.verify(sig, k, set); ok {
				accepted = sr
				nVerified++
			}
		}
	}
	if nVerified == 0 {
		e.drop(DropVerifyFailed, tc)
		return nil
	}
	if nVerified > 1 {
		return fmt.Errorf("processRRSIG: %d candidate signatures verified for %s type %s key_tag %d — ambiguous R/S reading, refusing to guess",
			nVerified, r.RRSIGSignerName, tc, r.RRSIGKeyTag)
	}
	if err := e.onSig(accepted, sigProvenance{name: r.ResponseName, typeCovered: r.RRSIGTypeCovered}); err != nil {
		return err
	}
	e.stats.Submitted++
	e.stats.SubmittedByType[r.RRSIGTypeCovered]++
	e.stats.SubmittedByAlgo[r.RRSIGAlgorithm]++
	if e.seen != nil {
		e.seen[dk] = struct{}{}
	}
	return nil
}

func dedupKey(r *Row) [16]byte {
	h := sha256.New()
	h.Write([]byte(canonicalName(r.RRSIGSignerName)))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(int(r.RRSIGKeyTag))))
	h.Write([]byte{0})
	h.Write([]byte(r.RRSIGSignature))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (e *engine) verify(sig *dns.RRSIG, k *dns.DNSKEY, set []dns.RR) (dns.SigResult, bool) {
	sr, got, err := sig.VerifyCollect(k, set)
	if err == nil && got {
		return sr, true
	}
	return dns.SigResult{}, false
}

func (e *engine) drop(reason DropReason, coveredType string) {
	e.stats.DroppedByReason[reason]++
	e.stats.DroppedByType[dropKey{typ: coveredType, reason: reason}]++
}

func classifyReconstructErr(respType string, err error) DropReason {
	switch {
	case errors.Is(err, errUnsupportedDNSKEYAlgo):
		return DropUnsupportedDNSKEYAlgo
	case errors.Is(err, errUnsupportedType):
		switch respType {
		case "NSEC":
			return DropDeferredNSEC
		case "NSEC3":
			return DropDeferredNSEC3
		default:
			return DropUnsupportedType
		}
	default:
		return DropReconstruct
	}
}

func (e *engine) algoAllowed(alg int32) bool {
	if e.algos == nil {
		return true
	}
	return e.algos[alg]
}

func isECCAlgorithm(alg int32) bool {
	switch alg {
	case 13, 14, 15, 16:
		return true
	default:
		return false
	}
}

func canonicalName(s string) string {
	return strings.ToLower(dns.Fqdn(s))
}
