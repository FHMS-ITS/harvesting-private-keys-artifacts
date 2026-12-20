package openintel

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

func (r DropReason) String() string {
	switch r {
	case DropNoDNSKEY:
		return "no-dnskey-at-signer"
	case DropKeytagMiss:
		return "keytag-miss"
	case DropVerifyFailed:
		return "verify-failed"
	case DropReconstruct:
		return "reconstruction-error"
	case DropMissingRRset:
		return "missing-rrset"
	case DropUnsupportedType:
		return "unsupported-type"
	case DropDeferredNSEC:
		return "deferred-nsec"
	case DropDeferredNSEC3:
		return "deferred-nsec3"
	case DropUnsupportedDNSKEYAlgo:
		return "unsupported-dnskey-algo"
	default:
		return fmt.Sprintf("drop-reason-%d", int(r))
	}
}

func algoName(alg int32) string {
	switch alg {
	case 13:
		return "ecdsa-p256"
	case 14:
		return "ecdsa-p384"
	case 15:
		return "ed25519"
	case 16:
		return "ed448"
	default:
		return fmt.Sprintf("alg-%d", alg)
	}
}

func (s Stats) totalDropped() int {
	n := 0
	for _, v := range s.DroppedByReason {
		n += v
	}
	return n
}

func (s Stats) CheckInvariant() error {
	got := s.Submitted + s.Deduped + s.totalDropped()
	if got != s.TotalECCRRSIG {
		return fmt.Errorf("stats invariant broken: submitted(%d)+deduped(%d)+dropped(%d)=%d != total ECC RRSIGs(%d)",
			s.Submitted, s.Deduped, s.totalDropped(), got, s.TotalECCRRSIG)
	}
	return nil
}

func (s Stats) Report() string {
	var b strings.Builder
	fmt.Fprintln(&b, "OpenINTEL extraction summary")
	fmt.Fprintf(&b, "  total ECC RRSIGs : %d\n", s.TotalECCRRSIG)
	fmt.Fprintf(&b, "  submitted        : %d\n", s.Submitted)

	for _, alg := range sortedInt32Keys(s.SubmittedByAlgo) {
		fmt.Fprintf(&b, "      %-11s : %d\n", algoName(alg), s.SubmittedByAlgo[alg])
	}
	for _, ty := range sortedStringKeys(s.SubmittedByType) {
		fmt.Fprintf(&b, "      type %-11s : %d\n", ty, s.SubmittedByType[ty])
	}

	if s.Deduped > 0 {
		fmt.Fprintf(&b, "  deduped (skipped): %d\n", s.Deduped)
	}

	fmt.Fprintf(&b, "  dropped          : %d\n", s.totalDropped())
	for _, reason := range sortedReasons(s.DroppedByReason) {
		fmt.Fprintf(&b, "      %-24s : %d   %s\n", reason.String(), s.DroppedByReason[reason], s.dropTypeBreakdown(reason))
	}

	indexed := 0
	for _, n := range s.DNSKEYIndexedByAlgo {
		indexed += n
	}
	fmt.Fprintf(&b, "  dnskey index (ECC): %d indexed\n", indexed)
	for _, alg := range sortedInt32Keys(s.DNSKEYIndexedByAlgo) {
		fmt.Fprintf(&b, "      %-11s : %d\n", algoName(alg), s.DNSKEYIndexedByAlgo[alg])
	}
	if s.DNSKEYSkippedNonECC > 0 {
		fmt.Fprintf(&b, "      non-ecc skipped  : %d\n", s.DNSKEYSkippedNonECC)
	}
	if s.DNSKEYReconstructErr > 0 {
		fmt.Fprintf(&b, "      reconstruct-err  : %d\n", s.DNSKEYReconstructErr)
	}

	if err := s.CheckInvariant(); err != nil {
		fmt.Fprintf(&b, "  INVARIANT VIOLATION: %v\n", err)
	} else {
		fmt.Fprintln(&b, "  invariant        : ok (submitted + deduped + dropped == total)")
	}
	return b.String()
}

type statsJSON struct {
	TotalECCRRSIG   int            `json:"total_ecc_rrsig"`
	Submitted       int            `json:"submitted"`
	Deduped         int            `json:"deduped"`
	DroppedByReason map[string]int `json:"dropped_by_reason"`
	SubmittedByAlgo map[string]int `json:"submitted_by_algo"`
}

func (s Stats) JSON() ([]byte, error) {
	if err := s.CheckInvariant(); err != nil {
		return nil, err
	}
	out := statsJSON{
		TotalECCRRSIG:   s.TotalECCRRSIG,
		Submitted:       s.Submitted,
		Deduped:         s.Deduped,
		DroppedByReason: make(map[string]int, len(s.DroppedByReason)),
		SubmittedByAlgo: make(map[string]int, len(s.SubmittedByAlgo)),
	}
	for r, n := range s.DroppedByReason {
		out.DroppedByReason[r.String()] += n
	}
	for a, n := range s.SubmittedByAlgo {
		out.SubmittedByAlgo[fmt.Sprintf("%d", a)] += n
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode stats JSON: %w", err)
	}
	return b, nil
}

func (s Stats) dropTypeBreakdown(reason DropReason) string {
	perType := map[string]int{}
	for k, v := range s.DroppedByType {
		if k.reason == reason {
			perType[k.typ] += v
		}
	}
	if len(perType) == 0 {
		return ""
	}
	parts := make([]string, 0, len(perType))
	for _, ty := range sortedStringKeys(perType) {
		parts = append(parts, fmt.Sprintf("%s:%d", ty, perType[ty]))
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func sortedStringKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedInt32Keys(m map[int32]int) []int32 {
	keys := make([]int32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func sortedReasons(m map[DropReason]int) []DropReason {
	keys := make([]DropReason, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
