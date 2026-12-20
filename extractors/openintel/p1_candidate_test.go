package openintel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/zmap/dns"
)

func p256DNSKEY(t *testing.T, owner string, priv *ecdsa.PrivateKey) (*dns.DNSKEY, Row) {
	t.Helper()
	x := priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := priv.PublicKey.Y.FillBytes(make([]byte, 32))
	row := Row{
		ResponseType: "DNSKEY", ResponseName: owner,
		DNSKEYAlgorithm: 13, DNSKEYFlags: 256, DNSKEYProtocol: 3,
		DNSKEYEccX: hex.EncodeToString(x), DNSKEYEccY: hex.EncodeToString(y),
	}
	k, err := reconstructDNSKEY(row)
	if err != nil {
		t.Fatalf("reconstructDNSKEY: %v", err)
	}
	return k, row
}

func signA(t *testing.T, owner string, priv *ecdsa.PrivateKey, keyTag uint16, keepRaw func([]byte) bool) ([]byte, dns.RR) {
	t.Helper()
	rr, err := dns.NewRR(owner + " 3600 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	base := dns.RRSIG{
		Hdr:         hdr(owner, dns.TypeRRSIG),
		TypeCovered: dns.TypeA, Algorithm: dns.ECDSAP256SHA256,
		Labels: uint8(dns.CountLabel(owner)), OrigTtl: 3600,
		Inception: 1700000000, Expiration: 1800000000,
		KeyTag: keyTag, SignerName: owner,
	}
	for i := 0; i < 500000; i++ {
		sig := base
		if err := sig.Sign(priv, []dns.RR{rr}); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(sig.Signature)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) == 64 && keepRaw(raw) {
			return raw, rr
		}
	}
	t.Fatal("no signature meeting the constraint produced (astronomically unlikely)")
	return nil, nil
}

func driveOneRRSIG(t *testing.T, keys []*dns.DNSKEY, owner string, setRows []Row, rrsigRow Row) (Stats, []dns.SigResult, error) {
	t.Helper()
	var got []dns.SigResult
	e := newEngine(func(sr dns.SigResult, _ sigProvenance) error { got = append(got, sr); return nil }, false)
	e.resetIndex()
	e.index[canonicalName(owner)] = append(e.index[canonicalName(owner)], keys...)
	rrsets := map[rrsetKey][]dns.RR{}
	poison := map[rrsetKey]DropReason{}
	for i := range setRows {
		e.addRecord(rrsets, poison, &setRows[i])
	}
	e.stats.TotalECCRRSIG++
	err := e.processRRSIG(&rrsigRow, rrsets, poison)
	return e.stats, got, err
}

func TestProcessRRSIG_RecoversStrippedS(t *testing.T) {
	const owner = "example."
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := p256DNSKEY(t, owner, priv)

	raw, aRR := signA(t, owner, priv, key.KeyTag(), func(raw []byte) bool { return raw[32] == 0 })
	stripped := append(append([]byte{}, raw[:32]...), raw[33:]...)
	if len(stripped) != 63 {
		t.Fatalf("stripped len = %d, want 63", len(stripped))
	}

	aRow := Row{ResponseType: "A", QueryName: owner, ResponseName: owner, IP4Address: "192.0.2.1"}
	rrsigRow := Row{
		ResponseType: "RRSIG", QueryName: owner, ResponseName: owner,
		RRSIGTypeCovered: "A", RRSIGAlgorithm: 13,
		RRSIGLabels: int32(dns.CountLabel(owner)), RRSIGOrigTTL: 3600,
		RRSIGInception: 1700000000, RRSIGExpiration: 1800000000,
		RRSIGKeyTag: int32(key.KeyTag()), RRSIGSignerName: owner,
		RRSIGSignature: hex.EncodeToString(stripped),
	}

	rpad, err := reconstructRRSIG(rrsigRow)
	if err != nil {
		t.Fatalf("reconstructRRSIG: %v", err)
	}
	aRR.Header().Ttl = rpad.OrigTtl
	if _, ok := (&engine{}).verify(rpad, key, []dns.RR{aRR}); ok {
		t.Fatal("R-pad unexpectedly verified — test is vacuous (S was not the stripped half)")
	}

	stats, got, err := driveOneRRSIG(t, []*dns.DNSKEY{key}, owner, []Row{aRow}, rrsigRow)
	if err != nil {
		t.Fatalf("processRRSIG: %v", err)
	}
	if stats.Submitted != 1 {
		t.Fatalf("Submitted = %d, want 1 (S-stripped sig must be recovered), drops=%v", stats.Submitted, stats.DroppedByReason)
	}
	if err := stats.CheckInvariant(); err != nil {
		t.Fatalf("invariant: %v", err)
	}
	if len(got) != 1 || len(got[0].R) != 32 || len(got[0].S) != 32 {
		t.Fatalf("emitted sig widths wrong: %+v", got)
	}
}

func findKeytagCollision(t *testing.T, owner string) (wrong, right *dns.DNSKEY, privRight *ecdsa.PrivateKey) {
	t.Helper()
	type entry struct {
		key  *dns.DNSKEY
		priv *ecdsa.PrivateKey
	}
	byTag := map[uint16]entry{}
	for i := 0; i < 2000000; i++ {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, _ := p256DNSKEY(t, owner, priv)
		tag := key.KeyTag()
		if prev, ok := byTag[tag]; ok && prev.key.PublicKey != key.PublicKey {
			return prev.key, key, priv
		}
		byTag[tag] = entry{key, priv}
	}
	t.Fatal("no key-tag collision found (astronomically unlikely)")
	return nil, nil, nil
}

func TestProcessRRSIG_KeytagCollisionTriesAllKeys(t *testing.T) {
	const owner = "example."
	wrong, right, privRight := findKeytagCollision(t, owner)

	if wrong.KeyTag() != right.KeyTag() {
		t.Fatalf("key tags differ: %d vs %d", wrong.KeyTag(), right.KeyTag())
	}
	if wrong.PublicKey == right.PublicKey {
		t.Fatal("keys are identical — not a distinct-key collision")
	}

	raw, aRR := signA(t, owner, privRight, right.KeyTag(), func([]byte) bool { return true })
	aRow := Row{ResponseType: "A", QueryName: owner, ResponseName: owner, IP4Address: "192.0.2.1"}
	rrsigRow := Row{
		ResponseType: "RRSIG", QueryName: owner, ResponseName: owner,
		RRSIGTypeCovered: "A", RRSIGAlgorithm: 13,
		RRSIGLabels: int32(dns.CountLabel(owner)), RRSIGOrigTTL: 3600,
		RRSIGInception: 1700000000, RRSIGExpiration: 1800000000,
		RRSIGKeyTag: int32(right.KeyTag()), RRSIGSignerName: owner,
		RRSIGSignature: hex.EncodeToString(raw),
	}

	sig, err := reconstructRRSIG(rrsigRow)
	if err != nil {
		t.Fatal(err)
	}
	aRR.Header().Ttl = sig.OrigTtl
	if _, ok := (&engine{}).verify(sig, wrong, []dns.RR{aRR}); ok {
		t.Fatal("wrong key verified — test is vacuous")
	}
	if _, ok := (&engine{}).verify(sig, right, []dns.RR{aRR}); !ok {
		t.Fatal("right key did not verify — test setup is broken")
	}

	stats, got, err := driveOneRRSIG(t, []*dns.DNSKEY{wrong, right}, owner, []Row{aRow}, rrsigRow)
	if err != nil {
		t.Fatalf("processRRSIG: %v", err)
	}
	if stats.Submitted != 1 {
		t.Fatalf("Submitted = %d, want 1 (must try the second key-tag match), drops=%v", stats.Submitted, stats.DroppedByReason)
	}
	if err := stats.CheckInvariant(); err != nil {
		t.Fatalf("invariant: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("onSig calls = %d, want 1", len(got))
	}
}

func TestProcessRRSIG_DuplicateIdenticalKeysNotAmbiguous(t *testing.T) {
	const owner = "example."
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := p256DNSKEY(t, owner, priv)
	raw, _ := signA(t, owner, priv, key.KeyTag(), func([]byte) bool { return true })
	aRow := Row{ResponseType: "A", QueryName: owner, ResponseName: owner, IP4Address: "192.0.2.1"}
	rrsigRow := Row{
		ResponseType: "RRSIG", QueryName: owner, ResponseName: owner,
		RRSIGTypeCovered: "A", RRSIGAlgorithm: 13,
		RRSIGLabels: int32(dns.CountLabel(owner)), RRSIGOrigTTL: 3600,
		RRSIGInception: 1700000000, RRSIGExpiration: 1800000000,
		RRSIGKeyTag: int32(key.KeyTag()), RRSIGSignerName: owner,
		RRSIGSignature: hex.EncodeToString(raw),
	}

	stats, got, err := driveOneRRSIG(t, []*dns.DNSKEY{key, key, key}, owner, []Row{aRow}, rrsigRow)
	if err != nil {
		t.Fatalf("processRRSIG errored on duplicate identical keys (must not be ambiguous): %v", err)
	}
	if stats.Submitted != 1 {
		t.Fatalf("Submitted = %d, want 1", stats.Submitted)
	}
	if len(got) != 1 {
		t.Fatalf("onSig calls = %d, want 1", len(got))
	}
	if err := stats.CheckInvariant(); err != nil {
		t.Fatalf("invariant: %v", err)
	}
}
