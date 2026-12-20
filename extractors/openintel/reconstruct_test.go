package openintel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/zmap/dns"
)

var v1FixtureTypes = []string{"A", "AAAA", "NS", "MX", "SOA", "TXT", "CAA", "CDS", "DNSKEY", "CDNSKEY", "NSEC3PARAM"}

func TestReconstructAllTypes_Fixture(t *testing.T) {
	pf := openFixture(t)

	verifiedByType := map[string]int{}
	attemptByType := map[string]int{}

	blocks := groupByQueryName(readAllRows(t, pf))
	keysByZone := map[string][]*dns.DNSKEY{}
	for _, block := range blocks {
		for _, r := range block {
			if r.ResponseType == "DNSKEY" {
				if k, kerr := reconstructDNSKEY(r); kerr == nil {
					zone := strings.ToLower(block[0].QueryName)
					keysByZone[zone] = append(keysByZone[zone], k)
				}
			}
		}
	}

	for _, block := range blocks {
		name := block[0].QueryName

		rrsets := map[string][]dns.RR{}
		poisoned := map[string]bool{}
		for _, r := range block {
			if r.ResponseType == "RRSIG" {
				continue
			}
			rr, rerr := reconstructRR(r)
			if rerr != nil {
				poisoned[r.ResponseType] = true
				continue
			}
			rrsets[r.ResponseType] = append(rrsets[r.ResponseType], rr)
		}

		for _, r := range block {
			if r.ResponseType != "RRSIG" || r.RRSIGAlgorithm != 13 {
				continue
			}
			keys := keysByZone[strings.ToLower(r.RRSIGSignerName)]
			tc := r.RRSIGTypeCovered
			set := rrsets[tc]
			if len(set) == 0 || poisoned[tc] {
				continue
			}
			sig, serr := reconstructRRSIG(r)
			if serr != nil {
				t.Errorf("%s %s: reconstructRRSIG: %v", name, tc, serr)
				continue
			}
			for _, rr := range set {
				rr.Header().Ttl = sig.OrigTtl
			}
			attemptByType[tc]++
			for _, k := range keys {
				if k.KeyTag() != sig.KeyTag {
					continue
				}
				if _, got, err := sig.VerifyCollect(k, set); err == nil && got {
					verifiedByType[tc]++
				}
				break
			}
		}
	}

	for _, ty := range v1FixtureTypes {
		if verifiedByType[ty] == 0 {
			t.Errorf("type %s: 0 verified reconstructions (attempted=%d) — reconstructor likely wrong", ty, attemptByType[ty])
		} else {
			t.Logf("type %-11s verified=%d/%d", ty, verifiedByType[ty], attemptByType[ty])
		}
	}
}

func TestReconstructCNAME_Synthetic(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := priv.PublicKey.Y.FillBytes(make([]byte, 32))
	dnskey := &dns.DNSKEY{
		Hdr:       hdr("example.", dns.TypeDNSKEY),
		Flags:     256,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: base64.StdEncoding.EncodeToString(append(append([]byte{}, x...), y...)),
	}

	const owner = "www.example."
	truth := &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "target.example.org."}
	rrsig := &dns.RRSIG{
		Hdr:         hdr(owner, dns.TypeRRSIG),
		TypeCovered: dns.TypeCNAME,
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      2,
		OrigTtl:     300,
		Inception:   1700000000,
		Expiration:  1800000000,
		KeyTag:      dnskey.KeyTag(),
		SignerName:  "example.",
	}
	if err := rrsig.Sign(priv, []dns.RR{truth}); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rr, err := reconstructRR(Row{ResponseType: "CNAME", ResponseName: owner, CNAMEName: "target.example.org."})
	if err != nil {
		t.Fatalf("reconstructRR CNAME: %v", err)
	}
	rr.Header().Ttl = rrsig.OrigTtl
	if _, _, err := rrsig.VerifyCollect(dnskey, []dns.RR{rr}); err != nil {
		t.Fatalf("VerifyCollect reconstructed CNAME: %v", err)
	}
}

func TestReconstructRR_UnsupportedType(t *testing.T) {
	for _, ty := range []string{"NSEC", "NSEC3", "HTTPS", ""} {
		_, err := reconstructRR(Row{ResponseType: ty, ResponseName: "x."})
		if !errors.Is(err, errUnsupportedType) {
			t.Errorf("reconstructRR(%q): err = %v, want errUnsupportedType", ty, err)
		}
	}
}

func TestReconstructDNSKEY_NonECC(t *testing.T) {
	_, err := reconstructDNSKEY(Row{ResponseType: "DNSKEY", ResponseName: "x.", DNSKEYAlgorithm: 8, DNSKEYFlags: 257})
	if !errors.Is(err, errUnsupportedDNSKEYAlgo) {
		t.Fatalf("reconstructDNSKEY(alg=8): err = %v, want errUnsupportedDNSKEYAlgo", err)
	}
}
