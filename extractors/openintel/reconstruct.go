package openintel

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/zmap/dns"
)

var (
	errUnsupportedType       = errors.New("reconstruct: unsupported record type")
	errUnsupportedDNSKEYAlgo = errors.New("reconstruct: non-ECC DNSKEY algorithm")
)

func hdr(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET}
}

func reconstructRR(row Row) (dns.RR, error) {
	name := dns.Fqdn(row.ResponseName)
	switch row.ResponseType {
	case "A":
		ip := net.ParseIP(row.IP4Address)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("reconstruct A %s: bad ip4_address %q", name, row.IP4Address)
		}
		return &dns.A{Hdr: hdr(name, dns.TypeA), A: ip.To4()}, nil
	case "AAAA":
		ip := net.ParseIP(row.IP6Address)
		if ip == nil || ip.To16() == nil {
			return nil, fmt.Errorf("reconstruct AAAA %s: bad ip6_address %q", name, row.IP6Address)
		}
		return &dns.AAAA{Hdr: hdr(name, dns.TypeAAAA), AAAA: ip.To16()}, nil
	case "NS":
		if row.NSAddress == "" {
			return nil, fmt.Errorf("reconstruct NS %s: empty ns_address", name)
		}
		return &dns.NS{Hdr: hdr(name, dns.TypeNS), Ns: dns.Fqdn(row.NSAddress)}, nil
	case "CNAME":
		if row.CNAMEName == "" {
			return nil, fmt.Errorf("reconstruct CNAME %s: empty cname_name", name)
		}
		return &dns.CNAME{Hdr: hdr(name, dns.TypeCNAME), Target: dns.Fqdn(row.CNAMEName)}, nil
	case "MX":
		if row.MXAddress == "" {
			return nil, fmt.Errorf("reconstruct MX %s: empty mx_address", name)
		}
		return &dns.MX{Hdr: hdr(name, dns.TypeMX), Preference: uint16(row.MXPreference), Mx: dns.Fqdn(row.MXAddress)}, nil
	case "SOA":
		if row.SOAMName == "" || row.SOARName == "" {
			return nil, fmt.Errorf("reconstruct SOA %s: empty mname/rname", name)
		}
		return &dns.SOA{
			Hdr:     hdr(name, dns.TypeSOA),
			Ns:      dns.Fqdn(row.SOAMName),
			Mbox:    dns.Fqdn(row.SOARName),
			Serial:  uint32(row.SOASerial),
			Refresh: uint32(row.SOARefresh),
			Retry:   uint32(row.SOARetry),
			Expire:  uint32(row.SOAExpire),
			Minttl:  uint32(row.SOAMinimum),
		}, nil
	case "TXT":
		return parsePresentation(name, "TXT", row.TXTText)
	case "CAA":
		rdata := strconv.Itoa(int(row.CAAFlags)) + " " + row.CAATag + " " + row.CAAValue
		return parsePresentation(name, "CAA", rdata)
	case "DS":
		return reconstructDS(name, dns.TypeDS, row.DSKeyTag, row.DSAlgorithm, row.DSDigestType, row.DSDigest)
	case "CDS":
		rr, err := reconstructDS(name, dns.TypeCDS, row.CDSKeyTag, row.CDSAlgorithm, row.CDSDigestType, row.CDSDigest)
		if err != nil {
			return nil, err
		}
		return &dns.CDS{DS: *rr}, nil
	case "DNSKEY":
		return reconstructDNSKEY(row)
	case "CDNSKEY":
		k, err := buildDNSKEY(name, dns.TypeCDNSKEY, row.CDNSKEYFlags, row.CDNSKEYProtocol, row.CDNSKEYAlgorithm, row.CDNSKEYEccX, row.CDNSKEYEccY, row.CDNSKEYEdDSAA)
		if err != nil {
			return nil, err
		}
		return &dns.CDNSKEY{DNSKEY: *k}, nil
	case "NSEC3PARAM":
		salt, saltLen, err := parseSalt(row.NSEC3ParamSalt)
		if err != nil {
			return nil, fmt.Errorf("reconstruct NSEC3PARAM %s: %w", name, err)
		}
		return &dns.NSEC3PARAM{
			Hdr:        hdr(name, dns.TypeNSEC3PARAM),
			Hash:       uint8(row.NSEC3ParamHashAlgorithm),
			Flags:      uint8(row.NSEC3ParamFlags),
			Iterations: uint16(row.NSEC3ParamIterations),
			SaltLength: saltLen,
			Salt:       salt,
		}, nil
	default:
		return nil, fmt.Errorf("%w: %q", errUnsupportedType, row.ResponseType)
	}
}

func reconstructRRSIG(row Row) (*dns.RRSIG, error) {
	tc, ok := dns.StringToType[row.RRSIGTypeCovered]
	if !ok {
		return nil, fmt.Errorf("reconstruct RRSIG: unknown type_covered %q", row.RRSIGTypeCovered)
	}
	if row.RRSIGSignerName == "" {
		return nil, fmt.Errorf("reconstruct RRSIG: empty signer_name")
	}
	raw, err := hex.DecodeString(row.RRSIGSignature)
	if err != nil {
		return nil, fmt.Errorf("reconstruct RRSIG: bad signature hex: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("reconstruct RRSIG: empty signature")
	}
	if q := ecdsaQlen(row.RRSIGAlgorithm); q > 0 {
		raw = leftPadZero(raw, 2*q)
	}
	return &dns.RRSIG{
		Hdr:         hdr(dns.Fqdn(row.ResponseName), dns.TypeRRSIG),
		TypeCovered: tc,
		Algorithm:   uint8(row.RRSIGAlgorithm),
		Labels:      uint8(row.RRSIGLabels),
		OrigTtl:     uint32(row.RRSIGOrigTTL),
		Expiration:  uint32(row.RRSIGExpiration),
		Inception:   uint32(row.RRSIGInception),
		KeyTag:      uint16(row.RRSIGKeyTag),
		SignerName:  dns.Fqdn(row.RRSIGSignerName),
		Signature:   base64.StdEncoding.EncodeToString(raw),
	}, nil
}

func candidateSignatures(r Row) ([]*dns.RRSIG, error) {
	primary, err := reconstructRRSIG(r)
	if err != nil {
		return nil, err
	}
	q := ecdsaQlen(r.RRSIGAlgorithm)
	rawLen := len(r.RRSIGSignature) / 2
	if q == 0 || rawLen <= q || rawLen >= 2*q {
		return []*dns.RRSIG{primary}, nil
	}
	raw, err := hex.DecodeString(r.RRSIGSignature)
	if err != nil {
		return nil, err
	}
	spad := make([]byte, 0, 2*q)
	spad = append(append(spad, raw[:q]...), leftPadZero(raw[q:], q)...)
	alt := *primary
	alt.Signature = base64.StdEncoding.EncodeToString(spad)
	return []*dns.RRSIG{primary, &alt}, nil
}

func ecdsaQlen(alg int32) int {
	switch alg {
	case 13:
		return 32
	case 14:
		return 48
	default:
		return 0
	}
}

func leftPadZero(b []byte, w int) []byte {
	if len(b) >= w {
		return b
	}
	out := make([]byte, w)
	copy(out[w-len(b):], b)
	return out
}

func reconstructDNSKEY(row Row) (*dns.DNSKEY, error) {
	return buildDNSKEY(dns.Fqdn(row.ResponseName), dns.TypeDNSKEY, row.DNSKEYFlags, row.DNSKEYProtocol, row.DNSKEYAlgorithm, row.DNSKEYEccX, row.DNSKEYEccY, row.DNSKEYEdDSAA)
}

func buildDNSKEY(name string, rrtype uint16, flags, protocol, algorithm int32, eccX, eccY, eddsaA string) (*dns.DNSKEY, error) {
	pub, err := eccPublicKeyB64(algorithm, eccX, eccY, eddsaA)
	if err != nil {
		return nil, err
	}
	return &dns.DNSKEY{
		Hdr:       hdr(name, rrtype),
		Flags:     uint16(flags),
		Protocol:  uint8(protocol),
		Algorithm: uint8(algorithm),
		PublicKey: pub,
	}, nil
}

func eccPublicKeyB64(algorithm int32, eccX, eccY, eddsaA string) (string, error) {
	switch algorithm {
	case 13, 14:
		x, err := hex.DecodeString(eccX)
		if err != nil {
			return "", fmt.Errorf("decode eccgost_x: %w", err)
		}
		y, err := hex.DecodeString(eccY)
		if err != nil {
			return "", fmt.Errorf("decode eccgost_y: %w", err)
		}
		if len(x) == 0 || len(y) == 0 {
			return "", fmt.Errorf("empty ECDSA point for algorithm %d", algorithm)
		}
		q := ecdsaQlen(algorithm)
		wire := make([]byte, 0, 2*q)
		wire = append(append(wire, leftPadZero(x, q)...), leftPadZero(y, q)...)
		return base64.StdEncoding.EncodeToString(wire), nil
	case 15, 16:
		a, err := hex.DecodeString(eddsaA)
		if err != nil {
			return "", fmt.Errorf("decode eddsa_a: %w", err)
		}
		if len(a) == 0 {
			return "", fmt.Errorf("empty EdDSA point for algorithm %d", algorithm)
		}
		return base64.StdEncoding.EncodeToString(a), nil
	default:
		return "", fmt.Errorf("%w: %d", errUnsupportedDNSKEYAlgo, algorithm)
	}
}

func reconstructDS(name string, rrtype uint16, keyTag, algorithm, digestType int32, digest string) (*dns.DS, error) {
	if _, err := hex.DecodeString(digest); err != nil {
		return nil, fmt.Errorf("reconstruct DS %s: bad digest hex: %w", name, err)
	}
	return &dns.DS{
		Hdr:        hdr(name, rrtype),
		KeyTag:     uint16(keyTag),
		Algorithm:  uint8(algorithm),
		DigestType: uint8(digestType),
		Digest:     digest,
	}, nil
}

func parseSalt(s string) (string, uint8, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", 0, fmt.Errorf("bad salt hex %q: %w", s, err)
	}
	if len(b) == 0 {
		return "", 0, fmt.Errorf("empty nsec3param_salt column (want length-prefixed hex)")
	}
	n := int(b[0])
	salt := b[1:]
	if len(salt) != n {
		return "", 0, fmt.Errorf("nsec3param_salt length prefix %d != %d payload bytes", n, len(salt))
	}
	if n == 0 {
		return "-", 0, nil
	}
	return hex.EncodeToString(salt), uint8(n), nil
}

func parsePresentation(name, rrtype, rdata string) (dns.RR, error) {
	line := name + "\t0\tIN\t" + rrtype + "\t" + rdata
	rr, err := dns.NewRR(line)
	if err != nil {
		return nil, fmt.Errorf("reconstruct %s %s: parse presentation: %w", rrtype, name, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("reconstruct %s %s: parsed to nil RR", rrtype, name)
	}
	return rr, nil
}
