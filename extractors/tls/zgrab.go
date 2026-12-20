package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

type zgrabLine struct {
	IP     string `json:"ip"`
	Domain string `json:"domain"`
	Data   struct {
		TLS struct {
			Timestamp string `json:"timestamp"`
			Result    struct {
				HandshakeLog *handshakeLog `json:"handshake_log"`
			} `json:"result"`
		} `json:"tls"`
	} `json:"data"`
}

type handshakeLog struct {
	ServerHello             *serverHello   `json:"server_hello"`
	ServerCertificates      *serverCerts   `json:"server_certificates"`
	ServerKeyExchange       *serverKeyExch `json:"server_key_exchange"`
	ServerCertificateVerify *certVerify    `json:"server_certificate_verify"`
}

type namedVersion struct {
	Name string `json:"name"`
}

type serverHello struct {
	Version           namedVersion `json:"version"`
	SupportedVersions *struct {
		SelectedVersion namedVersion `json:"selected_version"`
	} `json:"supported_versions"`
}

type serverCerts struct {
	Certificate struct {
		Parsed struct {
			SubjectKeyInfo struct {
				KeyAlgorithm   namedVersion `json:"key_algorithm"`
				ECDSAPublicKey *struct {
					Curve string `json:"curve"`
					Pub   string `json:"pub"`
				} `json:"ecdsa_public_key"`
			} `json:"subject_key_info"`
		} `json:"parsed"`
	} `json:"certificate"`
}

type serverKeyExch struct {
	Digest    string `json:"digest"`
	Signature struct {
		Raw string `json:"raw"`
	} `json:"signature"`
}

type certVerify struct {
	SignedMessage string `json:"signed_message"`
	Signature     string `json:"signature"`
}

func parseZgrabLine(line []byte) (tlsRecord, bool, error) {
	var zl zgrabLine
	if err := json.Unmarshal(line, &zl); err != nil {
		return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: decode JSON: %w", err)
	}
	hl := zl.Data.TLS.Result.HandshakeLog
	if hl == nil || hl.ServerHello == nil {
		return tlsRecord{}, false, nil
	}

	version, routed := routeTLSVersion(hl.ServerHello)
	if !routed {
		return tlsRecord{}, false, nil
	}
	if hl.ServerCertificates == nil {
		return tlsRecord{}, false, nil
	}
	ski := hl.ServerCertificates.Certificate.Parsed.SubjectKeyInfo
	if ski.KeyAlgorithm.Name != "ECDSA" {
		return tlsRecord{}, false, nil
	}
	if ski.ECDSAPublicKey == nil {
		return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: %s: cert key_algorithm is ECDSA but ecdsa_public_key is absent", zl.Domain)
	}

	var digestB64, sigB64 string
	switch version {
	case "1.2":
		if hl.ServerKeyExchange == nil {
			return tlsRecord{}, false, nil
		}
		digestB64 = hl.ServerKeyExchange.Digest
		sigB64 = hl.ServerKeyExchange.Signature.Raw
	case "1.3":
		if hl.ServerCertificateVerify == nil {
			return tlsRecord{}, false, nil
		}
		digestB64 = hl.ServerCertificateVerify.SignedMessage
		sigB64 = hl.ServerCertificateVerify.Signature
	}

	pubkey, err := base64.StdEncoding.DecodeString(ski.ECDSAPublicKey.Pub)
	if err != nil {
		return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: %s: decode pubkey: %w", zl.Domain, err)
	}
	digest, err := base64.StdEncoding.DecodeString(digestB64)
	if err != nil {
		return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: %s: decode digest: %w", zl.Domain, err)
	}
	derSig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: %s: decode signature: %w", zl.Domain, err)
	}

	var ts int64
	if zl.Data.TLS.Timestamp != "" {
		parsed, err := time.Parse(time.RFC3339, zl.Data.TLS.Timestamp)
		if err != nil {
			return tlsRecord{}, false, fmt.Errorf("parseZgrabLine: %s: parse timestamp %q: %w", zl.Domain, zl.Data.TLS.Timestamp, err)
		}
		ts = parsed.Unix()
	}

	return tlsRecord{
		curveName:  ski.ECDSAPublicKey.Curve,
		pubkey:     pubkey,
		digest:     digest,
		derSig:     derSig,
		ip:         zl.IP,
		domain:     zl.Domain,
		timestamp:  ts,
		tlsVersion: version,
	}, true, nil
}

func routeTLSVersion(sh *serverHello) (string, bool) {
	if sh.Version.Name != "TLSv1.2" {
		return "", false
	}
	if sh.SupportedVersions == nil {
		return "1.2", true
	}
	switch sh.SupportedVersions.SelectedVersion.Name {
	case "TLSv1.2":
		return "1.2", true
	case "TLSv1.3":
		return "1.3", true
	default:
		return "", false
	}
}
