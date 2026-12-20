package openintel

import (
	"errors"
	"fmt"
	"io"

	"github.com/parquet-go/parquet-go"
)

type Row struct {
	QueryName    string `parquet:"query_name"`
	QueryType    string `parquet:"query_type"`
	ResponseType string `parquet:"response_type"`
	ResponseName string `parquet:"response_name"`
	Timestamp    int64  `parquet:"timestamp"`

	IP4Address   string `parquet:"ip4_address"`
	IP6Address   string `parquet:"ip6_address"`
	NSAddress    string `parquet:"ns_address"`
	CNAMEName    string `parquet:"cname_name"`
	MXAddress    string `parquet:"mx_address"`
	MXPreference int32  `parquet:"mx_preference"`

	SOAMName   string `parquet:"soa_mname"`
	SOARName   string `parquet:"soa_rname"`
	SOASerial  int64  `parquet:"soa_serial"`
	SOARefresh int64  `parquet:"soa_refresh"`
	SOARetry   int64  `parquet:"soa_retry"`
	SOAExpire  int64  `parquet:"soa_expire"`
	SOAMinimum int64  `parquet:"soa_minimum"`

	TXTText  string `parquet:"txt_text"`
	CAAFlags int32  `parquet:"caa_flags"`
	CAATag   string `parquet:"caa_tag"`
	CAAValue string `parquet:"caa_value"`

	DSKeyTag      int32  `parquet:"ds_key_tag"`
	DSAlgorithm   int32  `parquet:"ds_algorithm"`
	DSDigestType  int32  `parquet:"ds_digest_type"`
	DSDigest      string `parquet:"ds_digest"`
	CDSKeyTag     int32  `parquet:"cds_key_tag"`
	CDSAlgorithm  int32  `parquet:"cds_algorithm"`
	CDSDigestType int32  `parquet:"cds_digest_type"`
	CDSDigest     string `parquet:"cds_digest"`

	DNSKEYFlags      int32  `parquet:"dnskey_flags"`
	DNSKEYProtocol   int32  `parquet:"dnskey_protocol"`
	DNSKEYAlgorithm  int32  `parquet:"dnskey_algorithm"`
	DNSKEYEccX       string `parquet:"dnskey_pk_eccgost_x"`
	DNSKEYEccY       string `parquet:"dnskey_pk_eccgost_y"`
	DNSKEYEdDSAA     string `parquet:"dnskey_pk_eddsa_a"`
	CDNSKEYFlags     int32  `parquet:"cdnskey_flags"`
	CDNSKEYProtocol  int32  `parquet:"cdnskey_protocol"`
	CDNSKEYAlgorithm int32  `parquet:"cdnskey_algorithm"`
	CDNSKEYEccX      string `parquet:"cdnskey_pk_eccgost_x"`
	CDNSKEYEccY      string `parquet:"cdnskey_pk_eccgost_y"`
	CDNSKEYEdDSAA    string `parquet:"cdnskey_pk_eddsa_a"`

	NSEC3ParamHashAlgorithm int32  `parquet:"nsec3param_hash_algorithm"`
	NSEC3ParamFlags         int32  `parquet:"nsec3param_flags"`
	NSEC3ParamIterations    int32  `parquet:"nsec3param_iterations"`
	NSEC3ParamSalt          string `parquet:"nsec3param_salt"`

	RRSIGTypeCovered string `parquet:"rrsig_type_covered"`
	RRSIGAlgorithm   int32  `parquet:"rrsig_algorithm"`
	RRSIGLabels      int32  `parquet:"rrsig_labels"`
	RRSIGOrigTTL     int64  `parquet:"rrsig_original_ttl"`
	RRSIGInception   int64  `parquet:"rrsig_signature_inception"`
	RRSIGExpiration  int64  `parquet:"rrsig_signature_expiration"`
	RRSIGKeyTag      int32  `parquet:"rrsig_key_tag"`
	RRSIGSignerName  string `parquet:"rrsig_signer_name"`
	RRSIGSignature   string `parquet:"rrsig_signature"`
}

type dnskeyRow struct {
	ResponseType    string `parquet:"response_type"`
	ResponseName    string `parquet:"response_name"`
	DNSKEYFlags     int32  `parquet:"dnskey_flags"`
	DNSKEYProtocol  int32  `parquet:"dnskey_protocol"`
	DNSKEYAlgorithm int32  `parquet:"dnskey_algorithm"`
	DNSKEYEccX      string `parquet:"dnskey_pk_eccgost_x"`
	DNSKEYEccY      string `parquet:"dnskey_pk_eccgost_y"`
	DNSKEYEdDSAA    string `parquet:"dnskey_pk_eddsa_a"`
}

const readBatch = 4096

func streamRows[T any](pf *parquet.File, fn func(*T) error) error {
	r := parquet.NewGenericReader[T](pf)
	defer r.Close()

	buf := make([]T, readBatch)
	for {
		n, readErr := r.Read(buf)
		for i := 0; i < n; i++ {
			if err := fn(&buf[i]); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return fmt.Errorf("streamRows: read: %w", readErr)
		}
	}
	return nil
}

func forEachRow(pf *parquet.File, fn func(r *Row) error) error {
	return streamRows(pf, fn)
}

func forEachDNSKEYRow(pf *parquet.File, fn func(r *dnskeyRow) error) error {
	return streamRows(pf, fn)
}
