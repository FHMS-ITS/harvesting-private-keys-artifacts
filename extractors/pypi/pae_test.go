package main

import (
	"bytes"
	"strconv"
	"testing"
)

func TestPAE_goldenVectors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		payloadType string
		payload     string
		want        string
	}{
		{
			name:        "simple",
			payloadType: "hi",
			payload:     "body",
			want:        "DSSEv1 2 hi 4 body",
		},
		{
			name:        "empty_payload",
			payloadType: "t",
			payload:     "",
			want:        "DSSEv1 1 t 0 ",
		},
		{
			name:        "in_toto",
			payloadType: inTotoPayloadType,
			payload:     "{\"_type\":\"https://in-toto.io/Statement/v1\"}",
			want: "DSSEv1 " + strconv.Itoa(len(inTotoPayloadType)) + " " + inTotoPayloadType +
				" " + strconv.Itoa(len("{\"_type\":\"https://in-toto.io/Statement/v1\"}")) +
				" {\"_type\":\"https://in-toto.io/Statement/v1\"}",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pae([]byte(tc.payloadType), []byte(tc.payload))
			if !bytes.Equal(got, []byte(tc.want)) {
				t.Fatalf("pae(%q, %q)\n got = %q\nwant = %q", tc.payloadType, tc.payload, got, tc.want)
			}
		})
	}
}

func TestInTotoPayloadType_length(t *testing.T) {
	if len(inTotoPayloadType) != 28 {
		t.Fatalf("len(%q) = %d, want 28", inTotoPayloadType, len(inTotoPayloadType))
	}
}
