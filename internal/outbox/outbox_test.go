package outbox

import (
	"encoding/json"
	"testing"

	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
	"google.golang.org/protobuf/proto"
)

func validParam() Param {
	return Param{
		BiasType:        1,
		BiasPosition:    1,
		BiasSize:        4,
		SignatureCount:  100,
		Normalized:      false,
		Reduction:       "flatter",
		ReductionParams: json.RawMessage(`{}`),
		EliminateAlpha:  true,
	}
}

func TestParamToProtoRoundTrips(t *testing.T) {
	p0 := validParam()
	p0.BiasPosition = 1005
	p0.EliminateAlpha = false
	p0.Centering = true
	p0.ReconcileOrientation = true
	jp0, err := p0.ToProto()
	if err != nil {
		t.Fatalf("p0.ToProto: %v", err)
	}
	if jp0.BiasType != v1.BiasType_BIAS_TYPE_ZERO || jp0.BiasPosition != 1005 || jp0.BiasSize != 4 ||
		jp0.SignatureCount != 100 || jp0.Normalized || jp0.Reduction != "flatter" ||
		jp0.ReductionParams != "{}" || jp0.EliminateAlpha || !jp0.Centering || !jp0.ReconcileOrientation {
		t.Errorf("param 0 = %+v", jp0)
	}

	p1 := validParam()
	p1.BiasType = 2
	p1.BiasPosition = 2
	p1.BiasSize = 6
	p1.SignatureCount = 150
	p1.Normalized = true
	p1.Reduction = "bkz"
	p1.ReductionParams = json.RawMessage(`{"block_size":20}`)
	p1.Centering = false
	p1.ReconcileOrientation = true
	jp1, err := p1.ToProto()
	if err != nil {
		t.Fatalf("p1.ToProto: %v", err)
	}
	if jp1.BiasType != v1.BiasType_BIAS_TYPE_COMMON || jp1.BiasPosition != 2 || jp1.BiasSize != 6 ||
		jp1.SignatureCount != 150 || !jp1.Normalized || jp1.Reduction != "bkz" ||
		jp1.ReductionParams != `{"block_size":20}` || jp1.Centering || !jp1.ReconcileOrientation {
		t.Errorf("param 1 = %+v", jp1)
	}
}

func TestAttackJobEmbeddedSignaturesRoundTrip(t *testing.T) {
	sigs := testsig.ECDSA(t, 2)
	job := &v1.AttackJob{
		JobId:  []byte("job-id-16-bytes!"),
		Pubkey: []byte("pubkey-A"),
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "ethereum",
		Params: []*v1.AttackParam{{
			BiasType:        v1.BiasType_BIAS_TYPE_ZERO,
			BiasPosition:    1,
			BiasSize:        4,
			SignatureCount:  100,
			Reduction:       "flatter",
			ReductionParams: "{}",
		}},
		Signatures: []*v1.EmbeddedSig{
			{R: sigs[0].R, S: sigs[0].S, MsgHash: sigs[0].MsgHash},
			{R: sigs[1].R, S: sigs[1].S, MsgHash: sigs[1].MsgHash},
		},
	}
	payload, err := proto.Marshal(job)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got v1.AttackJob
	if err := proto.Unmarshal(payload, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(got.Signatures) != 2 {
		t.Fatalf("signatures len = %d, want 2", len(got.Signatures))
	}
	for i, want := range job.Signatures {
		g := got.Signatures[i]
		if string(g.R) != string(want.R) || string(g.S) != string(want.S) || string(g.MsgHash) != string(want.MsgHash) {
			t.Errorf("signature %d = {r:%q s:%q h:%q}, want {r:%q s:%q h:%q}", i,
				g.R, g.S, g.MsgHash, want.R, want.S, want.MsgHash)
		}
	}
}

func TestParamToProtoRejectsMalformedParam(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Param)
	}{
		{"unspecified bias_type", func(p *Param) { p.BiasType = 0 }},
		{"bias_type out of range", func(p *Param) { p.BiasType = 3 }},
		{"bias_position not prefix/suffix/offset", func(p *Param) { p.BiasPosition = 3 }},
		{"zero bias_position", func(p *Param) { p.BiasPosition = 0 }},
		{"zero bias_size", func(p *Param) { p.BiasSize = 0 }},
		{"zero signature_count", func(p *Param) { p.SignatureCount = 0 }},
		{"empty reduction", func(p *Param) { p.Reduction = "" }},
		{"empty reduction_params", func(p *Param) { p.ReductionParams = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validParam()
			tc.mutate(&p)
			if _, err := p.ToProto(); err == nil {
				t.Fatalf("expected rejection for %s, got nil", tc.name)
			}
		})
	}
}
