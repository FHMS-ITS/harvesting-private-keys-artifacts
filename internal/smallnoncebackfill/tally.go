package smallnoncebackfill

import (
	"fmt"
	"sort"
	"strings"
)

type CurveStats struct {
	Probes    uint64
	Hits      uint64
	Confirmed uint64
	Breaks    uint64
}

type Tally struct {
	byCurve map[int16]*CurveStats
}

func NewTally() *Tally { return &Tally{byCurve: map[int16]*CurveStats{}} }

func (t *Tally) Record(curve int16, probes, hits, confirmed, breaks uint64) {
	cs := t.byCurve[curve]
	if cs == nil {
		cs = &CurveStats{}
		t.byCurve[curve] = cs
	}
	cs.Probes += probes
	cs.Hits += hits
	cs.Confirmed += confirmed
	cs.Breaks += breaks
}

type CurveSummary struct {
	Curve int16
	CurveStats
	ObservedFP float64
	High       bool
}

func (t *Tally) Summarize(cfgFP, highFactor float64) []CurveSummary {
	out := make([]CurveSummary, 0, len(t.byCurve))
	for curve, cs := range t.byCurve {
		var observed float64
		if cs.Probes > 0 && cs.Hits > cs.Confirmed {
			observed = float64(cs.Hits-cs.Confirmed) / float64(cs.Probes)
		}
		out = append(out, CurveSummary{
			Curve:      curve,
			CurveStats: *cs,
			ObservedFP: observed,
			High:       cs.Probes > 0 && observed > highFactor*cfgFP,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Curve < out[j].Curve })
	return out
}

func FormatSummary(summaries []CurveSummary, cfgFP float64, name func(int16) string) string {
	var b strings.Builder
	for _, cs := range summaries {
		flag := "OK"
		if cs.High {
			flag = "HIGH"
		}
		fmt.Fprintf(&b, "curve=%s probes=%d hits=%d confirmed=%d breaks=%d fp_rate=%.2e (cfg %.2e) %s\n",
			name(cs.Curve), cs.Probes, cs.Hits, cs.Confirmed, cs.Breaks, cs.ObservedFP, cfgFP, flag)
	}
	return b.String()
}
