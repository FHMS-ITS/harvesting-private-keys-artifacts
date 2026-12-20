package window

type WindowPlan struct {
	Offsets   []uint32
	PrefixLen int
}

func PlanWindows(mode Mode, count, n, stride int) (WindowPlan, error) {
	offsets, err := Windows(mode, count, n, stride)
	if err != nil {
		return WindowPlan{}, err
	}
	if len(offsets) == 0 {
		return WindowPlan{}, nil
	}
	out := make([]uint32, len(offsets))
	for i, o := range offsets {
		out[i] = uint32(o)
	}
	return WindowPlan{
		Offsets:   out,
		PrefixLen: offsets[len(offsets)-1] + n,
	}, nil
}
