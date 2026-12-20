package smallnoncebackfill

import "bn/internal/smallbloom"

func MissingCoverage(present []int16, loaded map[int16]bool) []int16 {
	var missing []int16
	for _, c := range present {
		if smallbloom.SupportsCurve(c) && !loaded[c] {
			missing = append(missing, c)
		}
	}
	return missing
}
