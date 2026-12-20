package params

import "testing"

func TestActiveSetUniqueness(t *testing.T) {
	truncate(t)

	insertParam(t, paramRow{biasSize: 16, active: true})

	if _, err := tryInsertParam(paramRow{biasSize: 16, active: true}); err == nil {
		t.Fatal("second active row for the same cell key accepted; want a unique violation")
	}

	if _, err := tryInsertParam(paramRow{biasSize: 16, active: false}); err != nil {
		t.Fatalf("inactive row for the same key rejected: %v", err)
	}
	if _, err := tryInsertParam(paramRow{biasSize: 16, active: false}); err != nil {
		t.Fatalf("second inactive row for the same key rejected: %v", err)
	}
}
