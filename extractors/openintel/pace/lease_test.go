package pace

import (
	"os"
	"testing"
)

func TestLeaseLuaMatchesCanonical(t *testing.T) {
	canonical, err := os.ReadFile("../../rate-limit/lease.lua")
	if err != nil {
		t.Fatalf("read canonical lease.lua: %v", err)
	}
	if leaseLua != string(canonical) {
		t.Fatalf("embedded lease.lua drifted from canonical extractors/rate-limit/lease.lua "+
			"(embedded %d bytes, canonical %d bytes); re-copy it: "+
			"cp extractors/rate-limit/lease.lua extractors/openintel/pace/lease.lua",
			len(leaseLua), len(canonical))
	}
}
