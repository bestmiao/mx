package ss

import (
	"io"
	"testing"
	"time"
)

// Bulk pacing must trigger on UDP activity from either gate:
// the mux session gate or the server-wide game gate that SS
// UDP replies register on.
func TestBulkPacedByExtraGateUDP(t *testing.T) {
	fast := bulkWriterFor(io.Discard, newGameGate(), newGameGate())
	start := time.Now()
	if _, err := fast.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Millisecond {
		t.Fatalf("bulk without UDP took %v, want unpaced", d)
	}

	extra := newGameGate()
	for i := 0; i < 20; i++ { extra.noteUDP() }
	slow := bulkWriterFor(io.Discard, newGameGate(), extra)
	start = time.Now()
	if _, err := slow.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 10*time.Millisecond {
		t.Fatalf("bulk with extra-gate UDP active took %v, want paced >=10ms", d)
	}
}
