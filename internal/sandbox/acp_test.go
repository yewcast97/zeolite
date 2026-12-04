package sandbox

import "testing"

func TestACPMaxLine(t *testing.T) {
	// A message of the Agent Client Protocol may hold a picture.
	if ACPMaxLine != 16<<20 {
		t.Errorf("a message of the Agent Client Protocol is bounded at %d bytes", ACPMaxLine)
	}
}
