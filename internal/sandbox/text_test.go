package sandbox

import "testing"

func TestCleanLine(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"  hello\tworld\r\n", "hello world"},
		{"safe\u202ereversed\u2066text\x00\x1b[31m", "safereversedtext[31m"},
		{"\u061c\u200e\u200f clean \u202a\u2069", "clean"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := CleanLine(tt.in); got != tt.want {
			t.Errorf("CleanLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSanitizeBrowserError(t *testing.T) {
	tests := []struct {
		ready bool
		raw   string
		want  string
	}{
		{true, "anything", ""},
		{false, "", ""},
		{false, "it did not start", "it did not start"},
		{false, "it exited", "it exited"},
		{false, "it exited: status 1", "it exited"},
		{false, "it exited:status 1", "it exited"},
		{false, "not accepting connections yet", "not accepting connections yet"},
		{false, "injected text from container", "not ready"},
	}
	for _, tt := range tests {
		if got := SanitizeBrowserError(tt.ready, tt.raw); got != tt.want {
			t.Errorf("SanitizeBrowserError(%v, %q) = %q, want %q", tt.ready, tt.raw, got, tt.want)
		}
	}
}
