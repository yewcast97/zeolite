package sandbox

import "testing"

func TestShellQuoteAndShellWord(t *testing.T) {
	if got := ShellQuote("/opt/homebrew/bin"); got != "'/opt/homebrew/bin'" {
		t.Errorf("ShellQuote plain = %q", got)
	}
	if got := ShellQuote("a'b"); got != `'a'\''b'` {
		t.Errorf("ShellQuote apostrophe = %q", got)
	}
	if got := ShellQuote(""); got != "''" {
		t.Errorf("ShellQuote empty = %q", got)
	}
	if got := ShellWord("/Applications/zeolite.app/Contents/MacOS/zeolite"); got != "/Applications/zeolite.app/Contents/MacOS/zeolite" {
		t.Errorf("ShellWord plain = %q", got)
	}
	if got := ShellWord("My App/bin"); got != "'My App/bin'" {
		t.Errorf("ShellWord space = %q", got)
	}
	if got := ShellWord("a'b"); got != `'a'\''b'` {
		t.Errorf("ShellWord apostrophe = %q", got)
	}
	if got := ShellWord(""); got != "''" {
		t.Errorf("ShellWord empty = %q", got)
	}
}
