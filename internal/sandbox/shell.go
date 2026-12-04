package sandbox

import (
	"regexp"
	"strings"
)

var plainShellWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// ShellQuote writes a string as one single-quoted word of a shell's.
func ShellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// ShellWord writes a word as a shell reads one word: as it is where it
// holds nothing a shell reads, and via ShellQuote otherwise.
func ShellWord(word string) string {
	if plainShellWord.MatchString(word) {
		return word
	}
	return ShellQuote(word)
}
