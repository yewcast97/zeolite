package chargrid

import (
	"go/parser"
	"go/token"
	"image/color"
	"path/filepath"
	"strings"
	"testing"
)

// The character grid is read by the icon's generator and the Masthead's
// alike: it imports nothing of the app's.
func TestChargridImportsNothingOfOurs(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range names {
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			if path := strings.Trim(imp.Path.Value, `"`); strings.HasPrefix(path, "zeolite/") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	if len(names) < 2 {
		t.Errorf("read %d files: the test is not reading the package", len(names))
	}
}

func TestRGBParsesPaletteHex(t *testing.T) {
	want := color.NRGBA{R: 0x74, G: 0xad, B: 0xe8, A: 255}
	if got := RGB("#74ade8"); got != want {
		t.Errorf("RGB(#74ade8) = %v, want %v", got, want)
	}
}
