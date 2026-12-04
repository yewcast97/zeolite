// Command appicon draws the app's icon: the cage of a zeolite's
// framework in ASCII art, drawn in characters of one flat color whose
// weights say how near each part of it is, on the palette's dark rounded
// square.
//
//	appicon <file.png>
package main

//go:generate go run . ../../resources/icon.png

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"strings"

	"zeolite/internal/chargrid"
	"zeolite/internal/palette"
)

// cage is the art: a sodalite cage, the unit that the frameworks of
// sodalite, zeolite A and faujasite are built of, seen a little from the
// side of one of its six-membered rings. It is a truncated octahedron:
// twenty-four T-atoms, silicon or aluminium, each at a corner where two
// six-membered rings and one four-membered ring meet, and thirty-six
// edges, each an oxygen bridge between two of them. Nothing is drawn of
// its faces: a framework is its corners and its edges.
//
// A dot is nothing. Every other character is a mark, and says by its
// weight how near that part of the cage is: the ring that faces out is
// the heaviest strokes, the one behind it, seen through the cage, the
// lightest. A T-atom is a knot of the two heaviest marks: `@` for the
// twelve of the near half, `%` for the twelve of the far half, which no
// edge is drawn with.
const cage = `
.................................@@@@...................
................@@@xxxxxxxxxxxxxx@@@@...................
...............@@@@xxxxxxxxxxx....@@x**.................
.............**x@@@...............xxx*++................
...........****..XX................XXX.%%%%.............
........%%+**....XXX...............XXX!%%%!.............
.......%%%%......XXX...............;XXX..!!!............
.......+%%+!!!...XXX...........%;;;;@@@@..!!!...........
......+++....!!;%@@@@###############@@@@...!!!..........
......++.......%%@@@@@#############.@@@@#...!!!.........
.....++........;;@@@@...........::....####...!!!........
....+++........;###..............::....####...!!!.......
....++........;####...............::....####...!!%......
...++........;;###.................::....#XXX..!%%%.....
..+++........;###...................::....XXXX!!%%%.....
.%%+........;####....................::%.;;XXXX...++....
%%%%!!.....;;###......................%%%;..XXXX..++....
.%%.!!!!;;%%###.......................:%.....XX@@@.++...
.++......%%####......................::.......@@@@@++*..
.**........###......................::........@@@@@xx@@.
.**......@@@@;......................:.........XXX.xx@@@@
.***...XX@@@@;;....................::........XXX....@@@.
.***xXXXXX@@@#;;..................::........XXX....***..
@@@@xxX.....###:::................:.........XXX....**...
@@@@.........###.::.............%%%........XXX....**....
..xxxx........###.%%%:::::::::::%%%.......XXX....***....
....xxx........###%%%:...........::.......XXX...***.....
.....xxx........###;.............;;......XXX....**......
......xxx........###;.............;.....XXX....***......
.......xxx........####............;;..X@@@X...***.......
........xxx........#@@@@XXXXXXXXXXXXXX@@@@@xx@@@........
.........xxx......XX@@@@XXXXXXXXXXXXX..@@@+xx@@@........
..........x@@@xxxXXX@@@@.....!!!!!%%%%!+++..............
...........@@@@xx++%%%!!!!!!!!!!!!.%%...................
...........@@@.....%%%..................................
`

// nothing is the character of the art that draws nothing.
const nothing = '.'

// The icon's measures, in pixels of a 1024 pixel icon, as macOS draws
// its icons: a rounded square that leaves a margin, and room between the
// square's edge and the cage.
const (
	size   = 1024
	margin = 100
	radius = 185
	room   = 76
)

// The marks stand as text does across, and closer down: a line is as
// high as rowPitch of the font's size, so that the lines close up into
// one surface.
const rowPitch = 0.86

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: appicon <file.png>")
		os.Exit(2)
	}
	img, err := icon()
	if err == nil {
		var f *os.File
		if f, err = os.Create(os.Args[1]); err == nil {
			if err = png.Encode(f, img); err == nil {
				err = f.Close()
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "appicon:", err)
		os.Exit(1)
	}
}

// rows are the lines of the art.
func rows() []string {
	return strings.Split(strings.Trim(cage, "\n"), "\n")
}

// icon draws the icon.
func icon() (*image.NRGBA, error) {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	// The rounded square, drawn in integer arithmetic so arm64 and amd64
	// produce the exact same pixels.
	drawRoundedSquare(img, margin, margin, size-margin, size-margin, radius, chargrid.RGB(palette.Panel))

	// The cage: the art is as wide as the square less the room around
	// it, and stands in the square's middle.
	lines := rows()
	columns := 0
	for _, l := range lines {
		columns = max(columns, len(l))
	}
	const side = size - 2*margin - 2*room
	cellW := float64(side) / float64(columns)
	face, err := chargrid.NewFace(cellW)
	if err != nil {
		return nil, err
	}
	cellH := face.Size * rowPitch
	left := float64(margin + room)
	top := (size - float64(len(lines))*cellH) / 2
	accent := image.NewUniform(chargrid.RGB(palette.Accent))
	for row, line := range lines {
		// Whole-pixel placement matches the Masthead and keeps font
		// rasterization identical across arm64 and amd64.
		rowY := math.Round(top + float64(row)*cellH)
		for col, r := range line {
			if r == nothing {
				continue
			}
			colX := math.Round(left + float64(col)*cellW)
			face.Draw(img, accent, colX, rowY, math.Round(cellH), r)
		}
	}
	return img, nil
}

// drawRoundedSquare fills [x0, x1) × [y0, y1) with circular corners of
// radius r using exact integer subpixel sampling so the output is
// bit-identical across architectures.
func drawRoundedSquare(img *image.NRGBA, x0, y0, x1, y1, r int, fill color.NRGBA) {
	const sub = 16
	const scale = 2 * sub
	r2 := int64(r*scale) * int64(r*scale)
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			cx := 0
			switch {
			case x < x0+r:
				cx = x0 + r
			case x >= x1-r:
				cx = x1 - r
			}
			cy := 0
			switch {
			case y < y0+r:
				cy = y0 + r
			case y >= y1-r:
				cy = y1 - r
			}
			if cx == 0 || cy == 0 {
				img.SetNRGBA(x, y, fill)
				continue
			}
			// Quick reject/accept for pixels clear of the circular arc.
			inside := 0
			baseX := int64(x*scale + 1 - cx*scale)
			baseY := int64(y*scale + 1 - cy*scale)
			for sy := int64(0); sy < sub; sy++ {
				dy := baseY + 2*sy
				dy2 := dy * dy
				for sx := int64(0); sx < sub; sx++ {
					dx := baseX + 2*sx
					if dx*dx+dy2 <= r2 {
						inside++
					}
				}
			}
			if inside == 0 {
				continue
			}
			a := uint8((inside*int(fill.A) + sub*sub/2) / (sub * sub))
			img.SetNRGBA(x, y, color.NRGBA{R: fill.R, G: fill.G, B: fill.B, A: a})
		}
	}
}
