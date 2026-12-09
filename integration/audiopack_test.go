//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zeolite/internal/orchestrator"
	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

func audioProductionPack(t *testing.T) pack.Manifest {
	t.Helper()
	catalog, err := pack.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enabled := catalog.Enabled(sandbox.Config{Packs: []string{"audio-production"}})
	if len(enabled) != 1 {
		t.Fatal("no audio-production Capability Pack in catalog")
	}
	return enabled[0]
}

// seedFLACSFZ generates a decaying stereo FLAC sample and minimal SFZ
// instrument file under dir inside the workstation so tests exercise offline
// SFZ rendering with FLAC sample decoding from a Shared Folder.
func seedFLACSFZ(t *testing.T, sandboxID, dir, sfzName, sampleName string, freqHz float64, keyCenter int) {
	t.Helper()
	script := fmt.Sprintf(`python3 - <<'PY'
import os
import numpy as np
import soundfile as sf

out_dir = %q
os.makedirs(out_dir, exist_ok=True)
sr = 44100
t = np.linspace(0.0, 1.5, int(sr * 1.5), endpoint=False)
env = np.exp(-2.8 * t) * np.minimum(1.0, t / 0.008)
wave = 0.6 * env * (np.sin(2.0 * np.pi * %f * t) + 0.3 * np.sin(4.0 * np.pi * %f * t))
stereo = np.column_stack([wave, wave * 0.95]).astype(np.float32)
sf.write(os.path.join(out_dir, %q), stereo, sr, format="FLAC", subtype="PCM_16")
with open(os.path.join(out_dir, %q), "w", encoding="utf-8") as f:
    f.write("<region> sample=%s pitch_keycenter=%d lokey=0 hikey=127 ampeg_release=0.25\n")
PY`, dir, freqHz, freqHz, sampleName, sfzName, sampleName, keyCenter)
	if out, code := inSandbox(sandboxID, script); code != 0 {
		t.Fatalf("seeding SFZ instrument under %s (exit %d):\n%s", dir, code, out)
	}
}

func assertPDF(t *testing.T, path string, minBytes int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading PDF %s: %v", path, err)
	}
	if len(data) < minBytes {
		t.Errorf("PDF %s is %d bytes, want at least %d", path, len(data), minBytes)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Errorf("PDF %s lacks %%PDF- header", path)
	}
}

func assertPNG(t *testing.T, path string, minW, minH int, requireMultipleColors bool) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("opening PNG %s: %v", path, err)
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatalf("decoding PNG %s: %v", path, err)
	}
	b := img.Bounds()
	if b.Dx() < minW || b.Dy() < minH {
		t.Errorf("PNG %s bounds = %dx%d, want at least %dx%d", path, b.Dx(), b.Dy(), minW, minH)
	}
	if !requireMultipleColors {
		return
	}
	stepX := max(1, b.Dx()/64)
	stepY := max(1, b.Dy()/64)
	first := color.NRGBAModel.Convert(img.At(b.Min.X, b.Min.Y)).(color.NRGBA)
	for y := b.Min.Y; y < b.Max.Y; y += stepY {
		for x := b.Min.X; x < b.Max.X; x += stepX {
			if color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA) != first {
				return
			}
		}
	}
	t.Errorf("PNG %s appears to be a single uniform color %+v", path, first)
}

func assertMusicXML(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading MusicXML %s: %v", path, err)
	}
	if !bytes.Contains(data, []byte("<score-partwise")) {
		t.Errorf("MusicXML %s does not contain <score-partwise", path)
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		if _, err := dec.Token(); err != nil {
			if err == io.EOF {
				return
			}
			t.Errorf("MusicXML %s is not well-formed XML: %v", path, err)
			return
		}
	}
}

func assertRenderedAudio(t *testing.T, sandboxID, wavPath, mp3Path string, minSeconds, minPeak, minLUFS, maxLUFS float64) {
	t.Helper()
	for _, p := range []string{wavPath, mp3Path} {
		out, code := inSandbox(sandboxID, "ffprobe -v error -show_entries format=duration -show_entries stream=codec_type,sample_rate -of default=noprint_wrappers=1 "+sandbox.ShellQuote(p))
		if code != 0 {
			t.Fatalf("ffprobe failed for %s (exit %d):\n%s", p, code, out)
		}
		if !strings.Contains(out, "codec_type=audio") {
			t.Errorf("ffprobe output for %s lacks audio stream:\n%s", p, out)
		}
		var dur float64
		for _, line := range strings.Split(out, "\n") {
			if raw, ok := strings.CutPrefix(strings.TrimSpace(line), "duration="); ok {
				if parsed, err := strconv.ParseFloat(raw, 64); err == nil {
					dur = parsed
				}
			}
		}
		if dur < minSeconds {
			t.Errorf("audio %s duration = %.2fs, want at least %.2fs", p, dur, minSeconds)
		}
	}
	script := fmt.Sprintf(`python3 - <<'PY'
import json
import numpy as np
import pyloudnorm as pyln
import soundfile as sf

data, sr = sf.read(%q, dtype="float64")
peak = float(np.max(np.abs(data)))
duration = float(len(data)) / float(sr)
lufs = float(pyln.Meter(sr).integrated_loudness(data))
print(json.dumps({"sr": sr, "duration": duration, "peak": peak, "lufs": lufs}))
PY`, wavPath)
	out, code := inSandbox(sandboxID, script)
	if code != 0 {
		t.Fatalf("measuring %s (exit %d):\n%s", wavPath, code, out)
	}
	var stats struct {
		SR       int     `json:"sr"`
		Duration float64 `json:"duration"`
		Peak     float64 `json:"peak"`
		LUFS     float64 `json:"lufs"`
	}
	if err := json.Unmarshal([]byte(trimmed(out)), &stats); err != nil {
		t.Fatalf("parsing stats %q for %s: %v", out, wavPath, err)
	}
	t.Logf("%s: sr=%d duration=%.2fs peak=%.4f lufs=%.2f", wavPath, stats.SR, stats.Duration, stats.Peak, stats.LUFS)
	if stats.SR <= 0 {
		t.Errorf("%s sample rate = %d, want > 0", wavPath, stats.SR)
	}
	if stats.Duration < minSeconds {
		t.Errorf("%s duration = %.2fs, want at least %.2fs", wavPath, stats.Duration, minSeconds)
	}
	if stats.Peak < minPeak {
		t.Errorf("%s peak = %.4f, want at least %.4f", wavPath, stats.Peak, minPeak)
	}
	if stats.LUFS < minLUFS || stats.LUFS > maxLUFS {
		t.Errorf("%s integrated loudness = %.2f LUFS, want between %.2f and %.2f", wavPath, stats.LUFS, minLUFS, maxLUFS)
	}
}

// TestAudioProductionPack exercises the built-in audio-production Capability
// Pack end to end inside an offline, read-only-root workstation container.
func TestAudioProductionPack(t *testing.T) {
	audio := audioProductionPack(t)
	const folderName = "test-audio-pack"
	_, folder := aSharedFolder(t, folderName)

	cfg := lockedConfig("audio-pack", "Audio")
	cfg.Packs = []string{audio.Name}
	cfg.SharedFolder = folderName
	startWith(t, cfg, []pack.Manifest{audio}, orchestrator.StartOptions{SharedFolder: folder})

	waitFor(t, 30*time.Second, "the workstation to report its first status", func() bool {
		w, ok := updates.workstationOf(cfg.ID)
		return ok && w.Clock != ""
	})
	if w, _ := updates.workstationOf(cfg.ID); len(w.Daemons) != 0 {
		t.Errorf("audio-production reported background daemons: %+v", w.Daemons)
	}
	if out, code := inSandbox(cfg.ID, `cat "$OPENCODE_CONFIG" ~/.claude.json ~/.codex/config.toml`); code != 0 || strings.Count(out, sandbox.StateServer) < 3 || strings.Contains(out, audio.Name) {
		t.Errorf("unexpected MCP registries (exit %d):\n%s", code, out)
	}

	seedFLACSFZ(t, cfg.ID, "/workspace/shared/sfz", "tone.sfz", "tone_a4.flac", 440.0, 69)

	pipeline := `set -eu
cat > /tmp/score.ly <<'LY'
\version "2.24.0"
\header { title = "Spring Wind" }
\score {
  <<
    \new Voice = "mel" { \relative c'' { c4 d e g } }
    \new Lyrics \lyricsto "mel" { 春 风 吹 过 }
  >>
  \layout {}
  \midi {}
}
LY
lilypond -o /workspace/shared/score /tmp/score.ly
pdftoppm -png -r 100 /workspace/shared/score.pdf /workspace/shared/page

cat > /tmp/tune.abc <<'ABC'
X:1
T:Test Tune
M:4/4
L:1/4
Q:1/4=120
K:C
C E G c | c G E C |
ABC
abc2midi /tmp/tune.abc -o /workspace/shared/abc.mid

test -r /usr/share/sounds/sf2/default-GM.sf2
fluidsynth -ni -F /workspace/shared/gm-default.wav -r 44100 /workspace/shared/abc.mid
fluidsynth -ni -F /workspace/shared/gm-explicit.wav -r 44100 /usr/share/sounds/sf2/FluidR3_GM.sf2 /workspace/shared/abc.mid

python3 - <<'PY'
import mido
mid = mido.MidiFile(ticks_per_beat=480)
track = mido.MidiTrack()
mid.tracks.append(track)
track.append(mido.MetaMessage("set_tempo", tempo=500000, time=0))
track.append(mido.Message("note_on", note=69, velocity=100, time=0))
track.append(mido.Message("note_off", note=69, velocity=0, time=960))
track.append(mido.Message("note_on", note=73, velocity=100, time=0))
track.append(mido.Message("note_off", note=73, velocity=0, time=960))
mid.save("/workspace/shared/sfz/note.mid")
PY
sfizz_render --sfz /workspace/shared/sfz/tone.sfz --midi /workspace/shared/sfz/note.mid --wav /workspace/shared/sfz.wav --samplerate 44100

rubberband -t 0.9 -p 2 /workspace/shared/sfz.wav /tmp/stretched.wav
sox /tmp/stretched.wav /tmp/sox-check.mp3
sox /tmp/sox-check.mp3 /tmp/sox-check.flac
aubiopitch /tmp/stretched.wav >/dev/null
mediainfo /tmp/sox-check.flac | grep -q FLAC
ffmpeg -y -v error -i /workspace/shared/gm-explicit.wav -i /workspace/shared/sfz.wav -filter_complex amix=inputs=2:duration=longest /tmp/ffmpeg-mix.wav

python3 - <<'PY'
import os
import matplotlib.pyplot as plt
from midiutil import MIDIFile
import music21
from mutagen.id3 import ID3, TIT2
import numpy as np
from pedalboard import Compressor, Pedalboard, Reverb
import pretty_midi
from pydub import AudioSegment
import pyloudnorm as pyln
from scipy import signal
import soundfile as sf

assert os.environ.get("MPLBACKEND") == "Agg", os.environ.get("MPLBACKEND")

for wav in ("/workspace/shared/gm-default.wav", "/workspace/shared/gm-explicit.wav", "/workspace/shared/sfz.wav"):
    samples, _ = sf.read(wav, dtype="float32")
    peak = float(np.max(np.abs(samples)))
    assert peak > 0.05, f"{wav} peak too low: {peak}"

score = music21.stream.Score()
part = music21.stream.Part()
for name in ("C4", "E4", "G4", "C5", "B4", "G4", "E4", "C4"):
    part.append(music21.note.Note(name, quarterLength=1.0))
score.append(part)
score.write("musicxml", fp="/workspace/shared/piece.musicxml")

mu = MIDIFile(1)
mu.addTempo(0, 0, 120)
for idx, pitch in enumerate((60, 64, 67, 72)):
    mu.addNote(0, 0, pitch, idx * 0.5, 0.5, 96)
with open("/tmp/midiutil.mid", "wb") as f:
    mu.writeFile(f)

pm = pretty_midi.PrettyMIDI("/tmp/midiutil.mid")
synth = pm.fluidsynth(fs=44100, sf2_path="/usr/share/sounds/sf2/FluidR3_GM.sf2")
sos = signal.butter(2, 60.0, btype="highpass", fs=44100, output="sos")
filtered = signal.sosfilt(sos, synth).astype(np.float32)
stereo = np.stack([filtered, filtered], axis=0)

board = Pedalboard([Compressor(threshold_db=-16.0, ratio=3.0), Reverb(room_size=0.35, wet_level=0.25)])
wet = board(stereo, 44100).T.astype(np.float64)
if len(wet) < 44100 * 3:
    wet = np.pad(wet, ((0, 44100 * 3 - len(wet)), (0, 0)))

meter = pyln.Meter(44100)
loudness = meter.integrated_loudness(wet)
normalized = pyln.normalize.loudness(wet, loudness, -14.0)
sf.write("/workspace/shared/master.wav", normalized, 44100, subtype="FLOAT")

pcm = np.clip(normalized, -1.0, 1.0)
sf.write("/tmp/master-pcm.wav", pcm, 44100, subtype="PCM_16")
AudioSegment.from_wav("/tmp/master-pcm.wav").export("/workspace/shared/master.mp3", format="mp3", bitrate="192k")
tags = ID3()
tags.add(TIT2(encoding=3, text="Audio Pack Verification"))
tags.save("/workspace/shared/master.mp3")
assert str(ID3("/workspace/shared/master.mp3")["TIT2"]) == "Audio Pack Verification"

fig, ax = plt.subplots(figsize=(6, 3))
ax.specgram(normalized[:, 0], Fs=44100)
ax.set_title("Mix Spectrogram")
fig.savefig("/workspace/shared/spec.png", dpi=100)
plt.close(fig)
PY`
	if out, code := inLoginShell(cfg.ID, pipeline); code != 0 {
		t.Fatalf("audio-production pipeline failed (exit %d):\n%s", code, out)
	}

	assertPDF(t, filepath.Join(folder, "score.pdf"), 1024)
	assertPNG(t, filepath.Join(folder, "page-1.png"), 200, 100, true)
	assertPNG(t, filepath.Join(folder, "spec.png"), 200, 100, true)
	assertMusicXML(t, filepath.Join(folder, "piece.musicxml"))
	assertRenderedAudio(t, cfg.ID, "/workspace/shared/master.wav", "/workspace/shared/master.mp3", 2.5, 0.05, -14.5, -13.5)
}

// TestAudioProductionExperiment drives opencode through the OpenRouter API
// inside a sandbox with audio-production enabled and Host Tools disabled,
// confirming an agent completes engraving, SF2/SFZ rendering, mixing,
// loudness normalization, and spectrogram generation inside the workstation.
func TestAudioProductionExperiment(t *testing.T) {
	key := openRouterKey(t)
	audio := audioProductionPack(t)
	const folderName = "test-audio-production-experiment"
	_, folder := aSharedFolder(t, folderName)

	cfg := openConfig(t, "audio-exp")
	cfg.Resources.MemoryMB = 6144
	cfg.SharedFolder = folderName
	cfg.Packs = []string{audio.Name}
	e := &experiment{
		t:      t,
		cfg:    cfg,
		key:    key,
		redact: newRedactor(map[string]string{key: "the API key"}),
	}

	startWith(t, cfg, []pack.Manifest{audio}, orchestrator.StartOptions{SharedFolder: folder})
	noteLocks(t, cfg.ID)
	waitState(t, cfg.ID, sandbox.StateGateOpen, 60*time.Second)
	capture := captureTUN(t, cfg.ID)

	seedFLACSFZ(t, cfg.ID, "/workspace/shared/sfz", "synth_bell.sfz", "bell_c4.flac", 261.6256, 60)
	installAgent(t, cfg.ID)
	defineModel(t, cfg.ID)

	prompt := "Using only local Linux tools already installed here (no network downloads), create a short 4-bar two-track musical arrangement (around 6 to 8 seconds at 120 BPM) and write all final deliverables under /workspace/shared/out/:\n" +
		"1. Engrave a 4-bar score with short English or Chinese lyrics using LilyPond to /workspace/shared/out/score.pdf and render its first page as PNG to /workspace/shared/out/score.png (for example using pdftoppm -png -singlefile).\n" +
		"2. Export a valid MusicXML score to /workspace/shared/out/score.musicxml using Python music21.\n" +
		"3. Generate MIDI for two parts: render Track 1 (chords/accompaniment) to WAV using fluidsynth (note FluidSynth 2.x requires options like -ni -F out.wav -r 44100 before the soundfont and MIDI paths) with /usr/share/sounds/sf2/FluidR3_GM.sf2, and render Track 2 (melody) to WAV using sfizz_render (--sfz /workspace/shared/sfz/synth_bell.sfz --midi ... --wav ... --samplerate 44100).\n" +
		"4. Mix both non-silent stems in Python, apply compression and reverb with pedalboard, normalize integrated loudness of the stereo mix to -14.0 LUFS with pyloudnorm, write /workspace/shared/out/master.wav (float or 24-bit PCM so loudness matches closely without clipping) and /workspace/shared/out/master.mp3, and plot a spectrogram PNG to /workspace/shared/out/spectrogram.png with matplotlib.\n" +
		"Verify all output files exist and are non-empty, then stop."
	e.ask("audio arrangement workflow", prompt)

	outDir := filepath.Join(folder, "out")
	assertPDF(t, filepath.Join(outDir, "score.pdf"), 1024)
	assertPNG(t, filepath.Join(outDir, "score.png"), 200, 100, true)
	assertPNG(t, filepath.Join(outDir, "spectrogram.png"), 200, 100, true)
	assertMusicXML(t, filepath.Join(outDir, "score.musicxml"))
	assertRenderedAudio(t, cfg.ID, "/workspace/shared/out/master.wav", "/workspace/shared/out/master.mp3", 2.5, 0.05, -16.0, -12.0)
	capture.expectGated(t)
}
