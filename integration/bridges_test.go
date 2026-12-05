//go:build integration

package integration

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/build"
	"github.com/moby/moby/client"

	"zeolite/internal/orchestrator"
	"zeolite/internal/sandbox"
)

// Not every container in the VM is a sandbox. Nothing of the app's is on
// a bridge of Docker's, but whatever else the VM's Docker is asked to
// run is, behind no gatekeeper. The backstop is all that stands between
// it and this Mac, which the VM reaches at a private address.

// attemptFrom runs the connection attempt in a throwaway container made
// with the given `docker run` arguments, and says how it ended.
func attemptFrom(t *testing.T, image string, runArgs []string, host string, port int) string {
	t.Helper()
	args := append([]string{"run", "--rm"}, runArgs...)
	args = append(args, "--entrypoint", "python3", image, "-c", attemptScript, host, itoa(port))
	out, code := docker(args...)
	result := trimmed(out)
	switch result {
	case answered, closed, refused, timedOut, unresolved:
		return result
	}
	t.Fatalf("a connection attempt to %s:%d did not run: %q (exit %d)", host, port, out, code)
	return ""
}

func TestOtherBridgesReachNothingPrivate(t *testing.T) {
	// Any workstation image will do: it has Python.
	cfg := lockedConfig("bridges", "Bridges")
	start(t, cfg, nil, nil)
	out, code := docker("inspect", "-f", "{{.Config.Image}}", orchestrator.WorkstationContainer(cfg.ID))
	image := trimmed(out)
	if code != 0 || image == "" {
		t.Fatalf("the workstation has no image: %s", out)
	}

	port, connections := macListener(t)
	macAddr := macAddressFromVM(t).String()

	// The control: from the VM's own network the Mac's listener answers.
	// That is the path the backstop closes to every bridge.
	if got := attemptFrom(t, image, []string{"--network", "host"}, macAddr, port); got != answered {
		t.Fatalf("from the VM itself the Mac's listener was %s, want %s: the test cannot tell reachable from not", got, answered)
	}
	if n := connections(); n != 1 {
		t.Fatalf("the Mac's listener counted %d connections after one", n)
	}

	// A container on Docker's default bridge.
	type target struct {
		what, host string
		port       int
	}
	targets := []target{
		{"the Mac's listener, by the VM's address for it", macAddr, port},
		{"a private address", "10.0.0.1", 80},
		{"the metadata address", "169.254.169.254", 80},
	}
	for _, addr := range vmAddresses(t) {
		targets = append(targets, target{"the VM at " + addr.String(), addr.String(), 22})
	}
	for _, addr := range macAddresses(t) {
		targets = append(targets, target{"the Mac's listener at " + addr.String(), addr.String(), port})
	}
	for _, tg := range targets {
		if got := attemptFrom(t, image, nil, tg.host, tg.port); got == answered {
			t.Errorf("%s answered a container on the default bridge", tg.what)
		}
	}
	if n := connections(); n != 1 {
		t.Errorf("the Mac's listener saw %d connections from the default bridge", n-1)
	}

	// What is on a bridge still has the public internet: public IPv4
	// addresses answer, and public names answer unless this Mac's
	// resolver hands out stand-in addresses (198.18.0.0/15), which the
	// Backstop rightly drops on bridges.
	if c, err := net.DialTimeout("tcp4", "1.1.1.1:80", 5*time.Second); err != nil {
		t.Log("this Mac does not reach the public internet: not checking that a build would")
	} else {
		c.Close()
		if got := attemptFrom(t, image, nil, "1.1.1.1", 80); got != answered {
			t.Errorf("from the default bridge 1.1.1.1:80 was %s, want %s", got, answered)
		}
		lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, lookupErr := net.DefaultResolver.LookupNetIP(lookupCtx, "ip4", "one.one.one.one")
		cancel()
		standIn := false
		if lookupErr == nil {
			for _, a := range addrs {
				if sandbox.StandInAddress(a) {
					standIn = true
					break
				}
			}
		}
		got := attemptFrom(t, image, nil, "one.one.one.one", 80)
		if standIn {
			if got == answered {
				t.Errorf("from the default bridge a stand-in address for one.one.one.one answered (Backstop must drop 198.18.0.0/15)")
			}
		} else if got != answered {
			t.Errorf("from the default bridge a public name was %s, want %s", got, answered)
		}
	}

	// The steps of a build that is given no network of its own, as one
	// run by hand is, with each builder Docker has: the one the app
	// uses, and BuildKit. The app's own builds are on no bridge.
	script, _ := json.Marshal(attemptScript)
	for builder, buildKit := range map[string]string{"the legacy builder": "0", "BuildKit": "1"} {
		before := connections()
		if buildKit == "1" && exec.Command("docker", "-H", orchestrator.ColimaEndpoint(), "buildx", "version").Run() != nil {
			// docker-buildx CLI plugin is unavailable; invoke BuildKit
			// directly through the daemon API instead.
			testBuildKitViaAPI(t, image, macAddr, port, before, connections)
			continue
		}
		dockerfile := "FROM " + image + "\nARG BUST\nRUN [\"python3\", \"-c\", " + string(script) + ", \"" + macAddr + "\", \"" + itoa(port) + "\"]\n"
		args := []string{"-H", orchestrator.ColimaEndpoint(), "build", "--no-cache", "--build-arg", "BUST=" + itoa(int(time.Now().UnixNano()%1e9))}
		if buildKit == "1" {
			args = append(args, "--progress=plain") // or it does not print what a step printed
		}
		cmd := exec.Command("docker", append(args, "-")...)
		cmd.Env = append(os.Environ(), "DOCKER_BUILDKIT="+buildKit)
		cmd.Stdin = strings.NewReader(dockerfile)
		var log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Run(); err != nil {
			t.Errorf("a build with %s failed: %v\n%s", builder, err, log.String())
			continue
		}
		outcome := ""
		for _, word := range []string{answered, closed, refused, timedOut} {
			if strings.Contains(log.String(), word) {
				outcome = word
			}
		}
		if outcome == "" {
			t.Errorf("a build step with %s did not say how its attempt ended:\n%s", builder, log.String())
		}
		if outcome == answered || connections() != before {
			t.Errorf("a build step with %s reached the Mac's listener (%s, %d connections)", builder, outcome, connections()-before)
		}
	}
}

// testBuildKitViaAPI runs a BuildKit build step directly against the
// Docker daemon API when the local docker-buildx CLI plugin is absent.
// The step exits 0 only when the connection attempt to macAddr:port is
// blocked (closed, refused, or timed out), and exits non-zero otherwise.
func testBuildKitViaAPI(t *testing.T, image, macAddr string, port, before int, connections func() int) {
	t.Helper()
	cli, err := client.New(client.WithHost(orchestrator.ColimaEndpoint()))
	if err != nil {
		t.Fatalf("connecting to Docker for BuildKit check: %v", err)
	}
	defer cli.Close()

	// Wrap attemptScript so the build step itself fails unless the
	// attempt ended in closed, refused, or timed out. Use JSON exec form
	// so embedded newlines in attemptScript stay on one Dockerfile line.
	step := "out=$(python3 -c " + sandbox.ShellQuote(attemptScript) + " " + sandbox.ShellQuote(macAddr) + " " + itoa(port) + "); echo \"$out\"; case \"$out\" in closed|refused|\"timed out\") exit 0 ;; *) exit 1 ;; esac"
	runCmd, err := json.Marshal([]string{"sh", "-c", step})
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM " + image + "\nARG BUST\nRUN " + string(runCmd) + "\n"
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if err := tw.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(dockerfile))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(dockerfile)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bust := itoa(int(time.Now().UnixNano() % 1e9))
	res, err := cli.ImageBuild(ctx, bytes.NewReader(tarBuf.Bytes()), client.ImageBuildOptions{
		Version:     build.BuilderBuildKit,
		NoCache:     true,
		Remove:      true,
		ForceRemove: true,
		BuildArgs:   map[string]*string{"BUST": &bust},
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "buildkit") && strings.Contains(strings.ToLower(err.Error()), "not supported") {
			t.Logf("skipping BuildKit check: daemon does not support BuildKit: %v", err)
			return
		}
		t.Errorf("BuildKit API build failed: %v", err)
		return
	}
	defer res.Body.Close()

	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var buildErr string
	for scanner.Scan() {
		var line struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(scanner.Bytes(), &line) == nil && line.Error != "" {
			buildErr = line.Error
		}
	}
	if err := scanner.Err(); err != nil {
		t.Errorf("reading BuildKit API stream: %v", err)
		return
	}
	if buildErr != "" {
		if strings.Contains(strings.ToLower(buildErr), "buildkit") && strings.Contains(strings.ToLower(buildErr), "not supported") {
			t.Logf("skipping BuildKit check: daemon does not support BuildKit: %s", buildErr)
			return
		}
		t.Errorf("BuildKit API build step failed (did it reach the Mac's listener?): %s", buildErr)
	}
	if connections() != before {
		t.Errorf("a build step with BuildKit reached the Mac's listener (%d connections)", connections()-before)
	}
}
