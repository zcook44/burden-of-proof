package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestEditorProcess is the child process of the tests below.
func TestEditorProcess(t *testing.T) {
	root := os.Getenv("CHECKMATE_TEST_EDITOR")
	if root == "" {
		t.Skip("child process only")
	}
	files, err := loadChecklists(root, "")
	if err != nil {
		t.Fatal(err)
	}
	os.Exit(runEditor(sizedFixture(files)))
}

func editorProcess(t *testing.T, term string) *exec.Cmd {
	t.Helper()
	root := t.TempDir()
	hostCKLB(t, root, "h1", "demo", "V-1")
	cmd := exec.Command(os.Args[0], "-test.run=^TestEditorProcess$")
	cmd.Env = append(os.Environ(), "CHECKMATE_TEST_EDITOR="+root, "TERM="+term)
	return cmd
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no pseudo-terminal: ", err)
	}
	t.Cleanup(func() { master.Close() })
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Skip("no pseudo-terminal: ", err)
	}
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 30, Col: 100}); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Skip("no pseudo-terminal: ", err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminal: ", err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func exitCode(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
		return cmd.ProcessState.ExitCode()
	case <-time.After(20 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatal("the editor did not exit")
		return -1
	}
}

func TestEditorRefusesUnusableTerminals(t *testing.T) {
	check := func(name string, cmd *exec.Cmd, stderr *bytes.Buffer) {
		t.Helper()
		cmd.Stderr = stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if code := exitCode(t, cmd); code != 2 || !strings.Contains(stderr.String(), "--list") {
			t.Fatalf("%s: exit %d, %q", name, code, stderr)
		}
	}
	check("no terminal", editorProcess(t, "screen"), &bytes.Buffer{})
	_, slave := openPTY(t)
	half := editorProcess(t, "screen")
	half.Stdin = slave
	check("stdout is not a terminal", half, &bytes.Buffer{})
	half = editorProcess(t, "screen")
	half.Stdout = slave
	check("stdin is not a terminal", half, &bytes.Buffer{})
	for _, term := range []string{"dumb", ""} {
		cmd := editorProcess(t, term)
		cmd.Stdin, cmd.Stdout = slave, slave
		start := time.Now()
		check("TERM="+term, cmd, &bytes.Buffer{})
		if took := time.Since(start); took > 4*time.Second {
			t.Fatalf("TERM=%q stalled for %s", term, took)
		}
	}
}

func TestEditorExitsOnSignals(t *testing.T) {
	for i := 0; i < 5; i++ {
		for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
			master, slave := openPTY(t)
			cmd := editorProcess(t, "screen")
			var stderr bytes.Buffer
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			go func() {
				var seen []byte
				drawn := false
				buf := make([]byte, 4096)
				for {
					n, err := master.Read(buf)
					if err != nil {
						return
					}
					if seen = append(seen, buf[:n]...); !drawn && bytes.Contains(seen, []byte("V-1")) {
						drawn = true
						close(ready)
					}
				}
			}()
			select {
			case <-ready:
			case <-time.After(20 * time.Second):
				cmd.Process.Kill()
				t.Fatal("the editor did not draw")
			}
			cmd.Process.Signal(sig)
			if code := exitCode(t, cmd); code != 1 || !strings.Contains(stderr.String(), "stopped by a signal") {
				t.Fatalf("%v: exit %d, %q", sig, code, stderr.String())
			}
		}
	}
}
