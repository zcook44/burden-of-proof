package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// systemShims keep the installer away from system directories on the test host.
func systemShims(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	real, err := exec.LookPath("install")
	if err != nil {
		t.Skip("needs coreutils install")
	}
	for name, body := range map[string]string{
		"sudo":    "exit 0",
		"install": "for last; do :; done\ncase $last in /usr/*|/etc/*) exit 0 ;; esac\nexec " + real + " \"$@\"",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A noexec mount makes test -x false. A 0644 archive member does the same.
func TestInstallerAcceptsNonExecutableStaging(t *testing.T) {
	work := t.TempDir()
	name := "ceasefire-9.9.9-linux-amd64"
	bin := filepath.Join(work, name, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"docket", "checkmate"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 0\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	prefix := filepath.Join(work, "prefix")
	script, err := filepath.Abs("../../scripts/install-ceasefire.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-ec", "tar -czf \"$1.tar.gz\" \"$1\"; sha256sum \"$1.tar.gz\" > \"$1.tar.gz.sha256\"; exec bash \"$2\" --prefix \"$3\" \"$PWD/$1.tar.gz\"", "test", name, script, prefix)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "HOME="+work, "XDG_DATA_HOME="+work, "TMPDIR="+work, "PATH="+systemShims(t)+":"+prefix+"/bin:"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, tool := range []string{"docket", "checkmate"} {
		info, err := os.Stat(filepath.Join(prefix, "bin", tool))
		if err != nil || info.Mode().Perm() != 0755 {
			t.Fatal(tool, info, err)
		}
	}
}

type member struct {
	name, body, link string
	kind             byte
}

// writeArchive builds an archive byte for byte, including names tar would refuse.
func writeArchive(t *testing.T, path string, members ...member) {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		if m.kind == 0 {
			m.kind = tar.TypeReg
		}
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Linkname: m.link, Typeflag: m.kind, Mode: 0755, Size: int64(len(m.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(out.Bytes()), filepath.Base(path))
	sums, err := os.OpenFile(path+".sha256", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer sums.Close()
	if _, err := sums.WriteString(sum); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}

func goodMembers(root, version string) []member {
	body := "#!/bin/sh\necho " + version + "\n"
	return []member{{name: root + "/bin/docket", body: body}, {name: root + "/bin/checkmate", body: body}}
}

func runInstaller(t *testing.T, script, home, prefix string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script, "--prefix", prefix}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_DATA_HOME="+home, "TMPDIR="+home, "PATH="+systemShims(t)+":"+prefix+"/bin:"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallerRefusesHostileArchives(t *testing.T) {
	script, err := filepath.Abs("../../scripts/install-ceasefire.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := "ceasefire-9.9.9-linux-amd64"
	for name, bad := range map[string]member{
		"parent":    {name: root + "/../../escaped", body: "x"},
		"absolute":  {name: "/tmp/escaped", body: "x"},
		"symlink":   {name: root + "/link", link: "/etc", kind: tar.TypeSymlink},
		"hard link": {name: root + "/link", link: "/etc/passwd", kind: tar.TypeLink},
		"fifo":      {name: root + "/pipe", kind: tar.TypeFifo},
		"second":    {name: "other/file", body: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			path := filepath.Join(work, root+".tar.gz")
			writeArchive(t, path, append(goodMembers(root, "9.9.9"), bad)...)
			prefix := filepath.Join(work, "prefix")
			out, err := runInstaller(t, script, work, prefix, path)
			if err == nil || !strings.Contains(out, "archive") {
				t.Fatalf("installed a hostile archive: %v\n%s", err, out)
			}
			if _, err := os.Stat(prefix); !os.IsNotExist(err) {
				t.Fatal("wrote to the prefix before refusing")
			}
		})
	}
}

// checkout copies the installer into a scratch tree so it finds scratch releases.
func checkout(t *testing.T, edit func(string) string) (string, string) {
	t.Helper()
	work := t.TempDir()
	for _, dir := range []string{"scripts", "dist/releases"} {
		if err := os.MkdirAll(filepath.Join(work, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob("../../scripts/*")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if filepath.Base(file) == "install-ceasefire.sh" {
			data = []byte(edit(string(data)))
		}
		if err := os.WriteFile(filepath.Join(work, "scripts", filepath.Base(file)), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	return work, filepath.Join(work, "scripts", "install-ceasefire.sh")
}

func TestInstallerPicksHighestVersion(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("archives are named for amd64")
	}
	work, script := checkout(t, func(s string) string { return s })
	for i, version := range []string{"1.10.0", "1.10.0-rc1", "1.9.0", "1.2.0"} {
		root := fmt.Sprintf("ceasefire-%s-linux-amd64", version)
		path := filepath.Join(work, "dist/releases", root+".tar.gz")
		writeArchive(t, path, goodMembers(root, version)...)
		stamp := time.Now().Add(time.Duration(i) * time.Hour) // The oldest version is the newest file.
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	prefix := filepath.Join(work, "prefix")
	if out, err := runInstaller(t, script, work, prefix); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, err := exec.Command(filepath.Join(prefix, "bin", "checkmate")).Output(); err != nil || string(got) != "1.10.0\n" {
		t.Fatalf("installed %q: %v", got, err)
	}
}

func TestInstallerCompletionFallsBackToPrefix(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only directory")
	}
	system := t.TempDir()
	if err := os.Chmod(system, 0555); err != nil {
		t.Fatal(err)
	}
	work, script := checkout(t, func(s string) string {
		s = strings.ReplaceAll(s, "/usr/share/bash-completion/completions", system)
		return strings.ReplaceAll(s, "sudo -n true", "false")
	})
	root := "ceasefire-9.9.9-linux-amd64"
	path := filepath.Join(work, root+".tar.gz")
	writeArchive(t, path, goodMembers(root, "9.9.9")...)
	prefix := filepath.Join(work, "prefix")
	out, err := runInstaller(t, script, work, prefix, path)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if info, err := os.Stat(filepath.Join(prefix, "share/bash-completion/completions/checkmate")); err != nil || info.Mode().Perm() != 0644 {
		t.Fatal(info, err)
	}
}
