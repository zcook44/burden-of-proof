package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zcook44/burden-of-proof/internal/dirlock"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func readAll(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
func noStaged(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".docket-*"))
	if err != nil || len(left) != 0 {
		t.Fatal("staged files left behind:", left, err)
	}
}

func TestFailedWritePublishesNothing(t *testing.T) {
	previous := writeStaged
	defer func() { writeStaged = previous }()
	writeStaged = func(f *os.File, body []byte) error {
		_, _ = f.Write(body[:1])
		return errors.New("synthetic full disk")
	}
	dir := privateDir(t)
	fresh := filepath.Join(dir, "new.cklb")
	if _, err := writeBatchResult(fresh, []byte("body")); err == nil {
		t.Fatal("reported success")
	}
	if _, err := os.Lstat(fresh); !os.IsNotExist(err) {
		t.Fatal("published a partial checklist")
	}
	kept := filepath.Join(dir, "RHEL_9_STIG.tailoring.yaml")
	if err := os.WriteFile(kept, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateReplace(kept, []byte("old"), []byte("new")); err == nil || readAll(t, kept) != "old" {
		t.Fatal("damaged the existing tailoring file", err)
	}
	noStaged(t, dir)
}

func TestPublishNeverReplacesANewOutput(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "x.cklb")
	fd, err := openPrivateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishAt(fd, output{path, []byte("one")}, false); err != nil {
		t.Fatal(err)
	}
	if err := publishAt(fd, output{path, []byte("two")}, false); err == nil || readAll(t, path) != "one" {
		t.Fatal("replaced an existing output", err)
	}
	noStaged(t, dir)
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
}

func TestReplaceOutputsRefusesAnEditedChecklist(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "x.cklb")
	if _, err := writeBatchResult(path, []byte("edited")); err != nil {
		t.Fatal(err)
	}
	err := replaceOutputs(path, []byte("converted"), output{path, []byte("converted")})
	if !errors.Is(err, errEdited) || readAll(t, path) != "edited" {
		t.Fatal("overwrote an edit", err)
	}
}

func TestOutputWaitsForCheckmateLock(t *testing.T) {
	dir := privateDir(t)
	release, err := dirlock.Acquire(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "x.cklb")
	done := make(chan error, 1)
	go func() {
		_, err := writeBatchResult(path, []byte("body"))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("wrote while Checkmate held the lock")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBatchRetainsEditedChecklistAndContinues(t *testing.T) {
	root := privateDir(t)
	benchmark := filepath.Join(privateDir(t), "bench.xml")
	if err := os.WriteFile(benchmark, []byte(officialFixture(9, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(root, name, "node9.example.test")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scan.results.xml"), []byte(sourceFixture(9)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"batch-cklb", "--input-root", root, "--benchmark", benchmark}
	var out, errs bytes.Buffer
	if code := run(args, &out, &errs); code != 0 {
		t.Fatalf("%d %s", code, errs.String())
	}
	checklists, err := filepath.Glob(filepath.Join(root, "*", "*", "*.cklb"))
	if err != nil || len(checklists) != 2 {
		t.Fatal(checklists, err)
	}
	edited, missing := checklists[0], checklists[1]
	sidecar := readAll(t, edited+".provenance.json")
	if err := os.WriteFile(edited, []byte("hand edit"), 0600); err != nil {
		t.Fatal(err)
	}
	want := readAll(t, missing)
	if err := errors.Join(os.Remove(missing), os.Remove(missing+".provenance.json")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errs.Reset()
	code := run(args, &out, &errs)
	if code != exitEdited || !strings.Contains(errs.String(), "EDITED, retained "+edited) || !strings.Contains(out.String(), "created=1 skipped=0 edited=1") {
		t.Fatalf("%d\n%s\n%s", code, out.String(), errs.String())
	}
	if readAll(t, edited) != "hand edit" || readAll(t, edited+".provenance.json") != sidecar {
		t.Fatal("changed the edited checklist or its sidecar")
	}
	if readAll(t, missing) != want {
		t.Fatal("later host was not converted")
	}
	readAll(t, missing+".provenance.json")
}

func TestPrivateReplaceLocksAndRefusesLinks(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "RHEL_9_STIG.tailoring.yaml")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(privateDir(t), "library")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateReplace(filepath.Join(link, filepath.Base(path)), []byte("old"), []byte("new")); err == nil || readAll(t, path) != "old" {
		t.Fatal("wrote through a linked directory", err)
	}
	if err := writePrivateReplace(path, []byte("stale"), []byte("new")); err == nil || readAll(t, path) != "old" {
		t.Fatal("overwrote a concurrent change", err)
	}
	release, err := dirlock.Acquire(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- writePrivateReplace(path, []byte("old"), []byte("new")) }()
	time.Sleep(100 * time.Millisecond)
	if readAll(t, path) != "old" {
		t.Fatal("wrote while the directory was locked")
	}
	release()
	if err := <-done; err != nil || readAll(t, path) != "new" {
		t.Fatal("replacement failed", err)
	}
	noStaged(t, dir)
}

func TestRunMappedRejectsSkippedExistingOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scan := filepath.Join(dir, "scan.xml")
	benchmark := filepath.Join(dir, "official.xml")
	out := filepath.Join(dir, "report.json")
	s := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.ssgproject.content_benchmark_RHEL-9"><Group id="g"><Rule id="ssg_a"><reference href="https://www.cyber.mil/stigs/srg-stig-tools#vulnerability_id">V-100</reference></Rule></Group><TestResult><target>node.example.test</target><profile idref="xccdf_org.ssgproject.content_profile_stig"/><rule-result idref="ssg_a"><result>pass</result></rule-result></TestResult></Benchmark>`
	d := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" id="RHEL_9_STIG"><title>RHEL 9 STIG</title><version>2</version><Group id="V-100"><Rule id="SV-100r2_rule" severity="high"/></Group></Benchmark>`
	if err := os.WriteFile(scan, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(benchmark, []byte(d), 0600); err != nil {
		t.Fatal(err)
	}
	prev := writeMappedOutput
	defer func() { writeMappedOutput = prev }()
	// Simulate another concurrent docket process publishing identical bytes after Lstat.
	writeMappedOutput = func(path string, body []byte) (bool, error) {
		return true, nil
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"reconcile", "--scan", scan, "--benchmark", benchmark, "--out", out}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "output must not exist") {
		t.Fatalf("expected exit 2 with output must not exist, got code=%d stderr=%q", code, stderr.String())
	}
}
