package checklist

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zcook44/burden-of-proof/internal/dirlock"
)

func loadOne(t *testing.T, root string) File {
	t.Helper()
	files, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	return files[0]
}

// Every edit that reports success must be present at the end.
func TestConcurrentEditsNeverLoseASuccess(t *testing.T) {
	root := t.TempDir()
	const rules = 8
	rows := []string{}
	for i := 0; i < rules; i++ {
		rows = append(rows, fmt.Sprintf("{\"group_id\":\"V-%d\",\"rule_id\":\"R-%d\",\"status\":\"open\",\"comments\":\"\"}", i, i))
	}
	path := filepath.Join(root, "scan.cklb")
	if err := os.WriteFile(path, []byte("{\"stigs\":[{\"stig_id\":\"S\",\"rules\":["+strings.Join(rows, ",")+"]}]}"), 0600); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 25; round++ {
		f := loadOne(t, root)
		want := fmt.Sprintf("round %d", round)
		won := make([]bool, rules)
		var wg sync.WaitGroup
		for i := 0; i < rules; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := Edit(f, i, "not_a_finding", want)
				won[i] = err == nil
				if err != nil && !strings.Contains(err.Error(), "changed since load") {
					t.Errorf("unexpected refusal: %v", err)
				}
			}()
		}
		wg.Wait()
		after, winners := loadOne(t, root), 0
		for i, ok := range won {
			if ok {
				winners++
			}
			if ok != (after.Rules[i].Comment == want) {
				t.Fatalf("round %d rule %d: success=%v comment=%q", round, i, ok, after.Rules[i].Comment)
			}
		}
		if winners != 1 {
			t.Fatalf("round %d: %d edits succeeded from one loaded copy", round, winners)
		}
	}
}

func TestEditWaitsForTheDirectoryLock(t *testing.T) {
	root := t.TempDir()
	fixture(t, root, "one.cklb", "open")
	f := loadOne(t, root)
	release, err := dirlock.Acquire(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Edit(f, 0, "not_a_finding", "note") }()
	select {
	case err := <-done:
		t.Fatalf("edit ignored the lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestEditRefusesNewerScan(t *testing.T) {
	root := t.TempDir()
	old := fixture(t, root, "old.cklb", "open")
	f := loadOne(t, root)
	before, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	newer := fixture(t, root, "new.cklb", "not_reviewed")
	later := time.Now().Add(time.Second)
	if err := os.Chtimes(newer, later, later); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{"edit": Edit(f, 0, "not_a_finding", "note"), "preflight": Preflight(f, nil)} {
		if err == nil || !strings.Contains(err.Error(), "new.cklb appeared") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	after, err := os.ReadFile(old)
	if err != nil || string(after) != string(before) {
		t.Fatal("old checklist changed", err)
	}
	if got := loadOne(t, root); got.Path != newer {
		t.Fatalf("discovery now picks %s", got.Path)
	}
}

func TestNewerScanOfAnotherBenchmarkIsIgnored(t *testing.T) {
	root := t.TempDir()
	write := func(name, id string, at time.Time) {
		path := filepath.Join(root, name)
		body := fmt.Sprintf("{\"stigs\":[{\"stig_id\":%q,\"rules\":[{\"group_id\":\"V-1\",\"rule_id\":\"R-1\",\"status\":\"open\"}]}]}", id)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	write("a.cklb", "A", now.Add(-time.Hour))
	write("b.cklb", "B", now.Add(-time.Minute))
	files, err := DiscoverBenchmark(root, "A")
	if err != nil {
		t.Fatal(err)
	}
	if err := Edit(files[0], 0, "not_a_finding", "note"); err != nil {
		t.Fatal(err)
	}
}

func TestEditChangesOnlyStatusAndComment(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "scan.cklb")
	body := "{\"big\":9007199254740993,\"exact\":1.10,\"html\":\"a < b && c > d\",\"stigs\":[{\"stig_id\":\"S\",\"rules\":[{\"group_id\":\"V-1\",\"rule_id\":\"R-1\",\"status\":\"open\",\"comments\":\"\",\"n\":12345678901234567890}]}]}"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Edit(loadOne(t, root), 0, "not_a_finding", "note"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	after, err := decode(data)
	if err != nil {
		t.Fatal(err)
	}
	row := before["stigs"].([]any)[0].(map[string]any)["rules"].([]any)[0].(map[string]any)
	row["status"], row["comments"] = "not_a_finding", "note"
	if !strings.Contains(string(data), "a < b && c > d") {
		t.Fatalf("text was HTML-escaped: %s", data)
	}
	if !reflect.DeepEqual(before, after) || after["big"] != json.Number("9007199254740993") {
		t.Fatalf("other fields changed: %s", data)
	}
}

func TestEditRefusesInvalidUTF8(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "scan.cklb")
	body := []byte("{\"x\":\"\xff\",\"stigs\":[{\"stig_id\":\"S\",\"rules\":[{\"group_id\":\"V-1\",\"rule_id\":\"R-1\",\"status\":\"open\"}]}]}")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	f := loadOne(t, root)
	if err := Edit(f, 0, "open", "note"); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("got %v", err)
	}
	if err := Preflight(f, nil); err == nil {
		t.Fatal("preflight accepted invalid UTF-8")
	}
	if after, _ := os.ReadFile(path); string(after) != string(body) {
		t.Fatal("file changed")
	}
}

func TestEditKeepsReplacedBytes(t *testing.T) {
	root := t.TempDir()
	path := fixture(t, root, "one.cklb", "open")
	for _, status := range []string{"not_a_finding", "not_applicable"} {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := Edit(loadOne(t, root), 0, status, "note"); err != nil {
			t.Fatal(err)
		}
		backup, err := os.ReadFile(BackupPath(path))
		if err != nil || string(backup) != string(before) {
			t.Fatal("backup does not hold the replaced bytes", err)
		}
		if info, _ := os.Stat(BackupPath(path)); info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
	}
	leftovers, err := filepath.Glob(filepath.Join(root, ".checkmate-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatal(leftovers, err)
	}
	if err := os.Remove(BackupPath(path)); err != nil {
		t.Fatal(err)
	}
	f := loadOne(t, root)
	if err := os.Symlink("/dev/null", BackupPath(path)); err != nil {
		t.Fatal(err)
	}
	if err := Edit(f, 0, "open", "note"); err == nil {
		t.Fatal("replaced a symlinked backup")
	}
}

func TestDirectorySyncFailureReturnsReceipt(t *testing.T) {
	root := t.TempDir()
	path := fixture(t, root, "one.cklb", "open")
	previous := syncDir
	defer func() { syncDir = previous }()
	syncDir = func(string) error { return errors.New("synthetic") }
	receipt, err := EditWithReceipt(loadOne(t, root), 0, "not_a_finding", "note")
	if receipt == nil || err == nil || !strings.Contains(err.Error(), "directory sync failed") {
		t.Fatalf("receipt %v, error %v", receipt, err)
	}
	if f, err := Load(path); err != nil || f.Digest != receipt.Digest {
		t.Fatal("receipt does not match the file", err)
	}
}

func TestEditKeepsGroupWhenPermitted(t *testing.T) {
	root := t.TempDir()
	path := fixture(t, root, "one.cklb", "open")
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	other := -1
	for _, g := range groups {
		if g != os.Getegid() {
			other = g
		}
	}
	if other < 0 {
		t.Skip("needs a supplementary group")
	}
	if err := os.Chown(path, -1, other); err != nil {
		t.Fatal(err)
	}
	if err := Edit(loadOne(t, root), 0, "not_a_finding", "note"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || int(info.Sys().(*syscall.Stat_t).Gid) != other {
		t.Fatal("group changed", err)
	}
}

func TestLostGroupDropsGroupAccess(t *testing.T) {
	root := t.TempDir()
	path := fixture(t, root, "one.cklb", "open")
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	info.Sys().(*syscall.Stat_t).Gid++ // Pretend the original belongs to a group we are not in.
	previous := chown
	defer func() { chown = previous }()
	chown = func(*os.File, int, int) error { return syscall.EPERM }
	name, note, err := stage(path, []byte("x"), info)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := os.Stat(name)
	if err != nil || staged.Mode().Perm() != 0600 || !strings.Contains(note, "group") {
		t.Fatalf("mode %v note %q err %v", staged.Mode(), note, err)
	}
}

func TestCopyACLReportsReadErrors(t *testing.T) {
	previous := getxattr
	defer func() { getxattr = previous }()
	for _, test := range []struct {
		err  error
		fail bool
	}{{syscall.ENODATA, false}, {syscall.ENOTSUP, false}, {syscall.EIO, true}, {syscall.EACCES, true}} {
		getxattr = func(string, string, []byte) (int, error) { return -1, test.err }
		err := copyACL(nil, "x.cklb")
		if (err != nil) != test.fail || test.fail && !errors.Is(err, test.err) {
			t.Fatalf("%v: got %v", test.err, err)
		}
	}
}

func TestPublishNewNeverReplaces(t *testing.T) {
	link, rename := hardLink, renameNew
	defer func() { hardLink, renameNew = link, rename }()
	noLink := func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	noRename := func(string, string) error { return syscall.EINVAL }
	for _, test := range []struct {
		name         string
		link, rename func(string, string) error
	}{{"link", link, rename}, {"rename", noLink, rename}, {"copy", noLink, noRename}} {
		t.Run(test.name, func(t *testing.T) {
			hardLink, renameNew = test.link, test.rename
			dir := t.TempDir()
			path := filepath.Join(dir, "x.tailoring.yaml")
			staged, err := stageExport(dir, "new")
			if err != nil {
				t.Fatal(err)
			}
			if err := publishNew(staged, path); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			data, readErr := os.ReadFile(path)
			if err != nil || readErr != nil || string(data) != "new" || info.Mode().Perm() != 0600 {
				t.Fatal(info, string(data), err, readErr)
			}
			if staged, err = stageExport(dir, "other"); err != nil {
				t.Fatal(err)
			}
			if err := publishNew(staged, path); !errors.Is(err, os.ErrExist) {
				t.Fatalf("got %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
				t.Fatalf("replaced an existing file: %q %v", data, err)
			}
		})
	}
}

func TestStageClearsInheritedACL(t *testing.T) {
	root := t.TempDir()
	path := fixture(t, root, "one.cklb", "open")
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	prevRemove, prevGet := fremovexattr, getxattr
	defer func() {
		fremovexattr = prevRemove
		getxattr = prevGet
	}()
	var order []string
	fremovexattr = func(_ int, attr string) error {
		if attr != "system.posix_acl_access" {
			t.Fatalf("unexpected xattr name: %q", attr)
		}
		order = append(order, "remove")
		return nil
	}
	getxattr = func(_ string, _ string, _ []byte) (int, error) {
		order = append(order, "get")
		return -1, syscall.ENODATA
	}
	staged, _, err := stage(path, []byte("x"), info)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(staged)
	if len(order) != 2 || order[0] != "remove" || order[1] != "get" {
		t.Fatalf("expected clearACL before copyACL, got %v", order)
	}
	for _, tc := range []struct {
		err  error
		fail bool
	}{
		{nil, false},
		{syscall.ENODATA, false},
		{syscall.ENOTSUP, false},
		{syscall.ENOSYS, false},
		{syscall.EIO, true},
		{syscall.EACCES, true},
	} {
		fremovexattr = func(int, string) error { return tc.err }
		f, err := os.CreateTemp(root, "acl-*.tmp")
		if err != nil {
			t.Fatal(err)
		}
		err = clearACL(f, "x.cklb")
		f.Close()
		os.Remove(f.Name())
		if (err != nil) != tc.fail || (tc.fail && !errors.Is(err, tc.err)) {
			t.Fatalf("clearACL(%v): got %v", tc.err, err)
		}
	}
}
