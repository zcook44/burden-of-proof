package dirlock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireExcludesOtherHolders(t *testing.T) {
	dir := t.TempDir()
	release, err := Acquire(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(dir, 0); !errors.Is(err, ErrBusy) {
		t.Fatalf("second holder: %v", err)
	}
	release()
	release, err = Acquire(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := os.Stat(filepath.Join(dir, Name)); err != nil {
		t.Fatal("lock file must persist:", err)
	}
}

func TestLockFileFollowsDirectoryWriters(t *testing.T) {
	for _, tc := range []struct{ dir, lock os.FileMode }{{0700, 0600}, {0750, 0640}, {0770, 0660}} {
		dir := t.TempDir()
		if err := os.Chmod(dir, tc.dir); err != nil {
			t.Fatal(err)
		}
		release, err := Acquire(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		release()
		info, err := os.Stat(filepath.Join(dir, Name))
		if err != nil || info.Mode().Perm() != tc.lock {
			t.Fatalf("directory %v: lock %v, %v", tc.dir, info.Mode(), err)
		}
	}
}

func TestAcquireRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, Name)); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(dir, 0); err == nil {
		t.Fatal("followed a symlink")
	}
}
