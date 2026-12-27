package dirlock

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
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

type fakeDirInfo struct {
	os.FileInfo
	gid uint32
}

func (f fakeDirInfo) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Gid = f.gid
	return &st
}

func TestLockFileAssignsDirectoryGroup(t *testing.T) {
	t.Run("chowns to directory gid before chmod", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0770); err != nil {
			t.Fatal(err)
		}
		realInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		wantGid := realInfo.Sys().(*syscall.Stat_t).Gid + 1
		prevChown, prevInfo := lockChown, lockDirInfo
		defer func() {
			lockChown = prevChown
			lockDirInfo = prevInfo
		}()
		lockDirInfo = func(p string) (os.FileInfo, error) {
			fi, err := os.Stat(p)
			if err != nil {
				return nil, err
			}
			return fakeDirInfo{FileInfo: fi, gid: wantGid}, nil
		}
		var gotUid, gotGid int
		var modeAtChown os.FileMode
		lockChown = func(f *os.File, uid, gid int) error {
			gotUid, gotGid = uid, gid
			if st, err := f.Stat(); err == nil {
				modeAtChown = st.Mode().Perm()
			}
			return nil
		}
		release, err := Acquire(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		release()
		if gotUid != -1 || gotGid != int(wantGid) {
			t.Fatalf("chown called with (%d, %d), want (-1, %d)", gotUid, gotGid, wantGid)
		}
		if modeAtChown != 0600 {
			t.Fatalf("expected 0600 before chown, got %o", modeAtChown)
		}
		st, err := os.Stat(filepath.Join(dir, Name))
		if err != nil || st.Mode().Perm() != 0660 {
			t.Fatalf("final lock mode %v err %v", st.Mode(), err)
		}
	})

	t.Run("eperm degrades gracefully and strips group bits", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0770); err != nil {
			t.Fatal(err)
		}
		realInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		wantGid := realInfo.Sys().(*syscall.Stat_t).Gid + 1
		prevChown, prevInfo := lockChown, lockDirInfo
		defer func() {
			lockChown = prevChown
			lockDirInfo = prevInfo
		}()
		lockDirInfo = func(p string) (os.FileInfo, error) {
			fi, err := os.Stat(p)
			if err != nil {
				return nil, err
			}
			return fakeDirInfo{FileInfo: fi, gid: wantGid}, nil
		}
		lockChown = func(*os.File, int, int) error { return syscall.EPERM }
		release, err := Acquire(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		release()
		st, err := os.Stat(filepath.Join(dir, Name))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 after EPERM chown, got %v err %v", st.Mode(), err)
		}
	})

	t.Run("unexpected chown error fails acquire", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0770); err != nil {
			t.Fatal(err)
		}
		realInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		wantGid := realInfo.Sys().(*syscall.Stat_t).Gid + 1
		prevChown, prevInfo := lockChown, lockDirInfo
		defer func() {
			lockChown = prevChown
			lockDirInfo = prevInfo
		}()
		lockDirInfo = func(p string) (os.FileInfo, error) {
			fi, err := os.Stat(p)
			if err != nil {
				return nil, err
			}
			return fakeDirInfo{FileInfo: fi, gid: wantGid}, nil
		}
		lockChown = func(*os.File, int, int) error { return syscall.EIO }
		if _, err := Acquire(dir, 0); !errors.Is(err, syscall.EIO) {
			t.Fatalf("expected EIO, got %v", err)
		}
	})
}
