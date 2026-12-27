package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/zcook44/burden-of-proof/internal/dirlock"
	"golang.org/x/sys/unix"
)

// errEdited means an output exists with other bytes, normally a hand edit.
var errEdited = errors.New("existing output differs from current conversion")

const outputLockWait = 10 * time.Second

// Replaced by tests to exercise a crash or full disk during a write.
var writeStaged = func(f *os.File, body []byte) error {
	if _, err := f.Write(body); err != nil {
		return err
	}
	return f.Sync()
}

type output struct {
	path string
	body []byte
}

// openPrivateDir holds an owner-private directory open without following a link.
func openPrivateDir(dir string) (int, error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0077 != 0 {
		syscall.Close(fd)
		return -1, fmt.Errorf("output directory is not owner-private: %s", dir)
	}
	return fd, nil
}

// writeBatchResult publishes a new output whole or not at all, under the lock
// Checkmate also takes. An existing output is skipped only when its bytes match.
func writeBatchResult(path string, body []byte) (skipped bool, err error) {
	dir := filepath.Dir(path)
	fd, err := openPrivateDir(dir)
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	release, err := dirlock.Acquire(dir, outputLockWait)
	if err != nil {
		return false, err
	}
	defer release()
	existing, err := readPrivate(path)
	if err == nil {
		if !bytes.Equal(existing, body) {
			return false, fmt.Errorf("%w: %s", errEdited, path)
		}
		return true, nil
	}
	if !errors.Is(err, syscall.ENOENT) {
		return false, err
	}
	return false, publishAt(fd, output{path, body}, false)
}

// replaceOutputs replaces outputs in order while checklist still holds body.
// Pass the sidecar last: it marks the checklist beside it as complete.
func replaceOutputs(checklist string, body []byte, outputs ...output) error {
	dir := filepath.Dir(checklist)
	fd, err := openPrivateDir(dir)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	release, err := dirlock.Acquire(dir, outputLockWait)
	if err != nil {
		return err
	}
	defer release()
	existing, err := readPrivate(checklist)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, body) {
		return fmt.Errorf("%w: %s", errEdited, checklist)
	}
	for _, out := range outputs {
		if err := publishAt(fd, out, true); err != nil {
			return err
		}
	}
	return nil
}

// publishAt syncs a uniquely named sibling, renames it into place, and syncs
// the directory. Without replace, an existing name is an error.
func publishAt(dirfd int, out output, replace bool) (err error) {
	name := filepath.Base(out.path)
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	tmp := ".docket-" + hex.EncodeToString(random) + ".tmp"
	fd, err := unix.Openat(dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("stage %s: %w", out.path, err)
	}
	defer func() {
		if err != nil {
			unix.Unlinkat(dirfd, tmp, 0)
		}
	}()
	f := os.NewFile(uintptr(fd), out.path)
	err = writeStaged(f, out.body)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("stage %s: %w", out.path, err)
	}
	if replace {
		err = unix.Renameat(dirfd, tmp, dirfd, name)
	} else {
		err = renameNew(dirfd, tmp, name)
	}
	if err != nil {
		return fmt.Errorf("publish %s: %w", out.path, err)
	}
	if err := unix.Fsync(dirfd); err != nil {
		return fmt.Errorf("%s was written but its directory sync failed: %w", out.path, err)
	}
	return nil
}

func renameNew(dirfd int, tmp, name string) error {
	err := unix.Renameat2(dirfd, tmp, dirfd, name, unix.RENAME_NOREPLACE)
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	// NFS and older kernels lack the flag; the directory lock covers the gap.
	var stat unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return unix.EEXIST
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Renameat(dirfd, tmp, dirfd, name)
}

// writePrivateReplace atomically replaces a private file while it still holds old.
func writePrivateReplace(path string, old, body []byte) error {
	dir := filepath.Dir(path)
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open directory %s: %w", dir, err)
	}
	defer syscall.Close(fd)
	release, err := dirlock.Acquire(dir, outputLockWait)
	if err != nil {
		return err
	}
	defer release()
	current, err := readPrivate(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, old) {
		return fmt.Errorf("%s changed while it was being rewritten; run the command again", path)
	}
	return publishAt(fd, output{path, body}, true)
}
