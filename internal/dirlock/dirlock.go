// Package dirlock serializes checklist writers that share a directory.
package dirlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Name is the lock file. It is never renamed or removed, unlike the checklists
// it protects, so every writer locks the same inode.
const Name = ".checkmate.lock"

// ErrBusy means another writer kept the lock for the whole wait.
var ErrBusy = errors.New("another checkmate or docket process is writing in this directory")

const retry = 20 * time.Millisecond

var (
	lockChown   = (*os.File).Chown
	lockDirInfo = os.Stat
)

// Acquire takes the exclusive lock for dir, waiting at most wait.
// The kernel drops the lock if the process dies.
func Acquire(dir string, wait time.Duration) (release func(), err error) {
	path := filepath.Join(dir, Name)
	deadline := time.Now().Add(wait)
	for {
		f, err := open(dir, path)
		if err != nil {
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil && current(f, path) {
			return func() { f.Close() }, nil
		}
		f.Close()
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("lock %s: %w", path, ErrBusy)
		}
		time.Sleep(retry)
	}
}

func open(dir, path string) (*os.File, error) {
	const flags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, os.O_RDWR|flags, 0)
	if errors.Is(err, os.ErrPermission) {
		f, err = os.OpenFile(path, os.O_RDONLY|flags, 0)
	}
	if errors.Is(err, os.ErrNotExist) {
		f, err = create(dir, path)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func create(dir, path string) (*os.File, error) {
	info, err := lockDirInfo(dir)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if errors.Is(err, os.ErrExist) {
		return os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	}
	if err != nil {
		return nil, err
	}
	// Whoever may write in the directory must be able to open its lock.
	mode := 0600 | info.Mode().Perm()&0066
	if dirStat, ok := info.Sys().(*syscall.Stat_t); ok {
		if fInfo, statErr := f.Stat(); statErr == nil {
			if fStat, ok := fInfo.Sys().(*syscall.Stat_t); ok && fStat.Gid != dirStat.Gid {
				if chownErr := lockChown(f, -1, int(dirStat.Gid)); chownErr != nil {
					if !errors.Is(chownErr, syscall.EPERM) && !errors.Is(chownErr, syscall.EOPNOTSUPP) && !errors.Is(chownErr, syscall.ENOSYS) {
						f.Close()
						return nil, chownErr
					}
					mode &^= 0060
				}
			}
		}
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// current reports whether path still names the locked inode.
func current(f *os.File, path string) bool {
	held, err := f.Stat()
	if err != nil {
		return false
	}
	named, err := os.Lstat(path)
	return err == nil && os.SameFile(held, named)
}
