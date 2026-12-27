// Package checklist discovers and safely edits STIG Viewer CKLB files.
package checklist

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/zcook44/burden-of-proof/internal/dirlock"
	"golang.org/x/sys/unix"
)

var statuses = map[string]bool{"open": true, "not_reviewed": true, "not_a_finding": true, "not_applicable": true}

// Rule describes one checklist row. StigIndex/RuleIndex locate it in its original file.
type Rule struct {
	Benchmark, Release, ID, RuleID, Title, Severity, Status, Comment, Findings, Check string
	StigIndex, RuleIndex                                                              int
}
type File struct {
	Path   string
	Rules  []Rule
	Data   []byte
	Digest [32]byte
	Scope  string // benchmark that discovery matched; empty for any
}

func (r Rule) Key() string {
	return r.Benchmark + "\x00" + r.Release + "\x00" + r.ID + "\x00" + r.RuleID
}
func text(m map[string]any, k string) string { v, _ := m[k].(string); return v }
func parse(path string, data []byte) (File, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	stigs, ok := doc["stigs"].([]any)
	if !ok || len(stigs) == 0 {
		return File{}, fmt.Errorf("%s: no STIGs", path)
	}
	f := File{Path: path, Data: data, Digest: sha256.Sum256(data)}
	seen := map[string]bool{}
	for si, raw := range stigs {
		stig, ok := raw.(map[string]any)
		if !ok {
			return File{}, fmt.Errorf("%s: invalid STIG", path)
		}
		rules, ok := stig["rules"].([]any)
		if !ok {
			return File{}, fmt.Errorf("%s: STIG has no rules", path)
		}
		benchmark := text(stig, "stig_id")
		if benchmark == "" {
			return File{}, fmt.Errorf("%s: missing benchmark ID", path)
		}
		for ri, value := range rules {
			row, ok := value.(map[string]any)
			if !ok {
				return File{}, fmt.Errorf("%s: invalid rule", path)
			}
			r := Rule{Benchmark: benchmark, Release: text(stig, "release_info"), ID: text(row, "group_id"), RuleID: text(row, "rule_id"), Title: text(row, "rule_title"), Severity: text(row, "severity"), Status: text(row, "status"), Comment: text(row, "comments"), Findings: text(row, "finding_details"), Check: text(row, "check_content"), StigIndex: si, RuleIndex: ri}
			if r.ID == "" || r.RuleID == "" || !statuses[r.Status] {
				return File{}, fmt.Errorf("%s: missing ID or unsupported status at STIG %d rule %d", path, si, ri)
			}
			if seen[r.Key()] {
				return File{}, fmt.Errorf("%s: duplicate control %s / %s", path, r.ID, r.RuleID)
			}
			seen[r.Key()] = true
			f.Rules = append(f.Rules, r)
		}
	}
	return f, nil
}
func regular(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file (symlinks prohibited)", path)
	}
	return info, nil
}
func Load(path string) (File, error) {
	if _, err := regular(path); err != nil {
		return File{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	return parse(path, data)
}

// Preflight verifies the selected bytes and the ability to stage a replacement.
// Edit repeats these checks under the directory lock before writing.
func Preflight(f File, schema *Schema) error {
	data, _, err := verify(f)
	if err != nil {
		return err
	}
	if schema != nil {
		if err := schema.Validate(data); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".checkmate-preflight-*")
	if err != nil {
		return fmt.Errorf("%s: cannot stage replacement: %w", f.Path, err)
	}
	name := tmp.Name()
	closeErr := tmp.Close()
	removeErr := os.Remove(name)
	if closeErr != nil {
		return closeErr
	}
	return removeErr
}

type candidate struct {
	path  string
	stamp int64
	tie   string
}

// Discover selects the most recently modified CKLB in each directory; ties fail closed.
func Discover(root string) ([]File, error) {
	return discover(root, "")
}

// DiscoverBenchmark keeps, in each directory, the newest CKLB that contains benchmark.
// benchmark is the CKLB stig_id, matched exactly. Rules from any other benchmark in that
// file are omitted. An empty benchmark is Discover.
func DiscoverBenchmark(root, benchmark string) ([]File, error) {
	return discover(root, strings.TrimSpace(benchmark))
}
func discover(root, benchmark string) ([]File, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: root must be a directory", root)
	}
	latest := map[string]candidate{}
	present := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s: symlink in checklist tree", p)
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(p), ".cklb") {
			return nil
		}
		stat, err := regular(p)
		if err != nil {
			return err
		}
		if benchmark != "" {
			ids, err := stigIDs(p)
			if err != nil {
				return err
			}
			matched := false
			for _, id := range ids {
				if id == "" {
					continue
				}
				present[id] = true
				if id == benchmark {
					matched = true
				}
			}
			if !matched {
				return nil
			}
		}
		dir := filepath.Dir(p)
		stamp := stat.ModTime().UnixNano()
		prev, ok := latest[dir]
		if ok && prev.stamp == stamp {
			prev.tie = p
			latest[dir] = prev
			return nil
		}
		if ok && prev.stamp > stamp {
			return nil
		}
		latest[dir] = candidate{path: p, stamp: stamp}
		return nil
	})
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(latest))
	for dir, item := range latest {
		if item.tie != "" {
			if benchmark != "" {
				return nil, fmt.Errorf("%s: newest CKLB timestamp tie for benchmark %q (%s and %s)", dir, benchmark, item.path, item.tie)
			}
			return nil, fmt.Errorf("%s: newest CKLB timestamp tie (%s and %s)", dir, item.path, item.tie)
		}
		paths = append(paths, item.path)
	}
	sort.Strings(paths)
	files := make([]File, 0, len(paths))
	for _, p := range paths {
		f, err := Load(p)
		if err != nil {
			return nil, err
		}
		f.Scope = benchmark
		if benchmark != "" {
			kept := make([]Rule, 0, len(f.Rules))
			for _, rule := range f.Rules {
				if rule.Benchmark == benchmark {
					kept = append(kept, rule)
				}
			}
			f.Rules = kept
			if len(f.Rules) == 0 {
				continue
			}
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		if benchmark != "" {
			return nil, fmt.Errorf("no CKLB contains benchmark %q%s", benchmark, presentList(present))
		}
		return nil, errors.New("no CKLB files found")
	}
	return files, nil
}
func stigIDs(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Stigs []struct {
			ID string `json:"stig_id"`
		} `json:"stigs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Stigs) == 0 {
		return nil, fmt.Errorf("%s: no STIGs", path)
	}
	ids := make([]string, len(doc.Stigs))
	for i, stig := range doc.Stigs {
		ids[i] = stig.ID
	}
	return ids, nil
}
func presentList(ids map[string]bool) string {
	if len(ids) == 0 {
		return ""
	}
	names := make([]string, 0, len(ids))
	for id := range ids {
		names = append(names, id)
	}
	sort.Strings(names)
	return " (present: " + strings.Join(names, ", ") + ")"
}

// Edit replaces exactly one rule's status and comment in its selected checklist.
// A changed file is refused; a temporary sibling is fsynced and renamed over it.
func Edit(f File, index int, status, comment string) error {
	_, err := EditWithReceipt(f, index, status, comment)
	return err
}

// Receipt records a completed replacement.
type Receipt struct {
	Digest [32]byte
	Note   string // ownership that could not be kept, if any
}

const lockWait = 5 * time.Second

// Replaced by tests to exercise failures a real filesystem rarely produces.
var (
	syncDir = func(path string) error {
		dir, err := os.Open(path)
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	chown        = (*os.File).Chown
	getxattr     = unix.Getxattr
	fremovexattr = unix.Fremovexattr
)

// EditWithReceipt returns a receipt iff rename succeeded, even if syncing the
// directory subsequently fails. A receipt is not a durability guarantee.
// The directory lock is held from the first read through the directory sync.
func EditWithReceipt(f File, index int, status, comment string) (*Receipt, error) {
	if !statuses[status] {
		return nil, fmt.Errorf("invalid CKLB status %q", status)
	}
	if strings.TrimSpace(comment) == "" {
		return nil, errors.New("comment must not be empty")
	}
	if !utf8.ValidString(comment) {
		return nil, errors.New("comment is not valid UTF-8")
	}
	if index < 0 || index >= len(f.Rules) {
		return nil, errors.New("rule index out of bounds")
	}
	dir := filepath.Dir(f.Path)
	release, err := dirlock.Acquire(dir, lockWait)
	if err != nil {
		return nil, err
	}
	defer release()
	data, info, err := verify(f)
	if err != nil {
		return nil, err
	}
	doc, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	r := f.Rules[index]
	row := doc["stigs"].([]any)[r.StigIndex].(map[string]any)["rules"].([]any)[r.RuleIndex].(map[string]any)
	if text(row, "group_id") != r.ID || text(row, "rule_id") != r.RuleID {
		return nil, errors.New("selected rule identity changed")
	}
	row["status"], row["comments"] = status, comment
	updated, err := encode(doc)
	if err != nil {
		return nil, err
	}
	replacement, note, err := stage(f.Path, updated, info)
	if err != nil {
		return nil, err
	}
	defer os.Remove(replacement)
	backup, _, err := stage(f.Path, data, info)
	if err != nil {
		return nil, fmt.Errorf("stage backup: %w", err)
	}
	defer os.Remove(backup)
	// Writers that ignore the lock can still change the directory while we stage.
	if _, _, err := verify(f); err != nil {
		return nil, err
	}
	if err := os.Rename(backup, BackupPath(f.Path)); err != nil {
		return nil, fmt.Errorf("write backup: %w", err)
	}
	if err := os.Rename(replacement, f.Path); err != nil {
		return nil, err
	}
	receipt := &Receipt{Digest: sha256.Sum256(updated), Note: note}
	if err := syncDir(dir); err != nil {
		return receipt, fmt.Errorf("rename succeeded but directory sync failed: %w", err)
	}
	return receipt, nil
}

// BackupPath names the copy of the bytes that the latest edit replaced.
// Its extension keeps it out of checklist discovery.
func BackupPath(path string) string { return path + ".bak" }

// verify returns the current bytes only while f is unchanged, is still the
// checklist discovery would choose, and can be rewritten without losing data.
func verify(f File) ([]byte, os.FileInfo, error) {
	info, err := regular(f.Path)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, nil, err
	}
	if sha256.Sum256(data) != f.Digest {
		return nil, nil, fmt.Errorf("%s: checklist changed since load", f.Path)
	}
	if !utf8.Valid(data) {
		return nil, nil, fmt.Errorf("%s: invalid UTF-8; rewriting would alter other fields", f.Path)
	}
	if _, err := regular(BackupPath(f.Path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	newest, err := newestIn(filepath.Dir(f.Path), f.Scope)
	if err != nil {
		return nil, nil, err
	}
	if newest.tie != "" {
		return nil, nil, fmt.Errorf("%s: newest CKLB timestamp tie (%s and %s)", filepath.Dir(f.Path), newest.path, newest.tie)
	}
	if filepath.Base(newest.path) != filepath.Base(f.Path) {
		return nil, nil, fmt.Errorf("%s: newer checklist %s appeared since load; restart checkmate to review it", f.Path, filepath.Base(newest.path))
	}
	return data, info, nil
}

// newestIn repeats discovery's choice for one directory.
func newestIn(dir, scope string) (candidate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return candidate{}, err
	}
	var best candidate
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".cklb") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := regular(path)
		if err != nil {
			return candidate{}, err
		}
		if scope != "" {
			ids, err := stigIDs(path)
			if err != nil {
				return candidate{}, err
			}
			if !slices.Contains(ids, scope) {
				continue
			}
		}
		stamp := info.ModTime().UnixNano()
		if best.path == "" || stamp > best.stamp {
			best = candidate{path: path, stamp: stamp}
		} else if stamp == best.stamp {
			best.tie = path
		}
	}
	return best, nil
}

// decode keeps numbers as written; float64 would round large integers.
func decode(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON document")
	}
	return doc, nil
}

// encode leaves <, > and & readable instead of escaping them for HTML.
func encode(doc map[string]any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(doc)
	return out.Bytes(), err
}

// stage writes a synced temporary sibling of path that carries info's access.
func stage(path string, data []byte, info os.FileInfo) (name, note string, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".checkmate-*")
	if err != nil {
		return "", "", err
	}
	defer func() {
		tmp.Close()
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if note, err = copyAccess(tmp, path, info); err != nil {
		return "", "", err
	}
	if _, err = tmp.Write(data); err != nil {
		return "", "", err
	}
	if err = tmp.Sync(); err != nil {
		return "", "", err
	}
	return tmp.Name(), note, tmp.Close()
}

// copyAccess gives tmp the owner, group, mode and ACL of path. An unprivileged
// editor cannot keep another user's ownership. If the group is lost, its access
// is dropped rather than handed to the editor's own group.
func copyAccess(tmp *os.File, path string, info os.FileInfo) (note string, err error) {
	if err := clearACL(tmp, path); err != nil {
		return "", err
	}
	staged, err := tmp.Stat()
	if err != nil {
		return "", err
	}
	want, ok := info.Sys().(*syscall.Stat_t)
	have, ok2 := staged.Sys().(*syscall.Stat_t)
	if !ok || !ok2 {
		return "", fmt.Errorf("%s: cannot read file ownership", path)
	}
	mode, groupKept := info.Mode().Perm(), true
	if (have.Uid != want.Uid || have.Gid != want.Gid) && chown(tmp, int(want.Uid), int(want.Gid)) != nil {
		if have.Gid != want.Gid && chown(tmp, -1, int(want.Gid)) != nil {
			groupKept = false
			mode &^= 0070
			note = fmt.Sprintf("group %d could not be kept, so group access was removed", want.Gid)
		} else {
			note = fmt.Sprintf("owner %d could not be kept", want.Uid)
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return "", err
	}
	if !groupKept {
		return note, nil
	}
	return note, copyACL(tmp, path)
}

func clearACL(tmp *os.File, path string) error {
	const name = "system.posix_acl_access"
	err := fremovexattr(int(tmp.Fd()), name)
	if err == nil || errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
		return nil
	}
	return fmt.Errorf("%s: clear inherited ACL: %w", path, err)
}

func copyACL(tmp *os.File, path string) error {
	const name = "system.posix_acl_access"
	size, err := getxattr(path, name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) {
		return nil // No ACL, or a filesystem without them.
	}
	if err != nil {
		return fmt.Errorf("%s: read ACL: %w", path, err)
	}
	if size == 0 {
		return nil
	}
	acl := make([]byte, size)
	if size, err = getxattr(path, name, acl); err != nil {
		return fmt.Errorf("%s: read ACL: %w", path, err)
	}
	if err := unix.Fsetxattr(int(tmp.Fd()), name, acl[:size], 0); err != nil {
		return fmt.Errorf("%s: keep ACL: %w", path, err)
	}
	return nil
}
func Same(a, b []byte) bool { return bytes.Equal(a, b) }
