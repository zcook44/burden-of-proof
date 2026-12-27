package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/zcook44/burden-of-proof/cmd/checkmate/internal/checklist"
)

func TestPendingHostsSurviveFilterRemoval(t *testing.T) {
	t.Run("edit failure after last open host disappears from filter", func(t *testing.T) {
		root := t.TempDir()
		sample(t, root, "host-00", "open")
		p1 := sample(t, root, "host-01", "not_reviewed")
		files, err := checklist.Discover(root)
		if err != nil {
			t.Fatal(err)
		}
		m := sizedFixture(files)
		m.filter = 2 // "open"
		m = key(m, "A")
		m.beforeIO = func(op, path string) error {
			if op == "edit" && path == p1 {
				return errors.New("synthetic edit failure")
			}
			return nil
		}
		m = key(draft(m), "y")
		if len(m.visible()) != 0 {
			t.Fatalf("expected group to vanish from open filter, still have %d visible", len(m.visible()))
		}
		if !strings.Contains(m.message, "1 updated, 1 pending (host-01)") {
			t.Fatalf("unexpected message: %q", m.message)
		}
	})

	t.Run("reconcile after last open host disappears from filter", func(t *testing.T) {
		root := t.TempDir()
		p0 := sample(t, root, "host-00", "open")
		sample(t, root, "host-01", "not_reviewed")
		files, err := checklist.Discover(root)
		if err != nil {
			t.Fatal(err)
		}
		m := sizedFixture(files)
		m.filter = 2 // "open"
		m = key(m, "A")
		failSync := true
		m.beforeIO = func(op, path string) error {
			if op == "sync" && path == p0 && failSync {
				return errors.New("synthetic sync failure")
			}
			return nil
		}
		m = key(draft(m), "y")
		if m.stage != reconcile {
			t.Fatalf("expected reconcile stage, got %v", m.stage)
		}
		if !strings.Contains(m.View(), "1 pending") || !strings.Contains(m.View(), "host-01") {
			t.Fatalf("reconcile view lost pending host: %s", m.View())
		}
		failSync = false
		m = key(m, "r")
		if m.stage != browse || !strings.Contains(m.message, "Reload verified; 1 pending (host-01). No writes retried.") {
			t.Fatalf("reconcile reload lost pending host: stage=%v msg=%q", m.stage, m.message)
		}
	})
}

func TestOverrideRejectsSplitMultiRunePaste(t *testing.T) {
	m := manyHosts(t, 2)
	before := [][]byte{fileBytes(t, m.files[0].Path), fileBytes(t, m.files[1].Path)}
	for _, k := range []string{"A", "e", "2", "note", "enter", "y"} {
		m = key(m, k)
	}
	if m.stage != guard {
		t.Fatalf("expected guard stage, got %v", m.stage)
	}
	m.settle = confirmSettle
	m = send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("OVER")})
	if m.ack != "" || !strings.Contains(m.message, "Paste ignored") {
		t.Fatalf("first split chunk not rejected: ack=%q msg=%q", m.ack, m.message)
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("RIDE")})
	if m.ack != "" || !strings.Contains(m.message, "Paste ignored") {
		t.Fatalf("second split chunk not rejected: ack=%q msg=%q", m.ack, m.message)
	}
	m.lastKey = time.Now().Add(-confirmSettle)
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.stage != guard {
		t.Fatalf("split paste applied bulk change")
	}
	for i, want := range before {
		if !bytes.Equal(want, fileBytes(t, m.files[i].Path)) {
			t.Fatalf("file %d modified after split paste", i)
		}
	}
	// Normal single-rune typing still succeeds after settle.
	for _, r := range overrideToken {
		m = send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m.lastKey = time.Now().Add(-confirmSettle)
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.stage != browse || !strings.Contains(m.message, "Updated 2") {
		t.Fatalf("single-rune override failed: stage=%v msg=%q", m.stage, m.message)
	}
}

func TestReceiptNotesPreservedAcrossAllExitPaths(t *testing.T) {
	const warnNote = "group 999 could not be kept, so group access was removed"
	withNote := func(m *model, notePath string) {
		m.editFn = func(f checklist.File, index int, status, comment string) (*checklist.Receipt, error) {
			r, err := checklist.EditWithReceipt(f, index, status, comment)
			if r != nil && f.Path == notePath {
				r.Note = warnNote
			}
			return r, err
		}
	}

	t.Run("partial failure", func(t *testing.T) {
		m := manyHosts(t, 2)
		withNote(&m, m.files[0].Path)
		m.beforeIO = func(op, path string) error {
			if op == "edit" && path == m.files[1].Path {
				return errors.New("boom")
			}
			return nil
		}
		m = key(draft(key(m, "A")), "y")
		if !strings.Contains(m.message, "host-00: "+warnNote) {
			t.Fatalf("partial failure dropped receipt note: %q", m.message)
		}
	})

	t.Run("interruption", func(t *testing.T) {
		m := manyHosts(t, 2)
		withNote(&m, m.files[0].Path)
		edits := 0
		m.beforeIO = func(op, _ string) error {
			if op == "edit" {
				edits++
			}
			return nil
		}
		m.interrupt = func() bool { return edits >= 1 }
		m = key(draft(key(m, "A")), "y")
		if !strings.Contains(m.message, "host-00: "+warnNote) {
			t.Fatalf("interruption dropped receipt note: %q", m.message)
		}
	})

	t.Run("reconciliation and reload", func(t *testing.T) {
		m := manyHosts(t, 2)
		withNote(&m, m.files[0].Path)
		failReload := true
		m.beforeIO = func(op, path string) error {
			if op == "reload" && path == m.files[0].Path && failReload {
				return errors.New("transient reload error")
			}
			return nil
		}
		m = key(draft(key(m, "A")), "y")
		if m.stage != reconcile || !strings.Contains(m.message, "host-00: "+warnNote) {
			t.Fatalf("reconcile dropped receipt note: stage=%v msg=%q", m.stage, m.message)
		}
		m = key(m, "r")
		if m.stage != reconcile || !strings.Contains(m.message, "host-00: "+warnNote) {
			t.Fatalf("failed reload in reconcile dropped receipt note: stage=%v msg=%q", m.stage, m.message)
		}
		failReload = false
		m = key(m, "r")
		if m.stage != browse || !strings.Contains(m.message, "Reload verified;") || !strings.Contains(m.message, "host-00: "+warnNote) {
			t.Fatalf("verified reload dropped receipt note: stage=%v msg=%q", m.stage, m.message)
		}
	})
}

func TestConfirmOnlyThrottlesApplyKey(t *testing.T) {
	for _, tc := range []struct {
		key       string
		wantStage stage
	}{
		{"n", browse},
		{"N", browse},
		{"e", comment},
		{"v", preview},
	} {
		t.Run("allows_"+tc.key+"_immediately", func(t *testing.T) {
			m := draft(key(manyHosts(t, 1), "A"))
			m.settle = confirmSettle
			m.lastKey = time.Now()
			m = key(m, tc.key)
			if m.stage != tc.wantStage {
				t.Fatalf("key %q was throttled: got stage %v, want %v (msg=%q)", tc.key, m.stage, tc.wantStage, m.message)
			}
		})
	}

	for _, applyKey := range []string{"y", "Y"} {
		t.Run("throttles_"+applyKey, func(t *testing.T) {
			m := draft(key(manyHosts(t, 1), "A"))
			before := fileBytes(t, m.files[0].Path)
			m.settle = confirmSettle
			m.lastKey = time.Now()
			m = key(m, applyKey)
			if m.stage != confirm || !strings.Contains(m.message, "too quickly") || !bytes.Equal(before, fileBytes(t, m.files[0].Path)) {
				t.Fatalf("key %q was not throttled: stage=%v msg=%q", applyKey, m.stage, m.message)
			}
		})
	}
}

func TestSignalExitPrintsAllPendingBatchPaths(t *testing.T) {
	m := manyHosts(t, 12)
	m.width = 80
	edits := 0
	m.beforeIO = func(op, _ string) error {
		if op == "edit" {
			edits++
		}
		return nil
	}
	m.interrupt = func() bool { return edits >= 1 }
	m = key(draft(key(m, "A")), "y")
	if !strings.Contains(m.message, "+") {
		t.Fatalf("expected TUI summary to abbreviate with +N, got %q", m.message)
	}
	var stderr bytes.Buffer
	reportSignalExit(&stderr, m)
	out := stderr.String()
	if !strings.Contains(out, fmt.Sprintf("Pending checklists (%d):", len(m.files)-1)) {
		t.Fatalf("missing pending checklist header: %s", out)
	}
	if strings.Contains(out, m.files[0].Path) {
		t.Fatalf("completed host path should not be listed as pending: %s", out)
	}
	for i := 1; i < len(m.files); i++ {
		if !strings.Contains(out, m.files[i].Path) {
			t.Fatalf("missing pending path %s in stderr:\n%s", m.files[i].Path, out)
		}
	}

	// Outside an active batch, signal exit should not list arbitrary selected hosts.
	idle := key(manyHosts(t, 3), "A")
	stderr.Reset()
	reportSignalExit(&stderr, idle)
	if strings.Contains(stderr.String(), "Pending checklists") {
		t.Fatalf("unexpected pending list when no batch was running: %s", stderr.String())
	}
}
