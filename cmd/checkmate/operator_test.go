package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func draft(m model) model {
	for _, k := range []string{"e", "3", "reviewed", "enter"} {
		m = key(m, k)
	}
	return m
}
func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestUnknownTerminalSizeCannotApprove(t *testing.T) {
	m := newModel(nil)
	if m.reviewFits() {
		t.Fatal("unmeasured terminal permits review/apply")
	}
}

func TestPartialBatchRetry(t *testing.T) {
	for _, op := range []string{"edit", "reload"} {
		t.Run(op, func(t *testing.T) {
			m := manyHosts(t, 3)
			attempts := map[string]int{}
			fault := true
			failed := m.files[1].Path
			m.beforeIO = func(operation, path string) error {
				if operation == "edit" {
					attempts[path]++
				}
				if fault && operation == op && path == failed {
					return fmt.Errorf("synthetic %s failure", op)
				}
				return nil
			}
			m = key(draft(key(m, "A")), "Y")
			refs := m.groups[0].matches
			if refs[0].selected || refs[1].selected != (op == "edit") || !refs[2].selected {
				t.Fatalf("pending: %+v", refs)
			}
			if attempts[m.files[2].Path] != 0 {
				t.Fatal("continued after fault")
			}
			if op == "reload" {
				for _, k := range []string{"Y", "e", "enter", "r"} {
					m = key(m, k)
				}
				if !strings.Contains(m.View(), "r reload") || attempts[failed] != 1 {
					t.Fatal("unknown result did not lock writes")
				}
				written := fileBytes(t, failed)
				if err := os.WriteFile(failed, append(append([]byte{}, written...), ' '), 0600); err != nil {
					t.Fatal(err)
				}
				fault = false
				m = key(m, "r")
				if m.stage == browse {
					t.Fatal("adopted unexpected file bytes")
				}
				if err := os.WriteFile(failed, written, 0600); err != nil {
					t.Fatal(err)
				}
				m = key(m, "r")
				if m.files[1].Rules[0].Status != "not_applicable" || attempts[m.files[2].Path] != 0 {
					t.Fatal("reconcile did not refresh read-only")
				}
			}
			fault = false
			m = key(draft(m), "y")
			if m.selectedCount() != 0 || attempts[m.files[0].Path] != 1 || attempts[m.files[2].Path] != 1 || (op == "reload" && attempts[failed] != 1) {
				t.Fatalf("retry attempts %v: %s", attempts, m.View())
			}
			for _, f := range m.files {
				if f.Rules[0].Status != "not_applicable" {
					t.Fatal("pending host not updated")
				}
			}
		})
	}
}
func TestReloadKeepsNamedBenchmarkRuleIndices(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "scan.cklb")
	stig := func(name string) string {
		return fmt.Sprintf(`{"stig_id":%q,"rules":[{"group_id":"V-1","rule_id":"R-1","status":"open"}]}`, name)
	}
	if err := os.WriteFile(path, []byte(`{"stigs":[`+stig("other")+","+stig("chosen")+"]}"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := loadChecklists(root, "chosen")
	if err != nil {
		t.Fatal(err)
	}
	m := sizedFixture(files)
	m.benchmark = "chosen"
	for i := 0; i < 2; i++ {
		m = key(draft(key(m, "A")), "y")
		rules := m.files[0].Rules
		if len(rules) != 1 || rules[0].Benchmark != "chosen" || rules[0].Status != "not_applicable" {
			t.Fatal("reload lost benchmark scope")
		}
	}
	all, err := loadChecklists(root, "")
	if err != nil || all[0].Rules[0].Status != "open" {
		t.Fatal("unselected benchmark changed", err)
	}
}

func TestReviewPagesAndResize(t *testing.T) {
	m := manyHosts(t, 13)
	m = key(key(key(m, "h"), "host-00"), "enter")
	m = draft(key(m, "A"))
	seen := map[string]bool{}
	for i := 0; i < 13; i++ {
		if m.host != 0 {
			t.Fatal("review moved filtered browse focus")
		}
		v := m.View()
		for j := 0; j < 13; j++ {
			label := fmt.Sprintf("host-%02d", j)
			if strings.Contains(v, label) {
				seen[label] = true
			}
		}
		m = viewKey(m, tea.KeyPgDown)
	}
	if len(seen) != 13 {
		t.Fatalf("skipped hosts: %v", seen)
	}
	m = key(m, "v")
	if !strings.Contains(m.View(), "host-12") {
		t.Fatal(m.View())
	}
	m = viewKey(m, tea.KeyEsc)
	small, _ := m.Update(tea.WindowSizeMsg{Width: 32, Height: 12})
	m = small.(model)
	before := fileBytes(t, m.files[0].Path)
	m = key(m, "Y")
	v := m.View()
	if m.stage != confirm || !strings.Contains(strings.ToLower(v), "resize") || lipgloss.Width(v) > 32 || lipgloss.Height(v) > 12 || !bytes.Equal(before, fileBytes(t, m.files[0].Path)) {
		t.Fatal("unsafe small review:", v)
	}
	m = viewKey(m, tea.KeyEsc)
	if m.host != 0 || m.selectedCount() != 13 {
		t.Fatal("cancel lost focus/selection")
	}
}
func TestFinderCancelAndFilteredApply(t *testing.T) {
	root := t.TempDir()
	for _, h := range []string{"a", "b", "c"} {
		id := "V-2"
		if h == "a" {
			id = "V-1"
		}
		hostCKLB(t, root, h, "demo", id)
	}
	files, err := loadChecklists(root, "")
	if err != nil {
		t.Fatal(err)
	}
	m := sizedFixture(files)
	for _, k := range []string{"f", "f", "j", "tab", "space"} {
		m = key(m, k)
	}
	for _, finder := range []string{"/", "h"} {
		m = viewKey(key(key(m, finder), "zzzz"), tea.KeyEsc)
		if m.cursor != 1 || m.host != 1 || m.selectedCount() != 1 {
			t.Fatalf("%s lost location", finder)
		}
	}
	m = key(draft(key(m, "A")), "y")
	if m.cursor != 0 || len(m.visible()) != 1 {
		t.Fatal("stale control cursor")
	}
	m = key(draft(key(m, "A")), "y")
	next, _ := m.Update(tea.WindowSizeMsg{Width: 32, Height: 12})
	m = next.(model)
	if !containsAll(m.View(), "Updated 1", "No matching controls", "f status", "F severity", "q quit") {
		t.Fatal(m.View())
	}
}
func TestMappedHintsAtOperatorPane(t *testing.T) {
	m := key(manyHosts(t, 5), "A")
	if !containsAll(m.View(), "m match", "q quit", "Shift+Tab") {
		t.Fatal(m.View())
	}
	m = key(m, "e")
	if !containsAll(m.View(), "1/o", "2/n", "3/a", "4/r", "Esc cancel") {
		t.Fatal(m.View())
	}
	m = key(key(m, "1"), "note")
	if lipgloss.Height(m.View()) > 24 || !containsAll(m.View(), "Enter review", "Esc discard") {
		t.Fatal(m.View())
	}
	m = key(m, "enter")
	if !containsAll(m.View(), "y/Y apply", "n/N/Esc discard", "e edit", "PgUp/PgDn", "Home/End") {
		t.Fatal(m.View())
	}
}

func TestGuardAfterResize(t *testing.T) {
	m := manyHosts(t, 2)
	before := fileBytes(t, m.files[0].Path)
	for _, k := range []string{"A", "e", "2", "note", "enter", "Y", "O", "V", "E", "R", "R", "I", "D", "E"} {
		m = key(m, k)
	}
	next, _ := m.Update(tea.WindowSizeMsg{Width: 32, Height: 12})
	m = key(next.(model), "enter")
	if m.stage != guard || !containsAll(m.View(), "32x12", "resize") || !bytes.Equal(before, fileBytes(t, m.files[0].Path)) {
		t.Fatal("guard applied after resize")
	}
	m = viewKey(m, tea.KeyEsc)
	m = viewKey(m, tea.KeyEsc)
	if m.selectedCount() != 2 || m.stage != browse {
		t.Fatal("guard cancel lost selection")
	}
}

func TestReviewDecision(t *testing.T) {
	for _, tc := range []struct {
		name   string
		msg    tea.KeyMsg
		stage  stage
		writes bool
	}{
		{"enter", tea.KeyMsg{Type: tea.KeyEnter}, confirm, false},
		{"paste", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true}, confirm, false},
		{"alt", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Alt: true}, confirm, false},
		{"esc", tea.KeyMsg{Type: tea.KeyEsc}, browse, false},
		{"n", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")}, browse, false},
		{"N", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("N")}, browse, false},
		{"e", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")}, comment, false},
		{"y", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")}, browse, true},
		{"Y", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("Y")}, browse, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := manyHosts(t, 1)
			path := m.files[0].Path
			before := fileBytes(t, path)
			m = draft(key(m, "A"))
			next, _ := m.Update(tc.msg)
			m = next.(model)
			if bytes.Equal(before, fileBytes(t, path)) == tc.writes || m.stage != tc.stage {
				t.Fatalf("stage %v, expected %v; expected write=%v", m.stage, tc.stage, tc.writes)
			}
			if tc.stage == comment && m.note != "reviewed" {
				t.Fatal("draft lost")
			}
			if tc.stage == browse && !tc.writes && (m.note != "" || m.selectedCount() != 1) {
				t.Fatal("discard must clear draft, not selection")
			}
		})
	}
}
