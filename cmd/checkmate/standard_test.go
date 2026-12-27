package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/zcook44/burden-of-proof/cmd/checkmate/internal/checklist"
)

func resize(m model, w, h int) model {
	next, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return next.(model)
}
func send(m model, msg tea.KeyMsg) model {
	next, _ := m.Update(msg)
	return next.(model)
}
func typed(m model, s string) model {
	for _, r := range s {
		m = key(m, string(r))
	}
	return m
}
func fitsPane(t *testing.T, m model) {
	t.Helper()
	view := m.View()
	if lipgloss.Width(view) > m.width || lipgloss.Height(view) > m.height {
		t.Fatalf("%dx%d pane got %dx%d:\n%s", m.width, m.height, lipgloss.Width(view), lipgloss.Height(view), view)
	}
}

func TestUnmeasuredTerminal(t *testing.T) {
	if got := newModel(nil).View(); got != "Measuring terminal…" {
		t.Fatalf("got %q", got)
	}
}

func TestSmallTerminalKeepsNoticeControlAndKeys(t *testing.T) {
	for _, size := range [][2]int{{60, 15}, {79, 24}, {80, 23}, {32, 12}} {
		m := resize(manyHosts(t, 5), size[0], size[1])
		want := fmt.Sprintf("%dx%d", size[0], size[1])
		if !containsAll(m.View(), want, "resize", "V-", "host-00", "q quit") {
			t.Fatal(m.View())
		}
		fitsPane(t, m)
		for _, k := range []string{"space", "e", "3", "note", "enter"} {
			m = key(m, k)
			fitsPane(t, m)
		}
		if m.stage != confirm || !containsAll(m.View(), want, "resize") {
			t.Fatal(m.View())
		}
	}
	for _, k := range []string{"/", "h", "?", "v"} {
		fitsPane(t, key(resize(manyHosts(t, 12), 30, 9), k))
	}
}

func TestHelpOpensAndReturns(t *testing.T) {
	base := key(manyHosts(t, 2), "A")
	stages := map[string]model{"browse": base, "choose": key(base, "e"), "details": key(base, "v"), "confirm": draft(base), "preview": key(draft(base), "v")}
	for name, m := range stages {
		for _, closing := range []tea.KeyMsg{{Type: tea.KeyEsc}, {Type: tea.KeyRunes, Runes: []rune("?")}, {Type: tea.KeyRunes, Runes: []rune("q")}} {
			open := key(m, "?")
			if open.stage != help || !strings.Contains(open.View(), "Keys") {
				t.Fatalf("%s: help did not open:\n%s", name, open.View())
			}
			fitsPane(t, open)
			if back := send(open, closing); back.stage != m.stage {
				t.Fatalf("%s: %s returned to %v", name, closing, back.stage)
			}
		}
	}
	m := key(key(key(base, "e"), "1"), "?")
	if m.stage != comment || m.note != "?" {
		t.Fatal("? must be text in a comment")
	}
}

func TestDocumentScrollClampsAtBothEnds(t *testing.T) {
	m := manyHosts(t, 1)
	m.files[0].Rules[0].Check = strings.Repeat("line\n", 60)
	m = key(m, "v")
	content, size := m.document()
	last := len(content) - size
	for i := 0; i < 20; i++ {
		m = viewKey(m, tea.KeyPgDown)
	}
	if m.detailOffset != last || !strings.Contains(m.View(), "100%") {
		t.Fatalf("offset %d, want %d", m.detailOffset, last)
	}
	if m = key(m, "k"); m.detailOffset != last-1 {
		t.Fatal("k did not move up at once")
	}
	for _, step := range []struct {
		msg  tea.KeyMsg
		want int
	}{
		{tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("g")}, 0},
		{tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("G")}, last},
		{tea.KeyMsg{Type: tea.KeyHome}, 0},
		{tea.KeyMsg{Type: tea.KeyEnd}, last},
	} {
		if m = send(m, step.msg); m.detailOffset != step.want {
			t.Fatalf("%s: offset %d, want %d", step.msg, m.detailOffset, step.want)
		}
	}
	if m = resize(m, 100, 200); m.detailOffset != 0 {
		t.Fatal("resize left the offset past the end")
	}
}

func TestReleaseLabelIsNotRepeated(t *testing.T) {
	if got := releaseName("Release: 1 Benchmark Date: 01 Jan 2026"); got != "1 Benchmark Date: 01 Jan 2026" {
		t.Fatal(got)
	}
}

func TestASCIITerminal(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{"TERM": "xterm", "LANG": "en_US.UTF-8"}, false},
		{map[string]string{"TERM": "xterm", "LC_ALL": "C", "LANG": "en_US.UTF-8"}, true},
		{map[string]string{"TERM": "xterm"}, false},
	} {
		if got := asciiTerminal(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("%v: %v", tc.env, got)
		}
	}
	for _, m := range []model{manyHosts(t, 3), draft(key(manyHosts(t, 3), "A")), key(manyHosts(t, 3), "/"), resize(manyHosts(t, 3), 40, 12)} {
		m.ascii = true
		fitsPane(t, m)
		for _, r := range m.View() {
			if r > 126 {
				t.Fatalf("non-ASCII %q in:\n%s", r, m.View())
			}
		}
	}
}

func TestKeysReadTogetherMoveTogether(t *testing.T) {
	root := t.TempDir()
	for i := 1; i <= 6; i++ {
		hostCKLB(t, root, fmt.Sprintf("h%d", i), "demo", fmt.Sprintf("V-%d", i))
	}
	files, err := loadChecklists(root, "")
	if err != nil {
		t.Fatal(err)
	}
	m := key(sizedFixture(files), "jjj")
	if m.cursor != 3 {
		t.Fatalf("cursor %d after jjj", m.cursor)
	}
	if m = key(m, "kk"); m.cursor != 1 {
		t.Fatalf("cursor %d after kk", m.cursor)
	}
	if m = key(key(m, "A"), "e3"); m.stage != choose {
		t.Fatalf("burst made a decision: stage %v", m.stage)
	}
	if m = key(key(m, "3"), "enter"); m.stage != comment {
		t.Fatal("empty comment accepted")
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("enter")})
	if m.stage != comment || m.note != "enter" {
		t.Fatal("the text enter acted as the Enter key")
	}
}

func TestConfirmWaitsForTheReviewToBeSeen(t *testing.T) {
	m := draft(key(manyHosts(t, 1), "A"))
	before := fileBytes(t, m.files[0].Path)
	m.settle = confirmSettle
	m = key(resize(m, 100, 30), "y")
	if m.stage != confirm || string(before) != string(fileBytes(t, m.files[0].Path)) {
		t.Fatal("y applied in the same instant the panel appeared")
	}
}

func TestOverrideRejectsPaste(t *testing.T) {
	m := manyHosts(t, 2)
	before := fileBytes(t, m.files[0].Path)
	for _, k := range []string{"A", "e", "2", "note", "enter", "y"} {
		m = key(m, k)
	}
	for _, paste := range []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune("OVERRIDE"), Paste: true},
		{Type: tea.KeyRunes, Runes: []rune("OVER"), Paste: true},
		{Type: tea.KeyRunes, Runes: []rune("OVERRIDE")},
	} {
		m = key(send(m, paste), "enter")
		if m.stage != guard || m.ack != "" || string(fileBytes(t, m.files[0].Path)) != string(before) {
			t.Fatalf("paste %v reached the guard: %q", paste, m.ack)
		}
	}
	if m = key(typed(m, "OVERRIDE"), "enter"); m.stage != browse || !strings.Contains(m.message, "Updated 2") {
		t.Fatal(m.View())
	}
}

func TestUnbracketedPasteCannotOverride(t *testing.T) {
	m := manyHosts(t, 2)
	before := [][]byte{fileBytes(t, m.files[0].Path), fileBytes(t, m.files[1].Path)}
	for _, k := range []string{"A", "e", "2", "note", "enter", "y"} {
		m = key(m, k)
	}
	if m.stage != guard {
		t.Fatalf("stage %v", m.stage)
	}
	m.settle = confirmSettle
	unchanged := func(when string) {
		t.Helper()
		for i, want := range before {
			if m.stage != guard || !bytes.Equal(want, fileBytes(t, m.files[i].Path)) {
				t.Fatalf("%s applied the bulk change", when)
			}
		}
	}
	for _, r := range overrideToken {
		m = send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	unchanged("a pasted OVERRIDE and Enter")
	if m.ack != overrideToken || !strings.Contains(m.View(), "too quickly") {
		t.Fatal(m.View())
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	unchanged("a second instant Enter")
	m.lastKey = time.Now().Add(-confirmSettle)
	m = send(resize(m, 100, 30), tea.KeyMsg{Type: tea.KeyEnter})
	unchanged("Enter right after a resize")
	m.lastKey = time.Now().Add(-confirmSettle)
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.stage != browse || !strings.Contains(m.message, "Updated 2") {
		t.Fatal(m.View())
	}
}

func TestUnbracketedPasteCannotConfirm(t *testing.T) {
	m := manyHosts(t, 1)
	m.settle = confirmSettle
	before := fileBytes(t, m.files[0].Path)
	for _, k := range []string{"A", "e", "3", "line", "enter", "set", "space", "y", "space", "for", "y"} {
		m = key(m, k)
	}
	if m.stage != confirm || string(fileBytes(t, m.files[0].Path)) != string(before) || !strings.Contains(m.View(), "too quickly") {
		t.Fatal("pasted text confirmed the edit:", m.View())
	}
	m.lastKey = time.Now().Add(-confirmSettle)
	if m = key(m, "y"); m.stage != browse || !strings.Contains(m.message, "Updated 1") {
		t.Fatal("deliberate y was refused:", m.View())
	}
}

func TestSyncFailureSurvivesReload(t *testing.T) {
	m := manyHosts(t, 3)
	failed := m.files[0].Path
	m.beforeIO = func(operation, path string) error {
		if operation == "sync" && path == failed {
			return errors.New("synthetic sync failure")
		}
		return nil
	}
	m = key(draft(key(m, "A")), "y")
	if m.stage != reconcile || !containsAll(m.View(), "Not confirmed on disk: host-00", "synthetic sync failure", "2 pending", "host-01, host-02") {
		t.Fatal(m.View())
	}
	fitsPane(t, m)
	m = key(m, "r")
	if m.stage != browse || !containsAll(m.View(), "Not confirmed on disk: host-00", "Reload verified; 2 pending (host-01, host-02)") {
		t.Fatal(m.View())
	}
	m = key(m, "j")
	m = key(draft(m), "y")
	if !containsAll(m.View(), "Not confirmed on disk: host-00", "Updated 2") {
		t.Fatal("a later edit cleared the warning:", m.View())
	}
	fitsPane(t, m)
}

func TestInterruptStopsBetweenFiles(t *testing.T) {
	m := manyHosts(t, 3)
	edits := 0
	m.beforeIO = func(operation, _ string) error {
		if operation == "edit" {
			edits++
		}
		return nil
	}
	m.interrupt = func() bool { return edits == 1 }
	m = key(draft(key(m, "A")), "y")
	if edits != 1 || m.selectedCount() != 2 || !containsAll(m.message, "Interrupted", "1 updated", "2 pending") {
		t.Fatalf("%d edits: %s", edits, m.message)
	}
	for i, want := range []string{"not_applicable", "open", "open"} {
		f, err := checklist.Load(m.files[i].Path)
		if err != nil || f.Rules[0].Status != want {
			t.Fatalf("file %d: %v %v", i, f.Rules, err)
		}
	}
}

func TestNewerScanBlocksWholeBatch(t *testing.T) {
	m := draft(key(manyHosts(t, 2), "A"))
	first, second := m.files[0].Path, m.files[1].Path
	before := fileBytes(t, first)
	newer := filepath.Join(filepath.Dir(second), "newer.cklb")
	if err := os.WriteFile(newer, fileBytes(t, second), 0600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Second)
	if err := os.Chtimes(newer, later, later); err != nil {
		t.Fatal(err)
	}
	m = key(m, "y")
	if !containsAll(m.message, "no files changed", "newer.cklb") || string(before) != string(fileBytes(t, first)) {
		t.Fatal(m.message)
	}
}
