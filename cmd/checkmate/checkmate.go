package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/term"
	"github.com/zcook44/burden-of-proof/cmd/checkmate/internal/checklist"
	"github.com/zcook44/burden-of-proof/internal/buildinfo"
	"github.com/zcook44/burden-of-proof/internal/config"
	"github.com/zcook44/burden-of-proof/internal/earlyterm"
)

type stage int

const (
	browse stage = iota
	choose
	comment
	confirm
	guard
	search
	hostSearch
	details
	preview
	reconcile
	help
)

const overrideToken = "OVERRIDE"

// confirmSettle is how long input must be quiet before y counts. A terminal
// without bracketed paste delivers pasted text as ordinary keys.
const confirmSettle = 400 * time.Millisecond

type replacement struct {
	file    int
	digest  [32]byte
	pending int
}

type match struct {
	file     int
	rule     int
	selected bool
}
type group struct {
	key     string
	sample  checklist.Rule
	matches []match
}
type model struct {
	files                                        []checklist.File
	schema                                       *checklist.Schema
	benchmark                                    string
	groups                                       []group
	cursor, host, filter, searchCursor           int
	reviewHost, savedCursor, savedHost           int
	savedQuery, savedHostQuery                   string
	severityFilter                               int
	height, detailOffset                         int
	stage                                        stage
	target, note, query, hostQuery, message, ack string
	width                                        int
	// Optional per-model fault injection; it cannot turn a failed check into success.
	beforeIO   func(operation, path string) error
	editFn     func(checklist.File, int, string, string) (*checklist.Receipt, error)
	written    replacement // active only while reconciling a successful rename
	batchGroup int         // stable index into groups for the active/last batch
	hasBatch   bool        // true while a batch is active, interrupted, or awaiting reconciliation
	batchNotes string      // accumulated ownership/group warnings for the active batch
	undurable  []string    // replaced files whose directory sync failed; kept until exit
	interrupt func() bool // reports a hangup or termination request
	settle    time.Duration
	lastKey   time.Time // latest input seen by the confirmation or OVERRIDE panel
	helpFrom  stage
	helpAt    int
	ascii     bool
}

var filters = []string{"all", "not_reviewed", "open", "not_a_finding", "not_applicable"}
var severities = []string{"all", "high", "medium", "low"}
var choices = []string{"open", "not_a_finding", "not_applicable", "not_reviewed"}

func newModel(files []checklist.File) model {
	m := model{files: files, settle: confirmSettle} // Applying is locked until Bubble Tea measures the real terminal.
	indexes := map[string]int{}
	for fi, f := range files {
		for ri, r := range f.Rules {
			k := r.Key()
			idx, ok := indexes[k]
			if !ok {
				idx = len(m.groups)
				indexes[k] = idx
				m.groups = append(m.groups, group{key: k, sample: r})
			}
			m.groups[idx].matches = append(m.groups[idx].matches, match{file: fi, rule: ri})
		}
	}
	sort.Slice(m.groups, func(i, j int) bool {
		severity := func(s string) int {
			switch s {
			case "high":
				return 0
			case "medium":
				return 1
			default:
				return 2
			}
		}
		a, b := m.groups[i].sample, m.groups[j].sample
		if severity(a.Severity) != severity(b.Severity) {
			return severity(a.Severity) < severity(b.Severity)
		}
		if a.Benchmark != b.Benchmark {
			return a.Benchmark < b.Benchmark
		}
		return a.ID < b.ID
	})
	return m
}
func (m model) Init() tea.Cmd { return nil }
func (m model) visible() []int {
	out := []int{}
	for i, g := range m.groups {
		if m.severityFilter != 0 && g.sample.Severity != severities[m.severityFilter] {
			continue
		}
		indices := m.hostIndices(g)
		if len(indices) == 0 {
			continue
		}
		matchFilter := m.filter == 0
		if !matchFilter {
			for _, i := range indices {
				ref := g.matches[i]
				if m.files[ref.file].Rules[ref.rule].Status == filters[m.filter] {
					matchFilter = true
					break
				}
			}
		}
		if !matchFilter {
			continue
		}
		if !fuzzy(g.sample.Benchmark+" "+g.sample.ID+" "+g.sample.RuleID+" "+g.sample.Title, m.query) {
			continue
		}
		out = append(out, i)
	}
	return out
}
func (m model) hostIndices(g group) []int {
	out := []int{}
	for i, ref := range g.matches {
		if fuzzy(hostHay(m.files[ref.file].Path), m.hostQuery) {
			out = append(out, i)
		}
	}
	return out
}
func (m *model) clamp() {
	n := len(m.visible())
	if n == 0 {
		m.cursor = 0
		m.host = 0
		return
	}
	if m.cursor >= n {
		m.cursor = n - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	matches := len(m.hostIndices(m.groups[m.visible()[m.cursor]]))
	if m.host >= matches {
		m.host = 0
	}
}
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.scroll("")
		m.lastKey = time.Now() // The panel may only now have become visible.
		return m, nil
	case tea.KeyMsg:
		if msg.Type == tea.KeyRunes && !msg.Paste && !msg.Alt && len(msg.Runes) > 1 && m.navigates() {
			return m.burst(msg.Runes)
		}
		k := keyName(msg)
		if k == "ctrl+c" {
			return m, tea.Quit
		}
		if m.stage == help {
			switch k {
			case "esc", "?", "q":
				m.stage = m.helpFrom
				m.lastKey = time.Now()
			default:
				m.scroll(k)
			}
			return m, nil
		}
		if k == "?" && m.takesCommands() {
			m.helpFrom, m.helpAt, m.stage = m.stage, 0, help
			return m, nil
		}
		if m.stage == reconcile {
			switch k {
			case "q":
				return m, tea.Quit
			case "r":
				if err := m.reloadWritten(); err != nil {
					m.message = err.Error()
					if m.batchNotes != "" {
						m.message += "." + m.batchNotes
					}
				} else {
					m.stage = browse
					m.message = "Reload verified; " + m.pendingText() + ". No writes retried." + m.batchNotes
					m.batchNotes = ""
					m.hasBatch = false
					m.clamp()
				}
			}
			return m, nil
		}
		if m.stage == search || m.stage == hostSearch {
			return m.updateSearch(msg)
		}
		if m.stage == comment {
			switch k {
			case "esc":
				m.note, m.target = "", ""
				m.stage = browse
				return m, nil
			case "enter":
				if strings.TrimSpace(m.note) != "" {
					m.message = ""
					m.reviewHost = 0
					m.enterConfirm()
				} else {
					m.message = "A comment is required"
				}
				return m, nil
			case "backspace":
				m.note = trimLast(m.note)
				return m, nil
			case "ctrl+j":
				m.note += "\n"
				return m, nil
			}
			if msg.Type == tea.KeySpace {
				m.note += " "
			}
			if msg.Type == tea.KeyRunes {
				m.note += safe(string(msg.Runes))
			}
			return m, nil
		}
		if m.stage == choose {
			if k == "esc" {
				m.stage = browse
				return m, nil
			}
			states := map[string]string{"1": "open", "2": "not_a_finding", "3": "not_applicable", "4": "not_reviewed", "o": "open", "n": "not_a_finding", "a": "not_applicable", "r": "not_reviewed"}
			if v, ok := states[k]; ok {
				m.target = v
				m.stage = comment
				m.note = ""
			}
			return m, nil
		}
		if m.stage == confirm {
			now := time.Now()
			early := now.Sub(m.lastKey) < m.settle
			m.lastKey = now
			if early && msg.Type == tea.KeyRunes && (k == "y" || k == "Y") {
				m.message = "Ignored input that arrived too quickly. Pause, then press the key again."
				return m, nil
			}
			m.message = ""
			m.reviewHost = pageFocus(k, m.reviewHost, m.selectedCount(), m.confirmPage())
			if k == "v" && m.selectedCount() > 0 {
				m.detailOffset = 0
				m.stage = preview
				return m, nil
			}
			if k == "e" {
				m.stage = comment
				return m, nil
			}
			if k == "esc" || k == "n" || k == "N" {
				m.note, m.target = "", ""
				m.stage = browse
				return m, nil
			}
			if msg.Type == tea.KeyRunes && !msg.Alt && !msg.Paste && (k == "y" || k == "Y") && m.reviewFits() {
				if m.bulkOpenDowngrade() {
					m.stage = guard
					m.ack = ""
				} else {
					m.apply()
				}
			}
			return m, nil
		}
		if m.stage == guard {
			now := time.Now()
			early := now.Sub(m.lastKey) < m.settle
			m.lastKey = now
			switch k {
			case "esc":
				m.message = ""
				m.enterConfirm()
				return m, nil
			case "enter":
				switch {
				case m.ack != overrideToken || !m.reviewFits():
					m.message = "Type OVERRIDE to authorize this bulk change"
				case early:
					// An unbracketed paste of the token ends with an instant Enter.
					m.message = "Enter arrived too quickly. Pause, then press Enter again."
				default:
					m.apply()
				}
				return m, nil
			case "backspace":
				m.ack = trimLast(m.ack)
				return m, nil
			}
			// Multi-rune events come from a paste rather than single-key typing.
			if msg.Paste || len(msg.Runes) > 1 {
				m.message = "Paste ignored. Type OVERRIDE."
				return m, nil
			}
			if msg.Type == tea.KeyRunes {
				m.message = ""
				m.ack += safe(string(msg.Runes))
			}
			return m, nil
		}
		if m.stage == preview {
			switch k {
			case "esc", "v", "q":
				m.enterConfirm()
			case "tab":
				m.reviewHost = min(m.selectedCount()-1, m.reviewHost+1)
				m.detailOffset = 0
			default:
				m.scroll(k)
			}
			return m, nil
		}
		if m.stage == details {
			switch k {
			case "esc", "v", "q":
				m.stage = browse
			default:
				m.scroll(k)
			}
			return m, nil
		}
		visible := m.visible()
		if k == "q" {
			return m, tea.Quit
		}
		m.message = ""
		if k == "esc" {
			return m, nil
		}
		switch k {
		case "j", "down":
			m.cursor++
			m.host = 0
		case "k", "up":
			m.cursor--
			m.host = 0
		case "g":
			m.cursor = 0
			m.host = 0
		case "G":
			m.cursor = len(visible) - 1
			m.host = 0
		case "tab":
			if len(visible) > 0 {
				m.host = (m.host + 1) % len(m.hostIndices(m.groups[visible[m.cursor]]))
			}
		case "shift+tab":
			if len(visible) > 0 {
				n := len(m.hostIndices(m.groups[visible[m.cursor]]))
				m.host = (m.host + n - 1) % n
			}
		case "pgdown", "pgup", "home", "end":
			if len(visible) > 0 {
				n := len(m.hostIndices(m.groups[visible[m.cursor]]))
				rows, _ := m.browseSplit(n)
				m.host = pageFocus(k, m.host, n, rows)
			}
		case "space", " ":
			if len(visible) > 0 {
				g := &m.groups[visible[m.cursor]]
				ref := &g.matches[m.hostIndices(*g)[m.host]]
				ref.selected = !ref.selected
			}
		case "m", "A", "c":
			if len(visible) > 0 {
				g := &m.groups[visible[m.cursor]]
				shown := map[int]bool{}
				for _, i := range m.hostIndices(*g) {
					shown[i] = true
				}
				for i := range g.matches {
					ref := &g.matches[i]
					switch k {
					case "m":
						ref.selected = shown[i] && m.filter != 0 && m.files[ref.file].Rules[ref.rule].Status == filters[m.filter]
					case "A":
						ref.selected = true
					case "c":
						ref.selected = false
					}
				}
				if k == "A" && m.hostQuery != "" {
					hidden := len(g.matches) - len(shown)
					if hidden > 0 {
						m.message = fmt.Sprintf("Selected %d hosts, %d hidden by the host search", len(g.matches), hidden)
					}
				}
			}
		case "f":
			m.filter = (m.filter + 1) % len(filters)
			m.cursor = 0
			m.host = 0
		case "F":
			m.severityFilter = (m.severityFilter + 1) % len(severities)
			m.cursor = 0
			m.host = 0
		case "/":
			m.savedCursor, m.savedHost = m.cursor, m.host
			m.savedQuery = m.query
			m.searchCursor = 0
			m.stage = search
		case "h":
			m.savedCursor, m.savedHost = m.cursor, m.host
			m.savedHostQuery = m.hostQuery
			m.searchCursor = 0
			m.stage = hostSearch
		case "v":
			if len(visible) > 0 {
				m.stage = details
				m.detailOffset = 0
			}
		case "e", "enter":
			if len(visible) > 0 && m.selectedCount() == 0 {
				m.message = "Select at least one host before editing"
				break
			}
			if len(visible) > 0 {
				m.stage = choose
				m.message = ""
			}
		}
		m.clamp()
	}
	return m, nil
}

// takesCommands reports whether keys are commands here rather than text.
func (m model) takesCommands() bool {
	switch m.stage {
	case comment, guard, search, hostSearch:
		return false
	}
	return true
}
func (m *model) enterConfirm() {
	m.stage = confirm
	m.lastKey = time.Now()
}

// scroll moves the open document; any other key only clamps its offset.
func (m *model) scroll(k string) {
	content, size := m.document()
	offset := &m.detailOffset
	if m.stage == help {
		offset = &m.helpAt
	}
	*offset = scrollTo(k, *offset, size, len(content))
}
func scrollTo(k string, offset, size, total int) int {
	last := max(0, total-size)
	switch k {
	case "j", "down":
		offset++
	case "k", "up":
		offset--
	case "pgdown":
		offset += size
	case "pgup":
		offset -= size
	case "ctrl+d":
		offset += max(1, size/2)
	case "ctrl+u":
		offset -= max(1, size/2)
	case "home", "g":
		offset = 0
	case "end", "G":
		offset = last
	}
	return max(0, min(offset, last))
}

// keyName returns the command name of one key. Several runes in one event are
// text, even when they spell a key name such as "enter".
func keyName(msg tea.KeyMsg) string {
	if msg.Type == tea.KeyRunes && len(msg.Runes) > 1 {
		return ""
	}
	return msg.String()
}
func (m model) navigates() bool {
	return m.stage == browse || m.stage == details || m.stage == preview || m.stage == help
}

// burst replays keys that one terminal read delivered together. It stops when a
// key opens a view that takes decisions or text.
func (m model) burst(runes []rune) (tea.Model, tea.Cmd) {
	for _, r := range runes {
		if !m.navigates() {
			break
		}
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
		if cmd != nil {
			return m, cmd
		}
	}
	return m, nil
}
func (m *model) updateSearch(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := keyName(msg)
	switch k {
	case "esc":
		if m.stage == search {
			m.query = m.savedQuery
		} else {
			m.hostQuery = m.savedHostQuery
		}
		m.cursor, m.host = m.savedCursor, m.savedHost
		m.stage = browse
		m.clamp()
		return *m, nil
	case "enter":
		m.acceptSearch()
		return *m, nil
	case "up", "ctrl+p", "ctrl+k":
		m.searchCursor = max(0, m.searchCursor-1)
		return *m, nil
	case "down", "ctrl+n", "ctrl+j":
		m.searchCursor++
		m.clampSearch()
		return *m, nil
	case "backspace":
		m.editQuery(trimLast)
	case "ctrl+u":
		m.editQuery(func(string) string { return "" })
	case "ctrl+w":
		m.editQuery(trimWord)
	default:
		if msg.Type == tea.KeySpace {
			m.editQuery(func(s string) string { return s + " " })
		} else if msg.Type == tea.KeyRunes {
			m.editQuery(func(s string) string { return s + safe(string(msg.Runes)) })
		}
	}
	return *m, nil
}
func (m *model) editQuery(fn func(string) string) {
	if m.stage == search {
		m.query = fn(m.query)
	} else {
		m.hostQuery = fn(m.hostQuery)
	}
	m.clampSearch()
	m.clamp()
}
func (m *model) clampSearch() {
	n := len(m.visible())
	if m.stage == hostSearch {
		n = len(m.hostHitFiles())
	}
	if n == 0 {
		m.searchCursor = 0
		return
	}
	if m.searchCursor >= n {
		m.searchCursor = n - 1
	}
	if m.searchCursor < 0 {
		m.searchCursor = 0
	}
}
func (m *model) acceptSearch() {
	if m.stage == search {
		vis := m.visible()
		if len(vis) > 0 {
			m.cursor = min(m.searchCursor, len(vis)-1)
		}
		m.host = 0
	} else if hits := m.hostHitFiles(); len(hits) > 0 {
		m.focusFile(hits[min(m.searchCursor, len(hits)-1)])
	}
	m.stage = browse
	m.clamp()
}
func (m *model) focusFile(file int) {
	for i, gi := range m.visible() {
		g := m.groups[gi]
		for hi, idx := range m.hostIndices(g) {
			if g.matches[idx].file == file {
				m.cursor = i
				m.host = hi
				return
			}
		}
	}
}
func (m model) hostHitFiles() []int {
	out := []int{}
	for i, f := range m.files {
		if fuzzy(hostHay(f.Path), m.hostQuery) {
			out = append(out, i)
		}
	}
	return out
}
func hostHay(path string) string {
	return filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)
}
func fuzzy(hay, needle string) bool {
	if needle == "" {
		return true
	}
	h := []rune(strings.ToLower(hay))
	n := []rune(strings.ToLower(needle))
	i := 0
	for _, r := range n {
		found := false
		for i < len(h) {
			if h[i] == r {
				i++
				found = true
				break
			}
			i++
		}
		if !found {
			return false
		}
	}
	return true
}
func trimWord(s string) string {
	r := []rune(s)
	i := len(r)
	for i > 0 && r[i-1] == ' ' {
		i--
	}
	for i > 0 && r[i-1] != ' ' {
		i--
	}
	return string(r[:i])
}
func (m *model) apply() {
	defer m.clamp()
	visible := m.visible()
	if len(visible) == 0 {
		m.stage = browse
		return
	}
	groupIdx := visible[m.cursor]
	g := &m.groups[groupIdx]
	for _, ref := range g.matches {
		if !ref.selected {
			continue
		}
		if err := checklist.Preflight(m.files[ref.file], m.schema); err != nil {
			m.message = fmt.Sprintf("Preflight failed; no files changed: %v", err)
			m.stage = browse
			return
		}
	}
	m.batchGroup = groupIdx
	m.hasBatch = true
	m.batchNotes = ""
	pending := m.selectedCount()
	changed := 0
	notes := ""
	for i := range g.matches {
		ref := &g.matches[i]
		if !ref.selected {
			continue
		}
		f := m.files[ref.file]
		if m.interrupt != nil && m.interrupt() {
			m.message = fmt.Sprintf("Interrupted between files: %d updated, %s", changed, m.pendingText())
			if notes != "" {
				m.message += "." + notes
			}
			m.stage = browse
			return
		}
		var err error
		var receipt *checklist.Receipt
		if m.beforeIO != nil {
			err = m.beforeIO("edit", f.Path)
		}
		if err == nil {
			edit := checklist.EditWithReceipt
			if m.editFn != nil {
				edit = m.editFn
			}
			receipt, err = edit(f, ref.rule, m.target, m.note)
		}
		if receipt == nil {
			m.message = fmt.Sprintf("Stopped: %d updated, %s: %v", changed, m.pendingText(), err)
			if notes != "" {
				m.message += "." + notes
			}
			m.stage = browse
			return
		}
		ref.selected = false // Never replay a successful rename, even if reload fails.
		pending--
		changed++
		m.written = replacement{file: ref.file, digest: receipt.Digest, pending: pending}
		if receipt.Note != "" {
			notes += fmt.Sprintf(" %s: %s.", hostLabel(f.Path), receipt.Note)
			m.batchNotes = notes
		}
		if err == nil && m.beforeIO != nil {
			err = m.beforeIO("sync", f.Path)
		}
		if err != nil {
			m.undurable = append(m.undurable, f.Path)
		} else {
			err = m.reloadWritten()
		}
		if err != nil {
			m.message = err.Error()
			if notes != "" {
				m.message += "." + notes
			}
			m.stage = reconcile
			return
		}
	}
	m.hasBatch = false
	m.batchNotes = ""
	m.message = fmt.Sprintf("Updated %d checklist(s) in place", changed)
	if notes != "" {
		m.message += "." + notes
	}
	m.stage = browse
}
func (m model) pendingRefs() []match {
	if m.hasBatch && m.batchGroup >= 0 && m.batchGroup < len(m.groups) {
		out := []match{}
		for _, ref := range m.groups[m.batchGroup].matches {
			if ref.selected {
				out = append(out, ref)
			}
		}
		return out
	}
	return m.selectedRefs()
}
func (m model) pendingBatchPaths() []string {
	if !m.hasBatch || m.batchGroup < 0 || m.batchGroup >= len(m.groups) {
		return nil
	}
	out := []string{}
	for _, ref := range m.groups[m.batchGroup].matches {
		if ref.selected {
			out = append(out, m.files[ref.file].Path)
		}
	}
	return out
}
func (m model) pendingHosts() []string {
	hosts := []string{}
	for _, ref := range m.pendingRefs() {
		hosts = append(hosts, safe(hostLabel(m.files[ref.file].Path)))
	}
	return hosts
}
func (m model) pendingText() string {
	hosts := m.pendingHosts()
	if len(hosts) == 0 {
		return "0 pending"
	}
	return fmt.Sprintf("%d pending (%s)", len(hosts), joinHosts(hosts, max(16, m.width/2)))
}
func (m *model) reloadWritten() error {
	w := m.written
	path := m.files[w.file].Path
	if m.beforeIO != nil {
		if err := m.beforeIO("reload", path); err != nil {
			return err
		}
	}
	loaded, err := checklist.Load(path)
	if err != nil {
		return err
	}
	if loaded.Digest != w.digest {
		return fmt.Errorf("replacement bytes differ; inspect file before restarting")
	}
	loaded.Scope = m.files[w.file].Scope
	// Maintain the same rule indices as DiscoverBenchmark, including on retry.
	if m.benchmark != "" {
		kept := loaded.Rules[:0]
		for _, r := range loaded.Rules {
			if r.Benchmark == m.benchmark {
				kept = append(kept, r)
			}
		}
		loaded.Rules = kept
	}
	m.files[w.file] = loaded
	return nil
}
func (m model) bulkOpenDowngrade() bool {
	refs := m.selectedRefs()
	if m.target != "not_a_finding" || len(refs) < 2 {
		return false
	}
	for _, ref := range refs {
		if m.files[ref.file].Rules[ref.rule].Status == "open" {
			return true
		}
	}
	return false
}
func trimLast(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	return string(r[:len(r)-1])
}

// Do not permit checklist text or input to inject terminal control sequences.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
func clip(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}
func loadChecklists(root, benchmark string) ([]checklist.File, error) {
	if strings.TrimSpace(benchmark) == "" {
		return checklist.Discover(root)
	}
	return checklist.DiscoverBenchmark(root, benchmark)
}
func (m model) View() string {
	if m.ascii {
		return asciiGlyphs.Replace(m.render())
	}
	return m.render()
}

// runEditor runs the terminal UI and returns the process exit code.
func runEditor(m model) int {
	if !term.IsTerminal(os.Stdin.Fd()) || !term.IsTerminal(os.Stdout.Fd()) || !earlyterm.Usable(os.Getenv("TERM")) {
		fmt.Fprintln(os.Stderr, "Interactive terminal required: stdin and stdout must be terminals and TERM must not be empty or dumb. Use --list for a read-only inventory.")
		return 2
	}
	m.ascii = asciiTerminal(os.Getenv)
	// Updates run on one goroutine, so a batch sees this flag between files.
	var interrupted atomic.Bool
	m.interrupt = interrupted.Load
	// Bubble Tea's own SIGTERM handler blocks forever if this one quits first.
	program := tea.NewProgram(m, tea.WithAltScreen(), tea.WithoutSignalHandler())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-signals
		interrupted.Store(true)
		program.Quit()
	}()
	final, err := program.Run()
	last, ok := final.(model)
	if ok {
		for _, path := range last.undurable {
			fmt.Fprintf(os.Stderr, "WARNING: %s was replaced, but its directory sync failed. Check storage before relying on it.\n", safe(path))
		}
	}
	if interrupted.Load() {
		if ok {
			reportSignalExit(os.Stderr, last)
		} else {
			fmt.Fprintln(os.Stderr, "checkmate: stopped by a signal")
		}
		return 1
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
func reportSignalExit(w io.Writer, last model) {
	fmt.Fprintln(w, "checkmate: stopped by a signal")
	if last.message != "" {
		fmt.Fprintln(w, safe(last.message))
	}
	if paths := last.pendingBatchPaths(); len(paths) > 0 {
		fmt.Fprintf(w, "Pending checklists (%d):\n", len(paths))
		for _, path := range paths {
			fmt.Fprintf(w, "  %s\n", safe(path))
		}
	}
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func main() {
	root := flag.String("root", "", "root directory of CKLB checklists")
	benchmark := flag.String("benchmark", "", "CKLB stig_id to open; omit to open every newest checklist")
	list := flag.Bool("list", false, "read-only inventory, no TUI")
	validate := flag.Bool("validate", false, "validate selected CKLBs against an operator-supplied schema")
	schemaPath := flag.String("schema", "", "local JSON Schema Draft 2019-09 file; opt-in edit validation")
	exportTailoring := flag.String("export-tailoring", "", "export common decisions to tailoring YAML file(s); specify output directory")
	showVersion := flag.Bool("version", false, "print the version and source commit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.String("checkmate"))
		return
	}
	if *root == "" {
		cfg, _, err := config.Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		*root = config.Resolve("", "DOCKET_CHECKLIST_ROOT", cfg.ChecklistRoot, "")
	}
	if *root == "" {
		fmt.Fprintln(os.Stderr, "usage: checkmate --root /private/checklists [--benchmark STIG_ID] [--list | --validate --schema /private/schema.json | --schema /private/schema.json | --export-tailoring /output/dir]")
		os.Exit(2)
	}
	if *list && (*validate || *schemaPath != "" || *exportTailoring != "") {
		fmt.Fprintln(os.Stderr, "--list cannot be combined with --validate, --schema, or --export-tailoring")
		os.Exit(2)
	}
	if *validate && *schemaPath == "" {
		fmt.Fprintln(os.Stderr, "--validate requires --schema /path/to/extracted-schema.json")
		os.Exit(2)
	}
	if *validate && *exportTailoring != "" {
		fmt.Fprintln(os.Stderr, "--validate cannot be combined with --export-tailoring")
		os.Exit(2)
	}
	if *exportTailoring != "" && *schemaPath != "" {
		fmt.Fprintln(os.Stderr, "--export-tailoring cannot be combined with --schema")
		os.Exit(2)
	}
	var schema *checklist.Schema
	if *schemaPath != "" {
		var err error
		schema, err = checklist.LoadSchema(*schemaPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	files, err := loadChecklists(*root, *benchmark)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *list {
		if strings.TrimSpace(*benchmark) != "" {
			fmt.Printf("Benchmark: %s\n", strings.TrimSpace(*benchmark))
		}
		m := newModel(files)
		for _, g := range m.groups {
			fmt.Printf("%s  %s  %s  %s  (%d checklists)\n", g.sample.Benchmark, g.sample.ID, g.sample.Severity, clip(safe(g.sample.Title), 90), len(g.matches))
		}
		return
	}
	if *validate {
		bad := 0
		for _, f := range files {
			data, err := os.ReadFile(f.Path)
			if err == nil {
				err = schema.Validate(data)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "INVALID %s: %v\n", f.Path, err)
				bad++
			} else {
				fmt.Printf("VALID %s\n", f.Path)
			}
		}
		if bad > 0 {
			os.Exit(1)
		}
		if strings.TrimSpace(*benchmark) != "" {
			fmt.Printf("Validated %d checklist(s) for benchmark %s against supplied schema\n", len(files), strings.TrimSpace(*benchmark))
		} else {
			fmt.Printf("Validated %d checklist(s) against supplied schema\n", len(files))
		}
		return
	}
	if *exportTailoring != "" {
		written, err := checklist.WriteTailoringExports(*exportTailoring, checklist.AnalyzeTailoring(files, true))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, w := range written {
			fmt.Printf("Exported %d rules to %s\n", w.Count, w.Path)
			fmt.Printf("  Benchmark: %s\n", w.Benchmark)
			fmt.Printf("  Release: %s\n", w.Release)
			fmt.Printf("  Schema v3 root candidate. Run docket tailoring rehash after copying it to the library root. Explicit statuses replace the next scan.\n")
		}
		return
	}
	m := newModel(files)
	m.schema = schema
	m.benchmark = strings.TrimSpace(*benchmark)
	os.Exit(runEditor(m))
}
