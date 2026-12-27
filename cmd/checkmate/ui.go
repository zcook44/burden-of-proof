package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/zcook44/burden-of-proof/cmd/checkmate/internal/checklist"
)

// STIG Viewer 3.x uses red Open, green Not a Finding, black Not Applicable,
// and gray Not Reviewed. The black symbol sits on a pale badge for dark terminals.
func statusColor(status string) string {
	switch status {
	case "open":
		return "red"
	case "not_a_finding":
		return "green"
	case "not_applicable":
		return "black"
	case "not_reviewed":
		return "gray"
	default:
		return "gray"
	}
}

// Dark values are the suite palette. Light values keep it readable on white.
var (
	colorBrand   = lipgloss.AdaptiveColor{Light: "#1F5FA8", Dark: "#7EB6FF"}
	colorDanger  = lipgloss.AdaptiveColor{Light: "#B02A2A", Dark: "#F07070"}
	colorHealthy = lipgloss.AdaptiveColor{Light: "#1E7A46", Dark: "#67C58F"}
	colorMuted   = lipgloss.AdaptiveColor{Light: "#595959", Dark: "#B8B8B8"}
	colorReview  = lipgloss.AdaptiveColor{Light: "#8A5A00", Dark: "#E8B86D"}
	colorBorder  = lipgloss.Color("#718096")

	brandStyle  = lipgloss.NewStyle().Bold(true).Foreground(colorBrand)
	dangerStyle = lipgloss.NewStyle().Bold(true).Foreground(colorDanger)
	keyStyle    = lipgloss.NewStyle().Bold(true)
)

// asciiGlyphs swaps each symbol for one of equal width, so layout is unchanged.
var asciiGlyphs = strings.NewReplacer(
	"╭", "+", "╮", "+", "╰", "+", "╯", "+", "╔", "+", "╗", "+", "╚", "+", "╝", "+",
	"─", "-", "═", "=", "│", "|", "║", "|",
	"✓", "+", "⊘", "/", "○", "o", "→", ">", "·", "|", "…", "~", "—", "-", "↵", "/",
)

// asciiTerminal reports a locale that cannot show those symbols.
func asciiTerminal(getenv func(string) string) bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if value := strings.ToLower(getenv(name)); value != "" {
			return !strings.Contains(value, "utf-8") && !strings.Contains(value, "utf8")
		}
	}
	return false
}
func statusBadge(status string) string {
	switch statusColor(status) {
	case "red":
		return lipgloss.NewStyle().Foreground(colorDanger).Render("! " + statusName(status))
	case "green":
		return lipgloss.NewStyle().Foreground(colorHealthy).Render("✓ " + statusName(status))
	case "black":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#111111")).Background(lipgloss.Color("#B8B8B8")).Render("⊘ " + statusName(status))
	default:
		return lipgloss.NewStyle().Foreground(colorMuted).Render("○ " + statusName(status))
	}
}
func statusName(status string) string {
	switch status {
	case "open":
		return "OPEN"
	case "not_a_finding":
		return "NOT A FINDING"
	case "not_applicable":
		return "NOT APPLICABLE"
	default:
		return "NOT REVIEWED"
	}
}
func (m model) mode() string {
	switch m.stage {
	case choose, comment:
		return "[EDIT]"
	case confirm, guard, preview:
		return "[REVIEW]"
	case reconcile:
		return "[LOCKED]"
	case help:
		return "[HELP]"
	default:
		return "[BROWSE]"
	}
}
func (m model) header(context string) string {
	return brandStyle.Render("CHECKMATE") + " · " + context + " · " + m.mode()
}

// hintLines lays out "key action" hints, wrapping between hints, never inside one.
func hintLines(width int, hints ...string) []string {
	lines, used := []string{}, 0
	for _, hint := range hints {
		name, action, _ := strings.Cut(hint, " ")
		text, w := keyStyle.Render(name)+" "+action, ansi.StringWidth(hint)
		if len(lines) > 0 && used+2+w <= width {
			lines[len(lines)-1] += "  " + text
			used += 2 + w
		} else {
			lines, used = append(lines, text), w
		}
	}
	return lines
}
func wordLines(s string, width int) []string {
	return strings.Split(ansi.Wrap(s, max(1, width), ""), "\n")
}
func (m model) inner() int { return max(1, m.width-4) }
func (m model) selectedRefs() []match {
	visible := m.visible()
	if len(visible) == 0 {
		return nil
	}
	out := []match{}
	for _, ref := range m.groups[visible[m.cursor]].matches {
		if ref.selected {
			out = append(out, ref)
		}
	}
	return out
}
func (m model) selectedCount() int { return len(m.selectedRefs()) }
func pageFocus(k string, focus, count, page int) int {
	if count == 0 {
		return 0
	}
	if page < 1 {
		page = 1
	}
	switch k {
	case "pgdown":
		return min(count-1, focus+page)
	case "pgup":
		return max(0, focus-page)
	case "home":
		return 0
	case "end":
		return count - 1
	}
	return focus
}
func (m model) frame(lines []string) string {
	w := max(4, m.width)
	inner := w - 4
	// The last line holds the keys, so drop rows above it when space runs out.
	if room := max(1, m.height-2); len(lines) > room {
		lines = append(lines[:room-1:room-1], lines[len(lines)-1])
	}
	for i, line := range lines {
		lines[i] = ansi.Truncate(line, inner, "…")
	}
	return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder).Width(w - 2).Render(strings.Join(lines, "\n"))
}
func (m model) separator() string { return strings.Repeat("─", m.inner()) }
func (m model) sizeNotice() []string {
	return wordLines(fmt.Sprintf("Terminal is %dx%d — resize to at least 80x24 to apply.", m.width, m.height), m.inner())
}

// notices are shown until acted on; a failed directory sync stays until exit.
func (m model) notices() []string {
	out := []string{}
	if len(m.undurable) > 0 {
		hosts := make([]string, len(m.undurable))
		for i, path := range m.undurable {
			hosts[i] = safe(hostLabel(path))
		}
		out = append(out, dangerStyle.Render("! Not confirmed on disk:")+" "+joinHosts(hosts, max(16, m.inner()-50))+" (directory sync failed)")
	}
	if m.message != "" {
		lines := wordLines("Notice: "+safe(m.message), m.inner())
		if len(lines) > 3 {
			lines = append(lines[:2:2], lines[2]+"…")
		}
		out = append(out, lines...)
	}
	return out
}
func (m model) renderReconcile() string {
	path := m.files[m.written.file].Path
	lines := []string{m.header("Writes blocked: reload required"), "Replaced: " + safe(hostLabel(path)), safe(path)}
	lines = append(lines, m.notices()...)
	hosts := m.pendingHosts()
	lines = append(lines, fmt.Sprintf("%d pending; no automatic retry", len(hosts)))
	hints := hintLines(m.inner(), "r reload (read-only)", "? help", "q quit")
	if rows := m.height - 2 - len(lines) - len(hints); len(hosts) > 0 && rows > 0 {
		pending := wordLines(joinHosts(hosts, m.inner()*rows), m.inner())
		for budget := m.inner() * rows; len(pending) > rows && budget > 0; budget -= 8 {
			pending = wordLines(joinHosts(hosts, budget), m.inner())
		}
		lines = append(lines, pending...)
	}
	return m.frame(append(lines, hints...))
}

// renderCompact keeps the current control and keys on screen below 80x24.
func (m model) renderCompact(visible []int) string {
	if m.stage == search || m.stage == hostSearch {
		return m.searchDialog()
	}
	lines := append(m.sizeNotice(), m.header(fmt.Sprintf("%d matches", len(visible))))
	if len(visible) == 0 {
		lines = append(append(lines, "No matching controls."), m.notices()...)
		return m.frame(append(lines, hintLines(m.inner(), "/,h find", "f status", "F severity", "? help", "q quit")...))
	}
	g := m.groups[visible[m.cursor]]
	ref := g.matches[m.hostIndices(g)[m.host]]
	mark := " "
	if ref.selected {
		mark = "x"
	}
	lines = append(lines,
		fmt.Sprintf("[%d/%d] %s %s", m.cursor+1, len(visible), safe(g.sample.ID), strings.ToUpper(safe(g.sample.Severity))),
		fmt.Sprintf("> [%s] %s %s", mark, statusBadge(m.files[ref.file].Rules[ref.rule].Status), safe(hostLabel(m.files[ref.file].Path))))
	lines = append(lines, m.notices()...)
	switch m.stage {
	case choose:
		lines = append(lines, hintLines(m.inner(), "1/o Open", "2/n Not a Finding", "3/a Not Applicable", "4/r Not Reviewed", "Esc cancel")...)
	case comment:
		draft := wrapLines(m.note+"_", m.inner())
		lines = append(append(lines, "Comment:"), draft[max(0, len(draft)-2):]...)
		lines = append(lines, hintLines(m.inner(), "Enter review", "Esc discard")...)
	default:
		lines = append(lines, hintLines(m.inner(), "j/k control", "Tab host", "Space select", "e edit", "v details", "? help", "q quit")...)
	}
	return m.frame(lines)
}

var helpText = []string{
	"Move",
	"  j/k, arrows      previous or next control; scroll a document",
	"  g/G              first or last control; top or end of a document",
	"  Tab, Shift+Tab   next or previous host",
	"  PgUp/PgDn        page hosts or a document; Ctrl+U/Ctrl+D half a page",
	"  Home/End         first or last host; top or end of a document",
	"Find",
	"  /                search controls",
	"  h                search hosts",
	"  f/F              cycle the status or severity filter",
	"Select and edit",
	"  Space            select or clear the focused host",
	"  m/A/c            match the filter, select all hosts, or clear",
	"  v                full check, findings and comment",
	"  e, Enter         edit the selected hosts",
	"Confirm",
	"  y                apply; Enter never applies",
	"  n, Esc           discard the draft",
	"  Each edit keeps the replaced file as NAME.cklb.bak.",
	"Leave",
	"  Esc, q           back from a view; q quits from the main screen",
	"  Ctrl+C           quit from anywhere",
}

func (m model) renderHelp() string {
	return m.renderDocument([]string{m.header("Keys")}, m.helpAt, "Lines", m.helpHints())
}
func (m model) helpHints() []string {
	return hintLines(m.inner(), "j/k scroll", "PgUp/PgDn page", "g/G ends", "?/q/Esc back")
}
func (m model) detailHints() []string {
	return hintLines(m.inner(), "j/k scroll", "PgUp/PgDn page", "g/G ends", "q/Esc/v back", "? help")
}
func (m model) previewHints() []string {
	return hintLines(m.inner(), "j/k scroll", "PgUp/PgDn page", "g/G ends", "Tab next host", "q/Esc/v back", "? help")
}

// document returns the open view's full text and how many rows of it fit.
func (m model) document() (content []string, size int) {
	switch m.stage {
	case help:
		return helpText, m.documentRows(1, m.helpHints())
	case details, preview:
		visible := m.visible()
		if len(visible) == 0 {
			return nil, 1
		}
		g := m.groups[visible[m.cursor]]
		if m.stage == details {
			return m.detailContent(g), m.documentRows(2, m.detailHints())
		}
		return m.previewContent(), m.documentRows(1, m.previewHints())
	}
	return nil, 1
}

// documentRows leaves room for the border, two separators and the position line.
func (m model) documentRows(head int, hints []string) int {
	return max(1, m.height-5-head-len(hints))
}
func (m model) renderDocument(head []string, offset int, label string, hints []string) string {
	content, size := m.document()
	start := scrollTo("", offset, size, len(content))
	end := min(len(content), start+size)
	lines := append(append([]string{}, head...), m.separator())
	lines = append(lines, content[start:end]...)
	lines = append(lines, m.separator(), fmt.Sprintf("%s %d-%d of %d (%d%%)", label, start+1, end, len(content), 100*end/max(1, len(content))))
	return m.frame(append(lines, hints...))
}
func (m model) render() string {
	if m.width < 1 || m.height < 1 {
		return "Measuring terminal…"
	}
	switch {
	case m.stage == help:
		return m.renderHelp()
	case m.stage == reconcile:
		return m.renderReconcile()
	case (m.stage == confirm || m.stage == guard) && !m.reviewFits():
		hint := "N/Esc discard draft"
		if m.stage == guard {
			hint = "Esc back to review"
		}
		return m.frame(append(m.sizeNotice(), hintLines(m.inner(), hint)...))
	case m.stage != details && m.stage != preview && !m.reviewFits():
		return m.renderCompact(m.visible())
	}
	visible := m.visible()
	schemaMode := "OFF"
	if m.schema != nil {
		schemaMode = "ON"
	}
	lines := []string{m.header(fmt.Sprintf("%d checklist(s) · %d control groups · Schema: %s", len(m.files), len(m.groups), schemaMode))}
	if m.benchmark != "" {
		lines = append(lines, "Benchmark: "+safe(m.benchmark))
	}
	lines = append(lines, fmt.Sprintf("Status: %s  Severity: %s  Search: %s  Host: %s  %d matches", filters[m.filter], severities[m.severityFilter], safe(m.query), safe(m.hostQuery), len(visible)), m.separator())
	if len(visible) == 0 {
		lines = append(lines, "No matching controls.")
		lines = append(lines, hintLines(m.inner(), "/ STIG search", "h host search", "f status", "F severity", "? help", "q quit")...)
		lines = append(lines, m.notices()...)
		return m.overlayStage(m.frame(lines))
	}
	g := m.groups[visible[m.cursor]]
	if m.stage == confirm {
		return m.confirmDialog(g, m.confirmPage())
	}
	r := g.sample
	if m.stage == details {
		return m.renderDetails(g)
	}
	if m.stage == guard {
		return m.renderGuard(g)
	}
	if m.stage == preview {
		return m.renderPreview(g)
	}
	lines = append(lines, fmt.Sprintf("[%d/%d] %s  %s  severity: %s", m.cursor+1, len(visible), safe(r.Benchmark), safe(r.ID), strings.ToUpper(safe(r.Severity))))
	lines = append(lines, fmt.Sprintf("Rule: %s   Release: %s", safe(r.RuleID), releaseName(r.Release)))
	indices := m.hostIndices(g)
	affected := fmt.Sprintf("Affected checklists   %d selected of %d", m.selectedCount(), len(g.matches))
	if hidden := len(g.matches) - len(indices); m.hostQuery != "" && hidden > 0 {
		affected += fmt.Sprintf("   %d hidden by host search; A selects all %d", hidden, len(g.matches))
	}
	lines = append(lines, "Summary: "+safe(r.Title), m.separator(), affected)
	size, evidenceRows := m.browseSplit(len(indices))
	start := (m.host / size) * size
	end := min(len(indices), start+size)
	for i := start; i < end; i++ {
		ref := g.matches[indices[i]]
		row := m.files[ref.file].Rules[ref.rule]
		selected := " "
		if ref.selected {
			selected = "x"
		}
		focus := " "
		if i == m.host {
			focus = ">"
		}
		host := safe(filepath.Base(filepath.Dir(m.files[ref.file].Path)))
		label := fmt.Sprintf("%s [%s] %-24s", focus, selected, clip(host, 24))
		if i == m.host {
			label = brandStyle.Render(label)
		}
		lines = append(lines, label+"  "+statusBadge(row.Status))
	}
	lines = append(lines, fmt.Sprintf("Hosts %d-%d of %d   PgUp/PgDn pages   Home/End jumps", start+1, end, len(indices)), m.separator())
	focused := g.matches[indices[m.host]]
	current := m.files[focused.file].Rules[focused.rule]
	lines = append(lines, fmt.Sprintf("Focused: %s  %s  %s", safe(m.files[focused.file].Path), statusBadge(current.Status), clip(current.Comment, 40)))
	lines = append(lines, m.browseEvidence(g, evidenceRows)...)
	lines = append(lines, m.separator())
	switch m.stage {
	case browse:
		lines = append(lines, hintLines(m.inner(), "j/k controls", "Tab/Shift+Tab host", "Space select", "m match", "A all", "c none", "/,h find", "f/F filters", "v details", "e edit", "Esc clear notice", "q quit", "? help")...)
	case search, hostSearch:
		lines = append(lines, "Finder is open")
	case choose:
		lines = append(lines, hintLines(m.inner(), "1/o Open", "2/n Not a Finding", "3/a Not Applicable", "4/r Not Reviewed", "Esc cancel", "? help")...)
	case comment:
		lines = append(lines, "New state: "+statusBadge(m.target), "Comment: Ctrl+J newline  Enter review  Esc discard draft")
		wrapped := wrapLines(m.note, max(1, m.width-7))
		start := max(0, len(wrapped)-3)
		lines = append(lines, wrapped[start:]...)
		lines = append(lines, "_")
	}
	lines = append(lines, m.notices()...)
	return m.overlayStage(m.frame(lines))
}
func (m model) overlayStage(framed string) string {
	switch m.stage {
	case search, hostSearch:
		return overlayCenter(framed, m.searchDialog())
	default:
		return framed
	}
}
func (m model) searchDialog() string {
	inner := min(max(24, m.width-18), max(4, m.width-2))
	title := "STIG search"
	prompt := m.query
	n := len(m.visible())
	if m.stage == hostSearch {
		title = "Host search"
		prompt = m.hostQuery
		n = len(m.hostHitFiles())
	}
	page := 8
	if m.height < 30 {
		page = max(1, min(6, m.height-6))
	}
	cur := 0
	if n > 0 {
		cur = min(m.searchCursor, n-1)
	}
	start := 0
	if n > page {
		start = max(0, min(cur-page/2, n-page))
	}
	end := min(n, start+page)
	lines := []string{fmt.Sprintf("%s   %d matches", title, n)}
	if n == 0 {
		lines = append(lines, "  no matches")
	}
	for i := start; i < end; i++ {
		mark := " "
		if i == cur {
			mark = ">"
		}
		lines = append(lines, mark+" "+m.searchRow(i, inner))
	}
	lines = append(lines, "", "> "+safe(prompt)+"_", "Enter accept   Esc cancel   up/down move   ctrl+u clear")
	for i := range lines {
		lines[i] = ansi.Truncate(lines[i], inner-2, "…")
	}
	return lipgloss.NewStyle().Border(lipgloss.DoubleBorder()).BorderForeground(colorBrand).Padding(0, 1).Width(inner).Render(strings.Join(lines, "\n"))
}
func (m model) searchRow(i, inner int) string {
	if m.stage == hostSearch {
		f := m.files[m.hostHitFiles()[i]]
		return clip(hostHay(f.Path), max(8, inner-6))
	}
	g := m.groups[m.visible()[i]]
	return fmt.Sprintf("%-14s %-18s %s", clip(g.sample.ID, 14), clip(g.sample.Benchmark, 18), clip(g.sample.Title, max(8, inner-40)))
}
func (m model) reviewFits() bool { return m.width >= 80 && m.height >= 24 }
func (m model) confirmPage() int {
	switch {
	case m.height < 28:
		return 3
	case m.height < 36:
		return 4
	default:
		return 5
	}
}
func (m model) confirmDialog(g group, page int) string {
	inner := max(24, m.width-2)
	selected := m.selectedRefs()
	if page < 1 {
		page = 1
	}
	start := 0
	if len(selected) > 0 {
		start = (min(m.reviewHost, len(selected)-1) / page) * page
	}
	end := min(len(selected), start+page)
	counts := map[string]int{}
	for _, ref := range selected {
		counts[m.files[ref.file].Rules[ref.rule].Status]++
	}
	lines := []string{m.applyTitle(len(selected)), fmt.Sprintf("%s  %s", safe(g.sample.Benchmark), safe(g.sample.ID)), fmt.Sprintf("%d selected of %d", len(selected), len(g.matches)), fmt.Sprintf("Was  Open %d · Not a Finding %d · Not Applicable %d · Not Reviewed %d", counts["open"], counts["not_a_finding"], counts["not_applicable"], counts["not_reviewed"]), ""}
	if len(selected) == 0 {
		lines = append(lines, "No hosts selected. No files will change.", "")
		lines = append(lines, hintLines(inner-2, "n/N/Esc cancel")...)
	} else {
		oldStatus := m.files[selected[0].file].Rules[selected[0].rule].Status
		oldComment := m.files[selected[0].file].Rules[selected[0].rule].Comment
		uniformStatus, uniformComment := true, true
		for _, ref := range selected[1:] {
			row := m.files[ref.file].Rules[ref.rule]
			if row.Status != oldStatus {
				uniformStatus = false
			}
			if row.Comment != oldComment {
				uniformComment = false
			}
		}
		if uniformStatus {
			lines = append(lines, statusBadge(oldStatus)+"  →  "+statusBadge(m.target))
		} else {
			lines = append(lines, "New state  "+statusBadge(m.target))
		}
		note := clip(strings.ReplaceAll(m.note, "\n", " ↵ "), max(8, inner/2))
		if uniformComment {
			lines = append(lines, clip(safe(oldComment), max(8, inner/2))+"  →  "+note)
		} else {
			lines = append(lines, "New comment  "+note)
		}
		lines = append(lines, "")
		for i := start; i < end; i++ {
			ref := selected[i]
			old := m.files[ref.file].Rules[ref.rule]
			focus := " "
			if i == min(m.reviewHost, len(selected)-1) {
				focus = ">"
			}
			lines = append(lines, fmt.Sprintf("%s %-16s %s  →  %s", focus, clip(safe(hostLabel(m.files[ref.file].Path)), 16), statusBadge(old.Status), statusBadge(m.target)))
		}
		lines = append(lines, "", fmt.Sprintf("Hosts %d-%d of %d   PgUp/PgDn page   Home/End jump", start+1, end, len(selected)), "Provenance sidecars stay stale. Each replaced file is kept as .bak.")
		lines = append(lines, hintLines(inner-2, "y/Y apply", "n/N/Esc discard draft", "e edit comment", "v preview", "? help")...)
	}
	lines = append(lines, m.notices()...)
	for i := range lines {
		lines[i] = ansi.Truncate(lines[i], inner-2, "…")
	}
	return lipgloss.NewStyle().Border(lipgloss.DoubleBorder()).BorderForeground(colorReview).Padding(0, 1).Width(inner).Render(strings.Join(lines, "\n"))
}

// applyTitle names the write that y performs.
func (m model) applyTitle(hosts int) string {
	if hosts == 0 {
		return "Apply: nothing selected"
	}
	return dangerStyle.Render(fmt.Sprintf("Apply: set %d host(s) to %s", hosts, statusName(m.target)))
}

// releaseName drops the label that DISA release_info already carries.
func releaseName(s string) string {
	return safe(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "Release:")))
}
func overlayCenter(bg, fg string) string {
	bgLines := strings.Split(bg, "\n")
	fgLines := strings.Split(fg, "\n")
	bgW, fgW := 0, 0
	for _, line := range bgLines {
		bgW = max(bgW, ansi.StringWidth(line))
	}
	for _, line := range fgLines {
		fgW = max(fgW, ansi.StringWidth(line))
	}
	for i, line := range bgLines {
		if gap := bgW - ansi.StringWidth(line); gap > 0 {
			bgLines[i] = line + strings.Repeat(" ", gap)
		}
	}
	row := max(0, (len(bgLines)-len(fgLines))/2)
	for i, line := range fgLines {
		r := row + i
		if r < 0 || r >= len(bgLines) {
			continue
		}
		if gap := fgW - ansi.StringWidth(line); gap > 0 {
			line += strings.Repeat(" ", gap)
		}
		leftEdge := ansi.Truncate(bgLines[r], 1, "")
		rightEdge := ""
		if bgW > 1 {
			rightEdge = ansi.Cut(bgLines[r], bgW-1, bgW)
		}
		innerW := max(0, bgW-ansi.StringWidth(leftEdge)-ansi.StringWidth(rightEdge))
		pad := max(0, (innerW-ansi.StringWidth(line))/2)
		mid := strings.Repeat(" ", pad) + line
		if tail := innerW - ansi.StringWidth(mid); tail > 0 {
			mid += strings.Repeat(" ", tail)
		} else if ansi.StringWidth(mid) > innerW {
			mid = ansi.Truncate(mid, innerW, "")
		}
		bgLines[r] = leftEdge + mid + rightEdge
	}
	return strings.Join(bgLines, "\n")
}
func (m model) previewContent() []string {
	selected := m.selectedRefs()
	if len(selected) == 0 {
		return nil
	}
	ref := selected[min(m.reviewHost, len(selected)-1)]
	old := m.files[ref.file].Rules[ref.rule]
	content := []string{"Host: " + safe(hostLabel(m.files[ref.file].Path))}
	content = append(content, wrapLines(m.files[ref.file].Path, max(1, m.width-6))...)
	content = append(content, "Old state: "+statusBadge(old.Status), "Old comment:")
	content = append(content, wrapLines(old.Comment, max(1, m.width-6))...)
	content = append(content, "", "New state: "+statusBadge(m.target), "New comment:")
	return append(content, wrapLines(m.note, max(1, m.width-6))...)
}
func (m model) renderPreview(g group) string {
	hosts := m.selectedCount()
	if hosts == 0 {
		return m.confirmDialog(g, m.confirmPage())
	}
	title := m.header(fmt.Sprintf("Full change preview · host %d/%d", min(m.reviewHost, hosts-1)+1, hosts))
	return m.renderDocument([]string{title}, m.detailOffset, "Lines", m.previewHints())
}
func (m model) renderGuard(g group) string {
	lines := []string{m.header("Additional authorization"), m.separator(), fmt.Sprintf("%s  %s  %d selected hosts", safe(g.sample.Benchmark), safe(g.sample.ID), m.selectedCount()), "Bulk Open -> Not a Finding changes require individual evidence review.", "No files have been written yet.", m.separator(), "Type OVERRIDE and press Enter to apply:", safe(m.ack) + "_", keyStyle.Render("Esc") + " return to confirmation"}
	return m.frame(append(lines, m.notices()...))
}
func wrapLines(s string, width int) []string {
	out := []string{}
	for _, line := range strings.Split(s, "\n") {
		r := []rune(safe(line))
		if len(r) == 0 {
			out = append(out, "")
			continue
		}
		for len(r) > 0 {
			take := min(len(r), max(1, width))
			out = append(out, string(r[:take]))
			r = r[take:]
		}
	}
	return out
}
func (m model) detailContent(g group) []string {
	ref := g.matches[m.hostIndices(g)[m.host]]
	width := max(20, m.width-6)
	content := append(m.evidenceDocument(g, width), "", "Comment")
	return append(content, blockText(m.files[ref.file].Rules[ref.rule].Comment, width, 2)...)
}
func (m model) renderDetails(g group) string {
	ref := g.matches[m.hostIndices(g)[m.host]]
	row := m.files[ref.file].Rules[ref.rule]
	head := []string{m.header("Check and findings"), fmt.Sprintf("%s  %s  %s", safe(row.Benchmark), safe(row.ID), statusBadge(row.Status))}
	return m.renderDocument(head, m.detailOffset, "Details lines", m.detailHints())
}
func (m model) browseSplit(hosts int) (hostRows, evidenceRows int) {
	// Border, titles, separators, focused line, and the key hint sit outside the host list and the evidence panel.
	fixed := 16
	if m.stage == comment {
		fixed += 4
	} // prompt, three draft rows and caret instead of browse hints
	if m.benchmark != "" {
		fixed++
	}
	fixed += len(m.notices())
	room := m.height - fixed
	if room < 4 {
		return 1, max(1, room-1)
	}
	hostRows = min(6, max(1, room/3), max(1, hosts))
	evidenceRows = room - hostRows
	if evidenceRows > 18 {
		evidenceRows = 18
	}
	return hostRows, evidenceRows
}
func (m model) evidenceRefs(g group) []match {
	selected := []match{}
	for _, ref := range g.matches {
		if ref.selected {
			selected = append(selected, ref)
		}
	}
	if len(selected) > 0 {
		return selected
	}
	indices := m.hostIndices(g)
	if len(indices) == 0 || m.host < 0 || m.host >= len(indices) {
		return nil
	}
	return []match{g.matches[indices[m.host]]}
}
func hostLabel(path string) string {
	return filepath.Base(filepath.Dir(path))
}

type textGroup struct {
	label string
	text  string
}

func (m model) groupField(refs []match, field func(checklist.Rule) string) []textGroup {
	order := []string{}
	hosts := map[string][]string{}
	text := map[string]string{}
	for _, ref := range refs {
		row := m.files[ref.file].Rules[ref.rule]
		value := field(row)
		key := strings.TrimSpace(value)
		if _, ok := hosts[key]; !ok {
			order = append(order, key)
			text[key] = strings.TrimRight(value, "\n")
		}
		hosts[key] = append(hosts[key], hostLabel(m.files[ref.file].Path))
	}
	out := make([]textGroup, 0, len(order))
	width := max(16, m.width-10)
	for _, key := range order {
		out = append(out, textGroup{label: joinHosts(hosts[key], width), text: text[key]})
	}
	return out
}
func joinHosts(names []string, width int) string {
	if len(names) == 0 {
		return ""
	}
	s := names[0]
	for i := 1; i < len(names); i++ {
		next := s + ", " + names[i]
		if len([]rune(next)) > width {
			return fmt.Sprintf("%s +%d", s, len(names)-i)
		}
		s = next
	}
	return s
}
func blockText(text string, width, indent int) []string {
	prefix := strings.Repeat(" ", indent)
	if strings.TrimSpace(text) == "" {
		return []string{prefix + "(none recorded)"}
	}
	wrapped := wrapLines(strings.TrimRight(text, "\n"), max(8, width-indent))
	out := make([]string, len(wrapped))
	for i, line := range wrapped {
		out[i] = prefix + line
	}
	return out
}
func fitLines(lines []string, budget int) []string {
	if budget <= 0 {
		return nil
	}
	if len(lines) <= budget {
		return lines
	}
	if budget == 1 {
		return []string{"… v shows the rest"}
	}
	out := append([]string{}, lines[:budget-1]...)
	return append(out, "… v shows the rest")
}
func packEvidence(required, found []string, budget int) []string {
	if len(required)+len(found) <= budget {
		return append(append([]string{}, required...), found...)
	}
	foundBudget := min(len(found), max(2, (budget*2)/3))
	reqBudget := budget - foundBudget
	if reqBudget < 1 {
		reqBudget = 1
		foundBudget = max(1, budget-1)
	}
	return append(fitLines(required, reqBudget), fitLines(found, foundBudget)...)
}
func (m model) evidenceParts(g group, width int) (required, found []string) {
	refs := m.evidenceRefs(g)
	checks := m.groupField(refs, func(row checklist.Rule) string { return row.Check })
	founds := m.groupField(refs, func(row checklist.Rule) string { return row.Findings })
	required = []string{"Required check"}
	if len(checks) <= 1 {
		text := ""
		if len(checks) == 1 {
			text = checks[0].text
		}
		required = append(required, blockText(text, width, 2)...)
	} else {
		required = append(required, "  Required check differs across selected hosts")
		for _, item := range checks {
			required = append(required, "  "+item.label)
			required = append(required, blockText(item.text, width, 4)...)
		}
	}
	if len(founds) <= 1 {
		label := "Found configuration"
		if len(founds) == 1 {
			label = "Found on " + founds[0].label
		}
		found = []string{label}
		text := ""
		if len(founds) == 1 {
			text = founds[0].text
		}
		found = append(found, blockText(text, width, 2)...)
		return required, found
	}
	found = []string{fmt.Sprintf("Found configurations differ (%d)", len(founds))}
	for _, item := range founds {
		found = append(found, "  "+item.label)
		found = append(found, blockText(item.text, width, 4)...)
	}
	return required, found
}
func (m model) browseEvidence(g group, budget int) []string {
	required, found := m.evidenceParts(g, max(20, m.width-6))
	return packEvidence(required, found, budget)
}
func (m model) evidenceDocument(g group, width int) []string {
	required, found := m.evidenceParts(g, width)
	return append(required, found...)
}
