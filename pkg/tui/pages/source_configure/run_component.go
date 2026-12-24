package source_configure

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/trufflesecurity/trufflehog/v3/pkg/tui/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/tui/styles"
)

// SetArgsMsg carries the full command, starting with "trufflehog", one
// argument per element.
type SetArgsMsg []string

type RunComponent struct {
	common.Common
	parent          *SourceConfigure
	reviewList      list.Model
	reviewListItems []list.Item
}

func NewRunComponent(common common.Common, parent *SourceConfigure) *RunComponent {
	// Make list of SourceItems.
	listItems := []list.Item{
		Item{title: "🔎 Source configuration"},
		Item{title: "🐽 TruffleHog configuration"},
		Item{title: "💸 Sales pitch", description: "\tContinuous monitoring, state tracking, remediations, and more\n\t🔗 https://trufflesecurity.com/trufflehog"},
	}

	// Setup list
	delegate := list.NewDefaultDelegate()
	delegate.Styles.SelectedTitle.Foreground(lipgloss.Color("white"))
	delegate.Styles.SelectedDesc.Foreground(lipgloss.Color("white"))
	delegate.SetHeight(3)

	reviewList := list.New(listItems, delegate, common.Width, common.Height)

	reviewList.SetShowTitle(false)
	reviewList.SetShowStatusBar(false)
	reviewList.SetFilteringEnabled(false)

	return &RunComponent{
		Common:          common,
		parent:          parent,
		reviewList:      reviewList,
		reviewListItems: listItems,
	}
}

func (m *RunComponent) Init() tea.Cmd {
	return nil
}

func (m *RunComponent) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		h, v := styles.AppStyle.GetFrameSize()
		m.reviewList.SetSize(msg.Width-h, msg.Height/2-v)
	case tea.KeyMsg:
		if msg.Type == tea.KeyEnter {
			// Tab can reach this page without pressing Next, so check the
			// source form again before running.
			if problem, _ := m.parent.sourceFields.Validate(); problem != "" {
				return m, nil
			}
			command := m.command()
			cmd := func() tea.Msg { return SetArgsMsg(command) }
			return m, cmd
		}
	}
	if len(m.reviewListItems) > 0 && m.parent != nil && m.parent.sourceFields != nil {
		m.reviewListItems[0] = m.reviewListItems[0].(Item).SetDescription(m.parent.sourceFields.Summary())
		m.reviewListItems[1] = m.reviewListItems[1].(Item).SetDescription(m.parent.truffleFields.Summary())
	}
	var cmd tea.Cmd
	m.reviewList, cmd = m.reviewList.Update(msg)
	return m, tea.Batch(cmd)
}

func (m *RunComponent) View() string {
	var view strings.Builder

	view.WriteString("\n🔎 Source configuration\n")
	view.WriteString(m.parent.sourceFields.Summary())

	view.WriteString("\n🐽 TruffleHog configuration\n")
	view.WriteString(m.parent.truffleFields.Summary())

	view.WriteString("\n💸 Sales pitch\n")
	view.WriteString("\tContinuous monitoring, state tracking, remediations, and more\n")
	view.WriteString("\t🔗 https://trufflesecurity.com/trufflehog\n\n")

	view.WriteString(styles.BoldTextStyle.Render("\n\n🐷 Run TruffleHog for "+m.parent.configTabSource) + " 🐷\n\n")

	if problem, _ := m.parent.sourceFields.Validate(); problem != "" {
		view.WriteString(m.Styles.ErrorTitle.Render(problem) + "\n")
		view.WriteString(styles.HintTextStyle.Render("Go back to 1. Source Configuration to fill it in.") + "\n\n")
		return view.String()
	}

	view.WriteString("Generated TruffleHog command\n")
	view.WriteString(styles.HintTextStyle.Render("Save this if you want to run it again later!") + "\n")

	view.WriteString(styles.CodeTextStyle.Render(shellJoin(m.command())))

	focusedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("205"))
	view.WriteString("\n\n" + focusedStyle.Render("[ Run TruffleHog ]") + "\n\n")

	// view.WriteString(m.reviewList.View())
	return view.String()
}

func (m *RunComponent) command() []string {
	return append(m.parent.sourceFields.Cmd(), m.parent.truffleFields.Cmd()...)
}

// shellJoin joins args into a command that can be pasted into a shell.
// Arguments with spaces or shell characters are single quoted.
func shellJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if arg != "" && !strings.ContainsAny(arg, " \t\n'\"\\$`!*?[]{}()<>|&;#") {
			quoted[i] = arg
			continue
		}
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

func (m *RunComponent) ShortHelp() []key.Binding {
	// TODO: actually return something
	return nil
}

func (m *RunComponent) FullHelp() [][]key.Binding {
	// TODO: actually return something
	return nil
}
