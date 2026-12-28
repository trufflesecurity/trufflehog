package textinputs

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestSkipButtonViewIsRenderedLazily(t *testing.T) {
	m := New(nil).SetSkip(true)

	view := m.View()

	if !strings.Contains(view, "Run with defaults") {
		t.Fatalf("expected skip button text in view, got %q", view)
	}
}

func TestSkipButtonViewIsHiddenByDefault(t *testing.T) {
	m := New(nil)

	view := m.View()

	if strings.Contains(view, "Run with defaults") {
		t.Fatalf("did not expect skip button text in default view, got %q", view)
	}
}

// pressNext presses Enter on the Next button and returns the message sent.
func pressNext(m Model) (Model, tea.Msg) {
	m.focusIndex = len(m.inputs)
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	var msg tea.Msg
	if cmd != nil {
		msg = cmd()
	}
	return updated.(Model), msg
}

func TestNextBlockedWhenRequiredFieldEmpty(t *testing.T) {
	m := New([]InputConfig{{Label: "Path", Key: "path", Required: true, Placeholder: "path/to/file.txt"}})

	if got := m.GetInputs()["path"].Value; got != "" {
		t.Fatalf("placeholder used as value: %q", got)
	}
	m, msg := pressNext(m)
	if _, ok := msg.(SelectNextMsg); ok {
		t.Fatal("expected Next to be blocked")
	}
	if !strings.Contains(m.View(), "Required: Path") {
		t.Fatalf("expected error in view, got %q", m.View())
	}

	m.inputs[0].SetValue("/tmp")
	if _, msg = pressNext(m); msg != SelectNextMsg(0) {
		t.Fatalf("expected SelectNextMsg, got %T", msg)
	}
}

func TestNextRequiresOneOf(t *testing.T) {
	m := New([]InputConfig{{Label: "Organization", Key: "org"}, {Label: "Repository", Key: "repo"}}).
		SetRequireOneOf("org", "repo")

	if _, msg := pressNext(m); msg == SelectNextMsg(0) {
		t.Fatal("expected Next to be blocked")
	}

	m.inputs[1].SetValue("https://github.com/trufflesecurity/test_keys")
	if _, msg := pressNext(m); msg != SelectNextMsg(0) {
		t.Fatalf("expected SelectNextMsg, got %T", msg)
	}
}
