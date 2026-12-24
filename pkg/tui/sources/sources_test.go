package sources

import (
	"slices"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// typeInto types text into the first (focused) field of a source form. Like
// the TUI, it keeps using the original model: the form's inputs share one
// slice, so Cmd sees what was typed.
func typeInto(m CmdModel, text string) CmdModel {
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)})
	return m
}

func TestCmdKeepsSpacesInOneArgument(t *testing.T) {
	m := typeInto(GetSourceFields("circleci"), "a b")

	want := []string{"trufflehog", "circleci", "--token=a b"}
	if got := m.Cmd(); !slices.Equal(got, want) {
		t.Fatalf("Cmd() = %q, want %q", got, want)
	}
}

func TestFilesystemCmdSplitsPaths(t *testing.T) {
	m := typeInto(GetSourceFields("filesystem"), "x y")

	want := []string{"trufflehog", "filesystem", "x", "y"}
	if got := m.Cmd(); !slices.Equal(got, want) {
		t.Fatalf("Cmd() = %q, want %q", got, want)
	}
}
