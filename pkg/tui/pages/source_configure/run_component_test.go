package source_configure

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/trufflesecurity/trufflehog/v3/pkg/tui/sources"
)

func TestShellJoin(t *testing.T) {
	got := shellJoin([]string{"trufflehog", "circleci", "--token=a b", "it's"})
	want := `trufflehog circleci '--token=a b' 'it'\''s'`
	if got != want {
		t.Fatalf("shellJoin() = %q, want %q", got, want)
	}
}

func TestRunBlockedWhenSourceIncomplete(t *testing.T) {
	git := sources.GetSourceFields("git")
	m := &RunComponent{parent: &SourceConfigure{sourceFields: git, truffleFields: GetTrufflehogConfiguration()}}
	enter := tea.KeyMsg{Type: tea.KeyEnter}

	if _, cmd := m.Update(enter); cmd != nil {
		t.Fatalf("expected no run with an empty Git URI, got %T", cmd())
	}

	git.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("https://github.com/a/b.git")})
	_, cmd := m.Update(enter)
	if cmd == nil {
		t.Fatal("expected SetArgsMsg")
	}
	if _, ok := cmd().(SetArgsMsg); !ok {
		t.Fatal("expected SetArgsMsg")
	}
}
