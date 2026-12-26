package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallCompletionZshAddsFpathOnce(t *testing.T) {
	home := t.TempDir()
	for i := 0; i < 2; i++ {
		if _, err := installCompletion("zsh", home, []byte("#compdef go-volvo\n")); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile(filepath.Join(home, ".zsh", "completions", "_go-volvo"))
	if err != nil || string(script) != "#compdef go-volvo\n" {
		t.Fatalf("script = %q, %v", script, err)
	}
	zshrc, _ := os.ReadFile(filepath.Join(home, ".zshrc"))
	if strings.Count(string(zshrc), zshrcMarker) != 1 {
		t.Errorf(".zshrc = %q", zshrc)
	}
}

func TestInstallCompletionZshKeepsExistingFpath(t *testing.T) {
	home := t.TempDir()
	rc := filepath.Join(home, ".zshrc")
	os.WriteFile(rc, []byte("export FPATH=\"$HOME/.zsh/completions:$FPATH\"\n"), 0o644)
	if _, err := installCompletion("zsh", home, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(rc); strings.Contains(string(got), zshrcMarker) {
		t.Errorf(".zshrc changed: %q", got)
	}
}

func TestInstallCompletionBashAndFish(t *testing.T) {
	home := t.TempDir()
	for _, shell := range []string{"bash", "fish"} {
		if _, err := installCompletion(shell, home, []byte(shell)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(completionPath(shell, home)); err != nil || string(got) != shell {
			t.Errorf("%s: %q, %v", shell, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
		t.Error("bash/fish install touched .zshrc")
	}
}
