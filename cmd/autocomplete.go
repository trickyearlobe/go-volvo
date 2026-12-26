/*
Copyright © 2025 Richard Nixon <richard.nixon@btinternet.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

const zshrcMarker = "# go-volvo tab completion"

var autocompleteCmd = &cobra.Command{
	Use:   "autocomplete [zsh|bash|fish|powershell]",
	Short: "Install tab completion for your shell",
	Long: `Install tab completion for go-volvo, so Tab shows the commands, flags and
values such as profiles, scope presets and your cars' VINs.

Without an argument it uses the shell in $SHELL. It writes the completion
script where the shell looks for it:

  zsh         ~/.zsh/completions/_go-volvo, adding that folder to ~/.zshrc if needed
  bash        ~/.local/share/bash-completion/completions/go-volvo (needs bash-completion)
  fish        ~/.config/fish/completions/go-volvo.fish
  powershell  prints the line to add to your PowerShell profile

Run it again after upgrading go-volvo. Open a new terminal to use it.`,
	ValidArgs: []string{"zsh", "bash", "fish", "powershell"},
	Args:      cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs),
	RunE: func(cmd *cobra.Command, args []string) error {
		shell := filepath.Base(os.Getenv("SHELL"))
		if len(args) == 1 {
			shell = args[0]
		}
		if shell == "powershell" || shell == "pwsh" {
			fmt.Println("Add this line to your PowerShell profile (notepad $PROFILE):")
			fmt.Println("  go-volvo completion powershell | Out-String | Invoke-Expression")
			return nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		var script bytes.Buffer
		switch shell {
		case "zsh":
			err = rootCmd.GenZshCompletion(&script)
		case "bash":
			err = rootCmd.GenBashCompletionV2(&script, true)
		case "fish":
			err = rootCmd.GenFishCompletion(&script, true)
		default:
			return fmt.Errorf("unknown shell %q: give one of zsh, bash, fish or powershell", shell)
		}
		if err != nil {
			return err
		}
		messages, err := installCompletion(shell, home, script.Bytes())
		for _, m := range messages {
			fmt.Println(m)
		}
		if err != nil {
			return err
		}
		fmt.Println("Open a new terminal, then type 'go-volvo ' and press Tab.")
		return nil
	},
}

// completionPath is where each shell loads completion scripts from.
func completionPath(shell string, home string) string {
	switch shell {
	case "zsh":
		return filepath.Join(home, ".zsh", "completions", "_go-volvo")
	case "bash":
		return filepath.Join(home, ".local", "share", "bash-completion", "completions", "go-volvo")
	case "fish":
		return filepath.Join(home, ".config", "fish", "completions", "go-volvo.fish")
	}
	return ""
}

// installCompletion writes the script, and for zsh makes sure ~/.zshrc puts
// its folder on fpath.
func installCompletion(shell string, home string, script []byte) ([]string, error) {
	path := completionPath(shell, home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, script, 0o644); err != nil {
		return nil, err
	}
	messages := []string{"Installed " + shell + " completion: " + path}
	if shell != "zsh" {
		return messages, nil
	}

	zshrc := filepath.Join(home, ".zshrc")
	existing, err := os.ReadFile(zshrc)
	if err != nil && !os.IsNotExist(err) {
		return messages, err
	}
	if strings.Contains(string(existing), ".zsh/completions") {
		return messages, nil
	}
	f, err := os.OpenFile(zshrc, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return messages, err
	}
	defer f.Close()
	// After oh-my-zsh or any other compinit, so run compinit again.
	block := "\n" + zshrcMarker + "\nfpath=(~/.zsh/completions $fpath)\nautoload -Uz compinit && compinit\n"
	if _, err := f.WriteString(block); err != nil {
		return messages, err
	}
	return append(messages, "Added ~/.zsh/completions to fpath in "+zshrc), nil
}

func init() {
	rootCmd.AddCommand(autocompleteCmd)
}
