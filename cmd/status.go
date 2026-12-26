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
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var statusMarkdown bool

var useCmd = &cobra.Command{
	Use:       "use legacy|new",
	Short:     "Choose which stored credentials commands use by default",
	Args:      cobra.ExactArgs(1),
	ValidArgs: []string{profileLegacy, profileNew},
	RunE: func(cmd *cobra.Command, args []string) error {
		name := strings.ToLower(args[0])
		if !validProfile(name) {
			return fmt.Errorf("invalid profile %q: use legacy or new", args[0])
		}
		useProfile(name)
		viper.Set("profile", name)
		if err := saveConfig(); err != nil {
			return err
		}
		announceProfile()
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show both stored credentials and how long their sessions last",
	Long: `Show the legacy and new credentials side by side: which Volvo ID server
they use, when you signed in, what kind of session Volvo gave you, and every
refresh since. Nothing is sent to Volvo.

With --markdown it prints a report without tokens or secrets, ready to paste
into a GitHub issue.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		current := activeProfile
		defer useProfile(current)
		for i, name := range []string{profileNew, profileLegacy} {
			if i > 0 {
				fmt.Println()
			}
			useProfile(name)
			if statusMarkdown {
				writeMarkdownReport(os.Stdout, name, name == current)
			} else {
				writeStatus(os.Stdout, name, name == current)
			}
		}
		return nil
	},
}

func writeStatus(w io.Writer, name string, isDefault bool) {
	marker := ""
	if isDefault {
		marker = " (default)"
	}
	server := serverForProfile(name)
	fmt.Fprintf(w, "== %s credentials%s\n", strings.ToUpper(name), marker)
	clientId := viper.GetString("clientid")
	if clientId == "" && viper.GetString("token") == "" {
		fmt.Fprintf(w, "Not configured. Run: go-volvo credentials --client-id <%s client ID> --client-secret <secret> --vcc-api-key <key>\n", exampleClientId(name))
		return
	}
	fmt.Fprintf(w, "Client ID:   %s\n", maskClientId(clientId))
	fmt.Fprintf(w, "Server:      %s\n", server.Name)
	if at, ok := signedInAt(); ok {
		fmt.Fprintf(w, "Signed in:   %s (%s ago)\n", at.UTC().Format(time.RFC3339), time.Since(at).Round(time.Minute))
	} else {
		fmt.Fprintln(w, "Signed in:   unknown (run go-volvo login)")
	}
	if exp := viper.GetInt64("refreshtokenexpiresat"); exp > 0 {
		at := time.Unix(exp, 0)
		state := "valid for " + time.Until(at).Round(time.Minute).String()
		if time.Now().After(at) {
			state = "EXPIRED"
		}
		fmt.Fprintf(w, "Refresh:     until %s (%s)\n", at.UTC().Format(time.RFC3339), state)
	}
	if e, ok := loadSignInEvidence(); ok {
		fmt.Fprintf(w, "Region:      %s\n", e.region())
		fmt.Fprintf(w, "Remember me: %s\n", e.rememberMe())
	}
	history := readHistory()
	if len(history) > 0 {
		fmt.Fprintf(w, "Session:     %s\n", sessionVerdict(lastLifetime(history)))
		fmt.Fprintln(w, "History:")
		writeHistoryTable(w, history, "  ")
	}
}

func exampleClientId(name string) string {
	if name == profileLegacy {
		return "dc-…"
	}
	return "vid-dc-…"
}

// lastLifetime is the refresh token lifetime from the most recent successful
// sign-in or refresh.
func lastLifetime(history []historyEntry) int {
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Error == "" {
			return history[i].RefreshExpiresIn
		}
	}
	return 0
}

func writeHistoryTable(w io.Writer, history []historyEntry, indent string) {
	var start time.Time
	if len(history) > 0 && history[0].Event == "sign-in" {
		start = history[0].At
	}
	fmt.Fprintf(w, "%s| Time (UTC) | Since sign-in | Event | refresh_expires_in |\n", indent)
	fmt.Fprintf(w, "%s|---|---|---|---|\n", indent)
	for _, e := range history {
		since := ""
		if !start.IsZero() {
			since = e.At.Sub(start).Round(time.Minute).String()
		}
		result := fmt.Sprintf("%d (%s)", e.RefreshExpiresIn, formatDuration(e.RefreshExpiresIn))
		if e.Error != "" {
			result = "failed: " + firstLine(e.Error)
		}
		fmt.Fprintf(w, "%s| %s | %s | %s | %s |\n", indent, e.At.UTC().Format("2006-01-02 15:04:05"), since, e.Event, result)
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func writeMarkdownReport(w io.Writer, name string, isDefault bool) {
	clientId := viper.GetString("clientid")
	fmt.Fprintf(w, "### go-volvo: %s application\n\n", name)
	if clientId == "" {
		fmt.Fprintln(w, "Not configured.")
		return
	}
	fmt.Fprintf(w, "- Client ID prefix: `%s`\n", maskClientId(clientId))
	fmt.Fprintf(w, "- Server: %s\n", serverForProfile(name).Name)
	if e, ok := loadSignInEvidence(); ok {
		fmt.Fprintf(w, "- Region (seen by the go-volvo browser): %s\n", e.region())
		fmt.Fprintf(w, "- Volvo ID session cleared before sign-in: %t\n", e.SessionCleared)
		fmt.Fprintf(w, "- Remember me: %s\n", e.rememberMe())
		if len(e.Hosts) > 0 {
			fmt.Fprintf(w, "- Sign-in hosts: %s\n", strings.Join(e.Hosts, ", "))
		}
	} else {
		fmt.Fprintln(w, "- Region chosen at sign-in: _(Americas / All other countries: please fill in, or sign in with `go-volvo login --browser`)_")
		fmt.Fprintln(w, "- Remember me ticked: _(yes / no / box not shown: please fill in)_")
	}
	history := readHistory()
	if len(history) == 0 {
		fmt.Fprintln(w, "- No sign-in recorded yet.")
		return
	}
	fmt.Fprintf(w, "- Session type from Volvo: %s\n\n", sessionVerdict(lastLifetime(history)))
	writeHistoryTable(w, history, "")
}

func init() {
	statusCmd.Flags().BoolVar(&statusMarkdown, "markdown", false, "Print a shareable Markdown report without tokens or secrets")
	rootCmd.AddCommand(useCmd)
	rootCmd.AddCommand(statusCmd)
}
