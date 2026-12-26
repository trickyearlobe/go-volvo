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
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Each profile keeps the scopes that 'login' requests in requestscopes. When
// none are saved, login finds every scope the application may request (see
// discoverLoginScopes) and saves them, so a new application gets the full set
// that Volvo allows and nothing that would be refused.

// scopesNotWorthRequesting are accepted by Volvo ID for every application but
// give no API access.
var scopesNotWorthRequesting = map[string]bool{"acr": true, "basic": true}

var scopePresets = map[string]struct{ scopes, description string }{
	"connected-vehicle": {connectedVehicleScopes, "the Connected Vehicle API scopes"},
	"home-assistant":    {homeAssistantScopes, "what Home Assistant's Volvo integration requests"},
}

var scopesYes bool

func savedScopes() string {
	return strings.TrimSpace(viper.GetString("requestscopes"))
}

// requestedScopes are the saved login scopes, or the connected-vehicle preset
// before any are saved.
func requestedScopes() string {
	if s := strings.TrimSpace(viper.GetString("requestscopes")); s != "" {
		return s
	}
	return connectedVehicleScopes
}

// normalizeScopes puts openid first and drops repeats.
func normalizeScopes(scopes []string) string {
	return strings.Join(mergeScopes("", scopes), " ")
}

// loginScopes returns the saved login scopes, or finds them when none are
// saved yet.
func loginScopes(server volvoIdServer, clientId string, callbackUrl string) string {
	if s := savedScopes(); s != "" {
		return s
	}
	return discoverLoginScopes(server, clientId, callbackUrl)
}

// discoverLoginScopes checks every scope the server lists and keeps the
// accepted ones as the profile's login scopes. If that fails, for example on
// the legacy server, which has no such check, it falls back to the
// connected-vehicle preset.
func discoverLoginScopes(server volvoIdServer, clientId string, callbackUrl string) string {
	fmt.Println("No login scopes saved yet: finding every scope this application may request.")
	scopes, results, err := probeAllScopes(server, clientId, callbackUrl)
	if err != nil {
		fmt.Printf("Could not check the scopes (%v); requesting the connected-vehicle preset.\n", err)
		return connectedVehicleScopes
	}
	accepted := acceptedScopes(scopes, results)
	if len(accepted) <= 1 {
		fmt.Println("Volvo ID accepted no API scopes in the check; requesting the connected-vehicle preset.")
		return connectedVehicleScopes
	}
	viper.Set("requestscopes", strings.Join(accepted, " "))
	viper.Set("requestscopessource", "discovered "+time.Now().UTC().Format("2006-01-02"))
	fmt.Printf("Requesting the %d accepted scopes; they are saved for later logins ('go-volvo scopes' to see or change them).\n\n", len(accepted))
	return strings.Join(accepted, " ")
}

func saveRequestedScopes(scopes []string) error {
	viper.Set("requestscopes", normalizeScopes(scopes))
	viper.Set("requestscopessource", "set by hand")
	if err := saveConfig(); err != nil {
		return err
	}
	fmt.Printf("Saved for the %s profile. 'go-volvo login' will request:\n", activeProfile)
	printScopeList(requestedScopes())
	fmt.Println("Sign in again to get a token with them: go-volvo login --browser")
	return nil
}

func printScopeList(scopes string) {
	list := strings.Fields(scopes)
	for _, s := range list {
		fmt.Printf("  %s\n", s)
	}
}

var scopesCmd = &cobra.Command{
	Use:   "scopes",
	Short: "Show and change the scopes that login requests",
	Long: `Show the scopes 'go-volvo login' requests for the current profile, the
scopes in your current token, and the difference.

Change them with the subcommands. 'scopes discover' finds every scope your
application may request, and 'scopes preset' copies a known set, such as the
one Home Assistant uses.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		announceProfile()
		if savedScopes() == "" {
			fmt.Println("No login scopes saved. The next 'go-volvo login' checks every scope Volvo ID")
			fmt.Println("lists, requests all the ones your application may have, and saves them.")
			if granted := viper.GetString("scope"); granted != "" {
				fmt.Println("\nYour current token has:")
				printScopeList(granted)
			}
			return nil
		}
		source := viper.GetString("requestscopessource")
		if source == "" {
			source = "saved"
		}
		requested := savedScopes()
		granted := viper.GetString("scope")
		fmt.Printf("Login requests (%s):\n", source)
		printScopeList(requested)
		if granted == "" {
			fmt.Println("\nNo token scopes recorded; run go-volvo login.")
			return nil
		}
		var missing, extra []string
		for _, s := range strings.Fields(requested) {
			if !containsScope(granted, s) {
				missing = append(missing, s)
			}
		}
		for _, s := range strings.Fields(granted) {
			if !containsScope(requested, s) {
				extra = append(extra, s)
			}
		}
		if len(missing) == 0 && len(extra) == 0 {
			fmt.Println("\nYour current token has exactly these scopes.")
			return nil
		}
		if len(missing) > 0 {
			fmt.Printf("\nRequested but not in your current token: %s\n", strings.Join(missing, " "))
			fmt.Println("Sign in again to get them, or run go-volvo check-scopes to see whether Volvo allows them.")
		}
		if len(extra) > 0 {
			fmt.Printf("\nIn your current token but no longer requested: %s\n", strings.Join(extra, " "))
		}
		return nil
	},
}

var scopesSetCmd = &cobra.Command{
	Use:   "set <scope...>",
	Short: "Request exactly these scopes (openid is always added)",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return saveRequestedScopes(splitScopeArgs(args))
	},
}

var scopesAddCmd = &cobra.Command{
	Use:   "add <scope...>",
	Short: "Also request these scopes",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return saveRequestedScopes(append(strings.Fields(requestedScopes()), splitScopeArgs(args)...))
	},
}

var scopesRemoveCmd = &cobra.Command{
	Use:               "remove <scope...>",
	ValidArgsFunction: completeSavedScopes,
	Short:             "Stop requesting these scopes",
	Args:              cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		drop := map[string]bool{}
		for _, s := range splitScopeArgs(args) {
			if s == "openid" {
				return fmt.Errorf("openid is always requested")
			}
			drop[s] = true
		}
		var kept []string
		for _, s := range strings.Fields(requestedScopes()) {
			if !drop[s] {
				kept = append(kept, s)
			}
		}
		return saveRequestedScopes(kept)
	},
}

var scopesResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Forget the saved scopes, so the next login finds them again",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		viper.Set("requestscopes", "")
		viper.Set("requestscopessource", "")
		if err := saveConfig(); err != nil {
			return err
		}
		fmt.Println("Saved scopes forgotten. The next login finds every scope your application may request.")
		return nil
	},
}

var scopesPresetCmd = &cobra.Command{
	Use:               "preset <name>",
	ValidArgsFunction: completeScopePresets,
	Short:             "Request a known set of scopes",
	Long:              "Request a known set of scopes. Presets:\n\n" + scopePresetList(),
	Args:              cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		preset, ok := scopePresets[args[0]]
		if !ok {
			return fmt.Errorf("unknown preset %q: use one of %s", args[0], strings.Join(scopePresetNames(), ", "))
		}
		return saveRequestedScopes(strings.Fields(preset.scopes))
	},
}

var scopesDiscoverCmd = &cobra.Command{
	Use:   "discover",
	Short: "Find every scope your application may request, and request them all",
	Long: `Check every scope Volvo ID lists against your application, without signing
in, and save the accepted ones as the scopes 'login' requests. acr and basic
are left out: every application may request them, and they give no API
access. go-volvo asks before it saves.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		clientId := viper.GetString("clientId")
		if clientId == "" {
			return fmt.Errorf("clientId not set. Run 'go-volvo credentials --client-id ...' first")
		}
		announceProfile()
		callbackUrl := viper.GetString("callbackUrl")
		if callbackUrl == "" {
			callbackUrl = defaultCallbackUrl
		}
		scopes, results, err := probeAllScopes(serverForProfile(activeProfile), clientId, callbackUrl)
		if err != nil {
			return err
		}
		accepted := acceptedScopes(scopes, results)
		if len(accepted) <= 1 {
			return fmt.Errorf("Volvo ID accepted none of the scopes for this application")
		}

		current := requestedScopes()
		var added, dropped []string
		for _, s := range accepted {
			if !containsScope(current, s) {
				added = append(added, s)
			}
		}
		for _, s := range strings.Fields(current) {
			if !containsScope(strings.Join(accepted, " "), s) {
				dropped = append(dropped, s)
			}
		}
		fmt.Printf("Accepted for your application (%d):\n", len(accepted))
		printScopeList(strings.Join(accepted, " "))
		if len(added) > 0 {
			fmt.Printf("\nNew compared with what login requests now: %s\n", strings.Join(added, " "))
		}
		if len(dropped) > 0 {
			fmt.Printf("Requested now but refused, so dropped: %s\n", strings.Join(dropped, " "))
		}
		if len(added) == 0 && len(dropped) == 0 {
			fmt.Println("\nLogin already requests exactly these scopes.")
			return nil
		}
		if !scopesYes && !confirmScopes("Request these scopes from now on?") {
			fmt.Println("Not saved.")
			return nil
		}
		if err := saveRequestedScopes(accepted); err != nil {
			return err
		}
		viper.Set("requestscopessource", "discovered "+time.Now().UTC().Format("2006-01-02"))
		return saveConfig()
	},
}

// acceptedScopes picks the scopes the probe accepted, without the ones that
// give no API access.
func acceptedScopes(scopes []string, results []string) []string {
	var accepted []string
	for i, s := range scopes {
		if strings.HasPrefix(results[i], "accepted") && !scopesNotWorthRequesting[s] {
			accepted = append(accepted, s)
		}
	}
	return strings.Fields(normalizeScopes(accepted))
}

// splitScopeArgs accepts scopes as separate arguments or in one quoted
// string.
func splitScopeArgs(args []string) []string {
	var out []string
	for _, a := range args {
		out = append(out, strings.Fields(a)...)
	}
	return out
}

func scopePresetNames() []string {
	names := make([]string, 0, len(scopePresets))
	for name := range scopePresets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func scopePresetList() string {
	var b strings.Builder
	for _, name := range scopePresetNames() {
		fmt.Fprintf(&b, "  %-18s %s\n", name, scopePresets[name].description)
	}
	return b.String()
}

func confirmScopes(question string) bool {
	fmt.Printf("%s [y/N] ", question)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

func init() {
	scopesDiscoverCmd.Flags().BoolVarP(&scopesYes, "yes", "y", false, "Save without asking")
	scopesCmd.AddCommand(scopesSetCmd, scopesAddCmd, scopesRemoveCmd, scopesResetCmd, scopesPresetCmd, scopesDiscoverCmd)
	rootCmd.AddCommand(scopesCmd)
}
