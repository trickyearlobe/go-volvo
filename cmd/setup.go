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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/term"
)

var setupNoBrowser bool

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Set up a Volvo developer application and sign in, step by step",
	Long: `Walk through everything needed to use go-volvo with your own car:

  1. Open the Volvo developer portal, where you create and publish an
     application (go-volvo cannot do this for you: the portal refuses
     automated browsers).
  2. Paste the application's VCC API key, client ID and client secret; they
     are saved in the matching profile (legacy or new).
  3. Sign in with your Volvo ID, requesting every scope the application may
     have.
  4. Check that the API answers, by listing your cars.

Press Enter at any question to keep the value already saved. If Volvo has
not yet sent the client ID and secret, leave them empty, and run
'go-volvo setup' again once it has.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		w := &wizard{in: bufio.NewReader(os.Stdin), out: os.Stdout, terminal: term.IsTerminal(int(os.Stdin.Fd()))}
		return w.run()
	},
}

type wizard struct {
	in       *bufio.Reader
	out      io.Writer
	terminal bool
	// signIn and listCars are replaced in tests.
	signIn   func(browser bool) error
	listCars func() ([]string, error)
}

func (w *wizard) say(format string, a ...any) {
	fmt.Fprintf(w.out, format+"\n", a...)
}

// ask reads one line; Enter keeps current. Secrets are not echoed.
func (w *wizard) ask(question string, current string, secret bool) (string, error) {
	shown := current
	if secret && current != "" {
		shown = "saved, hidden"
	} else if len(current) > 40 {
		shown = current[:12] + "…"
	}
	if shown != "" {
		fmt.Fprintf(w.out, "%s [%s]: ", question, shown)
	} else {
		fmt.Fprintf(w.out, "%s: ", question)
	}
	var line string
	if secret && w.terminal {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(w.out)
		if err != nil {
			return "", err
		}
		line = string(b)
	} else {
		s, err := w.in.ReadString('\n')
		if err != nil && (err != io.EOF || s == "") {
			return "", fmt.Errorf("setup needs answers on standard input: %w", err)
		}
		line = s
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return current, nil
	}
	return line, nil
}

func (w *wizard) confirm(question string, def bool) (bool, error) {
	hint := "Y/n"
	if !def {
		hint = "y/N"
	}
	answer, err := w.ask(question+" ("+hint+")", "", false)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(answer) {
	case "":
		return def, nil
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (w *wizard) run() error {
	if w.signIn == nil {
		w.signIn = func(browser bool) error {
			loginBrowser = browser
			return loginCmd.RunE(loginCmd, nil)
		}
	}
	if w.listCars == nil {
		w.listCars = listVins
	}

	w.say("go-volvo setup\n")
	w.say("Step 1: the Volvo developer portal")
	w.say("  Sign in at %s with the Volvo ID your car is linked to, then:", developerPortalUrl+portalPages["apps"].path)
	w.say("  - Create an application (any name). The portal shows its VCC API key.")
	w.say("  - To use your own car, publish the application. Give the redirect URI")
	w.say("      %s", defaultCallbackUrl)
	w.say("    and choose the APIs you want, such as Connected Vehicle, Energy and Location.")
	w.say("    Once Volvo approves it you get a client ID and a client secret.")
	w.say("  Applications made before Volvo's 2026 sign-in change have client IDs that")
	w.say("  start with dc-; newer ones start with vid-dc-. go-volvo keeps one of each.")
	if !setupNoBrowser {
		open, err := w.confirm("Open the portal in your browser now?", true)
		if err != nil {
			return err
		}
		if open {
			openBrowser(developerPortalUrl + portalPages["apps"].path)
		}
	}

	w.say("\nStep 2: the application's credentials")
	clientId, err := w.ask("Client ID (empty if you don't have it yet)", viper.GetString("clientId"), false)
	if err != nil {
		return err
	}
	if clientId != "" && !strings.HasPrefix(clientId, legacyClientIdPrefix) && !strings.HasPrefix(clientId, "vid-") {
		w.say("Warning: %s does not look like a Volvo client ID (dc-… or vid-dc-…); saving it anyway.", maskClientId(clientId))
	}
	if clientId != "" {
		target := profileForClientId(clientId)
		if profileChoice != "" {
			target = activeProfile
		}
		if target != activeProfile {
			useProfile(target)
		}
		w.say("These credentials go in the %s profile.", strings.ToUpper(target))
	}
	apiKey, err := w.ask("VCC API key", viper.GetString("vccApiKey"), true)
	if err != nil {
		return err
	}
	secret := viper.GetString("clientSecret")
	if clientId != "" {
		if secret, err = w.ask("Client secret", secret, true); err != nil {
			return err
		}
	}

	viper.Set("profile", activeProfile)
	viper.Set("vccApiKey", apiKey)
	viper.Set("clientId", clientId)
	viper.Set("clientSecret", secret)
	if err := saveConfig(); err != nil {
		return fmt.Errorf("failed to save credentials: %w", err)
	}
	configFile, _ := configFilePath()
	w.say("Saved to the %s profile in %s (now the default).", activeProfile, configFile)

	if clientId == "" || secret == "" {
		w.say("\nWithout a client ID and secret go-volvo cannot sign in to your car yet.")
		w.say("Run 'go-volvo setup' again when Volvo has sent them. Meanwhile a 30-minute")
		w.say("test token works: 'go-volvo portal test-tokens', then 'go-volvo credentials --token ...'.")
		return nil
	}
	if apiKey == "" {
		w.say("Warning: no VCC API key; API requests will fail until you add one.")
	}

	w.say("\nStep 3: sign in with your Volvo ID")
	w.say("  Tick \"Remember me\" when you sign in, or the session ends after 12 hours.")
	signIn, err := w.confirm("Sign in now?", true)
	if err != nil || !signIn {
		if err == nil {
			w.say("Sign in later with 'go-volvo login --browser'.")
		}
		return err
	}
	browser, err := w.confirm("Use go-volvo's own Chrome window? It clears old Volvo sessions so Remember me shows, and Volvo may notice it is automated", true)
	if err != nil {
		return err
	}
	if err := w.signIn(browser); err != nil {
		return err
	}

	w.say("\nStep 4: checking the API")
	vins, err := w.listCars()
	if err != nil {
		return fmt.Errorf("signed in, but listing your cars failed: %w", err)
	}
	if len(vins) == 0 {
		w.say("Signed in, but the API lists no cars for this Volvo ID. Is the car added in the Volvo Cars app?")
		return nil
	}
	w.say("Done. Your cars: %s", strings.Join(vins, ", "))
	w.say("Try 'go-volvo dump --vin %s', and 'go-volvo autocomplete' for tab completion.", vins[0])
	return nil
}

func listVins() ([]string, error) {
	body, status, err := makeVolvoRequest(joinUrl(volvoApiBaseUrl, "/connected-vehicle/v2/vehicles"), "GET", "")
	if err != nil {
		return nil, err
	}
	if status != 200 {
		var e struct {
			Error struct{ Message, Description string } `json:"error"`
		}
		json.Unmarshal(body, &e)
		return nil, fmt.Errorf("HTTP %d %s %s", status, e.Error.Message, e.Error.Description)
	}
	return parseVins(body), nil
}

func init() {
	setupCmd.Flags().BoolVar(&setupNoBrowser, "no-browser", false, "Don't offer to open the developer portal")
	rootCmd.AddCommand(setupCmd)
}
