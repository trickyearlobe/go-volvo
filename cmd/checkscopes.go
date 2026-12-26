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
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	checkScopesEach bool
	checkScopesAll  bool
)

var checkScopesCmd = &cobra.Command{
	Use:   "check-scopes [scope...]",
	Short: "Ask Volvo ID which scopes your application may request, without signing in",
	Long: `Send sign-in requests without any browser session and see whether Volvo ID
rejects the scopes (invalid_scope) or shows its sign-in page. Nobody signs in
and no tokens change.

Without arguments it checks go-volvo's scopes, the scopes Home Assistant
requests, and offline_access. With arguments it checks those scopes.

With --all it asks Volvo ID for every scope it knows (its discovery
document) and checks each one, to show which scopes your application could
add.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		clientId := viper.GetString("clientId")
		if clientId == "" {
			return fmt.Errorf("clientId not set. Run 'go-volvo credentials --client-id ...' first")
		}
		announceProfile()
		server := serverForProfile(activeProfile)
		callbackUrl := viper.GetString("callbackUrl")
		if callbackUrl == "" {
			callbackUrl = defaultCallbackUrl
		}

		if checkScopesAll {
			return checkAllScopes(server, clientId, callbackUrl)
		}

		type check struct{ label, scope string }
		var checks []check
		if len(args) > 0 {
			checks = append(checks, check{"given scopes", "openid " + strings.Join(args, " ")})
		} else {
			checks = []check{
				{"your login scopes", requestedScopes()},
				{"Home Assistant scopes", homeAssistantScopes},
				{"openid offline_access", "openid " + offlineAccessScope},
			}
		}
		if checkScopesEach {
			seen := map[string]bool{"openid": true}
			for _, c := range checks {
				for _, s := range strings.Fields(c.scope) {
					if !seen[s] {
						seen[s] = true
						checks = append(checks, check{s, "openid " + s})
					}
				}
			}
		}

		for _, c := range checks {
			result, err := probeScope(server, clientId, callbackUrl, c.scope)
			if err != nil {
				result = "error: " + err.Error()
			}
			fmt.Printf("%-28s %s\n", c.label, result)
		}
		return nil
	},
}

// probeScope requests the authorization endpoint without cookies and without
// following redirects. Volvo ID checks the scopes before it shows a sign-in
// page, so a redirect back with an error means the request was refused.
func probeScope(server volvoIdServer, clientId string, redirectUri string, scope string) (string, error) {
	params := url.Values{
		"client_id":             {clientId},
		"redirect_uri":          {redirectUri},
		"response_type":         {"code"},
		"scope":                 {scope},
		"code_challenge":        {generateCodeChallenge("go-volvo-scope-check-verifier-0000000000000")},
		"code_challenge_method": {"S256"},
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(server.AuthUrl + "?" + params.Encode())
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return interpretProbe(resp.StatusCode, resp.Header.Get("Location"), redirectUri), nil
}

func interpretProbe(status int, location string, redirectUri string) string {
	if status >= 300 && status < 400 {
		target, err := url.Parse(location)
		if err == nil {
			if oauthErr := target.Query().Get("error"); oauthErr != "" {
				return "REFUSED (" + oauthErr + ")"
			}
			if strings.HasPrefix(location, redirectUri) {
				return "unexpected redirect back without an error"
			}
		}
		return "accepted (redirected to the sign-in page)"
	}
	if status == http.StatusOK {
		return "accepted (sign-in page shown)"
	}
	return fmt.Sprintf("unclear (HTTP %d)", status)
}

// checkAllScopes checks every scope in the server's discovery document on its
// own, and lists the accepted ones with where they are used already.
func checkAllScopes(server volvoIdServer, clientId string, callbackUrl string) error {
	scopes, results, err := probeAllScopes(server, clientId, callbackUrl)
	if err != nil {
		return err
	}

	granted := viper.GetString("scope")
	var accepted, refused, unclear []string
	var addable []string
	for i, scope := range scopes {
		switch {
		case strings.HasPrefix(results[i], "accepted"):
			var notes []string
			if containsScope(granted, scope) {
				notes = append(notes, "in your token")
			} else if scope != "openid" {
				addable = append(addable, scope)
			}
			if containsScope(requestedScopes(), scope) {
				notes = append(notes, "your login scopes")
			}
			if containsScope(homeAssistantScopes, scope) {
				notes = append(notes, "Home Assistant")
			}
			line := "  " + scope
			if len(notes) > 0 {
				line = fmt.Sprintf("  %-45s %s", scope, strings.Join(notes, ", "))
			}
			accepted = append(accepted, line)
		case strings.HasPrefix(results[i], "REFUSED"):
			refused = append(refused, scope)
		default:
			unclear = append(unclear, scope+" ("+results[i]+")")
		}
	}

	fmt.Printf("Accepted for your application (%d):\n%s\n\n", len(accepted), strings.Join(accepted, "\n"))
	fmt.Printf("Refused (%d): %s\n", len(refused), strings.Join(refused, " "))
	if len(unclear) > 0 {
		fmt.Printf("\nUnclear (%d): %s\n", len(unclear), strings.Join(unclear, ", "))
	}
	if len(addable) > 0 {
		fmt.Printf("\nAccepted but not in your current token (%d): %s\n", len(addable), strings.Join(addable, " "))
		fmt.Println("To request them from now on: go-volvo scopes add <scope...>, or go-volvo scopes discover")
	}
	return nil
}

// probeAllScopes checks every scope in the server's discovery document on its
// own, and returns the scopes with the result for each.
func probeAllScopes(server volvoIdServer, clientId string, callbackUrl string) ([]string, []string, error) {
	scopes, err := discoverScopes(server)
	if err != nil {
		return nil, nil, err
	}
	fmt.Printf("Checking the %d scopes that %s lists. This sends one request for each.\n\n", len(scopes), server.Name)

	results := make([]string, len(scopes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, scope := range scopes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			result, err := probeScope(server, clientId, callbackUrl, "openid "+scope)
			if err != nil {
				result = "error: " + err.Error()
			}
			results[i] = result
		}()
	}
	wg.Wait()
	return scopes, results, nil
}

func discoverScopes(server volvoIdServer) ([]string, error) {
	resp, err := http.Get(server.DiscoveryUrl)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery document: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		ScopesSupported []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("discovery document: %w", err)
	}
	if len(doc.ScopesSupported) == 0 {
		return nil, fmt.Errorf("%s lists no scopes", server.Name)
	}
	sort.Strings(doc.ScopesSupported)
	return doc.ScopesSupported, nil
}

// mergeScopes joins scope lists, keeping the order and dropping repeats.
func mergeScopes(base string, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{"openid"}, strings.Fields(base)...), extra...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func init() {
	checkScopesCmd.Flags().BoolVar(&checkScopesAll, "all", false, "Check every scope the Volvo ID server lists, to see which ones your application could add")
	checkScopesCmd.Flags().BoolVar(&checkScopesEach, "each", false, "Also check every scope on its own")
	rootCmd.AddCommand(checkScopesCmd)
}
