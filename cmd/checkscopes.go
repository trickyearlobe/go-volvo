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
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var checkScopesEach bool

var checkScopesCmd = &cobra.Command{
	Use:   "check-scopes [scope...]",
	Short: "Ask Volvo ID which scopes your application may request, without signing in",
	Long: `Send sign-in requests without any browser session and see whether Volvo ID
rejects the scopes (invalid_scope) or shows its sign-in page. Nobody signs in
and no tokens change.

Without arguments it checks go-volvo's scopes, the scopes Home Assistant
requests, and offline_access. With arguments it checks those scopes.`,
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

		type check struct{ label, scope string }
		var checks []check
		if len(args) > 0 {
			checks = append(checks, check{"given scopes", "openid " + strings.Join(args, " ")})
		} else {
			checks = []check{
				{"go-volvo scopes", connectedVehicleScopes},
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

func init() {
	checkScopesCmd.Flags().BoolVar(&checkScopesEach, "each", false, "Also check every scope on its own")
	rootCmd.AddCommand(checkScopesCmd)
}
