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
	"strings"

	"github.com/spf13/cobra"
)

// Tab completion for arguments and flag values; cobra's own completion
// command generates the shell scripts.

func completeProfiles(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return []string{
		profileNew + "\tvid-dc- client ID, auth.volvocars.com",
		profileLegacy + "\tdc- client ID, volvoid.eu.volvocars.com",
	}, cobra.ShellCompDirectiveNoFileComp
}

func completeScopePresets(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, name := range scopePresetNames() {
		out = append(out, name+"\t"+scopePresets[name].description)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// completeSavedScopes offers the saved login scopes not already given.
func completeSavedScopes(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	given := map[string]bool{}
	for _, a := range args {
		given[a] = true
	}
	var out []string
	for _, s := range strings.Fields(savedScopes()) {
		if !given[s] {
			out = append(out, s)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// completeVins asks the Volvo API for the account's cars.
func completeVins(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	body, status, err := makeVolvoRequest(joinUrl(volvoApiBaseUrl, "/connected-vehicle/v2/vehicles"), "GET", "")
	if err != nil || status != 200 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return parseVins(body), cobra.ShellCompDirectiveNoFileComp
}

func parseVins(body []byte) []string {
	var resp struct {
		Data []struct {
			Vin string `json:"vin"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return nil
	}
	var vins []string
	for _, v := range resp.Data {
		vins = append(vins, v.Vin)
	}
	return vins
}
