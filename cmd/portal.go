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
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

const developerPortalUrl = "https://developer.volvocars.com"

var portalPages = map[string]struct{ path, description string }{
	"apps":            {"/account/", "your applications: client IDs, secrets, VCC API keys, create a new one"},
	"test-tokens":     {"/apis/docs/test-access-tokens/", "generate a test access token without publishing an application"},
	"auth-docs":       {"/apis/docs/authorisation/", "Volvo's OAuth documentation, including session lengths"},
	"getting-started": {"/apis/docs/getting-started/", "how to create and publish an application"},
}

var portalCmd = &cobra.Command{
	Use:   "portal [page]",
	Short: "Open the Volvo developer portal in the browser",
	Long: `Open a page of the Volvo developer portal. Pages:

` + portalPageList() + `
Without a page it opens "apps". You need to sign in to the portal with your
Volvo ID.`,
	Args:      cobra.MaximumNArgs(1),
	ValidArgs: portalPageNames(),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := "apps"
		if len(args) == 1 {
			name = args[0]
		}
		page, ok := portalPages[name]
		if !ok {
			return fmt.Errorf("unknown page %q: use one of %s", name, strings.Join(portalPageNames(), ", "))
		}
		url := developerPortalUrl + page.path
		fmt.Printf("Opening %s\n", url)
		openBrowser(url)
		return nil
	},
}

func portalPageNames() []string {
	names := make([]string, 0, len(portalPages))
	for name := range portalPages {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func portalPageList() string {
	var b strings.Builder
	for _, name := range portalPageNames() {
		fmt.Fprintf(&b, "  %-16s %s\n", name, portalPages[name].description)
	}
	return b.String()
}

func init() {
	rootCmd.AddCommand(portalCmd)
}
