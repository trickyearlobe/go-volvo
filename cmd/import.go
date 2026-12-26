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

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var importCmd = &cobra.Command{
	Use:   "import <config file>",
	Short: "Copy the credentials from another go-volvo config file into this one",
	Long: `Copy the credentials and tokens from another go-volvo config file, for
example one you made for a second Volvo application with --config, into the
matching profile of this config file: legacy for a dc- client ID, new for a
vid-dc- client ID. Use --profile to choose the profile yourself.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		other := viper.New()
		other.SetConfigFile(args[0])
		other.SetConfigType("yaml")
		if err := other.ReadInConfig(); err != nil {
			return fmt.Errorf("failed to read %s: %w", args[0], err)
		}

		// A file written by this version has profiles; an older one has
		// top-level keys.
		sources := map[string]string{}
		for _, name := range []string{profileLegacy, profileNew} {
			if other.GetString(profileKey(name, "clientid")) != "" {
				sources[name] = "profiles." + name + "."
			}
		}
		if len(sources) == 0 {
			clientId := other.GetString("clientid")
			if clientId == "" {
				return fmt.Errorf("%s has no client ID", args[0])
			}
			target := profileForClientId(clientId)
			if profileChoice != "" {
				target = activeProfile
			}
			sources[target] = ""
		}

		current := activeProfile
		for target, prefix := range sources {
			useProfile(target)
			for _, key := range profileKeys {
				if value := other.Get(prefix + key); value != nil {
					viper.Set(key, value)
				}
			}
			if err := saveConfig(); err != nil {
				return err
			}
			fmt.Printf("Imported %s into the %s profile\n", maskClientId(viper.GetString("clientid")), target)
		}
		useProfile(current)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(importCmd)
}
