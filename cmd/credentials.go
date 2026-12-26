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

var (
	vccApiKey        string
	credToken        string
	credClientId     string
	credClientSecret string
	callbackUrl      string
)

var credentialsCmd = &cobra.Command{
	Use:   "credentials",
	Short: "Set and save Volvo API credentials",
	Long: `Set and save your Volvo API credentials to the config file (~/.go-volvo.yaml by default).

The config file holds two sets of credentials side by side: "legacy" for an
application published before the Volvo ID migration (client ID starting with
dc-) and "new" for one published after it (client ID starting with vid-dc-).
A client ID goes to the matching profile automatically; use --profile to
choose another. The profile you save to becomes the default.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		target := activeProfile
		if profileChoice == "" && credClientId != "" {
			target = profileForClientId(credClientId)
		}
		if target != activeProfile {
			useProfile(target)
		}
		viper.Set("profile", target)

		if vccApiKey != "" {
			viper.Set("vccApiKey", vccApiKey)
		}
		if credToken != "" {
			viper.Set("token", credToken)
		}
		if credClientId != "" {
			viper.Set("clientId", credClientId)
		}
		if credClientSecret != "" {
			viper.Set("clientSecret", credClientSecret)
		}
		if callbackUrl != "" {
			viper.Set("callbackUrl", callbackUrl)
		}

		if err := saveConfig(); err != nil {
			return fmt.Errorf("failed to save credentials: %w", err)
		}

		configFile, _ := configFilePath()
		fmt.Printf("Credentials saved to the %s profile in %s (now the default)\n", target, configFile)
		announceProfile()
		return nil
	},
}

func init() {
	rootCmd.AddCommand(credentialsCmd)
	credentialsCmd.Flags().StringVarP(&vccApiKey, "vcc-api-key", "k", "", "VCC API key from developer portal")
	credentialsCmd.Flags().StringVarP(&credToken, "token", "t", "", "Volvo API 'test' token from developer portal")
	credentialsCmd.Flags().StringVar(&credClientId, "client-id", "", "OAuth client ID from developer portal")
	credentialsCmd.Flags().StringVar(&credClientSecret, "client-secret", "", "OAuth client secret from developer portal")
	credentialsCmd.Flags().StringVar(&callbackUrl, "callback-url", "", "OAuth callback URL (default: https://localhost:8089/callback)")
}
