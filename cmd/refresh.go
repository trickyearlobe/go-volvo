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
	"net/url"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var refreshCmd = &cobra.Command{
	Use:   "refresh",
	Short: "Refresh the access token",
	Long:  `Use the stored refresh token to get a new access token.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		clientId := viper.GetString("clientId")
		clientSecret := viper.GetString("clientSecret")
		refreshToken := viper.GetString("refreshToken")

		if clientId == "" || clientSecret == "" {
			return fmt.Errorf("clientId and clientSecret not set")
		}
		if refreshToken == "" {
			return fmt.Errorf("no refresh token found. Run 'go-volvo login' first")
		}

		announceProfile()
		tokens, err := refreshOnce()
		if err != nil {
			return err
		}
		fmt.Println("Token refreshed successfully!")
		printSessionAge()
		printTokenSummary(tokens)
		return nil
	},
}

// refreshOnce refreshes the active profile's tokens, records the result in
// its history and saves the config.
func refreshOnce() (*TokenResponse, error) {
	server := serverForProfile(activeProfile)
	tokens, err := refreshAccessToken(server, viper.GetString("refreshToken"), viper.GetString("clientId"), viper.GetString("clientSecret"))
	if err != nil {
		addHistory(historyEntry{At: time.Now(), Event: "refresh failed", Error: err.Error()})
		if saveErr := saveConfig(); saveErr != nil {
			fmt.Printf("Warning: %v\n", saveErr)
		}
		return nil, fmt.Errorf("failed to refresh token: %w", err)
	}
	saveTokens(tokens)
	addHistory(historyEntry{At: time.Now(), Event: "refresh", RefreshExpiresIn: tokens.RefreshExpiresIn})
	if err := saveConfig(); err != nil {
		return nil, fmt.Errorf("failed to save tokens: %w", err)
	}
	return tokens, nil
}

// printSessionAge shows how long ago the user signed in, which is what the
// 12 hour limit of a default session counts from.
func printSessionAge() {
	at, ok := signedInAt()
	if !ok {
		return
	}
	age := time.Since(at)
	fmt.Printf("Signed in: %s (%s ago)\n", at.UTC().Format(time.RFC3339), age.Round(time.Minute))
	if age > defaultSessionMax {
		fmt.Println("This session has outlived the 12 h limit of a default session.")
	}
}

func refreshAccessToken(server volvoIdServer, refreshToken string, clientId string, clientSecret string) (*TokenResponse, error) {
	data := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	return requestToken(server, data, clientId, clientSecret)
}

func init() {
	rootCmd.AddCommand(refreshCmd)
}
