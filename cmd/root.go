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
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "go-volvo",
	Short: "A CLI to explore the Volvo API",
	Long:  `go-volvo is a CLI to explore the Volvo API. It requires a Volvo account and Volvo credentials which can be obtained from the Volvo Developer Portal at https://developer.volvocars.com`,
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.go-volvo.yaml)")
	rootCmd.PersistentFlags().StringVarP(&profileChoice, "profile", "p", "", "Credentials to use: legacy (dc- client ID, volvoid.eu.volvocars.com) or new (vid-dc- client ID, auth.volvocars.com). Defaults to the one chosen with 'go-volvo use'")
	cobra.CheckErr(rootCmd.RegisterFlagCompletionFunc("profile", completeProfiles))
}

// initConfig reads in config file and ENV variables if set.
func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)
		viper.AddConfigPath(home)
		viper.SetConfigType("yaml")
		viper.SetConfigName(".go-volvo")
	}
	viper.AutomaticEnv() // read in environment variables that match the viper spec
	viper.ReadInConfig()
	cobra.CheckErr(loadProfiles())
}
