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
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	watchInterval time.Duration
	watchFor      time.Duration
)

var watchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Refresh on a schedule and record how long the session lasts",
	Long: `Refresh the token every --interval and print one line per refresh, until
the session ends or --for has passed. This measures what Volvo really does,
for example whether a session ends exactly 12 hours after sign-in.

Every refresh is also recorded, so 'go-volvo status --markdown' can show the
whole run afterwards. Keep the interval under the 60 minute idle limit of a
default session.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if viper.GetString("refreshToken") == "" {
			return fmt.Errorf("no refresh token found. Run 'go-volvo login' first")
		}
		if watchInterval < time.Minute {
			return fmt.Errorf("--interval must be at least 1m")
		}
		announceProfile()
		printSessionAge()
		fmt.Printf("Refreshing every %s; press Ctrl-C to stop.\n\n", watchInterval)
		fmt.Println("Time (UTC)           Since sign-in  refresh_expires_in  Session type")

		var deadline time.Time
		if watchFor > 0 {
			deadline = time.Now().Add(watchFor)
		}
		for {
			tokens, err := refreshOnce()
			stamp := time.Now().UTC().Format("2006-01-02 15:04:05")
			if err != nil {
				fmt.Printf("%s  %-13s  refresh FAILED\n\n%v\n", stamp, sinceSignIn(), err)
				printSessionAge()
				return fmt.Errorf("session ended")
			}
			fmt.Printf("%s  %-13s  %-18s  %s\n", stamp, sinceSignIn(), fmt.Sprintf("%d (%s)", tokens.RefreshExpiresIn, formatDuration(tokens.RefreshExpiresIn)), sessionVerdict(tokens.RefreshExpiresIn))
			if !deadline.IsZero() && time.Now().Add(watchInterval).After(deadline) {
				fmt.Println("\nDone; the session is still alive.")
				return nil
			}
			time.Sleep(watchInterval)
		}
	},
}

func sinceSignIn() string {
	at, ok := signedInAt()
	if !ok {
		return "unknown"
	}
	return time.Since(at).Round(time.Minute).String()
}

func init() {
	watchCmd.Flags().DurationVar(&watchInterval, "interval", 20*time.Minute, "Time between refreshes")
	watchCmd.Flags().DurationVar(&watchFor, "for", 0, "Stop after this long, e.g. 14h (default: until the session ends)")
	rootCmd.AddCommand(watchCmd)
}
