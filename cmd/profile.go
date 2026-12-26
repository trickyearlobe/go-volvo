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
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// The config file keeps one set of credentials and tokens per kind of Volvo
// application, under profiles.legacy and profiles.new. The selected profile is
// copied onto the top-level keys when the config is loaded, so commands read
// viper.GetString("token") as before, and copied back by saveConfig.
const (
	profileLegacy = "legacy"
	profileNew    = "new"

	maxHistory = 500
)

// profileKeys are the settings that belong to one profile. viper keys are
// case-insensitive and are written in lower case.
var profileKeys = []string{
	"vccapikey",
	"clientid",
	"clientsecret",
	"callbackurl",
	"token",
	"refreshtoken",
	"tokenexpiresat",
	"refreshtokenexpiresat",
	"scope",
	"requestscopes",
	"requestscopessource",
	"signedinat",
	"signinevidence",
	"history",
}

// profileChoice is set by the --profile flag.
var profileChoice string

// activeProfile is the profile the current command works with.
var activeProfile string

func validProfile(name string) bool {
	return name == profileLegacy || name == profileNew
}

// profileForClientId returns the profile a client ID belongs to: applications
// published before the Volvo ID migration have IDs starting with "dc-".
func profileForClientId(clientId string) string {
	if strings.HasPrefix(clientId, legacyClientIdPrefix) {
		return profileLegacy
	}
	return profileNew
}

func serverForProfile(profile string) volvoIdServer {
	if profile == profileLegacy {
		return legacyVolvoIdServer
	}
	return newVolvoIdServer
}

func profileKey(profile string, key string) string {
	return "profiles." + profile + "." + key
}

// migrateFlatConfig moves credentials from a config file written before
// profiles existed into the profile their client ID belongs to.
func migrateFlatConfig() {
	if viper.IsSet("profiles") {
		return
	}
	clientId := viper.GetString("clientid")
	token := viper.GetString("token")
	if clientId == "" && token == "" {
		return
	}
	profile := profileForClientId(clientId)
	for _, key := range profileKeys {
		if viper.IsSet(key) {
			viper.Set(profileKey(profile, key), viper.Get(key))
		}
	}
	viper.Set("profile", profile)
}

// selectProfile decides which profile to use: the --profile flag, then the
// profile key in the config file, then whichever profile has a client ID.
func selectProfile() (string, error) {
	if profileChoice != "" {
		name := strings.ToLower(profileChoice)
		if !validProfile(name) {
			return "", fmt.Errorf("invalid profile %q: use legacy or new", profileChoice)
		}
		return name, nil
	}
	if name := strings.ToLower(viper.GetString("profile")); validProfile(name) {
		return name, nil
	}
	if viper.GetString(profileKey(profileLegacy, "clientid")) != "" && viper.GetString(profileKey(profileNew, "clientid")) == "" {
		return profileLegacy, nil
	}
	return profileNew, nil
}

// useProfile copies a profile's settings onto the top-level keys.
func useProfile(profile string) {
	activeProfile = profile
	for _, key := range profileKeys {
		value := viper.Get(profileKey(profile, key))
		if value == nil {
			// A nil override would fall back to the top-level keys of a
			// config file written before profiles existed.
			value = ""
		}
		viper.Set(key, value)
	}
}

func loadProfiles() error {
	migrateFlatConfig()
	profile, err := selectProfile()
	if err != nil {
		return err
	}
	useProfile(profile)
	return nil
}

func configFilePath() (string, error) {
	if file := viper.ConfigFileUsed(); file != "" {
		return file, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	file := filepath.Join(home, ".go-volvo.yaml")
	viper.SetConfigFile(file)
	return file, nil
}

// saveConfig stores the active profile's settings back under profiles.<name>
// and writes the config file without the top-level copies.
func saveConfig() error {
	for _, key := range profileKeys {
		if value := viper.Get(key); value != nil && value != "" {
			viper.Set(profileKey(activeProfile, key), value)
		}
	}

	settings := viper.AllSettings()
	for _, key := range profileKeys {
		delete(settings, key)
	}
	// Written by an earlier version; the profile now decides the server.
	delete(settings, "authserver")

	data, err := yaml.Marshal(settings)
	if err != nil {
		return fmt.Errorf("failed to encode config: %w", err)
	}
	file, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return fmt.Errorf("failed to write %s: %w", file, err)
	}
	// WriteFile keeps the mode of an existing file; it holds secrets.
	return os.Chmod(file, 0o600)
}

// maskClientId keeps the prefix that shows the kind of application, which is
// safe to share, and hides the rest.
func maskClientId(clientId string) string {
	if clientId == "" {
		return "(not set)"
	}
	prefix := clientId
	if i := strings.LastIndex(clientId, "-"); i >= 0 {
		prefix = clientId[:i+1]
	}
	if len(clientId) > len(prefix)+4 {
		return prefix + clientId[len(prefix):len(prefix)+4] + "…"
	}
	return prefix + "…"
}

// announceProfile tells the user which credentials a command uses. It writes
// to stderr so that JSON output on stdout stays clean.
var announced bool

// announceProfile says once per run which credentials are in use.
func announceProfile() {
	if announced {
		return
	}
	announced = true
	clientId := viper.GetString("clientid")
	server := serverForProfile(activeProfile)
	fmt.Fprintf(os.Stderr, "Using %s credentials (client %s, %s)\n", strings.ToUpper(activeProfile), maskClientId(clientId), server.Name)
	if clientId != "" && profileForClientId(clientId) != activeProfile {
		fmt.Fprintf(os.Stderr, "Warning: client ID %s looks like a %s application, but it is stored in the %s profile\n", maskClientId(clientId), profileForClientId(clientId), activeProfile)
	}
}

// historyEntry is one sign-in or refresh, kept to show how long a session lasts.
type historyEntry struct {
	At               time.Time
	Event            string
	RefreshExpiresIn int
	Error            string
}

func readHistory() []historyEntry {
	raw, _ := viper.Get("history").([]interface{})
	entries := make([]historyEntry, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		at, _ := time.Parse(time.RFC3339, fmt.Sprint(m["at"]))
		entry := historyEntry{At: at, Event: fmt.Sprint(m["event"])}
		switch v := m["refreshexpiresin"].(type) {
		case int:
			entry.RefreshExpiresIn = v
		case float64:
			entry.RefreshExpiresIn = int(v)
		}
		if e, ok := m["error"]; ok {
			entry.Error = fmt.Sprint(e)
		}
		entries = append(entries, entry)
	}
	return entries
}

func addHistory(entry historyEntry) {
	entries := readHistory()
	if entry.Event == "sign-in" {
		entries = nil
	}
	entries = append(entries, entry)
	if len(entries) > maxHistory {
		entries = entries[len(entries)-maxHistory:]
	}
	raw := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		m := map[string]interface{}{
			"at":               e.At.UTC().Format(time.RFC3339),
			"event":            e.Event,
			"refreshexpiresin": e.RefreshExpiresIn,
		}
		if e.Error != "" {
			m["error"] = e.Error
		}
		raw = append(raw, m)
	}
	viper.Set("history", raw)
}

func signedInAt() (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, viper.GetString("signedinat"))
	return at, err == nil
}
