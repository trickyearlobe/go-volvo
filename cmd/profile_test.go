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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func loadTestConfig(t *testing.T, path string, choice string) {
	t.Helper()
	viper.Reset()
	viper.SetConfigFile(path)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("failed to read config: %v", err)
	}
	profileChoice = choice
	t.Cleanup(func() { profileChoice = "" })
	if err := loadProfiles(); err != nil {
		t.Fatalf("loadProfiles: %v", err)
	}
}

func TestFlatConfigMigratesToProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("clientid: dc-abcdef\nclientsecret: s1\ntoken: t1\ntlscert: cert\n"), 0o600)

	loadTestConfig(t, path, "")
	if activeProfile != profileLegacy {
		t.Fatalf("activeProfile = %q, want legacy", activeProfile)
	}
	if viper.GetString("token") != "t1" {
		t.Errorf("token = %q, want t1", viper.GetString("token"))
	}
	if err := saveConfig(); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	text := string(data)
	if !strings.Contains(text, "profiles:") || strings.Contains(text, "\nclientid:") || strings.HasPrefix(text, "clientid:") {
		t.Errorf("saved config not migrated:\n%s", text)
	}
	if !strings.Contains(text, "tlscert: cert") {
		t.Errorf("shared keys lost:\n%s", text)
	}

	// The other profile must not see the legacy credentials.
	loadTestConfig(t, path, profileNew)
	if viper.GetString("clientid") != "" || viper.GetString("token") != "" {
		t.Errorf("new profile sees legacy values: clientid=%q token=%q", viper.GetString("clientid"), viper.GetString("token"))
	}
}

func TestProfilesAreKeptApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)

	loadTestConfig(t, path, profileNew)
	viper.Set("clientid", "vid-dc-new")
	viper.Set("token", "new-token")
	if err := saveConfig(); err != nil {
		t.Fatal(err)
	}

	loadTestConfig(t, path, profileLegacy)
	viper.Set("clientid", "dc-old")
	viper.Set("token", "old-token")
	if err := saveConfig(); err != nil {
		t.Fatal(err)
	}

	loadTestConfig(t, path, profileNew)
	if viper.GetString("token") != "new-token" || viper.GetString("clientid") != "vid-dc-new" {
		t.Errorf("new profile = %q/%q", viper.GetString("clientid"), viper.GetString("token"))
	}
	loadTestConfig(t, path, profileLegacy)
	if viper.GetString("token") != "old-token" {
		t.Errorf("legacy token = %q", viper.GetString("token"))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestInvalidProfile(t *testing.T) {
	profileChoice = "americas"
	defer func() { profileChoice = "" }()
	if _, err := selectProfile(); err == nil {
		t.Error("expected an error for an unknown profile")
	}
}

func TestProfileForClientId(t *testing.T) {
	if profileForClientId("dc-abc") != profileLegacy || profileForClientId("vid-dcr-abc") != profileNew {
		t.Error("wrong profile for client ID")
	}
}

func TestMaskClientId(t *testing.T) {
	cases := map[string]string{
		"vid-dcr-zse91mgy0ykj7b7tv7hk": "vid-dcr-zse9…",
		"dc-u4ciabcdefgh":              "dc-u4ci…",
		"":                             "(not set)",
	}
	for in, want := range cases {
		if got := maskClientId(in); got != want {
			t.Errorf("maskClientId(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHistoryResetsOnSignIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)
	loadTestConfig(t, path, profileNew)

	start := time.Date(2026, 12, 24, 1, 41, 0, 0, time.UTC)
	addHistory(historyEntry{At: start, Event: "refresh", RefreshExpiresIn: 3600})
	addHistory(historyEntry{At: start, Event: "sign-in", RefreshExpiresIn: 7776000})
	addHistory(historyEntry{At: start.Add(36 * time.Hour), Event: "refresh", RefreshExpiresIn: 7776000})
	if err := saveConfig(); err != nil {
		t.Fatal(err)
	}

	loadTestConfig(t, path, profileNew)
	history := readHistory()
	if len(history) != 2 || history[0].Event != "sign-in" || history[1].RefreshExpiresIn != 7776000 {
		t.Fatalf("history = %+v", history)
	}
	var b strings.Builder
	writeHistoryTable(&b, history, "")
	if !strings.Contains(b.String(), "| 36h0m0s | refresh | 7776000 (2160h0m0s) |") {
		t.Errorf("history table:\n%s", b.String())
	}
}

func TestRequestedScopesPerProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)

	loadTestConfig(t, path, profileNew)
	if requestedScopes() != connectedVehicleScopes {
		t.Fatalf("default scopes = %q", requestedScopes())
	}
	viper.Set("requestscopes", normalizeScopes([]string{"conve:lock", "openid", "conve:lock", "location:read"}))
	if err := saveConfig(); err != nil {
		t.Fatal(err)
	}

	loadTestConfig(t, path, profileNew)
	if got := requestedScopes(); got != "openid conve:lock location:read" {
		t.Errorf("new profile scopes = %q", got)
	}
	loadTestConfig(t, path, profileLegacy)
	if requestedScopes() != connectedVehicleScopes {
		t.Errorf("legacy profile scopes = %q, want the default", requestedScopes())
	}
}

func TestAcceptedScopes(t *testing.T) {
	scopes := []string{"acr", "basic", "conve:lock", "email", "location:read", "openid"}
	results := []string{"accepted (sign-in page shown)", "accepted (sign-in page shown)", "accepted (sign-in page shown)", "REFUSED (invalid_scope)", "accepted (redirected to the sign-in page)", "accepted (sign-in page shown)"}
	if got := strings.Join(acceptedScopes(scopes, results), " "); got != "openid conve:lock location:read" {
		t.Errorf("acceptedScopes = %q", got)
	}
}

func TestSplitScopeArgs(t *testing.T) {
	if got := strings.Join(splitScopeArgs([]string{"a b", "c"}), " "); got != "a b c" {
		t.Errorf("splitScopeArgs = %q", got)
	}
}

// fakeVolvoId lists scopes in its discovery document and refuses the scopes
// in refused, as Volvo ID does, with a redirect carrying invalid_scope.
func fakeVolvoId(t *testing.T, refused ...string) volvoIdServer {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/discovery", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"scopes_supported":["openid","acr","basic","conve:lock","email","location:read"]}`))
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		for _, s := range strings.Fields(r.URL.Query().Get("scope")) {
			for _, bad := range refused {
				if s == bad {
					http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?error=invalid_scope", http.StatusFound)
					return
				}
			}
		}
		w.Write([]byte("sign-in page"))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return volvoIdServer{Name: "fake", AuthUrl: ts.URL + "/auth", DiscoveryUrl: ts.URL + "/discovery"}
}

func TestLoginScopesDiscoversAndSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)
	loadTestConfig(t, path, profileNew)

	server := fakeVolvoId(t, "email")
	got := loginScopes(server, "vid-dc-test", "https://localhost:8089/callback")
	if got != "openid conve:lock location:read" {
		t.Errorf("loginScopes = %q", got)
	}
	if savedScopes() != got {
		t.Errorf("saved scopes = %q", savedScopes())
	}
	// Saved scopes are used without checking again.
	if again := loginScopes(volvoIdServer{}, "vid-dc-test", "https://localhost:8089/callback"); again != got {
		t.Errorf("second loginScopes = %q", again)
	}
}

func TestLoginScopesFallsBackWithoutDiscovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)
	loadTestConfig(t, path, profileLegacy)

	if got := loginScopes(volvoIdServer{Name: "none", DiscoveryUrl: "http://127.0.0.1:1/none"}, "dc-test", "https://localhost:8089/callback"); got != connectedVehicleScopes {
		t.Errorf("loginScopes = %q", got)
	}
	if savedScopes() != "" {
		t.Errorf("fallback should not be saved, got %q", savedScopes())
	}
}
