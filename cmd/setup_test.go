package cmd

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func newTestWizard(t *testing.T, input string) (*wizard, *bytes.Buffer, *[]bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(""), 0o600)
	loadTestConfig(t, path, "")
	setupNoBrowser = true
	t.Cleanup(func() { setupNoBrowser = false })
	var out bytes.Buffer
	var signIns []bool
	w := &wizard{
		in:       bufio.NewReader(strings.NewReader(input)),
		out:      &out,
		signIn:   func(browser bool) error { signIns = append(signIns, browser); return nil },
		listCars: func() ([]string, error) { return []string{"YV1TEST"}, nil },
	}
	return w, &out, &signIns
}

func TestSetupSavesNewCredentialsAndSignsIn(t *testing.T) {
	// client ID, API key, secret, sign in now, use go-volvo's window
	w, out, signIns := newTestWizard(t, "vid-dcr-abc\nkey1\nsecret1\n\n\n")
	if err := w.run(); err != nil {
		t.Fatal(err)
	}
	if activeProfile != profileNew {
		t.Errorf("profile = %s", activeProfile)
	}
	if viper.GetString("clientId") != "vid-dcr-abc" || viper.GetString("vccApiKey") != "key1" || viper.GetString("clientSecret") != "secret1" {
		t.Errorf("saved %q %q %q", viper.GetString("clientId"), viper.GetString("vccApiKey"), viper.GetString("clientSecret"))
	}
	if len(*signIns) != 1 || !(*signIns)[0] {
		t.Errorf("signIns = %v", *signIns)
	}
	if !strings.Contains(out.String(), "YV1TEST") {
		t.Errorf("output lacks the car:\n%s", out)
	}
	if strings.Contains(out.String(), "secret1") {
		t.Error("secret echoed")
	}
}

func TestSetupLegacyClientIdGoesToLegacyProfile(t *testing.T) {
	// client ID, API key, secret, don't sign in
	w, _, signIns := newTestWizard(t, "dc-old\nkey2\nsecret2\nn\n")
	if err := w.run(); err != nil {
		t.Fatal(err)
	}
	if activeProfile != profileLegacy || viper.GetString("clientId") != "dc-old" {
		t.Errorf("profile %s, client %q", activeProfile, viper.GetString("clientId"))
	}
	if len(*signIns) != 0 {
		t.Error("signed in after no")
	}
}

func TestSetupWithoutClientIdSavesApiKeyOnly(t *testing.T) {
	w, out, signIns := newTestWizard(t, "\nkey3\n")
	if err := w.run(); err != nil {
		t.Fatal(err)
	}
	if viper.GetString("vccApiKey") != "key3" || len(*signIns) != 0 {
		t.Errorf("key %q, signIns %v", viper.GetString("vccApiKey"), *signIns)
	}
	if !strings.Contains(out.String(), "test token") {
		t.Errorf("no test token hint:\n%s", out)
	}
}

func TestSetupEnterKeepsSavedValues(t *testing.T) {
	w, _, _ := newTestWizard(t, "\n\n\nn\n")
	viper.Set("clientId", "vid-dc-kept")
	viper.Set("vccApiKey", "kept-key")
	viper.Set("clientSecret", "kept-secret")
	if err := w.run(); err != nil {
		t.Fatal(err)
	}
	if viper.GetString("clientId") != "vid-dc-kept" || viper.GetString("vccApiKey") != "kept-key" || viper.GetString("clientSecret") != "kept-secret" {
		t.Errorf("values changed: %q %q %q", viper.GetString("clientId"), viper.GetString("vccApiKey"), viper.GetString("clientSecret"))
	}
}
