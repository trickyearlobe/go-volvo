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
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func TestRawCommandExists(t *testing.T) {
	found := false
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "raw" {
			found = true
			break
		}
	}
	if !found {
		t.Error("raw command not found in root command")
	}
}

func TestRawVerbSubcommandsExist(t *testing.T) {
	expectedVerbs := []string{"get", "post", "put", "patch", "delete", "head", "options"}

	for _, verb := range expectedVerbs {
		found := false
		for _, cmd := range rawCmd.Commands() {
			if cmd.Name() == verb {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s subcommand not found in raw command", verb)
		}
	}
}

func TestMakeVolvoRequest(t *testing.T) {
	// Create a test server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify headers
		if r.Header.Get("VCC-Api-Key") != "test-api-key" {
			t.Errorf("expected VCC-Api-Key header 'test-api-key', got '%s'", r.Header.Get("VCC-Api-Key"))
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("expected Accept header 'application/json', got '%s'", r.Header.Get("Accept"))
		}

		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status": "ok"}`))
	}))
	defer server.Close()

	// Set up viper with test credentials
	viper.Reset()
	viper.Set("vccApiKey", "test-api-key")
	viper.Set("token", "test-token")

	// Test the request function without data
	body, statusCode, err := makeVolvoRequest(server.URL, "GET", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", statusCode)
	}
	if string(body) != `{"status": "ok"}` {
		t.Errorf("unexpected body: %s", string(body))
	}
}

func TestMakeVolvoRequestWithData(t *testing.T) {
	testData := `{"name": "test"}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify Content-Type header is set when data is provided
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected Content-Type header 'application/json', got '%s'", r.Header.Get("Content-Type"))
		}

		// Verify request body
		body, _ := io.ReadAll(r.Body)
		if string(body) != testData {
			t.Errorf("expected body '%s', got '%s'", testData, string(body))
		}

		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id": 1}`))
	}))
	defer server.Close()

	viper.Reset()
	viper.Set("vccApiKey", "test-api-key")
	viper.Set("token", "test-token")

	body, statusCode, err := makeVolvoRequest(server.URL, "POST", testData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if statusCode != http.StatusCreated {
		t.Errorf("expected status 201, got %d", statusCode)
	}
	if string(body) != `{"id": 1}` {
		t.Errorf("unexpected body: %s", string(body))
	}
}

func TestMakeVolvoRequestMissingApiKey(t *testing.T) {
	viper.Reset()
	// Don't set vccApiKey

	_, _, err := makeVolvoRequest("http://example.com/test", "GET", "")
	if err == nil {
		t.Error("expected error for missing API key")
	}
}

func TestMakeVolvoRequestLowercaseMethod(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify method is uppercase
		if r.Method != "GET" {
			t.Errorf("expected method 'GET', got '%s'", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	viper.Reset()
	viper.Set("vccApiKey", "test-api-key")
	viper.Set("token", "test-token")

	// Pass lowercase method
	_, _, err := makeVolvoRequest(server.URL, "get", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestJoinUrl(t *testing.T) {
	tests := []struct {
		base     string
		path     string
		expected string
	}{
		{"https://api.example.com", "/endpoint", "https://api.example.com/endpoint"},
		{"https://api.example.com/", "/endpoint", "https://api.example.com/endpoint"},
		{"https://api.example.com", "endpoint", "https://api.example.com/endpoint"},
		{"https://api.example.com/", "endpoint", "https://api.example.com/endpoint"},
	}

	for _, tt := range tests {
		result := joinUrl(tt.base, tt.path)
		if result != tt.expected {
			t.Errorf("joinUrl(%q, %q) = %q, expected %q", tt.base, tt.path, result, tt.expected)
		}
	}
}

func TestMakeVolvoRequestRefreshesExpiredToken(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") != "old-refresh" {
			t.Errorf("unexpected refresh request: %v %v", err, r.PostForm)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"new-token","refresh_token":"new-refresh","expires_in":300,"refresh_expires_in":7776000}`))
	}))
	defer tokenServer.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer new-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"status": "ok"}`))
	}))
	defer api.Close()

	saved := newVolvoIdServer
	newVolvoIdServer = volvoIdServer{Name: "fake", TokenUrl: tokenServer.URL}
	defer func() { newVolvoIdServer = saved }()

	viper.Reset()
	viper.SetConfigFile(filepath.Join(t.TempDir(), "config.yaml"))
	activeProfile = profileNew
	viper.Set("vccApiKey", "test-api-key")
	viper.Set("clientId", "vid-dc-test")
	viper.Set("token", "old-token")
	viper.Set("refreshToken", "old-refresh")
	viper.Set("tokenExpiresAt", time.Now().Add(-time.Minute).Unix())

	body, statusCode, err := makeVolvoRequest(api.URL, "GET", "")
	if err != nil || statusCode != http.StatusOK {
		t.Fatalf("status %d, err %v, body %s", statusCode, err, body)
	}
	if viper.GetString("refreshToken") != "new-refresh" {
		t.Errorf("refresh token not saved: %q", viper.GetString("refreshToken"))
	}
}

func TestEnsureFreshTokenLeavesValidToken(t *testing.T) {
	viper.Reset()
	viper.Set("token", "still-good")
	viper.Set("refreshToken", "r")
	viper.Set("tokenExpiresAt", time.Now().Add(4*time.Minute).Unix())
	if err := ensureFreshToken(); err != nil {
		t.Fatal(err)
	}
	if viper.GetString("token") != "still-good" {
		t.Error("token changed")
	}
}
