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
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSessionVerdict(t *testing.T) {
	cases := map[int]string{
		0:       "not reported",
		3600:    "DEFAULT session",
		1800:    "DEFAULT session",
		7776000: "REMEMBER ME session",
		86400:   "unexpected length",
	}
	for seconds, want := range cases {
		if got := sessionVerdict(seconds); !strings.HasPrefix(got, want) {
			t.Errorf("sessionVerdict(%d) = %q, want prefix %q", seconds, got, want)
		}
	}
}

func TestInterpretProbe(t *testing.T) {
	redirect := "https://localhost:8089/callback"
	cases := []struct {
		status   int
		location string
		want     string
	}{
		{302, redirect + "?error=invalid_scope&error_description=Invalid+scopes", "REFUSED (invalid_scope)"},
		{200, "", "accepted (sign-in page shown)"},
		{302, "https://auth.volvocars.com/realms/volvocars/login-actions/authenticate", "accepted (redirected to the sign-in page)"},
		{400, "", "unclear (HTTP 400)"},
	}
	for _, c := range cases {
		if got := interpretProbe(c.status, c.location, redirect); got != c.want {
			t.Errorf("interpretProbe(%d, %q) = %q, want %q", c.status, c.location, got, c.want)
		}
	}
}

func TestBuildAuthUrlNewServerOfflinePrompt(t *testing.T) {
	authUrl := buildAuthUrl(newVolvoIdServer, "vid-dc-abc", "https://localhost:8089/callback", "challenge", "openid offline_access", true)

	parsed, err := url.Parse(authUrl)
	if err != nil {
		t.Fatalf("failed to parse auth URL: %v", err)
	}
	if parsed.Host != "auth.volvocars.com" {
		t.Errorf("unexpected host: %s", parsed.Host)
	}
	query := parsed.Query()
	if query.Get("scope") != "openid offline_access" {
		t.Errorf("unexpected scope: %s", query.Get("scope"))
	}
	if query.Get("prompt") != "login" {
		t.Errorf("expected prompt=login, got %q", query.Get("prompt"))
	}
}

func TestRequestTokenNewServerUsesBasicAuth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("vid-dc-abc:s3cret"))
		if r.Header.Get("Authorization") != want {
			t.Errorf("unexpected Authorization header: %q", r.Header.Get("Authorization"))
		}
		if r.PostForm.Get("client_secret") != "" {
			t.Error("client_secret must not be sent in the body to the new server")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"a","refresh_token":"r","expires_in":300,"refresh_expires_in":0,"scope":"openid offline_access","token_type":"Bearer"}`))
	}))
	defer server.Close()

	tokens, err := refreshAccessToken(volvoIdServer{TokenUrl: server.URL}, "r", "vid-dc-abc", "s3cret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !containsScope(tokens.Scope, offlineAccessScope) {
		t.Errorf("expected offline_access in scope, got %q", tokens.Scope)
	}
}

func TestRequestTokenLegacyServerUsesPostBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Header.Get("Authorization") != "" {
			t.Error("legacy server must not get an Authorization header")
		}
		if r.PostForm.Get("client_id") != "dc-abc" || r.PostForm.Get("client_secret") != "s3cret" {
			t.Errorf("expected client credentials in body, got %v", r.PostForm)
		}
		w.Write([]byte(`{"access_token":"a","refresh_token":"r","expires_in":300}`))
	}))
	defer server.Close()

	if _, err := refreshAccessToken(volvoIdServer{TokenUrl: server.URL, Legacy: true}, "r", "dc-abc", "s3cret"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRequestTokenErrorIncludesBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"Session not active"}`))
	}))
	defer server.Close()

	_, err := refreshAccessToken(volvoIdServer{TokenUrl: server.URL}, "r", "vid-dc-abc", "s3cret")
	if err == nil || !strings.Contains(err.Error(), "Session not active") {
		t.Errorf("expected error with server body, got %v", err)
	}
}

func TestRefreshTokenInfo(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"Offline","exp":0}`))
	claims := refreshTokenInfo("e30." + payload + ".sig")
	if claims == nil || claims["typ"] != "Offline" {
		t.Errorf("unexpected claims: %v", claims)
	}
	if refreshTokenInfo("opaque-token") != nil {
		t.Error("expected nil for a non-JWT token")
	}
}

func TestMergeScopes(t *testing.T) {
	got := strings.Join(mergeScopes("openid conve:lock", []string{"location:read", "conve:lock"}), " ")
	if got != "openid conve:lock location:read" {
		t.Errorf("mergeScopes = %q", got)
	}
}

func TestDiscoverScopes(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"scopes_supported":["openid","conve:lock","acr"]}`))
	}))
	defer ts.Close()
	scopes, err := discoverScopes(volvoIdServer{Name: "test", DiscoveryUrl: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(scopes, " ") != "acr conve:lock openid" {
		t.Errorf("scopes = %v", scopes)
	}
}
