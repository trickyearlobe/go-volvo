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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	legacyClientIdPrefix = "dc-"
	// The scopes Home Assistant's Volvo integration requests (volvocarsapi
	// 0.7.0), a preset for 'go-volvo scopes preset home-assistant'.
	homeAssistantScopes    = "openid conve:battery_charge_level conve:brake_status conve:climatization_start_stop conve:command_accessibility conve:commands conve:connectivity_status conve:diagnostics_engine_status conve:diagnostics_workshop conve:doors_status conve:engine_status conve:environment conve:fuel_status conve:lock_status conve:navigation conve:odometer_status conve:trip_statistics conve:tyre_status conve:vehicle_relation conve:warnings conve:windows_status energy:capability:read energy:state:read conve:lock conve:unlock conve:engine_start_stop conve:honk_flash location:read"
	offlineAccessScope     = "offline_access"
	connectedVehicleScopes = "openid conve:fuel_status conve:brake_status conve:doors_status conve:trip_statistics conve:environment conve:odometer_status conve:honk_flash conve:command_accessibility conve:engine_status conve:commands conve:vehicle_relation conve:windows_status conve:navigation conve:tyre_status conve:connectivity_status conve:battery_charge_level conve:climatization_start_stop conve:engine_start_stop conve:lock conve:diagnostics_workshop conve:unlock conve:lock_status conve:diagnostics_engine_status conve:warnings"
)

// volvoIdServer describes one of the Volvo ID OAuth 2.0 servers.
type volvoIdServer struct {
	Name         string
	AuthUrl      string
	TokenUrl     string
	DiscoveryUrl string
	// Legacy servers take the client credentials in the request body
	// (client_secret_post), the new Keycloak server in a Basic auth header.
	Legacy bool
}

var (
	newVolvoIdServer = volvoIdServer{
		Name:         "Volvo ID (auth.volvocars.com)",
		AuthUrl:      "https://auth.volvocars.com/realms/volvocars/protocol/openid-connect/auth",
		TokenUrl:     "https://auth.volvocars.com/realms/volvocars/protocol/openid-connect/token",
		DiscoveryUrl: "https://auth.volvocars.com/realms/volvocars/.well-known/openid-configuration",
	}
	// Removed by Volvo after 31 January 2027.
	legacyVolvoIdServer = volvoIdServer{
		Name:         "legacy Volvo ID (volvoid.eu.volvocars.com)",
		AuthUrl:      "https://volvoid.eu.volvocars.com/as/authorization.oauth2",
		TokenUrl:     "https://volvoid.eu.volvocars.com/as/token.oauth2",
		Legacy:       true,
		DiscoveryUrl: "https://volvoid.eu.volvocars.com/.well-known/openid-configuration",
	}
)

// TokenResponse represents the OAuth token response
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	TokenType        string `json:"token_type"`
	Scope            string `json:"scope"`
}

func requestToken(server volvoIdServer, form url.Values, clientId string, clientSecret string) (*TokenResponse, error) {
	if server.Legacy {
		form.Set("client_id", clientId)
		form.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequest(http.MethodPost, server.TokenUrl, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !server.Legacy {
		req.SetBasicAuth(url.QueryEscape(clientId), url.QueryEscape(clientSecret))
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token request failed (%d): %s", resp.StatusCode, string(body))
	}

	var tokens TokenResponse
	if err := json.Unmarshal(body, &tokens); err != nil {
		return nil, err
	}

	return &tokens, nil
}

// refreshTokenInfo returns the claims of a JWT refresh token that tell whether
// it is an offline token and when it expires. Returns nil if it is not a JWT.
func refreshTokenInfo(refreshToken string) map[string]interface{} {
	_, payloadBytes, err := decodeJwtToken(refreshToken)
	if err != nil {
		return nil
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil
	}
	return claims
}

func formatDuration(seconds int) string {
	return (time.Duration(seconds) * time.Second).String()
}

// printTokenSummary prints what matters for judging how long a login lasts.
func printTokenSummary(tokens *TokenResponse) {
	now := time.Now()
	fmt.Printf("Access token expires in:  %s (at %s)\n", formatDuration(tokens.ExpiresIn), now.Add(time.Duration(tokens.ExpiresIn)*time.Second).Format(time.RFC3339))
	if tokens.RefreshExpiresIn > 0 {
		fmt.Printf("Refresh token expires in: %s (at %s)\n", formatDuration(tokens.RefreshExpiresIn), now.Add(time.Duration(tokens.RefreshExpiresIn)*time.Second).Format(time.RFC3339))
	} else {
		fmt.Println("Refresh token expires in: not reported (0 or missing; Keycloak offline tokens report 0)")
	}
	if tokens.Scope != "" {
		fmt.Printf("Granted scope: %s\n", tokens.Scope)
		fmt.Printf("offline_access granted: %t\n", containsScope(tokens.Scope, offlineAccessScope))
	}

	fmt.Printf("Session type: %s\n", sessionVerdict(tokens.RefreshExpiresIn))

	claims := refreshTokenInfo(tokens.RefreshToken)
	if claims == nil {
		fmt.Println("Refresh token is not a JWT, cannot show its type")
		return
	}
	if typ, ok := claims["typ"]; ok {
		fmt.Printf("Refresh token type: %v\n", typ)
	}
	if exp, ok := claims["exp"].(float64); ok {
		fmt.Printf("Refresh token exp claim: %s\n", time.Unix(int64(exp), 0).Format(time.RFC3339))
	} else {
		fmt.Println("Refresh token exp claim: none")
	}
}

func containsScope(scopes string, scope string) bool {
	for _, s := range strings.Fields(scopes) {
		if s == scope {
			return true
		}
	}
	return false
}

const (
	defaultSessionMax = 12 * time.Hour
	rememberMeIdle    = 90 * 24 * time.Hour
)

// sessionVerdict explains a refresh_expires_in value using the session limits
// in Volvo's documentation: 60 minutes idle and 12 hours at most by default,
// 90 days idle and 180 days at most with "Remember me".
func sessionVerdict(refreshExpiresIn int) string {
	d := time.Duration(refreshExpiresIn) * time.Second
	switch {
	case refreshExpiresIn <= 0:
		return "not reported (offline token, or the legacy server)"
	case d <= defaultSessionMax:
		return "DEFAULT session (1 h idle, ends 12 h after sign-in): Remember me was not applied"
	case d >= 30*24*time.Hour:
		return "REMEMBER ME session (90 days idle, 180 days at most)"
	}
	return "unexpected length; please report it"
}
