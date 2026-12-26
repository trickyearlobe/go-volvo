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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const (
	defaultCallbackUrl = "https://localhost:8089/callback" // Note: Callback URL must be HTTPS for Volvo to accept it. localhost should not be accepted
)

var (
	loginOffline     bool
	loginScope       string
	loginForcePrompt bool
	loginPrivate     bool
	loginBrowser     bool
	loginKeepSession bool
)

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate with Volvo via OAuth",
	Long:  `Opens a browser to authenticate with your Volvo ID and stores the access token.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		clientId := viper.GetString("clientId")
		clientSecret := viper.GetString("clientSecret")
		callbackUrl := viper.GetString("callbackUrl")

		if callbackUrl == "" {
			callbackUrl = defaultCallbackUrl
		}

		if clientId == "" || clientSecret == "" {
			return fmt.Errorf("clientId and clientSecret not set. Run 'go-volvo credentials --client-id YOUR_ID --client-secret YOUR_SECRET' first")
		}

		announceProfile()
		server := serverForProfile(activeProfile)
		scope := loginScope
		if scope == "" {
			scope = loginScopes(server, clientId, callbackUrl)
		}
		if loginOffline && !containsScope(scope, offlineAccessScope) {
			if server.Legacy {
				fmt.Println("Warning: the legacy Volvo ID server does not support offline_access; requesting it anyway")
			}
			scope += " " + offlineAccessScope
		}

		if loginBrowser {
			codeVerifier, err := generateCodeVerifier()
			if err != nil {
				return fmt.Errorf("failed to generate PKCE code verifier: %w", err)
			}
			authUrl := buildAuthUrl(server, clientId, callbackUrl, generateCodeChallenge(codeVerifier), scope, loginForcePrompt)
			fmt.Printf("Auth server: %s\n", server.Name)
			fmt.Printf("Requested scope: %s\n", scope)
			code, evidence, err := browserSignIn(authUrl, callbackUrl, loginKeepSession)
			if err != nil {
				return err
			}
			return finishLogin(server, code, clientId, clientSecret, callbackUrl, codeVerifier, &evidence)
		}

		// Parse callback URL to get port and path
		parsedUrl, err := url.Parse(callbackUrl)
		if err != nil {
			return fmt.Errorf("invalid callback URL: %w", err)
		}
		port := parsedUrl.Port()
		if port == "" {
			if parsedUrl.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		callbackPath := parsedUrl.Path
		if callbackPath == "" {
			callbackPath = "/callback"
		}
		useHttps := parsedUrl.Scheme == "https"

		// Get TLS config for HTTPS
		var tlsConfig *tls.Config
		if useHttps {
			var err error
			tlsConfig, err = getTlsConfig()
			if err != nil {
				return fmt.Errorf("failed to configure TLS: %w", err)
			}
		}

		// Generate PKCE code verifier and challenge
		codeVerifier, err := generateCodeVerifier()
		if err != nil {
			return fmt.Errorf("failed to generate PKCE code verifier: %w", err)
		}
		codeChallenge := generateCodeChallenge(codeVerifier)

		// Channel to receive the auth code
		codeChan := make(chan string, 1)
		errChan := make(chan error, 1)

		// Start local server to receive callback
		mux := http.NewServeMux()
		httpServer := &http.Server{Addr: ":" + port, Handler: mux, TLSConfig: tlsConfig}
		mux.HandleFunc(callbackPath, func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			if oauthErr := query.Get("error"); oauthErr != "" {
				errChan <- fmt.Errorf("authorization failed: %s: %s", oauthErr, query.Get("error_description"))
				w.Write([]byte("Authorization failed: " + oauthErr + ". See the terminal for details. You can close this window."))
				return
			}
			code := query.Get("code")
			if code == "" {
				errChan <- fmt.Errorf("no authorization code received")
				w.Write([]byte("Error: No authorization code received. You can close this window."))
				return
			}
			codeChan <- code
			w.Write([]byte("Authorization successful! You can close this window and return to the terminal."))
		})

		go func() {
			var err error
			if useHttps {
				err = httpServer.ListenAndServeTLS("", "")
			} else {
				err = httpServer.ListenAndServe()
			}
			if err != http.ErrServerClosed {
				errChan <- err
			}
		}()

		// Open browser to auth URL
		authUrl := buildAuthUrl(server, clientId, callbackUrl, codeChallenge, scope, loginForcePrompt)
		fmt.Printf("Auth server: %s\n", server.Name)
		fmt.Printf("Requested scope: %s\n", scope)
		fmt.Printf("Callback URL: %s\n", callbackUrl)
		fmt.Printf("Listening on port: %s\n", port)
		fmt.Println()
		fmt.Println("The Remember me box is only shown when the browser has no Volvo ID session.")
		fmt.Println("If you go straight through without a sign-in form, you get a 12 h session.")
		if loginPrivate {
			fmt.Println("Opening a private browser window for Volvo authentication...")
			if !openPrivateBrowser(authUrl) {
				fmt.Println("Could not open a private window: open one yourself and paste the URL below.")
			}
		} else {
			fmt.Println("Opening browser for Volvo authentication (use --private for a fresh private window)...")
			openBrowser(authUrl)
		}
		fmt.Printf("If the browser doesn't open, visit: %s\n\n", authUrl)

		// Wait for callback or timeout
		var authCode string
		select {
		case authCode = <-codeChan:
			fmt.Println("Authorization code received!")
		case err := <-errChan:
			httpServer.Shutdown(context.Background())
			return err
		case <-time.After(5 * time.Minute):
			httpServer.Shutdown(context.Background())
			return fmt.Errorf("timeout waiting for authorization")
		}

		httpServer.Shutdown(context.Background())
		return finishLogin(server, authCode, clientId, clientSecret, callbackUrl, codeVerifier, nil)
	},
}

// finishLogin exchanges the code for tokens and records the sign-in. evidence
// is what the go-volvo browser saw, or nil for another browser.
func finishLogin(server volvoIdServer, code string, clientId string, clientSecret string, callbackUrl string, codeVerifier string, evidence *signInEvidence) error {
	fmt.Println("Exchanging authorization code for tokens...")
	tokens, err := exchangeCodeForToken(server, code, clientId, clientSecret, callbackUrl, codeVerifier)
	if err != nil {
		return fmt.Errorf("failed to exchange code for token: %w", err)
	}

	saveTokens(tokens)
	now := time.Now()
	viper.Set("signedInAt", now.UTC().Format(time.RFC3339))
	addHistory(historyEntry{At: now, Event: "sign-in", RefreshExpiresIn: tokens.RefreshExpiresIn})
	if evidence != nil {
		evidence.save()
	} else {
		viper.Set("signinevidence", map[string]interface{}{})
	}

	if err := saveConfig(); err != nil {
		return fmt.Errorf("failed to save tokens: %w", err)
	}

	fmt.Printf("Login successful! Tokens saved to the %s profile.\n", activeProfile)
	if evidence != nil {
		printSignInEvidence(*evidence)
	}
	printTokenSummary(tokens)
	return nil
}

// generateCodeVerifier creates a random code verifier for PKCE
func generateCodeVerifier() (string, error) {
	// Generate 32 random bytes (will be 43 chars when base64url encoded)
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

// generateCodeChallenge creates a code challenge from the verifier using S256 method
func generateCodeChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func buildAuthUrl(server volvoIdServer, clientId string, redirectUri string, codeChallenge string, scope string, forcePrompt bool) string {
	params := url.Values{
		"client_id":             {clientId},
		"redirect_uri":          {redirectUri},
		"response_type":         {"code"},
		"scope":                 {scope},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	if forcePrompt {
		// Ask for credentials even with an existing Volvo ID browser session.
		// Keycloak then shows a re-login form without the "Remember me" box.
		params.Set("prompt", "login")
	}
	return server.AuthUrl + "?" + params.Encode()
}

func exchangeCodeForToken(server volvoIdServer, code string, clientId string, clientSecret string, redirectUri string, codeVerifier string) (*TokenResponse, error) {
	data := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectUri},
		"code_verifier": {codeVerifier},
	}
	return requestToken(server, data, clientId, clientSecret)
}

func saveTokens(tokens *TokenResponse) {
	now := time.Now()
	viper.Set("token", tokens.AccessToken)
	viper.Set("refreshToken", tokens.RefreshToken)
	viper.Set("tokenExpiresAt", now.Add(time.Duration(tokens.ExpiresIn)*time.Second).Unix())
	if tokens.RefreshExpiresIn > 0 {
		viper.Set("refreshTokenExpiresAt", now.Add(time.Duration(tokens.RefreshExpiresIn)*time.Second).Unix())
	} else {
		viper.Set("refreshTokenExpiresAt", 0)
	}
	viper.Set("scope", tokens.Scope)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", strings.ReplaceAll(url, "&", "^&"))
	}
	if cmd != nil {
		cmd.Start()
	}
}

// openPrivateBrowser opens the URL in a new private window of an installed
// browser, so that no existing Volvo ID session skips the sign-in form.
func openPrivateBrowser(url string) bool {
	type candidate struct {
		name string
		args []string
	}
	var candidates []candidate
	switch runtime.GOOS {
	case "darwin":
		candidates = []candidate{
			{"open", []string{"-na", "Google Chrome", "--args", "--incognito", url}},
			{"open", []string{"-na", "Microsoft Edge", "--args", "--inprivate", url}},
			{"open", []string{"-na", "Firefox", "--args", "--private-window", url}},
		}
	case "linux":
		candidates = []candidate{
			{"google-chrome", []string{"--incognito", url}},
			{"chromium", []string{"--incognito", url}},
			{"firefox", []string{"--private-window", url}},
		}
	case "windows":
		candidates = []candidate{
			{"cmd", []string{"/c", "start", "chrome", "--incognito", url}},
			{"cmd", []string{"/c", "start", "msedge", "--inprivate", url}},
		}
	}
	for _, c := range candidates {
		if err := exec.Command(c.name, c.args...).Run(); err == nil {
			return true
		}
	}
	return false
}

func generateSelfSignedCert(hostname string) (certPem string, keyPem string, err error) {
	// Generate private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate private key: %w", err)
	}

	// Create certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"go-volvo"},
			CommonName:   hostname,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // Valid for 1 year
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname, "localhost"},
	}

	// Create certificate
	certDer, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to create certificate: %w", err)
	}

	// Encode certificate to PEM
	certPemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDer})

	// Encode private key to PEM
	keyDer, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})

	return string(certPemBytes), string(keyPemBytes), nil
}

func getTlsConfig() (*tls.Config, error) {
	certPem := viper.GetString("tlsCert")
	keyPem := viper.GetString("tlsKey")

	// Generate self-signed cert if not configured
	if certPem == "" || keyPem == "" {
		fmt.Println("No TLS certificate configured, generating self-signed certificate...")
		callbackUrl := viper.GetString("callbackUrl")
		if callbackUrl == "" {
			callbackUrl = defaultCallbackUrl
		}
		parsedUrl, _ := url.Parse(callbackUrl)
		hostname := parsedUrl.Hostname()

		var err error
		certPem, keyPem, err = generateSelfSignedCert(hostname)
		if err != nil {
			return nil, err
		}

		// Save generated cert to config
		viper.Set("tlsCert", certPem)
		viper.Set("tlsKey", keyPem)
		if err := saveConfig(); err != nil {
			fmt.Printf("Warning: could not save generated certificate to config: %v\n", err)
		} else {
			fmt.Println("Self-signed certificate saved to config.")
		}
	}

	cert, err := tls.X509KeyPair([]byte(certPem), []byte(keyPem))
	if err != nil {
		return nil, fmt.Errorf("failed to load TLS certificate: %w", err)
	}

	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
}

func init() {
	loginCmd.Flags().BoolVar(&loginOffline, "offline", false, "Also request the offline_access scope (a refresh token not tied to the login session)")
	loginCmd.Flags().StringVar(&loginScope, "scope", "", "Request these scopes this time instead of the saved ones (space separated; see 'go-volvo scopes')")
	loginCmd.Flags().BoolVar(&loginBrowser, "browser", false, "Sign in through go-volvo's own browser window: clears the Volvo ID session first, catches the callback without a local web server, and records the region and the Remember me box")
	loginCmd.Flags().BoolVar(&loginKeepSession, "keep-session", false, "With --browser, keep an existing Volvo ID session, to reproduce a sign-in that skips the form")
	addBrowserFlags(loginCmd.Flags())
	loginCmd.Flags().BoolVar(&loginPrivate, "private", false, "Open the sign-in page in a new private browser window (Chrome, Edge or Firefox), so the Remember me box is shown")
	loginCmd.Flags().BoolVar(&loginForcePrompt, "prompt-login", false, "Always ask for credentials. With an existing Volvo ID browser session this shows a re-login form without the Remember me box; sign out or use a private window to get it")
	rootCmd.AddCommand(loginCmd)
}
