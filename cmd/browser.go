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
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
	"github.com/spf13/viper"
)

// go-volvo drives its own Chrome (or Edge, or Brave) window through the Chrome
// DevTools Protocol. Chrome does not allow this for the everyday profile, so
// the window uses a profile of its own that remembers its sign-ins. The user
// always types their own Volvo ID password; go-volvo never fills it in.

var (
	browserPath    string
	browserProfile string
	// browserHeadless is for tests only: the user signs in in a visible window.
	browserHeadless bool
)

// volvoIdHosts are the Volvo ID sign-in services. The Americas sign-in is
// federated from auth.volvocars.com to auth.us.volvocars.com.
var volvoIdHosts = []string{
	"https://auth.volvocars.com",
	"https://auth.us.volvocars.com",
	"https://volvoid.eu.volvocars.com",
}

const americasHost = "auth.us.volvocars.com"

func browserProfileDir() (string, error) {
	if browserProfile != "" {
		return browserProfile, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".go-volvo", "browser"), nil
}

// newBrowser starts a visible browser window with go-volvo's own profile. The
// returned context ends when the user closes the browser.
func newBrowser(parent context.Context) (context.Context, context.CancelFunc, error) {
	dir, err := browserProfileDir()
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", browserHeadless),
		chromedp.UserDataDir(dir),
		chromedp.WindowSize(1100, 900),
	)
	if browserPath != "" {
		opts = append(opts, chromedp.ExecPath(browserPath))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(parent, opts...)
	ctx, cancelCtx := chromedp.NewContext(allocCtx)
	if err := chromedp.Do(ctx); err != nil {
		cancelCtx()
		cancelAlloc()
		return nil, nil, fmt.Errorf("failed to start the browser (install Chrome, or pass --browser-path to Chrome, Edge or Brave): %w", err)
	}
	return ctx, func() { cancelCtx(); cancelAlloc() }, nil
}

// browserClosed returns a channel that closes when the user closes the
// browser window.
func browserClosed(ctx context.Context) <-chan struct{} {
	closed := make(chan struct{})
	go func() {
		chromedp.WaitClosed(ctx)
		close(closed)
	}()
	return closed
}

// clearVolvoIdSession deletes the Volvo ID cookies, so that the sign-in form,
// with its Remember me box, is shown. Other sites keep their cookies, so the
// developer portal stays signed in.
func clearVolvoIdSession(ctx context.Context) (int, error) {
	// Network.getCookies with the host URLs misses cookies with a longer
	// path, such as Keycloak's /realms/volvocars/ session cookies, so read
	// them all and pick the Volvo ID hosts.
	res, err := chromedp.CallBrowser(ctx, storage.GetCookies, storage.GetCookiesParams{})
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, c := range res.Cookies {
		if !isVolvoIdCookie(c.Domain) {
			continue
		}
		_, err := chromedp.Call(ctx, network.DeleteCookies, network.DeleteCookiesParams{Name: c.Name, Domain: c.Domain, Path: c.Path})
		if err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

// isVolvoIdCookie tells whether a cookie belongs to a Volvo ID sign-in host.
// Cookies for all of volvocars.com, like the developer portal's, are kept.
func isVolvoIdCookie(domain string) bool {
	domain = strings.TrimPrefix(domain, ".")
	for _, h := range volvoIdHosts {
		if domain == strings.TrimPrefix(h, "https://") {
			return true
		}
	}
	return false
}

// signInEvidence is what go-volvo saw in the browser during a sign-in. It is
// what the Volvo ID tests need, and is shown by 'status --markdown'.
type signInEvidence struct {
	Hosts            []string
	FormShown        bool
	RememberBoxShown bool
	RememberTicked   bool
	SessionCleared   bool
}

func (e signInEvidence) region() string {
	for _, h := range e.Hosts {
		if h == americasHost {
			return "Americas (federated through " + americasHost + ")"
		}
	}
	return "All other countries"
}

func (e signInEvidence) rememberMe() string {
	switch {
	case !e.FormShown:
		return "no sign-in form (an existing Volvo ID session was reused)"
	case !e.RememberBoxShown:
		return "box not shown"
	case e.RememberTicked:
		return "ticked"
	}
	return "not ticked"
}

func (e signInEvidence) save() {
	viper.Set("signinevidence", map[string]interface{}{
		"hosts":            strings.Join(e.Hosts, " "),
		"formshown":        e.FormShown,
		"rememberboxshown": e.RememberBoxShown,
		"rememberticked":   e.RememberTicked,
		"sessioncleared":   e.SessionCleared,
	})
}

func loadSignInEvidence() (signInEvidence, bool) {
	m, ok := viper.Get("signinevidence").(map[string]interface{})
	if !ok || len(m) == 0 {
		return signInEvidence{}, false
	}
	b := func(key string) bool { v, _ := m[key].(bool); return v }
	return signInEvidence{
		Hosts:            strings.Fields(fmt.Sprint(m["hosts"])),
		FormShown:        b("formshown"),
		RememberBoxShown: b("rememberboxshown"),
		RememberTicked:   b("rememberticked"),
		SessionCleared:   b("sessioncleared"),
	}, true
}

// pageStateScript reports whether the current page is a sign-in form and the
// state of its Remember me box. Keycloak names the box rememberMe; the label
// text is a fallback for other themes.
const pageStateScript = `(() => {
	const boxes = [...document.querySelectorAll('input[type=checkbox]')];
	const label = c => ((c.id || '') + ' ' + (c.name || '') + ' ' +
		((c.closest('label') || {}).innerText || '') + ' ' +
		((c.id && document.querySelector('label[for="' + c.id + '"]')) || {}).innerText || '');
	const box = document.querySelector('#rememberMe, input[name=rememberMe]') ||
		boxes.find(c => /remember/i.test(label(c)));
	return {
		form: !!document.querySelector('input[type=password]'),
		box: !!box,
		ticked: !!(box && box.checked),
	};
})()`

type pageState struct {
	Form   bool `json:"form"`
	Box    bool `json:"box"`
	Ticked bool `json:"ticked"`
}

// browserSignIn opens the authorization URL in go-volvo's browser, catches the
// redirect to the callback URL inside the browser, and returns the code with
// what it saw on the way.
func browserSignIn(authUrl string, redirectUri string, keepSession bool) (string, signInEvidence, error) {
	evidence := signInEvidence{SessionCleared: !keepSession}
	ctx, cancel, err := newBrowser(context.Background())
	if err != nil {
		return "", evidence, err
	}
	defer cancel()

	if !keepSession {
		n, err := clearVolvoIdSession(ctx)
		if err != nil {
			return "", evidence, fmt.Errorf("failed to clear the Volvo ID session: %w", err)
		}
		fmt.Printf("Cleared %d Volvo ID cookies, so the sign-in form and its Remember me box are shown.\n", n)
	} else {
		fmt.Println("Keeping any existing Volvo ID session (--keep-session).")
	}

	var mu sync.Mutex
	hosts := map[string]bool{}
	codeChan := make(chan string, 1)
	errChan := make(chan error, 1)

	err = chromedp.Listen(ctx, func(ev any) {
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			if e.Type != network.ResourceTypeDocument {
				return
			}
			if u, err := url.Parse(e.Request.URL); err == nil && strings.HasSuffix(u.Hostname(), "volvocars.com") {
				mu.Lock()
				hosts[u.Hostname()] = true
				mu.Unlock()
			}
		case *fetch.EventRequestPaused:
			go func() {
				code, oauthErr := callbackResult(e.Request.URL)
				body := "Signed in. You can close this window and return to the terminal."
				if oauthErr != nil {
					body = "Sign-in failed: " + oauthErr.Error() + ". See the terminal."
				}
				_, _ = chromedp.Call(ctx, fetch.FulfillRequest, fetch.FulfillRequestParams{
					RequestID:       e.RequestID,
					ResponseCode:    200,
					ResponseHeaders: []*fetch.HeaderEntry{{Name: "Content-Type", Value: "text/plain; charset=utf-8"}},
					Body:            []byte(body),
				})
				if oauthErr != nil {
					errChan <- oauthErr
				} else {
					codeChan <- code
				}
			}()
		}
	})
	if err != nil {
		return "", evidence, err
	}
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		return "", evidence, err
	}
	_, err = chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{
		Patterns: []*fetch.RequestPattern{{URLPattern: redirectUri + "*", RequestStage: fetch.RequestStageRequest}},
	})
	if err != nil {
		return "", evidence, err
	}
	closed := browserClosed(ctx)

	// Watch the page for the sign-in form until the callback arrives.
	stopWatching := make(chan struct{})
	go func() {
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatching:
				return
			case <-ticker.C:
			}
			evalCtx, cancelEval := context.WithTimeout(ctx, 2*time.Second)
			state, err := chromedp.Run(evalCtx, chromedp.Evaluate[pageState](pageStateScript))
			cancelEval()
			if err != nil {
				continue
			}
			mu.Lock()
			if state.Form {
				evidence.FormShown = true
			}
			if state.Box {
				evidence.RememberBoxShown = true
				evidence.RememberTicked = state.Ticked
			}
			mu.Unlock()
		}
	}()

	go func() {
		if err := chromedp.Do(ctx, chromedp.Navigate(authUrl)); err != nil && ctx.Err() == nil {
			errChan <- err
		}
	}()
	fmt.Println("Sign in with your Volvo ID in the go-volvo browser window. go-volvo never types your password.")
	fmt.Println("Note: this window is under automated control, and Volvo may detect that and refuse or flag the")
	fmt.Println("sign-in (its developer portal already does). If that happens, use 'go-volvo login --private'.")

	var code string
	select {
	case code = <-codeChan:
	case err = <-errChan:
	case <-closed:
		err = fmt.Errorf("the browser was closed before sign-in finished")
	case <-time.After(10 * time.Minute):
		err = fmt.Errorf("timeout waiting for sign-in")
	}
	close(stopWatching)

	mu.Lock()
	defer mu.Unlock()
	for h := range hosts {
		evidence.Hosts = append(evidence.Hosts, h)
	}
	sort.Strings(evidence.Hosts)
	if err == nil {
		// Let the browser show the result page before it closes.
		time.Sleep(time.Second)
	}
	return code, evidence, err
}

// callbackResult reads the authorization code, or the error, from the URL
// Volvo ID redirected to.
func callbackResult(callback string) (string, error) {
	u, err := url.Parse(callback)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if oauthErr := q.Get("error"); oauthErr != "" {
		return "", fmt.Errorf("authorization failed: %s: %s", oauthErr, q.Get("error_description"))
	}
	if code := q.Get("code"); code != "" {
		return code, nil
	}
	return "", fmt.Errorf("no authorization code received")
}

func printSignInEvidence(e signInEvidence) {
	fmt.Printf("Region:       %s\n", e.region())
	fmt.Printf("Sign-in form: %t\n", e.FormShown)
	fmt.Printf("Remember me:  %s\n", e.rememberMe())
	if len(e.Hosts) > 0 {
		fmt.Printf("Visited:      %s\n", strings.Join(e.Hosts, ", "))
	}
}

func addBrowserFlags(flags interface {
	StringVar(*string, string, string, string)
}) {
	flags.StringVar(&browserPath, "browser-path", "", "Path to Chrome, Edge or Brave (default: find Chrome)")
	flags.StringVar(&browserProfile, "browser-profile", "", "Profile folder for go-volvo's browser (default ~/.go-volvo/browser)")
}
