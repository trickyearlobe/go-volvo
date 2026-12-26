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
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

// fakeSignIn serves a sign-in form like Keycloak's. Its script ticks the
// Remember me box and then "signs in" by redirecting to the callback URL.
func fakeSignIn(t *testing.T, redirectUri string, withBox bool) *httptest.Server {
	box := ""
	tick := ""
	if withBox {
		box = `<input type="checkbox" id="rememberMe" name="rememberMe"><label for="rememberMe">Remember me</label>`
		tick = `document.getElementById('rememberMe').checked = true;`
	}
	page := fmt.Sprintf(`<!doctype html><form><input name="username"><input type="password" name="password">%s</form>
<script>%s setTimeout(() => { location.href = %q + '?code=test-code&state=s'; }, 1500);</script>`, box, tick, redirectUri)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(page))
	}))
}

func requireChrome(t *testing.T) {
	t.Helper()
	for _, name := range []string{"google-chrome", "chromium", "chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"} {
		if _, err := exec.LookPath(name); err == nil {
			return
		}
	}
	t.Skip("Chrome not found")
}

func TestBrowserSignInCatchesCallbackAndRememberMe(t *testing.T) {
	requireChrome(t)
	browserHeadless = true
	browserProfile = t.TempDir()
	defer func() { browserHeadless = false; browserProfile = "" }()

	redirectUri := "https://localhost:18089/callback"
	for _, withBox := range []bool{true, false} {
		ts := fakeSignIn(t, redirectUri, withBox)
		code, evidence, err := browserSignIn(ts.URL, redirectUri, false)
		ts.Close()
		if err != nil {
			t.Fatalf("withBox=%t: %v", withBox, err)
		}
		if code != "test-code" {
			t.Errorf("withBox=%t: code = %q", withBox, code)
		}
		if !evidence.FormShown || !evidence.SessionCleared {
			t.Errorf("withBox=%t: evidence = %+v", withBox, evidence)
		}
		want := "box not shown"
		if withBox {
			want = "ticked"
		}
		if got := evidence.rememberMe(); got != want {
			t.Errorf("withBox=%t: rememberMe() = %q, want %q", withBox, got, want)
		}
		if evidence.region() != "All other countries" {
			t.Errorf("region = %q", evidence.region())
		}
	}
}

func TestSignInEvidenceRegion(t *testing.T) {
	e := signInEvidence{Hosts: []string{"auth.us.volvocars.com", "auth.volvocars.com"}, FormShown: true}
	if e.region() != "Americas (federated through auth.us.volvocars.com)" {
		t.Errorf("region = %q", e.region())
	}
	if (signInEvidence{}).rememberMe() != "no sign-in form (an existing Volvo ID session was reused)" {
		t.Error("unexpected rememberMe for no form")
	}
}

func TestCallbackResult(t *testing.T) {
	if code, err := callbackResult("https://localhost:8089/callback?code=abc&state=x"); err != nil || code != "abc" {
		t.Errorf("code = %q, err = %v", code, err)
	}
	if _, err := callbackResult("https://localhost:8089/callback?error=invalid_scope&error_description=Invalid"); err == nil {
		t.Error("expected an error")
	}
}

func TestClearVolvoIdSessionDeletesRealmPathCookies(t *testing.T) {
	requireChrome(t)
	browserHeadless = true
	browserProfile = t.TempDir()
	defer func() { browserHeadless = false; browserProfile = "" }()

	ctx, cancel, err := newBrowser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	secure := true
	cookies := []network.SetCookieParams{
		{Name: "KEYCLOAK_IDENTITY", Value: "x", Domain: "auth.volvocars.com", Path: "/realms/volvocars/", Secure: &secure},
		{Name: "AUTH_SESSION_ID", Value: "x", Domain: "auth.us.volvocars.com", Path: "/realms/volvocars/", Secure: &secure},
		{Name: "portal", Value: "x", Domain: ".volvocars.com", Path: "/", Secure: &secure},
		{Name: "other", Value: "x", Domain: "developer.volvocars.com", Path: "/", Secure: &secure},
	}
	for _, c := range cookies {
		if _, err := chromedp.Call(ctx, network.SetCookie, c); err != nil {
			t.Fatal(err)
		}
	}

	n, err := clearVolvoIdSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("deleted %d cookies, want 2", n)
	}
	res, err := chromedp.CallBrowser(ctx, storage.GetCookies, storage.GetCookiesParams{})
	if err != nil {
		t.Fatal(err)
	}
	left := map[string]bool{}
	for _, c := range res.Cookies {
		left[c.Name] = true
	}
	if left["KEYCLOAK_IDENTITY"] || left["AUTH_SESSION_ID"] || !left["portal"] || !left["other"] {
		t.Errorf("cookies left: %v", left)
	}
}
