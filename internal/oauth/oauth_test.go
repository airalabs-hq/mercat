package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/oauth"
)

func TestVaultEncryptedRoundTripAndSharedIssuer(t *testing.T) {
	dir := t.TempDir()
	v, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := oauth.TokenRecord{
		ProviderID:   "swiggy_food",
		Issuer:       "https://mcp.swiggy.com/auth",
		AccessToken:  "swig_access_secret_123456",
		RefreshToken: "swig_refresh_secret_987",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
	if err := v.SaveToken(rec); err != nil {
		t.Fatal(err)
	}

	// Verify file permissions are strictly 0600 and plaintext token is NOT written unencrypted.
	encPath := filepath.Join(dir, "vault.json.enc")
	info, err := os.Stat(encPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on vault.json.enc, got %o", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(encPath)
	if strings.Contains(string(raw), "swig_access_secret_123456") {
		t.Fatalf("vault.json.enc must be encrypted at rest")
	}

	// Reopen from disk and check shared Swiggy issuer lookup for sibling endpoint.
	v2, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := v2.GetToken("swiggy_instamart", "https://mcp.swiggy.com/auth")
	if !ok || got.AccessToken != rec.AccessToken {
		t.Fatalf("expected shared issuer lookup for swiggy_instamart, got ok=%v rec=%+v", ok, got)
	}
}

func TestDiscoverRFC9728AndPathInsertionRFC8414(t *testing.T) {
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/food":
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp", resource_metadata="`+base+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(oauth.ProtectedResourceMetadata{
				Resource:             base,
				AuthorizationServers: []string{base + "/auth"},
				ScopesSupported:      []string{"mcp:tools"},
			})
		case "/.well-known/oauth-authorization-server/auth":
			_ = json.NewEncoder(w).Encode(oauth.AuthServerMetadata{
				Issuer:                        base + "/auth",
				AuthorizationEndpoint:         base + "/auth/authorize",
				TokenEndpoint:                 base + "/auth/token",
				RegistrationEndpoint:          base + "/auth/register",
				CodeChallengeMethodsSupported: []string{"S256"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	base = srv.URL

	probe, err := oauth.Discover(context.Background(), srv.Client(), base+"/food")
	if err != nil {
		t.Fatal(err)
	}
	if probe.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", probe.HTTPStatus)
	}
	if probe.AuthServer == nil || probe.AuthServer.TokenEndpoint != base+"/auth/token" {
		t.Fatalf("expected RFC 8414 path-inserted auth server, got %+v", probe.AuthServer)
	}
	if !probe.SupportsPKCES256 || !probe.SupportsDCR {
		t.Fatalf("expected PKCE S256 & DCR true, got %+v", probe)
	}
}

func TestLoopbackPKCEAndBearerAutoRefresh(t *testing.T) {
	var base string
	var issuedCode string
	var savedChallenge string
	var refreshCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource", scope="tools:read"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if auth == "Bearer expired_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if auth == "Bearer fresh_tok_2" || auth == "Bearer initial_tok_1" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(oauth.ProtectedResourceMetadata{
				Resource:             base,
				AuthorizationServers: []string{base},
				ScopesSupported:      []string{"tools:read"},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthServerMetadata{
				Issuer:                        base,
				AuthorizationEndpoint:         base + "/authorize",
				TokenEndpoint:                 base + "/token",
				RegistrationEndpoint:          base + "/register",
				CodeChallengeMethodsSupported: []string{"S256"},
			})
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "dyn_client_1"})
		case "/token":
			_ = r.ParseForm()
			gt := r.FormValue("grant_type")
			if gt == "authorization_code" {
				verifier := r.FormValue("code_verifier")
				sum := sha256.Sum256([]byte(verifier))
				chal := base64.RawURLEncoding.EncodeToString(sum[:])
				if chal != savedChallenge || r.FormValue("code") != issuedCode {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "initial_tok_1",
					"refresh_token": "ref_tok_1",
					"expires_in":    3600,
				})
				return
			}
			if gt == "refresh_token" {
				refreshCalls++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "fresh_tok_2",
					"refresh_token": "ref_tok_2",
					"expires_in":    3600,
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	base = srv.URL

	v, err := oauth.OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	tok, _, err := oauth.ConnectLoopback(context.Background(), v, srv.Client(), oauth.ConnectOptions{
		ProviderID:  "zepto",
		DisplayName: "Zepto",
		Endpoint:    base + "/mcp",
		NoBrowser:   true,
		Timeout:     5 * time.Second,
		OnPrompt: func(authURL string) {
			u, _ := url.Parse(authURL)
			savedChallenge = u.Query().Get("code_challenge")
			issuedCode = "code_xyz"
			cb := u.Query().Get("redirect_uri") + "?code=" + issuedCode + "&state=" + u.Query().Get("state")
			go func() {
				_, _ = http.Get(cb) // Simulate browser redirect to local callback.
			}()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "initial_tok_1" {
		t.Fatalf("unexpected token: %+v", tok)
	}

	// Simulate an expired access token stored in vault; BearerTransport should refresh on 401 and retry.
	tok.AccessToken = "expired_tok"
	_ = v.SaveToken(tok)

	rt := &oauth.BearerTransport{
		Base:       srv.Client().Transport,
		Vault:      v,
		ProviderID: "zepto",
		Endpoint:   base + "/mcp",
		Issuer:     base,
		HTTPClient: srv.Client(),
	}
	hc := &http.Client{Transport: rt, Timeout: 5 * time.Second}
	resp, err := hc.Post(base+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || refreshCalls != 1 {
		t.Fatalf("expected auto-refresh retry 200, status=%d refreshCalls=%d", resp.StatusCode, refreshCalls)
	}
}

func TestVaultCrossProcessSyncAnd401WithoutRefresh(t *testing.T) {
	dir := t.TempDir()
	daemonVault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	cliVault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}

	// CLI saves token -> already-open daemon vault immediately observes it.
	if err := cliVault.SaveToken(oauth.TokenRecord{
		ProviderID:  "zomato",
		Issuer:      "https://mcp-server.zomato.com",
		AccessToken: "z_live_tok_no_refresh",
	}); err != nil {
		t.Fatal(err)
	}
	got, ok := daemonVault.GetToken("zomato", "https://mcp-server.zomato.com")
	if !ok || got.AccessToken != "z_live_tok_no_refresh" {
		t.Fatalf("expected daemon vault to sync CLI token, got ok=%v rec=%+v", ok, got)
	}

	// Upstream 401 with no refresh token must yield a clean AuthRequiredError.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()
	rt := &oauth.BearerTransport{
		Base:       ts.Client().Transport,
		Vault:      daemonVault,
		ProviderID: "zomato",
		Endpoint:   ts.URL,
		Issuer:     "https://mcp-server.zomato.com",
	}
	hc := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	_, err = hc.Get(ts.URL)
	var authErr *oauth.AuthRequiredError
	if !errors.As(err, &authErr) || authErr.ProviderID != "zomato" {
		t.Fatalf("expected AuthRequiredError on 401 without refresh token, got %v", err)
	}

	// CLI deletes token -> daemon vault immediately observes disconnect.
	if err := cliVault.DeleteToken("zomato", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := daemonVault.GetToken("zomato", "https://mcp-server.zomato.com"); ok {
		t.Fatalf("expected daemon vault to sync token deletion from CLI")
	}
}

func TestValidateEndpointURLSecurity(t *testing.T) {
	bad := []struct {
		raw          string
		requireHTTPS bool
	}{
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
		{"http://mcp.swiggy.com/auth", false},
		{"http://evil.example/oauth", false},
		{"http://127.0.0.1:8080/auth", true},
		{"https://", false},
	}
	for _, tc := range bad {
		if err := oauth.ValidateEndpointURL(tc.raw, tc.requireHTTPS); err == nil {
			t.Fatalf("expected ValidateEndpointURL(%q, %v) to fail", tc.raw, tc.requireHTTPS)
		}
	}
	good := []struct {
		raw          string
		requireHTTPS bool
	}{
		{"https://mcp.swiggy.com/auth/authorize", true},
		{"https://auth.zepto.co.in/token", false},
		{"http://127.0.0.1:8080/token", false},
		{"http://localhost:9999/authorize", false},
	}
	for _, tc := range good {
		if err := oauth.ValidateEndpointURL(tc.raw, tc.requireHTTPS); err != nil {
			t.Fatalf("expected ValidateEndpointURL(%q, %v) to pass, got %v", tc.raw, tc.requireHTTPS, err)
		}
	}
}

func TestDeleteProviderTokensAndSharedClientSync(t *testing.T) {
	v, err := oauth.OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const swiggyIssuer = "https://mcp.swiggy.com/auth"
	// Store token under swiggy_instamart ONLY (not swiggy_food), then verify umbrella disconnect removes it.
	if err := v.SaveToken(oauth.TokenRecord{
		ProviderID:   "swiggy_instamart",
		Issuer:       swiggyIssuer,
		AccessToken:  "sw_im_tok",
		RefreshToken: "sw_ref",
		ClientID:     "client_old",
	}); err != nil {
		t.Fatal(err)
	}
	// Saving swiggy_food with rotated ClientID must propagate ClientID to sibling swiggy_instamart.
	if err := v.SaveToken(oauth.TokenRecord{
		ProviderID:   "swiggy_food",
		Issuer:       swiggyIssuer,
		AccessToken:  "sw_food_tok",
		RefreshToken: "sw_ref_2",
		ClientID:     "client_new",
	}); err != nil {
		t.Fatal(err)
	}
	imTok, ok := v.GetToken("swiggy_instamart", swiggyIssuer)
	if !ok || imTok.ClientID != "client_new" || imTok.AccessToken != "sw_food_tok" {
		t.Fatalf("expected shared-issuer ClientID & token sync on swiggy_instamart, got ok=%v tok=%+v", ok, imTok)
	}

	// Delete swiggy_food alone first, then umbrella disconnect swiggy -> must clear swiggy_instamart too!
	if err := v.DeleteProviderTokens("swiggy_food", "", "", false); err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteProviderTokens("swiggy_food", swiggyIssuer, "swiggy_", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := v.GetToken("swiggy_instamart", swiggyIssuer); ok {
		t.Fatalf("expected umbrella swiggy disconnect to clear swiggy_instamart token")
	}
}

func TestStartLoopbackAuthAsync(t *testing.T) {
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(oauth.ProtectedResourceMetadata{
				Resource:             base,
				AuthorizationServers: []string{base},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthServerMetadata{
				Issuer:                        base,
				AuthorizationEndpoint:         base + "/authorize",
				TokenEndpoint:                 base + "/token",
				RegistrationEndpoint:          base + "/register",
				CodeChallengeMethodsSupported: []string{"S256"},
			})
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "async_cli"})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "async_tok_ok", "expires_in": 3600})
		}
	}))
	defer srv.Close()
	base = srv.URL

	v, err := oauth.OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doneHook := make(chan oauth.TokenRecord, 1)
	pa, err := oauth.StartLoopbackAuth(context.Background(), v, srv.Client(), oauth.ConnectOptions{
		ProviderID:  "zomato",
		DisplayName: "Zomato",
		Endpoint:    base + "/mcp",
		NoBrowser:   true,
		Timeout:     5 * time.Second,
		OnComplete: func(tok oauth.TokenRecord, err error) {
			if err == nil {
				doneHook <- tok
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pa.Cancel()
	if !strings.HasPrefix(pa.AuthURL, base+"/authorize?") {
		t.Fatalf("unexpected AuthURL: %s", pa.AuthURL)
	}
	u, _ := url.Parse(pa.AuthURL)
	cbURL := u.Query().Get("redirect_uri") + "?code=c123&state=" + u.Query().Get("state")
	resp, err := http.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	select {
	case tok := <-doneHook:
		if tok.AccessToken != "async_tok_ok" {
			t.Fatalf("unexpected async token: %+v", tok)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for async OnComplete")
	}
}

func TestBearerTransport401AfterRefreshYieldsAuthRequiredError(t *testing.T) {
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			// Reject both original and refreshed token with HTTP 401.
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(oauth.ProtectedResourceMetadata{
				Resource:             base,
				AuthorizationServers: []string{base},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthServerMetadata{
				Issuer:                base,
				AuthorizationEndpoint: base + "/authorize",
				TokenEndpoint:         base + "/token",
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "still_rejected_tok", "refresh_token": "ref_2", "expires_in": 3600})
		}
	}))
	defer srv.Close()
	base = srv.URL

	v, err := oauth.OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = v.SaveToken(oauth.TokenRecord{
		ProviderID:   "zomato",
		Issuer:       base,
		ClientID:     "cli_1",
		AccessToken:  "old_tok",
		RefreshToken: "ref_1",
		ExpiresAt:    time.Now().Add(time.Hour),
	})

	rt := &oauth.BearerTransport{
		Base:       srv.Client().Transport,
		Vault:      v,
		ProviderID: "zomato",
		Endpoint:   base + "/mcp",
		Issuer:     base,
		HTTPClient: srv.Client(),
	}
	hc := &http.Client{Transport: rt, Timeout: 5 * time.Second}
	_, err = hc.Post(base+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	var authErr *oauth.AuthRequiredError
	if !errors.As(err, &authErr) || authErr.ProviderID != "zomato" {
		t.Fatalf("expected *oauth.AuthRequiredError when refreshed token is still rejected with 401, got %v", err)
	}
}

func TestVaultConcurrentFirstBootKeyCreationAndCorruptKeyFailClosed(t *testing.T) {
	dir := t.TempDir()
	const workers = 16
	vaults := make([]*oauth.Vault, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			v, err := oauth.OpenVault(dir)
			if err != nil {
				errs <- err
				return
			}
			vaults[idx] = v
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent OpenVault failed: %v", err)
	}
	if err := vaults[0].SaveToken(oauth.TokenRecord{
		ProviderID:  "zepto",
		AccessToken: "shared_key_token_123456",
		ExpiresAt:   time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < workers; i++ {
		got, ok := vaults[i].GetToken("zepto", "")
		if !ok || got.AccessToken != "shared_key_token_123456" {
			t.Fatalf("worker %d failed to decrypt vault saved by worker 0 (key divergence!): ok=%v rec=%+v", i, ok, got)
		}
	}
	if summaries := vaults[0].ListSummaries(time.Now().UTC()); len(summaries) != 1 || !strings.HasPrefix(summaries[0].TokenPrefix, "shared") {
		t.Fatalf("unexpected ListSummaries: %+v", summaries)
	}

	// Corrupt .vault.key while vault.json.enc exists MUST fail closed (never overwrite key).
	if err := os.WriteFile(filepath.Join(dir, ".vault.key"), []byte("not-a-valid-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := oauth.OpenVault(dir); err == nil {
		t.Fatalf("expected corrupt .vault.key with existing vault.json.enc to fail closed")
	}
}

func TestOAuthSecurityRedirectSSRFCallbackAntiDoSAndMultiHeaderWWWAuth(t *testing.T) {
	// 1. ValidateEndpointURL rejects link-local / cloud metadata / unspecified IPs and allows IPv6 loopback.
	for _, bad := range []string{
		"http://169.254.169.254/latest/meta-data",
		"https://169.254.169.254/token",
		"http://0.0.0.0:8080/oauth",
		"http://[::]:8080/oauth",
	} {
		if err := oauth.ValidateEndpointURL(bad, false); err == nil {
			t.Fatalf("expected ValidateEndpointURL(%q) to fail", bad)
		}
	}
	if err := oauth.ValidateEndpointURL("http://[::1]:8080/mcp", false); err != nil {
		t.Fatalf("expected IPv6 loopback allowed when !requireHTTPS: %v", err)
	}

	// 2. ParseWWWAuthenticate handles multi-challenge headers and escaped quotes.
	hdr := `Basic realm="fallback", Bearer realm="api", resource_metadata="https://mcp.example/.well-known/oauth-protected-resource", scope="read \"orders\""`
	params := oauth.ParseWWWAuthenticate(hdr)
	if params["resource_metadata"] != "https://mcp.example/.well-known/oauth-protected-resource" || params["scope"] != `read "orders"` {
		t.Fatalf("unexpected ParseWWWAuthenticate result: %+v", params)
	}

	// 3. Token & DCR POSTs MUST refuse 307 redirects (no credential forwarding).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()
	if _, err := oauth.RegisterDynamicClient(context.Background(), redirSrv.Client(), redirSrv.URL, redirSrv.URL+"/register", "http://127.0.0.1:9999/cb"); err == nil {
		t.Fatalf("expected RegisterDynamicClient to reject 307 redirect")
	}
	if _, err := oauth.ExchangeCode(context.Background(), redirSrv.Client(), redirSrv.URL+"/token", "cid", "", "code", "http://127.0.0.1:9999/cb", "ver", ""); err == nil {
		t.Fatalf("expected ExchangeCode to reject 307 redirect")
	}

	// 4. Discover rejects redirect to link-local metadata IP AND parses multi-header WWW-Authenticate.
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ssrf":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		case "/mcp":
			w.Header().Add("WWW-Authenticate", `Basic realm="ignored"`)
			w.Header().Add("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource", scope="mcp:read"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(oauth.ProtectedResourceMetadata{
				Resource:             base,
				AuthorizationServers: []string{base},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(oauth.AuthServerMetadata{
				Issuer:                        base,
				AuthorizationEndpoint:         base + "/authorize",
				TokenEndpoint:                 base + "/token",
				RegistrationEndpoint:          base + "/register",
				CodeChallengeMethodsSupported: []string{"S256"},
			})
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "cli_antidos"})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_survived_dos", "expires_in": 3600})
		}
	}))
	defer srv.Close()
	base = srv.URL

	if _, err := oauth.Discover(context.Background(), srv.Client(), base+"/ssrf"); err == nil {
		t.Fatalf("expected Discover to reject redirect to 169.254.169.254")
	}
	probe, err := oauth.Discover(context.Background(), srv.Client(), base+"/mcp")
	if err != nil || probe.ChallengeScope != "mcp:read" || probe.AuthServer == nil {
		t.Fatalf("expected multi-header WWW-Authenticate discovery to succeed, err=%v probe=%+v", err, probe)
	}

	// 5. Loopback /callback anti-DoS: spoofed state mismatch and unauthenticated ?error= MUST NOT abort the real user login!
	v, err := oauth.OpenVault(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pa, err := oauth.StartLoopbackAuth(context.Background(), v, srv.Client(), oauth.ConnectOptions{
		ProviderID:  "zepto",
		DisplayName: "Zepto",
		Endpoint:    base + "/mcp",
		NoBrowser:   true,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pa.Cancel()
	u, _ := url.Parse(pa.AuthURL)
	redir := u.Query().Get("redirect_uri")
	realState := u.Query().Get("state")

	// Attacker hits callback with wrong state and fake error -> both return 400 and leave session alive!
	for _, attack := range []string{
		redir + "?state=attacker_wrong&code=fake",
		redir + "?error=access_denied&error_description=spoofed",
	} {
		resp, gErr := http.Get(attack)
		if gErr != nil {
			t.Fatalf("attack probe failed unexpectedly: %v", gErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", attack, resp.StatusCode)
		}
	}

	// Legitimate user callback with exact state STILL completes login cleanly!
	resp, err := http.Get(redir + "?code=real_code&state=" + realState)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on legitimate callback after spoofed probes, got %d", resp.StatusCode)
	}
	comp := <-pa.Done
	if comp.Err != nil || comp.Token.AccessToken != "tok_survived_dos" {
		t.Fatalf("expected OAuth login to survive spoofed callback probes, got %+v", comp)
	}
}
