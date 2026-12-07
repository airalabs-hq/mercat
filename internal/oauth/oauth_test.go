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
