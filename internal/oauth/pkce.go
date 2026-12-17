package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// AuthRequiredError signals that a provider needs authentication (OAuth connect or adapter token).
type AuthRequiredError struct {
	ProviderID string
	Endpoint   string
	Reason     string
	Hint       string
}

func (e *AuthRequiredError) Error() string {
	if strings.TrimSpace(e.Hint) != "" {
		return fmt.Sprintf("provider %s requires authentication (%s); %s", e.ProviderID, e.Reason, strings.TrimSpace(e.Hint))
	}
	return fmt.Sprintf("provider %s requires OAuth authentication (%s); call mercat_status(connect=%q, force=true) or run: mercat connect %s", e.ProviderID, e.Reason, e.ProviderID, e.ProviderID)
}

// PKCEPair holds a generated RFC 7636 S256 verifier and challenge.
type PKCEPair struct {
	Verifier  string
	Challenge string
}

// GeneratePKCE generates an S256 PKCE verifier/challenge pair.
func GeneratePKCE() (PKCEPair, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return PKCEPair{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return PKCEPair{Verifier: verifier, Challenge: challenge}, nil
}

// RandomState returns a 32-byte URL-safe OAuth CSRF state parameter.
func RandomState() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RegisterDynamicClient performs RFC 7591 dynamic client registration on registrationEndpoint.
func RegisterDynamicClient(ctx context.Context, httpClient *http.Client, issuer, registrationEndpoint, redirectURI string) (ClientRegistration, error) {
	if strings.TrimSpace(registrationEndpoint) == "" {
		return ClientRegistration{}, errors.New("authorization server does not advertise registration_endpoint; pass --client-id")
	}
	requireHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(issuer)), "https://") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(registrationEndpoint)), "https://")
	if err := ValidateEndpointURL(registrationEndpoint, requireHTTPS); err != nil {
		return ClientRegistration{}, err
	}
	safeClient := safeOAuthHTTPClient(httpClient, requireHTTPS, false)
	payload := map[string]any{
		"client_name":                "mercat",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registrationEndpoint, bytes.NewReader(b))
	if err != nil {
		return ClientRegistration{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := safeClient.Do(req)
	if err != nil {
		return ClientRegistration{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ClientRegistration{}, fmt.Errorf("dynamic client registration HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return ClientRegistration{}, fmt.Errorf("decode client registration: %w", err)
	}
	if strings.TrimSpace(out.ClientID) == "" {
		return ClientRegistration{}, errors.New("dynamic client registration returned empty client_id")
	}
	return ClientRegistration{
		Issuer:       issuer,
		ClientID:     out.ClientID,
		ClientSecret: out.ClientSecret,
		RedirectURI:  redirectURI,
	}, nil
}

// BuildAuthorizeURL constructs an OAuth 2.1 authorization URL with S256 PKCE and optional RFC 8707 resource.
func BuildAuthorizeURL(authEndpoint, clientID, redirectURI, state, challenge, scope, resource string) (string, error) {
	u, err := url.Parse(authEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if strings.TrimSpace(scope) != "" {
		q.Set("scope", strings.TrimSpace(scope))
	}
	if strings.TrimSpace(resource) != "" {
		q.Set("resource", strings.TrimSpace(resource))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// ExchangeCode exchanges an authorization code + PKCE verifier for tokens at tokenEndpoint.
func ExchangeCode(ctx context.Context, httpClient *http.Client, tokenEndpoint, clientID, clientSecret, code, redirectURI, verifier, resource string) (TokenRecord, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	if strings.TrimSpace(clientSecret) != "" {
		form.Set("client_secret", clientSecret)
	}
	if strings.TrimSpace(resource) != "" {
		form.Set("resource", resource)
	}
	return postTokenForm(ctx, httpClient, tokenEndpoint, form)
}

// RefreshAccessToken exchanges a refresh token for a fresh access token.
func RefreshAccessToken(ctx context.Context, httpClient *http.Client, tokenEndpoint, clientID, clientSecret, refreshToken, resource string) (TokenRecord, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	if strings.TrimSpace(refreshToken) == "" {
		return TokenRecord{}, errors.New("no refresh token available")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", clientID)
	if strings.TrimSpace(clientSecret) != "" {
		form.Set("client_secret", clientSecret)
	}
	if strings.TrimSpace(resource) != "" {
		form.Set("resource", resource)
	}
	rec, err := postTokenForm(ctx, httpClient, tokenEndpoint, form)
	if err != nil {
		return TokenRecord{}, err
	}
	if rec.RefreshToken == "" {
		rec.RefreshToken = refreshToken
	}
	return rec, nil
}

func postTokenForm(ctx context.Context, httpClient *http.Client, tokenEndpoint string, form url.Values) (TokenRecord, error) {
	requireHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(tokenEndpoint)), "https://")
	if err := ValidateEndpointURL(tokenEndpoint, requireHTTPS); err != nil {
		return TokenRecord{}, err
	}
	safeClient := safeOAuthHTTPClient(httpClient, requireHTTPS, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenRecord{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := safeClient.Do(req)
	if err != nil {
		return TokenRecord{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	var tr tokenResponse
	_ = json.Unmarshal(raw, &tr)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tr.Error != "" {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg += ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return TokenRecord{}, fmt.Errorf("token endpoint error: %s", msg)
	}
	if strings.TrimSpace(tr.AccessToken) == "" {
		return TokenRecord{}, errors.New("token endpoint returned empty access_token")
	}
	var exp time.Time
	if tr.ExpiresIn > 0 {
		exp = time.Now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second)
	}
	tt := tr.TokenType
	if tt == "" {
		tt = "Bearer"
	}
	return TokenRecord{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		TokenType:    tt,
		Scope:        tr.Scope,
		ExpiresAt:    exp,
	}, nil
}

// ConnectOptions configures the OAuth 2.1 loopback flow for a provider.
type ConnectOptions struct {
	ProviderID   string
	DisplayName  string
	Endpoint     string
	ClientID     string
	ClientSecret string
	Scopes       []string
	NoBrowser    bool
	Timeout      time.Duration
	OnPrompt     func(authURL string)
	OnComplete   func(tok TokenRecord, err error)
}

// AuthCompletion conveys the outcome of an async loopback OAuth login.
type AuthCompletion struct {
	Token TokenRecord
	Err   error
}

// PendingAuth represents an active non-blocking loopback OAuth 2.1 PKCE session.
type PendingAuth struct {
	ProviderID  string
	DisplayName string
	AuthURL     string
	RedirectURI string
	Probe       *ProbeResult
	ExpiresAt   time.Time
	Done        <-chan AuthCompletion
	Cancel      func()
}

// StartLoopbackAuth initiates an async RFC 9728/8414/7591 + PKCE OAuth 2.1 loopback session and returns immediately with the AuthURL.
// Used both by blocking CLI `mercat connect <provider>` and non-blocking MCP-initiated OAuth inside `mercat serve`.
func StartLoopbackAuth(ctx context.Context, vault *Vault, httpClient *http.Client, opts ConnectOptions) (*PendingAuth, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	probe, err := Discover(ctx, httpClient, opts.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("oauth discovery failed: %w", err)
	}
	if probe.AuthServer == nil {
		return nil, fmt.Errorf("no OAuth authorization server metadata advertised at %s", opts.Endpoint)
	}

	issuer := probe.AuthServer.Issuer
	clientID := strings.TrimSpace(opts.ClientID)
	clientSecret := strings.TrimSpace(opts.ClientSecret)

	// Try reusing a cached loopback redirect port first so RFC 7591 client registrations can be reused cleanly.
	var ln net.Listener
	if existing, ok := vault.GetClient(issuer); ok && existing.ClientID != "" && existing.RedirectURI != "" {
		if u, uErr := url.Parse(existing.RedirectURI); uErr == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") && u.Port() != "" {
			if tryLn, lErr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", u.Port())); lErr == nil {
				ln = tryLn
			}
		}
	}
	if ln == nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("listen loopback callback: %w", err)
		}
	}
	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())

	cleanupLn := true
	defer func() {
		if cleanupLn {
			_ = ln.Close()
		}
	}()

	if clientID == "" {
		if existing, ok := vault.GetClient(issuer); ok && existing.ClientID != "" && (existing.RedirectURI == "" || existing.RedirectURI == redirectURI) {
			clientID = existing.ClientID
			clientSecret = existing.ClientSecret
		}
		if clientID == "" {
			reg, err := RegisterDynamicClient(ctx, httpClient, issuer, probe.AuthServer.RegistrationEndpoint, redirectURI)
			if err != nil {
				return nil, err
			}
			_ = vault.SaveClient(reg)
			clientID = reg.ClientID
			clientSecret = reg.ClientSecret
		}
	}

	pkce, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}
	state, err := RandomState()
	if err != nil {
		return nil, err
	}

	scopeStr := strings.Join(opts.Scopes, " ")
	if scopeStr == "" && probe.ProtectedResource != nil && len(probe.ProtectedResource.ScopesSupported) > 0 {
		scopeStr = strings.Join(probe.ProtectedResource.ScopesSupported, " ")
	}
	if scopeStr == "" && probe.ChallengeScope != "" {
		scopeStr = probe.ChallengeScope
	}
	resource := ""
	if probe.ProtectedResource != nil {
		resource = probe.ProtectedResource.Resource
	}

	authURL, err := BuildAuthorizeURL(probe.AuthServer.AuthorizationEndpoint, clientID, redirectURI, state, pkce.Challenge, scopeStr, resource)
	if err != nil {
		return nil, err
	}
	requireHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(opts.Endpoint)), "https://")
	if err := ValidateEndpointURL(authURL, requireHTTPS); err != nil {
		return nil, err
	}

	type cbResult struct {
		code string
		err  error
	}
	cbCh := make(chan cbResult, 1)
	deliver := func(res cbResult) {
		select {
		case cbCh <- res:
		default:
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// Validate CSRF state FIRST and never terminate the pending login on mismatched/unauthenticated requests (anti-DoS).
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, callbackHTML(opts.DisplayName, false, "State mismatch (ignored; retry login from original link)"))
			return
		}
		if errMsg := q.Get("error"); errMsg != "" {
			desc := q.Get("error_description")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, callbackHTML(opts.DisplayName, false, errMsg+" "+desc))
			deliver(cbResult{err: fmt.Errorf("oauth denied: %s %s", errMsg, desc)})
			return
		}
		code := q.Get("code")
		if code == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, callbackHTML(opts.DisplayName, false, "Missing authorization code"))
			deliver(cbResult{err: errors.New("missing authorization code")})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, callbackHTML(opts.DisplayName, true, "You may close this tab and return to mercat."))
		deliver(cbResult{code: code})
	})

	cleanupLn = false
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	waitCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	doneCh := make(chan AuthCompletion, 1)
	expiresAt := time.Now().UTC().Add(opts.Timeout)

	go func() {
		defer cancel()
		defer func() {
			sCtx, sc := context.WithTimeout(context.Background(), 2*time.Second)
			defer sc()
			_ = srv.Shutdown(sCtx)
			_ = ln.Close()
		}()

		var completion AuthCompletion
		select {
		case <-waitCtx.Done():
			completion.Err = fmt.Errorf("oauth login timed out waiting for loopback callback (%v)", waitCtx.Err())
		case res := <-cbCh:
			if res.err != nil {
				completion.Err = res.err
			} else {
				exCtx, exCancel := context.WithTimeout(context.Background(), 20*time.Second)
				tok, exErr := ExchangeCode(exCtx, httpClient, probe.AuthServer.TokenEndpoint, clientID, clientSecret, res.code, redirectURI, pkce.Verifier, resource)
				exCancel()
				if exErr != nil {
					completion.Err = exErr
				} else {
					tok.ProviderID = opts.ProviderID
					tok.Issuer = issuer
					tok.Resource = resource
					tok.ClientID = clientID
					tok.ClientSecret = clientSecret
					if sErr := vault.SaveToken(tok); sErr != nil {
						completion.Err = sErr
					} else {
						completion.Token = tok
					}
				}
			}
		}
		if opts.OnComplete != nil {
			opts.OnComplete(completion.Token, completion.Err)
		}
		doneCh <- completion
		close(doneCh)
	}()

	if opts.OnPrompt != nil {
		opts.OnPrompt(authURL)
	}
	if !opts.NoBrowser {
		_ = openBrowser(authURL)
	}

	return &PendingAuth{
		ProviderID:  opts.ProviderID,
		DisplayName: opts.DisplayName,
		AuthURL:     authURL,
		RedirectURI: redirectURI,
		Probe:       probe,
		ExpiresAt:   expiresAt,
		Done:        doneCh,
		Cancel:      cancel,
	}, nil
}

// ConnectLoopback runs standard RFC 9728/8414/7591 + PKCE OAuth 2.1 loopback authentication and stores tokens in vault.
func ConnectLoopback(ctx context.Context, vault *Vault, httpClient *http.Client, opts ConnectOptions) (TokenRecord, *ProbeResult, error) {
	pending, err := StartLoopbackAuth(ctx, vault, httpClient, opts)
	if err != nil {
		return TokenRecord{}, nil, err
	}
	res := <-pending.Done
	return res.Token, pending.Probe, res.Err
}

func openBrowser(rawURL string) error {
	if err := ValidateEndpointURL(rawURL, false); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", rawURL).Start()
	case "linux":
		return exec.Command("xdg-open", rawURL).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	default:
		return nil
	}
}

func callbackHTML(provider string, ok bool, msg string) string {
	title := "Connected to mercat"
	badge := "VERIFIED"
	if !ok {
		title = "Connection failed"
		badge = "ERROR"
	}
	name := html.EscapeString(provider)
	if name == "" {
		name = "provider"
	}
	return fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><title>%s</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#F5F6F8;color:#101114;font-family:-apple-system,BlinkMacSystemFont,'Helvetica Neue',sans-serif}
@media(prefers-color-scheme:dark){body{background:#090A0C;color:#F7F8FA}.card{background:#121419;border-color:rgba(255,255,255,.12)}.tray{background:#0B0C0F}}
.card{width:min(420px,90vw);padding:10px;border-radius:28px;background:#fff;border:1px solid rgba(16,17,20,.1)}
.tray{padding:24px;border-radius:18px;background:#F4F5F7}
.meta{font:600 11px/1.2 'SF Mono',Menlo,monospace;letter-spacing:.08em;opacity:.65}
h1{margin:10px 0 8px;font:600 22px/1.25 sans-serif;letter-spacing:-.02em}
p{margin:0;font-size:14px;line-height:1.5;opacity:.8}
</style></head><body><div class="card"><div class="tray"><div class="meta">MERCAT · %s</div><h1>%s</h1><p>%s: %s</p></div></div></body></html>`,
		html.EscapeString(title), badge, html.EscapeString(title), name, html.EscapeString(msg))
}

// BearerTransport injects OAuth Bearer tokens from Vault (or in-memory StaticToken for pluggable adapters) and refreshes expired tokens on 401.
type BearerTransport struct {
	Base         http.RoundTripper
	Vault        *Vault
	ProviderID   string
	Endpoint     string
	Issuer       string
	OptionalAuth bool
	StaticToken  string
	AuthHint     string
	HTTPClient   *http.Client

	mu sync.Mutex
}

func (t *BearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	staticMode := t.OptionalAuth || strings.TrimSpace(t.StaticToken) != ""
	var (
		tok TokenRecord
		ok  bool
	)
	if staticMode {
		tok.AccessToken = strings.TrimSpace(t.StaticToken)
		ok = tok.AccessToken != ""
	} else {
		if t.Vault != nil {
			tok, ok = t.Vault.GetToken(t.ProviderID, t.Issuer)
		}
		if !ok {
			reason := "not connected"
			if t.Vault == nil {
				reason = "no token vault"
			}
			return nil, &AuthRequiredError{ProviderID: t.ProviderID, Endpoint: t.Endpoint, Reason: reason, Hint: t.AuthHint}
		}
		if tok.IsExpired(time.Now().UTC(), 45*time.Second) && tok.RefreshToken != "" {
			if refreshed, err := t.refreshOnce(req.Context(), tok); err == nil {
				tok = refreshed
			}
		}
	}

	var bodyCopy []byte
	if req.Body != nil {
		const maxBearerBodyBytes = 16 << 20
		var err error
		bodyCopy, err = io.ReadAll(io.LimitReader(req.Body, maxBearerBodyBytes+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(bodyCopy) > maxBearerBodyBytes {
			return nil, fmt.Errorf("request body exceeds %d byte limit", maxBearerBodyBytes)
		}
	}

	send := func(accessToken string) (*http.Response, error) {
		r2 := req.Clone(req.Context())
		if bodyCopy != nil {
			r2.Body = io.NopCloser(bytes.NewReader(bodyCopy))
			r2.ContentLength = int64(len(bodyCopy))
		}
		if strings.TrimSpace(accessToken) != "" {
			r2.Header.Set("Authorization", "Bearer "+accessToken)
		}
		return base.RoundTrip(r2)
	}

	resp, err := send(tok.AccessToken)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		if staticMode || tok.RefreshToken == "" {
			reason := "access token rejected (HTTP 401)"
			if staticMode {
				reason = "adapter rejected credentials (HTTP 401)"
			}
			return nil, &AuthRequiredError{ProviderID: t.ProviderID, Endpoint: t.Endpoint, Reason: reason, Hint: t.AuthHint}
		}
		refreshed, rErr := t.refreshOnce(req.Context(), tok)
		if rErr != nil {
			return nil, &AuthRequiredError{ProviderID: t.ProviderID, Endpoint: t.Endpoint, Reason: "token expired and refresh failed", Hint: t.AuthHint}
		}
		resp2, err2 := send(refreshed.AccessToken)
		if err2 != nil {
			return nil, err2
		}
		if resp2.StatusCode == http.StatusUnauthorized {
			_ = resp2.Body.Close()
			return nil, &AuthRequiredError{ProviderID: t.ProviderID, Endpoint: t.Endpoint, Reason: "refreshed access token rejected (HTTP 401)", Hint: t.AuthHint}
		}
		return resp2, nil
	}
	return resp, nil
}

func (t *BearerTransport) refreshOnce(ctx context.Context, current TokenRecord) (TokenRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if latest, ok := t.Vault.GetToken(t.ProviderID, t.Issuer); ok && !latest.IsExpired(time.Now().UTC(), 45*time.Second) && latest.AccessToken != current.AccessToken {
		return latest, nil
	}
	hc := t.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 12 * time.Second}
	}
	probe, err := Discover(ctx, hc, t.Endpoint)
	if err != nil || probe.AuthServer == nil {
		return TokenRecord{}, fmt.Errorf("discovery failed during refresh: %v", err)
	}
	clientID := current.ClientID
	clientSecret := current.ClientSecret
	if clientID == "" {
		if reg, ok := t.Vault.GetClient(current.Issuer); ok {
			clientID = reg.ClientID
			if clientSecret == "" {
				clientSecret = reg.ClientSecret
			}
		} else if reg, ok := t.Vault.GetClient(probe.AuthServer.Issuer); ok {
			clientID = reg.ClientID
			if clientSecret == "" {
				clientSecret = reg.ClientSecret
			}
		}
	}
	fresh, err := RefreshAccessToken(ctx, hc, probe.AuthServer.TokenEndpoint, clientID, clientSecret, current.RefreshToken, current.Resource)
	if err != nil {
		return TokenRecord{}, err
	}
	fresh.ProviderID = t.ProviderID
	fresh.Issuer = current.Issuer
	if fresh.Issuer == "" {
		fresh.Issuer = probe.AuthServer.Issuer
	}
	fresh.Resource = current.Resource
	fresh.ClientID = clientID
	fresh.ClientSecret = clientSecret
	if err := t.Vault.SaveToken(fresh); err != nil {
		return TokenRecord{}, err
	}
	return fresh, nil
}
