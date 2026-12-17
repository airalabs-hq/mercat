package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/airalabs-hq/mercat/internal/version"
)

// ProtectedResourceMetadata represents RFC 9728 OAuth Protected Resource metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// AuthServerMetadata represents RFC 8414 OAuth Authorization Server metadata.
type AuthServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	JWKSUri                           string   `json:"jwks_uri,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
}

// ProbeResult captures live standard RFC 9728 / RFC 8414 & MCP initialize probe metadata.
type ProbeResult struct {
	Endpoint          string                     `json:"endpoint"`
	HTTPStatus        int                        `json:"http_status"`
	WWWAuthenticate   string                     `json:"www_authenticate,omitempty"`
	ResourceMetadata  string                     `json:"resource_metadata_url,omitempty"`
	ChallengeScope    string                     `json:"challenge_scope,omitempty"`
	ProtectedResource *ProtectedResourceMetadata `json:"protected_resource,omitempty"`
	AuthServer        *AuthServerMetadata        `json:"auth_server,omitempty"`
	SupportsPKCES256  bool                       `json:"supports_pkce_s256"`
	SupportsDCR       bool                       `json:"supports_dcr"`
	DiscoveryError    string                     `json:"discovery_error,omitempty"`
}

// ParseWWWAuthenticate extracts key="value" parameters from a Bearer challenge inside one or more WWW-Authenticate headers.
// Handles multi-challenge headers (e.g. `Basic realm="x", Bearer resource_metadata="..."`) and backslash-escaped quotes.
func ParseWWWAuthenticate(header string) map[string]string {
	out := make(map[string]string)
	s := strings.TrimSpace(header)
	if s == "" {
		return out
	}

	// Locate the Bearer scheme challenge if multiple schemes appear in the same header.
	s = extractBearerChallenge(s)
	if s == "" {
		return out
	}

	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		keyStart := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != ',' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(s[keyStart:i]))
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			// Reached a new auth-scheme token (no '=' after token); stop parsing Bearer params.
			break
		}
		i++ // skip '='
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		var val string
		if i < len(s) && s[i] == '"' {
			i++ // skip opening quote
			var b strings.Builder
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			val = b.String()
		} else {
			valStart := i
			for i < len(s) && s[i] != ',' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = strings.TrimSpace(s[valStart:i])
		}
		if key != "" && val != "" {
			out[key] = val
		}
	}
	return out
}

func extractBearerChallenge(header string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(header); i++ {
		c := header[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		// Match case-insensitive "Bearer" preceded by start-of-string, whitespace, or comma, and followed by whitespace.
		if i+6 < len(header) && strings.EqualFold(header[i:i+6], "Bearer") {
			prevOK := i == 0 || header[i-1] == ',' || header[i-1] == ' ' || header[i-1] == '\t'
			nextOK := header[i+6] == ' ' || header[i+6] == '\t'
			if prevOK && nextOK {
				return strings.TrimSpace(header[i+6:])
			}
		}
	}
	// If no explicit scheme prefix was present (e.g. bare key="value" caller), treat input as raw params unless another scheme precedes it.
	if idx := strings.IndexByte(header, '='); idx > 0 {
		firstWord := strings.TrimSpace(header[:idx])
		if !strings.ContainsAny(firstWord, " \t") {
			return header
		}
	}
	return ""
}

// ValidateEndpointURL enforces safe HTTP(S) schemes, blocks link-local/metadata/unspecified IPs, and prevents HTTPS->HTTP downgrades.
// Loopback hosts (127.0.0.0/8, localhost, ::1) may use http:// unless requireHTTPS is set; all remote hosts must use https://.
func ValidateEndpointURL(raw string, requireHTTPS bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid endpoint URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("invalid endpoint URL %q: empty host", raw)
	}
	isLoopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("refusing link-local or unspecified IP in OAuth URL %q", raw)
		}
		isLoopback = ip.IsLoopback()
	}
	switch scheme {
	case "https":
		return nil
	case "http":
		if requireHTTPS {
			return fmt.Errorf("refusing non-HTTPS OAuth URL %q for HTTPS resource", raw)
		}
		if !isLoopback {
			return fmt.Errorf("refusing insecure remote HTTP OAuth URL %q (HTTPS required)", raw)
		}
		return nil
	default:
		return fmt.Errorf("refusing disallowed URL scheme %q in %q", scheme, raw)
	}
}

// safeOAuthHTTPClient clones base with strict CheckRedirect enforcement to prevent HTTPS->HTTP downgrades and SSRF pivots.
func safeOAuthHTTPClient(base *http.Client, requireHTTPS bool, allowRedirects bool) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: 12 * time.Second}
	}
	clone := *base
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !allowRedirects {
			return fmt.Errorf("refusing HTTP redirect on OAuth credential endpoint to %s", req.URL.Redacted())
		}
		if len(via) >= 5 {
			return errors.New("stopped after 5 OAuth discovery redirects")
		}
		prev := via[len(via)-1]
		hopRequireHTTPS := requireHTTPS || strings.EqualFold(prev.URL.Scheme, "https")
		if err := ValidateEndpointURL(req.URL.String(), hopRequireHTTPS); err != nil {
			return fmt.Errorf("unsafe redirect target: %w", err)
		}
		// Never forward Authorization across different origins on redirects.
		if !strings.EqualFold(req.URL.Host, prev.URL.Host) {
			req.Header.Del("Authorization")
		}
		return nil
	}
	return &clone
}

// Discover performs standard read-only RFC 9728 + RFC 8414 OAuth discovery for an MCP endpoint.
func Discover(ctx context.Context, httpClient *http.Client, mcpEndpoint string) (*ProbeResult, error) {
	if err := ValidateEndpointURL(mcpEndpoint, false); err != nil {
		return nil, err
	}
	requireHTTPS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(mcpEndpoint)), "https://")
	safeClient := safeOAuthHTTPClient(httpClient, requireHTTPS, true)
	res := &ProbeResult{Endpoint: mcpEndpoint}

	// Step 1: Standard unauthenticated MCP initialize probe to inspect WWW-Authenticate challenge.
	initBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "mercat", "version": version.Version},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpEndpoint, bytes.NewReader(initBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := safeClient.Do(req)
	if err != nil {
		res.DiscoveryError = err.Error()
		return res, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	wwwVals := resp.Header.Values("WWW-Authenticate")
	res.WWWAuthenticate = strings.Join(wwwVals, ", ")
	params := make(map[string]string)
	for _, h := range wwwVals {
		for k, v := range ParseWWWAuthenticate(h) {
			if _, exists := params[k]; !exists {
				params[k] = v
			}
		}
	}
	if rm := strings.TrimSpace(params["resource_metadata"]); rm != "" && ValidateEndpointURL(rm, requireHTTPS) == nil {
		res.ResourceMetadata = rm
	}
	res.ChallengeScope = params["scope"]

	// Step 2: Fetch Protected Resource Metadata (RFC 9728).
	prmCandidates := protectedResourceCandidates(mcpEndpoint, res.ResourceMetadata)
	for _, u := range prmCandidates {
		if ValidateEndpointURL(u, requireHTTPS) != nil {
			continue
		}
		var prm ProtectedResourceMetadata
		if fetchJSON(ctx, safeClient, u, &prm) == nil && (prm.Resource != "" || len(prm.AuthorizationServers) > 0) {
			res.ProtectedResource = &prm
			if res.ResourceMetadata == "" {
				res.ResourceMetadata = u
			}
			break
		}
	}

	// Step 3: Fetch Authorization Server Metadata (RFC 8414, including path-insertion for issuers like mcp.swiggy.com/auth).
	var issuerBase string
	if res.ProtectedResource != nil && len(res.ProtectedResource.AuthorizationServers) > 0 {
		for _, cand := range res.ProtectedResource.AuthorizationServers {
			if ValidateEndpointURL(cand, requireHTTPS) == nil {
				issuerBase = cand
				break
			}
		}
	}
	if issuerBase == "" {
		if u, err := url.Parse(mcpEndpoint); err == nil {
			issuerBase = u.Scheme + "://" + u.Host
		}
	}

	for _, u := range authServerCandidates(issuerBase) {
		if ValidateEndpointURL(u, requireHTTPS) != nil {
			continue
		}
		var asm AuthServerMetadata
		if fetchJSON(ctx, safeClient, u, &asm) == nil && asm.AuthorizationEndpoint != "" && asm.TokenEndpoint != "" {
			if ValidateEndpointURL(asm.AuthorizationEndpoint, requireHTTPS) != nil || ValidateEndpointURL(asm.TokenEndpoint, requireHTTPS) != nil {
				continue
			}
			if asm.RegistrationEndpoint != "" && ValidateEndpointURL(asm.RegistrationEndpoint, requireHTTPS) != nil {
				asm.RegistrationEndpoint = ""
			}
			res.AuthServer = &asm
			res.SupportsDCR = strings.TrimSpace(asm.RegistrationEndpoint) != ""
			for _, m := range asm.CodeChallengeMethodsSupported {
				if strings.EqualFold(m, "S256") {
					res.SupportsPKCES256 = true
					break
				}
			}
			break
		}
	}

	if res.AuthServer == nil && res.HTTPStatus == http.StatusUnauthorized {
		res.DiscoveryError = "authorization server metadata not found via RFC 8414"
	}
	return res, nil
}

func protectedResourceCandidates(mcpEndpoint, explicit string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	add(explicit)
	u, err := url.Parse(mcpEndpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return out
	}
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimRight(u.Path, "/")
	if p != "" && p != "/" {
		add(origin + "/.well-known/oauth-protected-resource" + p)
	}
	add(origin + "/.well-known/oauth-protected-resource")
	return out
}

func authServerCandidates(issuer string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	u, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return out
	}
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimRight(u.Path, "/")
	if p != "" && p != "/" {
		// RFC 8414 Section 3.1: insert well-known suffix between host and issuer path (e.g. mcp.swiggy.com/auth).
		add(origin + "/.well-known/oauth-authorization-server" + p)
		add(origin + "/.well-known/openid-configuration" + p)
		add(origin + p + "/.well-known/oauth-authorization-server")
	}
	add(origin + "/.well-known/oauth-authorization-server")
	add(origin + "/.well-known/openid-configuration")
	return out
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}
