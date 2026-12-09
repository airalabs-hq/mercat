package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
)

func TestMCPInitiatedOAuthAndSSEEvents(t *testing.T) {
	var base string
	mockMCP := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "zepto-mock", Version: "1.0"}, nil)
	mockMCP.AddTool(&sdkmcp.Tool{
		Name:        "search_products",
		Description: "Search Zepto products",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"items":[]}`}}}, nil
	})
	mcpHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return mockMCP }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			if r.Header.Get("Authorization") != "Bearer zepto_live_tok" {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mcpHandler.ServeHTTP(w, r)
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
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "zepto_cli"})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "zepto_live_tok", "expires_in": 3600})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oauthSrv.Close()
	base = oauthSrv.URL

	dir := t.TempDir()
	vault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := mcpclient.OpenSchemaCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr := providers.NewManager(dir, vault, cache, oauthSrv.Client().Transport)
	zeptoSpec := providers.ProviderSpec{
		ID:          "zepto",
		DisplayName: "Zepto",
		Verticals:   []providers.Vertical{providers.VerticalGrocery},
		Endpoint:    base + "/mcp",
		AuthIssuer:  base,
		Official:    true,
	}
	mgr.Register(providers.NewMCPProvider(zeptoSpec, vault, cache, oauthSrv.Client().Transport))

	tokens := Tokens{Full: "mcr_oauth_full", ReadOnly: "mcr_oauth_ro"}
	svc := New(mgr, fw, tokens, dir)
	defer svc.Close()
	svc.authSpecs = []providers.ProviderSpec{zeptoSpec}
	svc.authClient = oauthSrv.Client()

	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	ctx := context.Background()

	// 1. Open SSE stream and verify ready + live provider_connected event delivery.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+tokens.Full)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE /events failed: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()
	connectedEventCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event: provider_connected") {
				connectedEventCh <- line
				return
			}
		}
	}()

	// 2. Arbitrary URLs and pluggable adapters MUST be rejected by connect allowlist.
	badRes, err := CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_status", map[string]any{"connect": "https://evil.example/mcp"})
	if err != nil || !badRes.IsError {
		t.Fatalf("expected arbitrary URL connect rejected, got err=%v res=%+v", err, badRes)
	}
	plugRes, err := CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_status", map[string]any{"connect": "amazon"})
	if err != nil || !plugRes.IsError {
		t.Fatalf("expected pluggable adapter connect rejected, got err=%v res=%+v", err, plugRes)
	}

	// 3. Read-only token MUST NOT start OAuth via mercat_status(connect=...).
	roRes, err := CallTool(ctx, ts.URL+"/mcp", tokens.ReadOnly, "mercat_status", map[string]any{"connect": "zepto"})
	if err != nil || !roRes.IsError {
		t.Fatalf("expected read_only OAuth connect rejected, got err=%v res=%+v", err, roRes)
	}

	// 4. Full token starts non-blocking OAuth via mercat_status(connect="zepto") and returns clickable AuthURL.
	startRes, err := CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_status", map[string]any{"connect": "zepto"})
	if err != nil || startRes.IsError {
		t.Fatalf("mercat_status(connect=zepto) failed: err=%v res=%+v", err, startRes)
	}
	txt := startRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(txt, base+"/authorize?") {
		t.Fatalf("expected clickable authorize URL in tool output, got:\n%s", txt)
	}

	// 4b. POST /oauth/start enforces auth (401 on read_only/missing) and CSRF protection (403 on cross-site).
	startBody, _ := json.Marshal(map[string]any{"provider": "zepto"})
	reqRO, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/start", bytes.NewReader(startBody))
	reqRO.Header.Set("Authorization", "Bearer "+tokens.ReadOnly)
	respRO, err := http.DefaultClient.Do(reqRO)
	if err != nil || respRO.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on read_only POST /oauth/start, got err=%v resp=%v", err, respRO)
	}
	_ = respRO.Body.Close()

	reqCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/start", bytes.NewReader(startBody))
	reqCSRF.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqCSRF.Header.Set("Origin", "https://evil.example")
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	respCSRF, err := http.DefaultClient.Do(reqCSRF)
	if err != nil || respCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST /oauth/start, got err=%v resp=%v", err, respCSRF)
	}
	_ = respCSRF.Body.Close()

	// 5. Duplicate POST /oauth/start reuses the existing pending session without leaking listeners.
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/start", bytes.NewReader(startBody))
	req2.Header.Set("Authorization", "Bearer "+tokens.Full)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("POST /oauth/start failed: err=%v resp=%v", err, resp2)
	}
	var sr authStartResult
	_ = json.NewDecoder(resp2.Body).Decode(&sr)
	_ = resp2.Body.Close()
	if !sr.ReusedSession || sr.AuthURL == "" {
		t.Fatalf("expected reused pending OAuth session, got %+v", sr)
	}

	// 5b. force=true replaces the pending session with a fresh state parameter.
	forceBody, _ := json.Marshal(map[string]any{"provider": "zepto", "force": true})
	reqForce, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/start", bytes.NewReader(forceBody))
	reqForce.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqForce.Header.Set("Content-Type", "application/json")
	respForce, err := http.DefaultClient.Do(reqForce)
	if err != nil || respForce.StatusCode != http.StatusOK {
		t.Fatalf("POST /oauth/start force=true failed: err=%v resp=%v", err, respForce)
	}
	var srForce authStartResult
	_ = json.NewDecoder(respForce.Body).Decode(&srForce)
	_ = respForce.Body.Close()
	if srForce.ReusedSession || srForce.AuthURL == sr.AuthURL {
		t.Fatalf("expected force=true to mint a fresh pending OAuth session, old=%s new=%+v", sr.AuthURL, srForce)
	}

	// 6. Simulate browser redirect completing loopback OAuth -> vault updates + tools discovered + pendingAuths cleared + SSE emits provider_connected!
	u, _ := url.Parse(srForce.AuthURL)
	cbURL := u.Query().Get("redirect_uri") + "?code=auth_code_1&state=" + u.Query().Get("state")
	cbResp, err := http.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()

	select {
	case ev := <-connectedEventCh:
		if !strings.Contains(ev, "provider_connected") {
			t.Fatalf("unexpected event: %s", ev)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for provider_connected SSE event")
	}

	// Verify pendingAuths was cleaned up after completion (no stale dead PendingAuth cached).
	svc.authMu.Lock()
	leftPending := len(svc.pendingAuths)
	svc.authMu.Unlock()
	if leftPending != 0 {
		t.Fatalf("expected 0 pendingAuths after completion, got %d", leftPending)
	}

	// 7. Subsequent mercat_status shows zepto connected with 1 discovered tool!
	stRes, err := CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_status", map[string]any{})
	if err != nil || stRes.IsError {
		t.Fatalf("post-login status failed: %v", err)
	}
	stTxt := stRes.Content[0].(*sdkmcp.TextContent).Text
	if !strings.Contains(stTxt, "zepto") || !strings.Contains(stTxt, "connected") || !strings.Contains(stTxt, "tools=1") {
		t.Fatalf("expected zepto connected with tools=1, got:\n%s", stTxt)
	}

	// 8. Active /events SSE stream closes promptly on POST /shutdown (no 5s Shutdown hang).
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		buf := make([]byte, 256)
		for {
			if _, rErr := sseResp.Body.Read(buf); rErr != nil {
				return
			}
		}
	}()

	shutCh := make(chan struct{}, 1)
	svc.SetShutdownFunc(func() {
		select {
		case shutCh <- struct{}{}:
		default:
		}
	})
	reqShutRO, _ := http.NewRequest(http.MethodPost, ts.URL+"/shutdown", nil)
	reqShutRO.Header.Set("Authorization", "Bearer "+tokens.ReadOnly)
	respShutRO, err := http.DefaultClient.Do(reqShutRO)
	if err != nil || respShutRO.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on read_only POST /shutdown, got err=%v resp=%v", err, respShutRO)
	}
	_ = respShutRO.Body.Close()

	reqShutCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/shutdown", nil)
	reqShutCSRF.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqShutCSRF.Header.Set("Origin", "https://evil.example")
	reqShutCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	respShutCSRF, err := http.DefaultClient.Do(reqShutCSRF)
	if err != nil || respShutCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST /shutdown, got err=%v resp=%v", err, respShutCSRF)
	}
	_ = respShutCSRF.Body.Close()

	reqShutOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/shutdown", nil)
	reqShutOK.Header.Set("Authorization", "Bearer "+tokens.Full)
	respShutOK, err := http.DefaultClient.Do(reqShutOK)
	if err != nil || respShutOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on full POST /shutdown, got err=%v resp=%v", err, respShutOK)
	}
	_ = respShutOK.Body.Close()
	select {
	case <-shutCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected shutdown callback to fire after POST /shutdown")
	}
	select {
	case <-sseDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected active /events SSE stream to close promptly on shutdown")
	}

	// 9. RunStdioProxy unwraps multi-event SSE JSON-RPC frames cleanly and suppresses comment-only SSE pings.
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path == "/ping-only" {
			_, _ = w.Write([]byte(": keepalive ping\n\n"))
			return
		}
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{\"n\":2}}\n\n"))
	}))
	defer sseSrv.Close()
	var stdioOut bytes.Buffer
	if err := RunStdioProxy(ctx, func() string { return sseSrv.URL }, nil, nil, tokens.Full,
		strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n"), &stdioOut); err != nil {
		t.Fatalf("SSE stdio proxy failed: %v", err)
	}
	wantLines := "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{\"n\":2}}"
	if strings.TrimSpace(stdioOut.String()) != wantLines {
		t.Fatalf("expected 2 unwrapped JSON-RPC lines from SSE, got %q", stdioOut.String())
	}

	var pingOut bytes.Buffer
	if err := RunStdioProxy(ctx, func() string { return sseSrv.URL + "/ping-only" }, nil, nil, tokens.Full,
		strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n"), &pingOut); err != nil {
		t.Fatalf("SSE ping-only proxy failed: %v", err)
	}
	if strings.TrimSpace(pingOut.String()) != "" {
		t.Fatalf("expected empty stdout for comment-only SSE keepalive, got %q", pingOut.String())
	}
}
