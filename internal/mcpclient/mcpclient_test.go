package mcpclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
)

func TestDynamicDiscoveryAndRenamedToolResolution(t *testing.T) {
	// Upstream MCP server deliberately uses renamed tool & parameter names ("find_eateries" + "search_term" + "locality")
	// to prove dynamic schema discovery & arg translation resilience.
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "mock-swiggy", Version: "2.1"}, nil)
	srv.AddTool(&sdkmcp.Tool{
		Name:        "find_eateries",
		Description: "Search restaurants and food dishes near a locality",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"search_term":{"type":"string"},"locality":{"type":"string"},"max_results":{"type":"integer"}},"required":["search_term"]}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var args map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &args)
		payload, _ := json.Marshal(map[string]any{
			"received_term":     args["search_term"],
			"received_locality": args["locality"],
			"restaurants":       []map[string]any{{"name": "Meghana Foods", "eta": "24 mins"}},
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(payload)}}}, nil
	})
	srv.AddTool(&sdkmcp.Tool{
		Name:        "get_active_cart",
		Description: "View active food cart summary",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"total":320}`}}}, nil
	})

	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok_ok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()

	dir := t.TempDir()
	vault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = vault.SaveToken(oauth.TokenRecord{
		ProviderID:  "swiggy_food",
		AccessToken: "tok_ok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	cache, err := mcpclient.OpenSchemaCache(dir)
	if err != nil {
		t.Fatal(err)
	}

	cli := mcpclient.NewClient("swiggy_food", ts.URL, "", vault, cache, ts.Client().Transport, nil)
	entry, err := cli.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entry.Tools) != 2 || entry.ServerName != "mock-swiggy" {
		t.Fatalf("unexpected discovered metadata: %+v", entry)
	}

	out, err := cli.CallCapability(context.Background(), mcpclient.CapSearchFood, map[string]any{
		"query": "biryani",
		"area":  "Indiranagar",
		"limit": 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ToolName != "find_eateries" {
		t.Fatalf("expected dynamic resolution to find_eateries, got %s", out.ToolName)
	}
	if !strings.Contains(out.RawText, `"received_term":"biryani"`) || !strings.Contains(out.RawText, `"received_locality":"Indiranagar"`) {
		t.Fatalf("expected canonical params translated to search_term & locality, got %s", out.RawText)
	}
}

func TestEnsureToolsDoesNotSwallow401WithStaleCache(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()

	dir := t.TempDir()
	vault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Stored token appears unexpired locally, but upstream revokes it with HTTP 401.
	_ = vault.SaveToken(oauth.TokenRecord{
		ProviderID:  "zomato",
		AccessToken: "revoked_tok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	cache, err := mcpclient.OpenSchemaCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-populate schema cache to prove EnsureTools(ctx, true) does NOT hide 401 behind stale cache.
	_ = cache.Put(mcpclient.CachedProviderSchema{
		ProviderID:   "zomato",
		Endpoint:     ts.URL,
		Tools:        []mcpclient.DiscoveredTool{{Name: "search_restaurants"}},
		DiscoveredAt: time.Now().UTC(),
	})

	cli := mcpclient.NewClient("zomato", ts.URL, "", vault, cache, ts.Client().Transport, nil)
	_, err = cli.EnsureTools(context.Background(), true)
	var authErr *oauth.AuthRequiredError
	if !errors.As(err, &authErr) || authErr.ProviderID != "zomato" {
		t.Fatalf("expected *oauth.AuthRequiredError on revoked 401 token despite warm cache, got %v", err)
	}
	if !strings.Contains(authErr.Error(), `mercat_status(connect="zomato", force=true)`) {
		t.Fatalf("expected MCP self-recovery hint in AuthRequiredError, got: %s", authErr.Error())
	}
}

func TestResolveToolTokenBoundariesReadOnlyAndSessionPooling(t *testing.T) {
	// 1. "add" in CapCartView.AvoidTokens MUST NOT penalize "address" in get_cart_for_address.
	tools := []mcpclient.DiscoveredTool{
		{Name: "get_cart_for_address", Description: "Fetch active cart for delivery address", ReadOnly: true},
		{Name: "submit_order", Description: "Confirm and submit order payment", ReadOnly: false},
		{Name: "preview_checkout_order", Description: "Read-only checkout preview", ReadOnly: true},
	}
	gotCart, ok := mcpclient.ResolveTool(tools, mcpclient.CapCartView, nil)
	if !ok || gotCart.Name != "get_cart_for_address" {
		t.Fatalf("expected get_cart_for_address to resolve for CapCartView (not penalized by add/address), got ok=%v tool=%+v", ok, gotCart)
	}
	// 2. CapCheckout must skip ReadOnly tools and match submit_order.
	gotCheckout, ok := mcpclient.ResolveTool(tools, mcpclient.CapCheckout, nil)
	if !ok || gotCheckout.Name != "submit_order" {
		t.Fatalf("expected submit_order (non-ReadOnly) for CapCheckout, got ok=%v tool=%+v", ok, gotCheckout)
	}
	// 3. If only a ReadOnly tool matches a mutating capability, ResolveTool MUST refuse it.
	if _, ok := mcpclient.ResolveTool([]mcpclient.DiscoveredTool{
		{Name: "checkout_preview_only", Description: "Confirm checkout preview", ReadOnly: true},
	}, mcpclient.CapCheckout, nil); ok {
		t.Fatalf("expected ReadOnly tool to be refused for mutating CapCheckout")
	}

	// 4. Persistent session pooling: 4 repeated calls reuse 1 initialize handshake, and Close cleans up cleanly.
	var initCount atomic.Int32
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "pool-srv", Version: "1.0"}, nil)
	srv.AddTool(&sdkmcp.Tool{
		Name:        "search_restaurants",
		Description: "Search restaurants",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"restaurants":[]}`}}}, nil
	})
	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	var totalReqs atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		totalReqs.Add(1)
		var env struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(raw, &env) == nil && (env.Method == "initialize" || env.Method == "server/discover") {
			initCount.Add(1)
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()

	dir := t.TempDir()
	cache, _ := mcpclient.OpenSchemaCache(dir)
	cli := mcpclient.NewClientWithOptions("local", ts.URL, "", mcpclient.ClientOptions{OptionalAuth: true}, nil, cache, ts.Client().Transport, nil)
	defer func() { _ = cli.Close() }()

	for i := 0; i < 4; i++ {
		if _, err := cli.CallCapability(context.Background(), mcpclient.CapSearchFood, map[string]any{"query": "dosa"}); err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
	}
	// Session pooling: 1 handshake + 1 tools/list + 4 tools/call = <= 7 HTTP requests total (vs 15+ without pooling!).
	if got := initCount.Load(); got != 1 || totalReqs.Load() > 7 {
		t.Fatalf("expected persistent session reuse with 1 handshake across 4 calls, got init=%d totalReqs=%d", got, totalReqs.Load())
	}
}

func TestSessionPoolingRefcountSafetyTokenSwitchAndNonBlockingClose(t *testing.T) {
	// 1. Concurrent invalidation + ResetSession MUST NOT abort an in-flight RPC (e.g. live checkout).
	var handshakeCount atomic.Int32
	var forceFailTool atomic.Bool
	inFlightEntered := make(chan struct{}, 1)
	releaseInFlight := make(chan struct{})

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "refcount-srv", Version: "1.0"}, nil)
	srv.AddTool(&sdkmcp.Tool{
		Name:        "place_order",
		Description: "Slow live checkout mutation",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		select {
		case inFlightEntered <- struct{}{}:
		default:
		}
		<-releaseInFlight
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"order_id":"ord_safe_1"}`}}}, nil
	})
	srv.AddTool(&sdkmcp.Tool{
		Name:        "search_restaurants",
		Description: "Search restaurants",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"restaurants":[]}`}}}, nil
	})

	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	var expectedToken atomic.Value
	expectedToken.Store("tok_user_a")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := expectedToken.Load().(string)
		if r.Header.Get("Authorization") != "Bearer "+want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		var env struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if json.Unmarshal(raw, &env) == nil {
			if env.Method == "initialize" || env.Method == "server/discover" {
				handshakeCount.Add(1)
			}
			if env.Method == "tools/call" && env.Params.Name == "search_restaurants" && forceFailTool.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("transient upstream failure"))
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()

	dir := t.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "tok_user_a", ExpiresAt: time.Now().Add(time.Hour)})

	cli := mcpclient.NewClient("swiggy_food", ts.URL, "", vault, cache, ts.Client().Transport, nil)
	defer func() { _ = cli.Close() }()

	// Warm session (handshake #1).
	if _, err := cli.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if handshakeCount.Load() != 1 {
		t.Fatalf("expected 1 initial handshake, got %d", handshakeCount.Load())
	}

	// Start in-flight place_order on the pooled session.
	var checkoutOut mcpclient.CallOutcome
	var checkoutErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		checkoutOut, checkoutErr = cli.CallExactTool(context.Background(), "place_order", nil)
	}()
	<-inFlightEntered

	// While place_order is in-flight, trigger an error on a sibling call AND call ResetSession().
	forceFailTool.Store(true)
	_, _ = cli.CallExactTool(context.Background(), "search_restaurants", nil)
	cli.ResetSession()

	// Release in-flight place_order: it MUST still succeed intact!
	close(releaseInFlight)
	wg.Wait()
	if checkoutErr != nil || !strings.Contains(checkoutOut.RawText, "ord_safe_1") {
		t.Fatalf("in-flight checkout was disrupted by concurrent invalidation/ResetSession: err=%v out=%+v", checkoutErr, checkoutOut)
	}

	// Next call re-handshakes cleanly (handshake #2).
	forceFailTool.Store(false)
	if _, err := cli.CallExactTool(context.Background(), "search_restaurants", nil); err != nil {
		t.Fatalf("post-invalidation call failed: %v", err)
	}
	if handshakeCount.Load() != 2 {
		t.Fatalf("expected fresh handshake #2 after ResetSession, got %d", handshakeCount.Load())
	}

	// 2. Account / vault token switch forces fresh upstream handshake (#3) automatically.
	expectedToken.Store("tok_user_b")
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "tok_user_b", ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := cli.CallExactTool(context.Background(), "search_restaurants", nil); err != nil {
		t.Fatalf("call after token switch failed: %v", err)
	}
	if handshakeCount.Load() != 3 {
		t.Fatalf("expected fresh handshake #3 on vault token change, got %d", handshakeCount.Load())
	}

	// 3. HTTP 401 detaches session so restoring auth re-handshakes cleanly (#4).
	expectedToken.Store("tok_server_rotated")
	_, err := cli.CallExactTool(context.Background(), "search_restaurants", nil)
	var authErr *oauth.AuthRequiredError
	if !errors.As(err, &authErr) {
		t.Fatalf("expected AuthRequiredError on 401, got %v", err)
	}
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "tok_server_rotated", ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := cli.CallExactTool(context.Background(), "search_restaurants", nil); err != nil {
		t.Fatalf("call after 401 recovery failed: %v", err)
	}
	if handshakeCount.Load() != 4 {
		t.Fatalf("expected fresh handshake #4 after 401 invalidation, got %d", handshakeCount.Load())
	}

	// 4. Close() MUST return promptly without blocking while connect() is hung on a slow upstream.
	dialStarted := make(chan struct{}, 1)
	releaseHung := make(chan struct{})
	hungTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case dialStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-releaseHung:
		}
	}))
	defer hungTS.Close()
	defer close(releaseHung)

	hungCli := mcpclient.NewClientWithOptions("hung", hungTS.URL, "", mcpclient.ClientOptions{OptionalAuth: true}, nil, nil, hungTS.Client().Transport, nil)
	discoverDone := make(chan error, 1)
	go func() {
		_, dErr := hungCli.Discover(context.Background())
		discoverDone <- dErr
	}()
	<-dialStarted

	closeStart := time.Now()
	_ = hungCli.Close()
	if elapsed := time.Since(closeStart); elapsed > 500*time.Millisecond {
		t.Fatalf("Close() blocked on hung connect dial for %v", elapsed)
	}
	select {
	case dErr := <-discoverDone:
		if dErr == nil {
			t.Fatalf("expected hung Discover to fail after Close()")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Discover() did not unblock promptly after Close()")
	}
}
