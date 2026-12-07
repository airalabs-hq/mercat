package mcpclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
