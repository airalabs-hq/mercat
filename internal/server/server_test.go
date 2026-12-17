package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/compact"
	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
	"github.com/airalabs-hq/mercat/internal/server"
)

type mockUpstream struct {
	mu           sync.Mutex
	placedOrders int
	bookedTables int
	cartTotal    float64
	cartItemName string
	cartAddrID   string
	cartAddrTag  string
	cartAddrText string
	omitCartAddr bool
	emptyCart    bool
}

func startMockUpstreamMCP(t testing.TB, provider string, basePrice float64, delFee float64, eta int, st *mockUpstream) *httptest.Server {
	t.Helper()
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: provider, Version: "1.0"}, nil)

	srv.AddTool(&sdkmcp.Tool{
		Name:        "search_restaurants_and_food",
		Description: "Search restaurants and dishes near area",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"search_query":{"type":"string"},"area":{"type":"string"},"limit":{"type":"integer"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		// Deliberately include bloated image arrays, tracking blobs, and SEO metadata like real upstreams.
		raw, _ := json.Marshal(map[string]any{
			"analytics_blob": map[string]any{"trace": strings.Repeat("trace_", 80)},
			"restaurants": []map[string]any{{
				"id":                provider + "_r1",
				"name":              "Meghana Foods Biryani",
				"cuisines":          []string{"Biryani", "Andhra"},
				"price_inr":         basePrice,
				"delivery_fee_inr":  delFee,
				"platform_fee_inr":  6,
				"packaging_fee_inr": 15,
				"discount_inr":      40,
				"coupon_code":       strings.ToUpper(provider) + "40",
				"eta_mins":          eta,
				"rating":            4.6,
				"veg":               false,
				"in_stock":          true,
				"image_urls":        []string{"https://cdn.example.com/hero.jpg", "https://cdn.example.com/thumb.jpg"},
				"seo_description":   strings.Repeat("best biryani in bengaluru ", 20),
			}},
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "fetch_restaurant_menu",
		Description: "Get menu items for a restaurant",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"restaurant_id":{"type":"string"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		raw, _ := json.Marshal(map[string]any{
			"restaurant_id":   provider + "_r1",
			"restaurant_name": "Meghana Foods",
			"items": []map[string]any{
				{"id": "m1", "name": "Boneless Chicken Biryani", "price_inr": basePrice, "veg": false, "bestseller": true, "in_stock": true},
				{"id": "m2", "name": "Paneer Biryani", "price_inr": 290, "veg": true, "in_stock": true},
			},
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "view_active_cart",
		Description: "View active cart summary and fees",
		InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		st.mu.Lock()
		tot := st.cartTotal
		itemName := st.cartItemName
		if itemName == "" {
			itemName = "Boneless Chicken Biryani"
		}
		addrID := st.cartAddrID
		addrTag := st.cartAddrTag
		addrText := st.cartAddrText
		if !st.omitCartAddr {
			if addrTag == "" {
				addrTag = "Home"
			}
			if addrText == "" {
				addrText = "Indiranagar, Bengaluru"
			}
		}
		emptyCart := st.emptyCart
		st.mu.Unlock()
		if emptyCart {
			raw, _ := json.Marshal(map[string]any{
				"cart_id":      "cart_" + provider,
				"address_id":   addrID,
				"address_tag":  addrTag,
				"address_text": addrText,
				"total_inr":    0,
				"items":        []map[string]any{},
			})
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
		}
		raw, _ := json.Marshal(map[string]any{
			"cart_id":           "cart_" + provider,
			"restaurant_name":   "Meghana Foods",
			"address_id":        addrID,
			"address_tag":       addrTag,
			"address_text":      addrText,
			"item_total_inr":    basePrice,
			"delivery_fee_inr":  delFee,
			"platform_fee_inr":  6,
			"packaging_fee_inr": 15,
			"discount_inr":      40,
			"total_inr":         tot,
			"eta_mins":          eta,
			"items":             []map[string]any{{"item_id": "m1", "name": itemName, "qty": 1, "total_inr": basePrice}},
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "place_live_order",
		Description: "Place and pay for checkout order",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"cart_id":{"type":"string"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		st.mu.Lock()
		st.placedOrders++
		tot := st.cartTotal
		st.mu.Unlock()
		raw, _ := json.Marshal(map[string]any{
			"order_id":  "ord_" + provider + "_991",
			"status":    "confirmed",
			"total_inr": tot,
			"eta_mins":  eta,
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "check_dinein_slots",
		Description: "List dine-in availability slots and booking offers",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"venue_id":{"type":"string"},"date":{"type":"string"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		raw, _ := json.Marshal(map[string]any{
			"slots": []map[string]any{
				// Put free 17:30 slot BEFORE paid 20:00 slot to catch slot_id+time mismatch bypasses.
				{"slot_id": "sl_free", "venue_id": "v1", "venue_name": "Toit Brewpub", "date": "2026-12-08", "time": "17:30", "discount_label": "10% off", "cover_charge_inr": 0, "cancellation_fee_inr": 0},
				{"slot_id": "sl_20_free", "venue_id": "v1", "venue_name": "Toit Brewpub", "date": "2026-12-08", "time": "20:00", "discount_label": "Standard", "cover_charge_inr": 0, "cancellation_fee_inr": 0},
				{"slot_id": "sl_paid", "venue_id": "v1", "venue_name": "Toit Brewpub", "date": "2026-12-08", "time": "20:00", "discount_label": "Flat 20% off", "cover_charge_inr": 500, "cancellation_fee_inr": 250},
			},
		})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "reserve_table",
		Description: "Book dining table reservation",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"venue_id":{"type":"string"},"slot_id":{"type":"string"},"party_size":{"type":"integer"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		st.mu.Lock()
		st.bookedTables++
		st.mu.Unlock()
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"booking_id":"bk_101","venue_name":"Toit Brewpub","status":"confirmed"}`}}}, nil
	})

	srv.AddTool(&sdkmcp.Tool{
		Name:        "list_orders",
		Description: "List active and recent orders",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer"}}}`),
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{
			Text: `{"orders":[{"order_id":"ord_77","restaurant_name":"Meghana Foods","status":"preparing","total_inr":340,"eta_mins":18,"items_brief":"1x Biryani"}]}`,
		}}}, nil
	})

	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer up_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
}

func extractText(res *sdkmcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func postRawRPC(t testing.TB, url, token string, req map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(req)
	httpReq, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP %d: %s", resp.StatusCode, string(out))
	}
	return out
}

func TestEndToEndCompareFirewallACPAndModeIsolation(t *testing.T) {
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
	_ = fw.AllowAddress("Home")

	stSwiggy := &mockUpstream{cartTotal: 340}
	stZomato := &mockUpstream{cartTotal: 396}
	tsSwiggy := startMockUpstreamMCP(t, "swiggy_food", 330, 29, 24, stSwiggy)
	defer tsSwiggy.Close()
	tsZomato := startMockUpstreamMCP(t, "zomato", 360, 45, 29, stZomato)
	defer tsZomato.Close()

	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "zomato", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})

	mgr := providers.NewEmptyManager()
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: tsSwiggy.URL, Official: true,
	}, vault, cache, tsSwiggy.Client().Transport))
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "zomato", DisplayName: "Zomato", Verticals: []providers.Vertical{providers.VerticalFood, providers.VerticalDinein},
		Endpoint: tsZomato.URL, Official: true,
	}, vault, cache, tsZomato.Client().Transport))
	mgr.Register(providers.NewBlinkitAdapter(dir, vault, cache, nil))

	tokens := server.Tokens{Full: "mcr_full_test_tok", ReadOnly: "mcr_ro_test_tok"}
	svc := server.New(mgr, fw, tokens, dir)
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	ctx := context.Background()

	// 1. Verify full mode has 9 tools and read_only mode has 5 tools, within lean schema byte budget.
	fullTools, err := server.ListTools(ctx, ts.URL+"/mcp", tokens.Full)
	if err != nil || len(fullTools) != 9 {
		t.Fatalf("expected 9 full tools, got %v (err=%v)", fullTools, err)
	}
	roTools, err := server.ListTools(ctx, ts.URL+"/mcp", tokens.ReadOnly)
	if err != nil || len(roTools) != 5 {
		t.Fatalf("expected 5 read_only tools, got %v (err=%v)", roTools, err)
	}
	tlRaw := postRawRPC(t, ts.URL+"/mcp", tokens.Full, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}})
	if len(tlRaw) > 6500 {
		t.Fatalf("tools/list exceeded 6500B lean budget: %dB", len(tlRaw))
	}

	// 2. Verify live token savings measurement against actual server tools/list payload!
	rep := compact.MeasureSavings(tlRaw)
	t.Logf("Live wire tools/list=%dB | overall savings=%.1f%%", len(tlRaw), rep.OverallSavings)
	if rep.OverallSavings < 85.0 {
		t.Fatalf("expected >= 85%% token savings, got %.1f%%", rep.OverallSavings)
	}

	// 3. Cross-platform parallel comparison across mock Swiggy Food & Zomato MCPs.
	cmpRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_compare", map[string]any{
		"vertical": "food", "query": "Biryani", "area": "Indiranagar",
	})
	cmpTxt := extractText(cmpRes)
	if err != nil || cmpRes.IsError || !strings.Contains(cmpTxt, "BEST: swiggy_food @ ₹340 (save ₹46)") {
		t.Fatalf("unexpected mercat_compare result: err=%v body=%s", err, cmpTxt)
	}

	// 4. Checkout without token MUST be hard-blocked by firewall.
	blockRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "place", "quoted_total_inr": 340,
	})
	if err != nil || !blockRes.IsError || !strings.Contains(extractText(blockRes), "CONFIRMATION_REQUIRED") || stSwiggy.placedOrders != 0 {
		t.Fatalf("expected unapproved checkout blocked, got placed=%d body=%s", stSwiggy.placedOrders, extractText(blockRes))
	}

	// 5. Preview creates challenge -> ACP /acp/challenges & /acp/decide approves -> place executes ONCE!
	prevRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview",
	})
	prevTxt := extractText(prevRes)
	if err != nil || prevRes.IsError || !strings.Contains(prevTxt, "APPROVAL REQUIRED") {
		t.Fatalf("checkout preview failed: err=%v body=%s", err, prevTxt)
	}

	// Read pending challenges via ACP endpoint (like AiRA App).
	reqACP, _ := http.NewRequest(http.MethodGet, ts.URL+"/acp/challenges", nil)
	reqACP.Header.Set("Authorization", "Bearer "+tokens.Full)
	respACP, err := http.DefaultClient.Do(reqACP)
	if err != nil || respACP.StatusCode != 200 {
		t.Fatalf("ACP challenges failed: err=%v resp=%v", err, respACP)
	}
	var acpList struct {
		Challenges []firewall.ApprovalChallenge `json:"challenges"`
	}
	_ = json.NewDecoder(respACP.Body).Decode(&acpList)
	_ = respACP.Body.Close()
	if len(acpList.Challenges) != 1 {
		t.Fatalf("expected 1 pending ACP challenge, got %d", len(acpList.Challenges))
	}
	chID := acpList.Challenges[0].ID

	// Approve via ACP endpoint.
	decBody, _ := json.Marshal(map[string]any{"challenge_id": chID, "approve": true, "max_amount_inr": 340})
	reqDec, _ := http.NewRequest(http.MethodPost, ts.URL+"/acp/decide", bytes.NewReader(decBody))
	reqDec.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqDec.Header.Set("Content-Type", "application/json")
	respDec, err := http.DefaultClient.Do(reqDec)
	if err != nil || respDec.StatusCode != 200 {
		t.Fatalf("ACP decide failed: err=%v", err)
	}
	var decOut struct {
		Approved bool                       `json:"approved"`
		Token    firewall.ConfirmationToken `json:"token"`
	}
	_ = json.NewDecoder(respDec.Body).Decode(&decOut)
	_ = respDec.Body.Close()
	if !decOut.Approved || decOut.Token.Token == "" {
		t.Fatalf("expected approval token, got %+v", decOut)
	}

	// Execute live checkout with minted token.
	placeRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "place", "quoted_total_inr": 340, "confirmation_token": decOut.Token.Token,
	})
	if err != nil || placeRes.IsError || !strings.Contains(extractText(placeRes), "ORDER PLACED [swiggy_food]") || stSwiggy.placedOrders != 1 {
		t.Fatalf("expected live order placed once, err=%v placed=%d body=%s", err, stSwiggy.placedOrders, extractText(placeRes))
	}

	// Replay attempt must fail.
	replayRes, _ := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "place", "quoted_total_inr": 340, "confirmation_token": decOut.Token.Token,
	})
	if !replayRes.IsError || stSwiggy.placedOrders != 1 {
		t.Fatalf("expected replay blocked, placed=%d body=%s", stSwiggy.placedOrders, extractText(replayRes))
	}

	// 6. Dine-in fee-bearing slot MUST be blocked by firewall even if caller omits fee!
	dineBlock, _ := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_paid", "date": "2026-12-08", "time": "20:00", "party_size": 2,
	})
	if !dineBlock.IsError || !strings.Contains(extractText(dineBlock), "FIREWALL_BLOCKED") || stZomato.bookedTables != 0 {
		t.Fatalf("expected fee-bearing dine-in booking blocked, booked=%d body=%s", stZomato.bookedTables, extractText(dineBlock))
	}

	// Free-cancellation dine-in slot is allowed cleanly.
	dineFree, _ := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_free", "date": "2026-12-08", "time": "17:30", "party_size": 2,
	})
	if dineFree.IsError || !strings.Contains(extractText(dineFree), "BOOKED [zomato]") || stZomato.bookedTables != 1 {
		t.Fatalf("expected free-cancellation dine-in booking allowed, booked=%d body=%s", stZomato.bookedTables, extractText(dineFree))
	}

	// 7. MCP firewall cannot unlock or weaken rules.
	fwTry, _ := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_firewall", map[string]any{"action": "unlock"})
	if !fwTry.IsError {
		t.Fatalf("expected MCP unlock refusal")
	}

	// 8. Stdio proxy forwards newline-delimited JSON-RPC over HTTP cleanly.
	var stdioOut bytes.Buffer
	stdioIn := strings.NewReader(`{"jsonrpc":"2.0","id":77,"method":"tools/list","params":{}}` + "\n")
	if err := server.RunStdioProxy(ctx, func() string { return ts.URL + "/mcp" }, nil, nil, tokens.Full, stdioIn, &stdioOut); err != nil {
		t.Fatalf("RunStdioProxy failed: %v", err)
	}
	if !strings.Contains(stdioOut.String(), `"mercat_compare"`) || !strings.Contains(stdioOut.String(), `"id":77`) {
		t.Fatalf("unexpected stdio proxy output: %s", stdioOut.String())
	}
}

func TestAdversarialCheckoutSpoofCartTamperFailClosedDineinAndACPReject(t *testing.T) {
	dir := t.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	fw, _ := firewall.Open(dir)
	_ = fw.AllowAddress("Home")

	stSwiggy := &mockUpstream{cartTotal: 340, cartItemName: "Boneless Chicken Biryani", cartAddrTag: "Home", cartAddrText: "12 Indiranagar"}
	stZomato := &mockUpstream{cartTotal: 396}
	tsSwiggy := startMockUpstreamMCP(t, "swiggy_food", 330, 29, 24, stSwiggy)
	defer tsSwiggy.Close()
	tsZomato := startMockUpstreamMCP(t, "zomato", 360, 45, 29, stZomato)
	defer tsZomato.Close()

	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "zomato", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})

	mgr := providers.NewEmptyManager()
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: tsSwiggy.URL, Official: true,
	}, vault, cache, tsSwiggy.Client().Transport))
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "zomato", DisplayName: "Zomato", Verticals: []providers.Vertical{providers.VerticalFood, providers.VerticalDinein},
		Endpoint: tsZomato.URL, Official: true,
	}, vault, cache, tsZomato.Client().Transport))

	tokens := server.Tokens{Full: "mcr_adv_full", ReadOnly: "mcr_adv_ro"}
	svc := server.New(mgr, fw, tokens, dir)
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	ctx := context.Background()

	// 1. Address spoof attack: live cart delivers to "Office - Whitefield", caller claims address_tag="Home".
	stSwiggy.mu.Lock()
	stSwiggy.cartAddrTag = "Office"
	stSwiggy.cartAddrText = "Whitefield Tech Park"
	stSwiggy.mu.Unlock()
	spoofRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "address_tag": "Home",
	})
	if err != nil || !spoofRes.IsError || !strings.Contains(extractText(spoofRes), "ADDRESS_SPOOF_BLOCKED") {
		t.Fatalf("expected ADDRESS_SPOOF_BLOCKED, got err=%v body=%s", err, extractText(spoofRes))
	}

	// Restore valid Home address for cart-swap test.
	stSwiggy.mu.Lock()
	stSwiggy.cartAddrTag = "Home"
	stSwiggy.cartAddrText = "12 Indiranagar"
	stSwiggy.mu.Unlock()

	// 2. Cart-swap tamper attack: preview at ₹340 -> approve via CLI -> swap cart item at SAME ₹340 -> place MUST fail!
	prevRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview",
	})
	if err != nil || prevRes.IsError || !strings.Contains(extractText(prevRes), "Pin: cart_") {
		t.Fatalf("expected preview with cart digest pin, got err=%v body=%s", err, extractText(prevRes))
	}
	pending := fw.ListPendingChallenges()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending challenge, got %d", len(pending))
	}
	tok, err := fw.ApproveChallenge(pending[0].ID, 340, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate live cart item name while keeping identical ₹340 total!
	stSwiggy.mu.Lock()
	stSwiggy.cartItemName = "Tampered Gift Voucher Pack"
	stSwiggy.mu.Unlock()

	tamperRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "place", "quoted_total_inr": 340, "confirmation_token": tok.Token,
	})
	if err != nil || !tamperRes.IsError || !strings.Contains(extractText(tamperRes), "CART_MODIFIED") || stSwiggy.placedOrders != 0 {
		t.Fatalf("expected CART_MODIFIED on swapped cart items, placed=%d body=%s", stSwiggy.placedOrders, extractText(tamperRes))
	}

	// 3. Fail-closed dine-in: unknown slot ID whose fee terms cannot be verified from live slots MUST require firewall token!
	unverifiedBook, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_unlisted_slot", "date": "2026-12-08", "time": "22:30", "party_size": 4,
	})
	if err != nil || !unverifiedBook.IsError || !strings.Contains(extractText(unverifiedBook), "FIREWALL_BLOCKED") || stZomato.bookedTables != 0 {
		t.Fatalf("expected unverified dine-in slot blocked fail-closed, booked=%d body=%s", stZomato.bookedTables, extractText(unverifiedBook))
	}

	// 4. ACP reject persists rejected status and blocks later approval.
	pendingAfter := fw.ListPendingChallenges()
	if len(pendingAfter) != 1 {
		t.Fatalf("expected 1 pending dine-in challenge, got %d", len(pendingAfter))
	}
	rejID := pendingAfter[0].ID
	rejBody, _ := json.Marshal(map[string]any{"challenge_id": rejID, "approve": false})
	reqRej, _ := http.NewRequest(http.MethodPost, ts.URL+"/acp/decide", bytes.NewReader(rejBody))
	reqRej.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqRej.Header.Set("Content-Type", "application/json")
	respRej, err := http.DefaultClient.Do(reqRej)
	if err != nil || respRej.StatusCode != http.StatusOK {
		t.Fatalf("ACP reject failed: err=%v status=%v", err, respRej)
	}
	_ = respRej.Body.Close()
	if len(fw.ListPendingChallenges()) != 0 {
		t.Fatalf("expected 0 pending challenges after ACP reject")
	}

	// 5. Cross-origin POST to /acp/decide MUST be blocked by http.CrossOriginProtection.
	reqCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/acp/decide", bytes.NewReader(rejBody))
	reqCSRF.Header.Set("Authorization", "Bearer "+tokens.Full)
	reqCSRF.Header.Set("Origin", "https://evil.example")
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	respCSRF, err := http.DefaultClient.Do(reqCSRF)
	if err != nil {
		t.Fatal(err)
	}
	_ = respCSRF.Body.Close()
	if respCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-origin ACP POST, got %d", respCSRF.StatusCode)
	}

	// 6a. Preview-time address_id spoofing MUST fail closed when AllowedAddresses is active and live cart omits address_id.
	stSwiggy.mu.Lock()
	stSwiggy.cartItemName = "Boneless Chicken Biryani"
	stSwiggy.cartAddrID = ""
	stSwiggy.mu.Unlock()
	spoofIDRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "address_id": "addr_attacker_999",
	})
	if err != nil || !spoofIDRes.IsError || !strings.Contains(extractText(spoofIDRes), "ADDRESS_SPOOF_BLOCKED") {
		t.Fatalf("expected ADDRESS_SPOOF_BLOCKED for unconfirmed address_id under allowlist, got err=%v body=%s", err, extractText(spoofIDRes))
	}

	// 6b. When live cart has address_id="addr_home_1", spoofed preview address_id fails, matching preview displays AddressID,
	// and swapping address_id on place fails closed!
	stSwiggy.mu.Lock()
	stSwiggy.cartAddrID = "addr_home_1"
	stSwiggy.mu.Unlock()
	spoofIDRes2, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "address_id": "addr_attacker_9",
	})
	if err != nil || !spoofIDRes2.IsError || !strings.Contains(extractText(spoofIDRes2), "ADDRESS_SPOOF_BLOCKED") {
		t.Fatalf("expected ADDRESS_SPOOF_BLOCKED for conflicting preview address_id, got err=%v body=%s", err, extractText(spoofIDRes2))
	}
	prev2, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "address_id": "addr_home_1",
	})
	if err != nil || prev2.IsError || !strings.Contains(extractText(prev2), "AddressID: addr_home_1") {
		t.Fatalf("preview with matching address_id failed or omitted AddressID: err=%v body=%s", err, extractText(prev2))
	}
	pList := fw.ListPendingChallenges()
	tokAddr, err := fw.ApproveChallenge(pList[len(pList)-1].ID, 340, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	swapAddrIDRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "place", "address_id": "addr_attacker_9", "quoted_total_inr": 340, "confirmation_token": tokAddr.Token,
	})
	if err != nil || !swapAddrIDRes.IsError || (!strings.Contains(extractText(swapAddrIDRes), "ADDRESS_SPOOF_BLOCKED") && !strings.Contains(extractText(swapAddrIDRes), "CART_MODIFIED")) || stSwiggy.placedOrders != 0 {
		t.Fatalf("expected address_id swap blocked on place, placed=%d body=%s", stSwiggy.placedOrders, extractText(swapAddrIDRes))
	}

	// 7. Zero live cart total MUST fail closed even if caller passes quoted_total_inr.
	stSwiggy.mu.Lock()
	stSwiggy.emptyCart = true
	stSwiggy.mu.Unlock()
	zeroTotRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "quoted_total_inr": 1,
	})
	if err != nil || !zeroTotRes.IsError || !strings.Contains(extractText(zeroTotRes), "UNVERIFIED_CART_TOTAL") {
		t.Fatalf("expected UNVERIFIED_CART_TOTAL when live cart total is 0, got err=%v body=%s", err, extractText(zeroTotRes))
	}

	// 8. Empty live cart address with AllowedAddresses active MUST fail closed (no caller tag fallback).
	stSwiggy.mu.Lock()
	stSwiggy.emptyCart = false
	stSwiggy.cartTotal = 340
	stSwiggy.cartAddrTag = ""
	stSwiggy.cartAddrText = ""
	stSwiggy.omitCartAddr = true
	stSwiggy.mu.Unlock()
	unverAddrRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_checkout", map[string]any{
		"provider": "swiggy_food", "action": "preview", "address_tag": "Home",
	})
	if err != nil || !unverAddrRes.IsError || !strings.Contains(extractText(unverAddrRes), "UNVERIFIED_ADDRESS") {
		t.Fatalf("expected UNVERIFIED_ADDRESS when live cart omits address under allowlist, got err=%v body=%s", err, extractText(unverAddrRes))
	}

	// 9. Negative dine-in fee inputs MUST be rejected.
	negFeeRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_unlisted", "cancellation_fee_inr": -100,
	})
	if err != nil || !negFeeRes.IsError || !strings.Contains(extractText(negFeeRes), "cannot be negative") {
		t.Fatalf("expected negative dine-in fee rejected, got err=%v body=%s", err, extractText(negFeeRes))
	}

	// 10. Dine-in slot_id+time conflict bypass attack: sl_free is at 17:30, sl_paid is at 20:00 (₹750 exposure).
	// Passing slot_id="sl_paid" with time="17:30" MUST be rejected with SLOT_CONFLICT and NEVER book!
	conflictBook, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_paid", "date": "2026-12-08", "time": "17:30", "party_size": 2,
	})
	if err != nil || !conflictBook.IsError || !strings.Contains(extractText(conflictBook), "SLOT_CONFLICT") || stZomato.bookedTables != 0 {
		t.Fatalf("expected SLOT_CONFLICT on conflicting slot_id+time, booked=%d body=%s", stZomato.bookedTables, extractText(conflictBook))
	}

	// 11. Time-only booking at 20:00 (where both sl_20_free ₹0 and sl_paid ₹750 exist) MUST take worst-case ₹750 fee and block!
	ambigTimeBook, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "date": "2026-12-08", "time": "20:00", "party_size": 2,
	})
	if err != nil || !ambigTimeBook.IsError || !strings.Contains(extractText(ambigTimeBook), "₹750") || stZomato.bookedTables != 0 {
		t.Fatalf("expected worst-case ₹750 firewall block for ambiguous 20:00 slot, booked=%d body=%s", stZomato.bookedTables, extractText(ambigTimeBook))
	}

	// 12. Dine-in challenge digest MUST block changing party_size/time after approval.
	dBlock, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_paid", "date": "2026-12-08", "time": "20:00", "party_size": 2, "cancellation_fee_inr": 250,
	})
	if err != nil || !dBlock.IsError || !strings.Contains(extractText(dBlock), "FIREWALL_BLOCKED") {
		t.Fatalf("expected paid dine-in blocked, got err=%v body=%s", err, extractText(dBlock))
	}
	dPending := fw.ListPendingChallenges()
	dTok, err := fw.ApproveChallenge(dPending[len(dPending)-1].ID, dPending[len(dPending)-1].QuotedTotalINR, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dTamper, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_dinein", map[string]any{
		"provider": "zomato", "action": "book", "venue_id": "v1", "slot_id": "sl_paid", "date": "2026-12-08", "time": "20:00", "party_size": 8, "cancellation_fee_inr": 250, "confirmation_token": dTok.Token,
	})
	if err != nil || !dTamper.IsError || !strings.Contains(extractText(dTamper), "CART_MODIFIED") || stZomato.bookedTables != 0 {
		t.Fatalf("expected dine-in party_size tamper blocked with CART_MODIFIED, booked=%d body=%s", stZomato.bookedTables, extractText(dTamper))
	}

	// 13. mercat_cart input validation rejects missing item_id, negative qty, and empty coupon.
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"provider": "swiggy_food", "action": "add"}, "item_id"},
		{map[string]any{"provider": "swiggy_food", "action": "update", "item_id": "m1", "qty": -2}, "negative"},
		{map[string]any{"provider": "swiggy_food", "action": "coupon"}, "coupon"},
	} {
		res, cErr := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_cart", tc.args)
		if cErr != nil || !res.IsError || !strings.Contains(extractText(res), tc.want) {
			t.Fatalf("expected cart validation error containing %q for %v, got err=%v body=%s", tc.want, tc.args, cErr, extractText(res))
		}
	}
}

func BenchmarkServerHotPaths(b *testing.B) {
	dir := b.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	fw, _ := firewall.Open(dir)

	stSwiggy := &mockUpstream{cartTotal: 340}
	stZomato := &mockUpstream{cartTotal: 396}
	tsSwiggy := startMockUpstreamMCP(b, "swiggy_food", 330, 29, 24, stSwiggy)
	defer tsSwiggy.Close()
	tsZomato := startMockUpstreamMCP(b, "zomato", 360, 45, 29, stZomato)
	defer tsZomato.Close()

	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "zomato", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})

	mgr := providers.NewEmptyManager()
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: tsSwiggy.URL, Official: true,
	}, vault, cache, tsSwiggy.Client().Transport))
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "zomato", DisplayName: "Zomato", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: tsZomato.URL, Official: true,
	}, vault, cache, tsZomato.Client().Transport))

	tokens := server.Tokens{Full: "mcr_bench_full", ReadOnly: "mcr_bench_ro"}
	svc := server.New(mgr, fw, tokens, dir)
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	cases := []struct {
		name string
		req  map[string]any
	}{
		{"tools_list", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}}},
		{"mercat_status", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "mercat_status", "arguments": map[string]any{}}}},
		{"mercat_compare", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "mercat_compare", "arguments": map[string]any{"vertical": "food", "query": "Biryani"}}}},
		{"mercat_catalog", map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "mercat_catalog", "arguments": map[string]any{"provider": "swiggy_food", "vendor_id": "r1"}}}},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			var lastBytes int
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out := postRawRPC(b, ts.URL+"/mcp", tokens.Full, tc.req)
				lastBytes = len(out)
			}
			b.ReportMetric(float64(lastBytes), "wire_B")
		})
	}
}

func TestServerHealthzProfileHashTruncationBoundaryResourcesPromptsAndTools(t *testing.T) {
	dir := t.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	fw, _ := firewall.Open(dir)

	// Huge upstream menu & huge error to verify capPayload closes </mercat_vendor_data> and errResult is bounded.
	hugeSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "huge", Version: "1.0"}, nil)
	hugeSrv.AddTool(&sdkmcp.Tool{
		Name:        "get_menu",
		Description: "Get huge restaurant menu",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"restaurant_id":{"type":"string"}}}`),
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var args map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &args)
		if args["restaurant_id"] == "err_huge" {
			return &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: strings.Repeat("E", 9000)}},
			}, nil
		}
		items := make([]map[string]any, 0, 200)
		for i := 0; i < 200; i++ {
			items = append(items, map[string]any{
				"id":          "m" + strings.Repeat("0", 3),
				"name":        "Signature Special Dish " + strings.Repeat("A", 80),
				"description": strings.Repeat("tasty ", 20),
				"price_inr":   250,
				"in_stock":    true,
			})
		}
		b, _ := json.Marshal(map[string]any{"restaurant_name": "Giant Kitchen", "items": items})
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(b)}}}, nil
	})
	hugeH := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return hugeSrv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	hugeTS := httptest.NewServer(hugeH)
	defer hugeTS.Close()

	stSwiggy := &mockUpstream{cartTotal: 340}
	tsSwiggy := startMockUpstreamMCP(t, "swiggy_food", 330, 29, 24, stSwiggy)
	defer tsSwiggy.Close()
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "up_tok", ExpiresAt: time.Now().Add(time.Hour)})

	mgr := providers.NewEmptyManager()
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: tsSwiggy.URL, Official: true,
	}, vault, cache, tsSwiggy.Client().Transport))
	mgr.Register(providers.NewMCPProvider(providers.ProviderSpec{
		ID: "zepto", DisplayName: "Zepto", Verticals: []providers.Vertical{providers.VerticalGrocery},
		Endpoint: hugeTS.URL, Official: true, OptionalAuth: true,
	}, nil, cache, hugeTS.Client().Transport))

	tokens := server.Tokens{Full: "mcr_cov_full", ReadOnly: "mcr_cov_ro"}
	svc := server.New(mgr, fw, tokens, dir)
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	ctx := context.Background()

	// 1. /healthz exposes non-sensitive profile_hash matching server.ProfileHash(dir).
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/healthz failed: err=%v resp=%v", err, resp)
	}
	var hz map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&hz)
	_ = resp.Body.Close()
	if hz["profile_hash"] != server.ProfileHash(dir) || len(server.ProfileHash(dir)) != 16 {
		t.Fatalf("unexpected /healthz profile_hash: got %v want %s", hz["profile_hash"], server.ProfileHash(dir))
	}

	// 2. Truncated >12KB payload MUST keep <mercat_vendor_data> balanced and closed!
	hugeMenuRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_catalog", map[string]any{
		"provider": "zepto", "vendor_id": "v_big", "limit": 60,
	})
	hugeTxt := extractText(hugeMenuRes)
	if err != nil || hugeMenuRes.IsError {
		t.Fatalf("mercat_catalog huge menu failed: err=%v body=%s", err, hugeTxt)
	}
	if !strings.Contains(hugeTxt, "[truncated at 12KB") || !strings.HasSuffix(hugeTxt, "</mercat_vendor_data>") {
		t.Fatalf("expected truncated payload to close </mercat_vendor_data>, tail=%q", hugeTxt[max(0, len(hugeTxt)-120):])
	}
	if strings.Count(hugeTxt, "<mercat_vendor_data>") != strings.Count(hugeTxt, "</mercat_vendor_data>") {
		t.Fatalf("unbalanced <mercat_vendor_data> tags after truncation")
	}

	// 3. Huge upstream error MUST be capped at <= 4100 runes by errResult.
	hugeErrRes, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_catalog", map[string]any{
		"provider": "zepto", "vendor_id": "err_huge",
	})
	hugeErrTxt := extractText(hugeErrRes)
	if err != nil || !hugeErrRes.IsError || len([]rune(hugeErrTxt)) > 4100 || !strings.Contains(hugeErrTxt, "truncated") {
		t.Fatalf("expected capped error output, len=%d body_tail=%q", len([]rune(hugeErrTxt)), hugeErrTxt[max(0, len(hugeErrTxt)-80):])
	}

	// 4. Exercise mercat_search, mercat_orders, mercat_status(refresh=true), mercat_cart(view), mercat_firewall(lock/block).
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_search", map[string]any{"vertical": "food", "query": "Biryani"}); err != nil || res.IsError || !strings.Contains(extractText(res), "Meghana") {
		t.Fatalf("mercat_search failed: err=%v body=%s", err, extractText(res))
	}
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_orders", map[string]any{"active_only": true}); err != nil || res.IsError || !strings.Contains(extractText(res), "ord_77") {
		t.Fatalf("mercat_orders failed: err=%v body=%s", err, extractText(res))
	}
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_status", map[string]any{"refresh": true}); err != nil || res.IsError || !strings.Contains(extractText(res), "MERCAT") {
		t.Fatalf("mercat_status(refresh=true) failed: err=%v body=%s", err, extractText(res))
	}
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_cart", map[string]any{"provider": "swiggy_food", "action": "view"}); err != nil || res.IsError || !strings.Contains(extractText(res), "CART [swiggy_food]") {
		t.Fatalf("mercat_cart(view) failed: err=%v body=%s", err, extractText(res))
	}

	// 5. Exercise all 4 MCP resources.
	for _, uri := range []string{"mercat://status", "mercat://providers", "mercat://firewall", "mercat://carts"} {
		txt, rErr := server.ReadResource(ctx, ts.URL+"/mcp", tokens.Full, uri)
		if rErr != nil || strings.TrimSpace(txt) == "" {
			t.Fatalf("ReadResource(%s) failed: err=%v txt=%q", uri, rErr, txt)
		}
	}

	// 6. Exercise all 4 MCP prompts via live JSON-RPC prompts/get.
	for _, tc := range []struct {
		name string
		args map[string]string
	}{
		{"order_best_price", map[string]string{"query": "Biryani", "area": "Indiranagar"}},
		{"grocery_basket_compare", map[string]string{"items": "Milk,Eggs", "area": "560038"}},
		{"shop_best_deal", map[string]string{"query": "Headphones"}},
		{"book_dinner_table", map[string]string{"venue": "Toit", "date": "2026-12-20", "party_size": "4"}},
	} {
		out := postRawRPC(t, ts.URL+"/mcp", tokens.Full, map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "prompts/get",
			"params": map[string]any{"name": tc.name, "arguments": tc.args},
		})
		if !strings.Contains(string(out), "mercat_compare") {
			t.Fatalf("prompt %s unexpected response: %s", tc.name, string(out))
		}
	}

	// 7. Tighten-only MCP firewall lock & block_provider.
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_firewall", map[string]any{"action": "block_provider", "provider": "zepto"}); err != nil || res.IsError || !strings.Contains(extractText(res), "Blocked providers: zepto") {
		t.Fatalf("mercat_firewall(block_provider) failed: err=%v body=%s", err, extractText(res))
	}
	if res, err := server.CallTool(ctx, ts.URL+"/mcp", tokens.Full, "mercat_firewall", map[string]any{"action": "lock"}); err != nil || res.IsError || !strings.Contains(extractText(res), "mode=locked") {
		t.Fatalf("mercat_firewall(lock) failed: err=%v body=%s", err, extractText(res))
	}
}

func TestRunStdioProxyRecoversFromCrossProfile401PortCollision(t *testing.T) {
	// Default profile daemon occupies initial port and rejects work profile's token with HTTP 401.
	defaultDir := t.TempDir()
	defaultFW, _ := firewall.Open(defaultDir)
	defaultSvc := server.New(providers.NewEmptyManager(), defaultFW, server.Tokens{Full: "mcr_default_tok", ReadOnly: "mcr_ro_default"}, defaultDir)
	defer defaultSvc.Close()
	defaultTS := httptest.NewServer(defaultSvc.Handler())
	defer defaultTS.Close()

	// Work profile daemon lives on a separate loopback port and accepts workTok.
	workDir := t.TempDir()
	workFW, _ := firewall.Open(workDir)
	workTok := "mcr_work_profile_tok"
	workSvc := server.New(providers.NewEmptyManager(), workFW, server.Tokens{Full: workTok, ReadOnly: "mcr_ro_work"}, workDir)
	defer workSvc.Close()
	workTS := httptest.NewServer(workSvc.Handler())
	defer workTS.Close()

	ensureCalls := 0
	var stdioOut bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":88,"method":"tools/list","params":{}}` + "\n")
	err := server.RunStdioProxy(
		context.Background(),
		func() string { return defaultTS.URL + "/mcp" },
		func() (string, error) {
			ensureCalls++
			return workTS.URL + "/mcp", nil
		},
		func() string { return workTok },
		workTok,
		in,
		&stdioOut,
	)
	if err != nil {
		t.Fatalf("RunStdioProxy failed: %v", err)
	}
	if ensureCalls != 1 || !strings.Contains(stdioOut.String(), `"id":88`) || !strings.Contains(stdioOut.String(), `"mercat_compare"`) {
		t.Fatalf("expected stdio proxy to recover from cross-profile 401 via ensureDaemon, ensureCalls=%d out=%s", ensureCalls, stdioOut.String())
	}

	// If ensureDaemon returns the SAME endpoint (genuinely invalid token on same daemon), it MUST NOT retry blindly.
	var samePostCount int
	badTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		samePostCount++
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid token"}`))
	}))
	defer badTS.Close()

	var badOut bytes.Buffer
	err = server.RunStdioProxy(
		context.Background(),
		func() string { return badTS.URL + "/mcp" },
		func() (string, error) { return badTS.URL + "/mcp", nil },
		nil,
		"mcr_wrong",
		strings.NewReader(`{"jsonrpc":"2.0","id":89,"method":"tools/list","params":{}}`+"\n"),
		&badOut,
	)
	if err != nil {
		t.Fatalf("RunStdioProxy unexpected error: %v", err)
	}
	if samePostCount != 1 || !strings.Contains(badOut.String(), "daemon HTTP 401") {
		t.Fatalf("expected single POST and clean 401 error when endpoint unchanged, posts=%d out=%s", samePostCount, badOut.String())
	}
}
