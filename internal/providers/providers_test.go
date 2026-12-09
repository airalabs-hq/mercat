package providers_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
)

func TestPluggableAdaptersNotConfiguredByDefault(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		id string
		p  providers.Provider
	}{
		{"blinkit", providers.NewBlinkitAdapter(dir, nil, nil, nil)},
		{"amazon", providers.NewAmazonAdapter(dir, nil, nil, nil)},
		{"flipkart", providers.NewFlipkartAdapter(dir, nil, nil, nil)},
	}
	for _, tc := range cases {
		meta := tc.p.Meta(context.Background())
		if meta.ID != tc.id || meta.State != providers.StateNotConfigured || meta.Transport != "pluggable-adapter" {
			t.Fatalf("unexpected default meta for %s: %+v", tc.id, meta)
		}
		_, err := tc.p.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "headphones"})
		if !errors.Is(err, providers.ErrAdapterNotConfigured) {
			t.Fatalf("expected ErrAdapterNotConfigured for %s, got %v", tc.id, err)
		}
	}
}

func TestNormalizeBloatedSearchAndCartStripsBloat(t *testing.T) {
	bloated := map[string]any{
		"analytics_blob": map[string]any{"event": "impression", "trace": strings.Repeat("x", 1500)},
		"restaurants": []any{
			map[string]any{
				"id":                "rest_1",
				"name":              "Meghana Foods",
				"cuisines":          []any{"Biryani", "Andhra", "North Indian"},
				"price_paise":       34900,
				"delivery_fee_inr":  29,
				"platform_fee_inr":  6,
				"packaging_fee_inr": 15,
				"offer":             "Flat ₹50 off",
				"sla":               "26 mins",
				"rating":            4.6,
				"veg":               false,
				"image_urls":        []string{"https://cdn.example.com/1.jpg", "https://cdn.example.com/2.jpg"},
				"seo_metadata":      strings.Repeat("seo ", 200),
			},
		},
	}

	items := providers.NormalizeSearchPayload("swiggy_food", "Swiggy Food", providers.VerticalFood, bloated, 10)
	if len(items) != 1 {
		t.Fatalf("expected 1 normalized item, got %d", len(items))
	}
	it := items[0]
	if it.PriceINR != 349 || it.BestDiscount != 50 || it.LandedEstINR != 349 {
		t.Fatalf("unexpected price math: %+v", it)
	}
	if it.ETAMins != 26 || it.Subtitle != "Biryani, Andhra, North Indian" {
		t.Fatalf("unexpected ETA/subtitle: %+v", it)
	}
}

func TestNormalizeNestedSwiggyCardAndCurrencyParsing(t *testing.T) {
	payload := map[string]any{
		"data": map[string]any{
			"cards": []any{
				map[string]any{
					"card": map[string]any{
						"info": map[string]any{
							"id":         float64(98123),
							"name":       "CTR Shri Sagar",
							"areaName":   "Malleshwaram",
							"costForTwo": "₹300 for two",
							"avgRating":  4.7,
							"isVeg":      true,
							"sla": map[string]any{
								"deliveryTime": 22,
								"slaString":    "20-25 mins",
							},
							"aggregatedDiscountInfoV3": map[string]any{
								"header":    "20% OFF",
								"subHeader": "UP TO ₹50",
							},
						},
					},
				},
			},
		},
	}

	items := providers.NormalizeSearchPayload("swiggy_food", "Swiggy Food", providers.VerticalFood, payload, 10)
	if len(items) != 1 {
		t.Fatalf("expected 1 unwrapped restaurant item, got %d: %+v", len(items), items)
	}
	it := items[0]
	if it.ID != "98123" || it.Name != "CTR Shri Sagar" || it.PriceINR != 300 || it.ETAMins != 22 || it.BestDiscount != 50 || it.LandedEstINR != 250 {
		t.Fatalf("unexpected normalized nested Swiggy item: %+v", it)
	}
	if it.Veg == nil || !*it.Veg {
		t.Fatalf("expected veg=true from isVeg, got %+v", it.Veg)
	}
}

func TestNormalizeAmazonAndFlipkartShoppingPayload(t *testing.T) {
	payload := map[string]any{
		"products": []any{
			map[string]any{
				"asin":               "B09XS7JWHH",
				"title":              "Sony WH-1000XM5 Wireless Headphones",
				"brand":              "Sony",
				"seller_name":        "Appario Retail",
				"deal_price":         "₹24,990",
				"mrp":                "₹34,990",
				"bank_discount_inr":  1500,
				"bank_offer_code":    "HDFC1500",
				"estimated_delivery": "Tomorrow",
				"rating":             4.6,
				"in_stock":           true,
			},
		},
	}
	items := providers.NormalizeSearchPayload("amazon", "Amazon India", providers.VerticalShopping, payload, 5)
	if len(items) != 1 {
		t.Fatalf("expected 1 shopping item, got %d", len(items))
	}
	it := items[0]
	if it.ID != "B09XS7JWHH" || it.Brand != "Sony" || it.PriceINR != 24990 || it.BestDiscount != 1500 || it.LandedEstINR != 23490 || it.ETAText != "Tomorrow" || it.ETAMins != 0 {
		t.Fatalf("unexpected normalized shopping item: %+v", it)
	}
}

func TestETADateParsingAndOfferCommaAnchoring(t *testing.T) {
	payload := map[string]any{
		"products": []any{
			map[string]any{
				"id":                 "p1",
				"name":               "Sony Headphones",
				"price_inr":          24990,
				"offer":              "Flat ₹1,500 off",
				"estimated_delivery": "Mon, 9 Dec",
			},
			map[string]any{
				"id":                 "p2",
				"name":               "Pixel Buds",
				"price_inr":          19999,
				"offer":              "10% off up to ₹1,500",
				"estimated_delivery": "Free delivery by 15 December",
			},
			map[string]any{
				"id":                 "p3",
				"name":               "Biryani Bowl",
				"price_inr":          350,
				"offer":              "Min order ₹299: Flat ₹50 off",
				"estimated_delivery": "Get it by 9 PM",
			},
			map[string]any{
				"id":                 "p4",
				"name":               "Fast Delivery Meal",
				"price_inr":          280,
				"sla":                "25-30 mins",
			},
			map[string]any{
				"id":                 "p5",
				"name":               "Slow Delivery Meal",
				"price_inr":          280,
				"sla":                "1 hr 15 mins",
			},
			map[string]any{
				"id":        "p6",
				"name":      "BOGO Pizza",
				"price_inr": 499,
				"offer":     "Buy 1 Get 1 Free",
			},
			map[string]any{
				"id":        "p7",
				"name":      "Cashback Coffee",
				"price_inr": 300,
				"offer":     "Get ₹100 cashback",
			},
		},
	}
	items := providers.NormalizeSearchPayload("amazon", "Amazon India", providers.VerticalShopping, payload, 10)
	if len(items) != 7 {
		t.Fatalf("expected 7 items, got %d", len(items))
	}
	if items[0].ETAMins != 0 || items[0].ETAText != "Mon, 9 Dec" || items[0].BestDiscount != 1500 {
		t.Fatalf("p1 failed comma offer / date ETA: %+v", items[0])
	}
	if items[1].ETAMins != 0 || items[1].ETAText != "Free delivery by 15 December" || items[1].BestDiscount != 1500 {
		t.Fatalf("p2 failed comma pct cap / date ETA: %+v", items[1])
	}
	if items[2].ETAMins != 0 || items[2].ETAText != "Get it by 9 PM" || items[2].BestDiscount != 50 {
		t.Fatalf("p3 failed min-order offer / clock ETA: %+v", items[2])
	}
	if items[3].ETAMins != 25 {
		t.Fatalf("p4 expected 25 mins, got %+v", items[3])
	}
	if items[4].ETAMins != 75 {
		t.Fatalf("p5 expected 75 mins, got %+v", items[4])
	}
	if items[5].BestDiscount != 0 {
		t.Fatalf("p6 expected Buy 1 Get 1 Free not to parse as ₹1 discount, got %+v", items[5])
	}
	if items[6].BestDiscount != 100 {
		t.Fatalf("p7 expected Get ₹100 cashback to parse as ₹100, got %+v", items[6])
	}
}

func TestMCPProviderGetMenuSeparationAndCartRemoveForcesZeroQty(t *testing.T) {
	var mu sync.Mutex
	var lastMenuArgs map[string]any
	var lastCartArgs map[string]any

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "mock", Version: "1.0"}, nil)
	srv.AddTool(&sdkmcp.Tool{
		Name:        "get_restaurant_menu",
		Description: "Get menu or product details",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"restaurant_id":{"type":"string"},"item_id":{"type":"string"}}}`),
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var m map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &m)
		mu.Lock()
		lastMenuArgs = m
		mu.Unlock()
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"items":[{"id":"i1","name":"Dosa","price_inr":120}]}`}}}, nil
	})
	srv.AddTool(&sdkmcp.Tool{
		Name:        "update_cart_item",
		Description: "Update cart item quantity",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"item_id":{"type":"string"},"quantity":{"type":"integer"}}}`),
	}, func(_ context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var m map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &m)
		mu.Lock()
		lastCartArgs = m
		mu.Unlock()
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"cart_id":"c1","items":[],"total_inr":0}`}}}, nil
	})

	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	ts := httptest.NewServer(h)
	defer ts.Close()

	dir := t.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "tok", ExpiresAt: time.Now().Add(time.Hour)})

	p := providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood},
		Endpoint: ts.URL, Official: true,
	}, vault, cache, ts.Client().Transport)

	// 1. Restaurant menu request must NOT populate item_id.
	if _, err := p.GetMenu(context.Background(), providers.MenuRequest{RestaurantID: "rest_42"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotMenu := lastMenuArgs
	mu.Unlock()
	if gotMenu["restaurant_id"] != "rest_42" || gotMenu["item_id"] != nil {
		t.Fatalf("expected restaurant_id=rest_42 without item_id, got %+v", gotMenu)
	}

	// 2. Product details request populates item_id.
	if _, err := p.GetMenu(context.Background(), providers.MenuRequest{ProductID: "sku_9"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotProd := lastMenuArgs
	mu.Unlock()
	if gotProd["item_id"] != "sku_9" {
		t.Fatalf("expected item_id=sku_9, got %+v", gotProd)
	}

	// 3. action=remove must force quantity=0 even if caller passed Qty=3.
	if _, err := p.MutateCart(context.Background(), providers.CartMutation{Action: "remove", ItemID: "m1", Qty: 3}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotCart := lastCartArgs
	mu.Unlock()
	if q, ok := gotCart["quantity"].(float64); !ok || q != 0 {
		t.Fatalf("expected action=remove to force quantity=0, got %+v", gotCart)
	}
}

func TestPluggableLocalAdapterWithoutTokenAndEndpointValidation(t *testing.T) {
	// 1. Local loopback MCP adapter in adapters.json WITHOUT token (matching README docs) MUST connect & search cleanly.
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "local-amazon", Version: "1.0"}, nil)
	srv.AddTool(&sdkmcp.Tool{
		Name:        "search_products",
		Description: "Search Amazon India shopping products",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{
			Text: `{"products":[{"asin":"B0TEST","title":"Logitech MX Master 3S","price_inr":8995,"in_stock":true}]}`,
		}}}, nil
	})
	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	ts := httptest.NewServer(h)
	defer ts.Close()

	dir := t.TempDir()
	cfgRaw, _ := json.Marshal(map[string]providers.AdapterHookConfig{
		"amazon":   {Endpoint: ts.URL, Enabled: true},
		"flipkart": {Endpoint: "http://insecure-remote.example/mcp", Enabled: true},
	})
	if err := os.WriteFile(filepath.Join(dir, "adapters.json"), cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)

	amz := providers.NewAmazonAdapter(dir, vault, cache, ts.Client().Transport)
	if meta := amz.Meta(context.Background()); meta.State != providers.StateConnected {
		t.Fatalf("expected unauthenticated loopback adapter to report StateConnected, got %+v", meta)
	}
	sr, err := amz.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "MX Master"})
	if err != nil || len(sr.Items) != 1 || sr.Items[0].ID != "B0TEST" {
		t.Fatalf("expected loopback adapter search to succeed without token, err=%v res=%+v", err, sr)
	}

	// 2. Remote plaintext HTTP adapter endpoint MUST be rejected cleanly with StateError.
	fk := providers.NewFlipkartAdapter(dir, vault, cache, nil)
	if meta := fk.Meta(context.Background()); meta.State != providers.StateError {
		t.Fatalf("expected insecure remote HTTP adapter to report StateError, got %+v", meta)
	}
	if _, err := fk.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "phone"}); err == nil || errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected validation error (not unconfigured) for insecure remote HTTP adapter, got %v", err)
	}

	// 3. Removing a static token from adapters.json MUST NOT leak the old secret from vault,
	// and a 401 from an adapter MUST give an adapter token hint (not `mercat connect amazon`).
	var authHeaderMu sync.Mutex
	var lastAuthHeader string
	var force401 bool
	authTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaderMu.Lock()
		lastAuthHeader = r.Header.Get("Authorization")
		rej := force401
		authHeaderMu.Unlock()
		if rej {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer authTS.Close()

	// Step A: Configure with static token -> transmits Bearer secret_old_1 without persisting to vault.
	cfgWithTok, _ := json.Marshal(map[string]providers.AdapterHookConfig{
		"amazon": {Endpoint: authTS.URL, Token: "secret_old_1", Enabled: true},
	})
	_ = os.WriteFile(filepath.Join(dir, "adapters.json"), cfgWithTok, 0o600)
	amzTok := providers.NewAmazonAdapter(dir, vault, cache, authTS.Client().Transport)
	if _, err := amzTok.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "MX"}); err != nil {
		t.Fatal(err)
	}
	authHeaderMu.Lock()
	got1 := lastAuthHeader
	authHeaderMu.Unlock()
	if got1 != "Bearer secret_old_1" {
		t.Fatalf("expected Bearer secret_old_1, got %q", got1)
	}

	// Step B: Remove token from adapters.json -> next adapter instance MUST NOT leak secret_old_1.
	cfgNoTok, _ := json.Marshal(map[string]providers.AdapterHookConfig{
		"amazon": {Endpoint: authTS.URL, Enabled: true},
	})
	_ = os.WriteFile(filepath.Join(dir, "adapters.json"), cfgNoTok, 0o600)
	amzNoTok := providers.NewAmazonAdapter(dir, vault, cache, authTS.Client().Transport)
	if _, err := amzNoTok.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "MX"}); err != nil {
		t.Fatal(err)
	}
	authHeaderMu.Lock()
	got2 := lastAuthHeader
	force401 = true
	authHeaderMu.Unlock()
	if got2 != "" {
		t.Fatalf("stale adapter secret leaked after token removal: got Authorization=%q", got2)
	}

	// Step C: HTTP 401 from pluggable adapter yields actionable MERCAT_AMAZON_TOKEN hint (never `mercat connect amazon`).
	_, err = amzNoTok.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalShopping, Query: "MX"})
	var authErr *oauth.AuthRequiredError
	if !errors.As(err, &authErr) || !strings.Contains(authErr.Error(), "MERCAT_AMAZON_TOKEN") || strings.Contains(authErr.Error(), "mercat connect amazon") {
		t.Fatalf("expected adapter token hint on 401 without dead-end OAuth connect command, got %v", err)
	}
}
