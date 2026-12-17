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

func TestNormalizeEdgeCasesNegativeDiscountFractionalETAEmptyCartAndAllNormalizers(t *testing.T) {
	// 1. Negative discount (-80) subtracts ₹80 instead of adding ₹80; fractional ETA "1.5 hrs" -> 90m; negative fees clamped to 0.
	searchRaw := map[string]any{
		"items": []any{
			map[string]any{
				"id":               "it1",
				"name":             "Paneer Tikka",
				"price_inr":        300,
				"delivery_fee_inr": -15,
				"discount_inr":     -80,
				"eta_text":         "1.5 hrs",
			},
		},
	}
	items := providers.NormalizeSearchPayload("zomato", "Zomato", providers.VerticalFood, searchRaw, 5)
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].DeliveryFee != 0 || items[0].BestDiscount != 80 || items[0].LandedEstINR != 220 || items[0].ETAMins != 90 {
		t.Fatalf("unexpected negative-discount / fractional-hour normalization: %+v", items[0])
	}

	// 2. NormalizeMenuPayload skips container objects with "products"/"menu" and respects vegOnly.
	menuRaw := map[string]any{
		"restaurant_name": "Biryani House",
		"categories": []any{
			map[string]any{
				"name": "Starters Category",
				"products": []any{
					map[string]any{"id": "v1", "name": "Veg Kebab", "price_inr": 180, "veg": true},
					map[string]any{"id": "nv1", "name": "Chicken 65", "price_inr": 240, "veg": false},
				},
			},
		},
	}
	menu := providers.NormalizeMenuPayload("swiggy_food", "r1", menuRaw, true, 10)
	if len(menu.Items) != 1 || menu.Items[0].ID != "v1" {
		t.Fatalf("expected only veg item without container leak, got %+v", menu.Items)
	}

	// 3. NormalizeCartPayload: negative discount becomes +80, AND empty cart with ui_banners/available_coupons stays empty with TotalINR=0!
	cartRaw := map[string]any{
		"cart": map[string]any{
			"cart_id":          "c_neg",
			"item_total_inr":   400,
			"delivery_fee_inr": 30,
			"discount_inr":     -80,
			"items":            []any{map[string]any{"item_id": "m1", "name": "Biryani", "qty": 1, "price_inr": 400}},
		},
	}
	cs := providers.NormalizeCartPayload("swiggy_food", cartRaw)
	if cs.DiscountINR != 80 || cs.TotalINR != 350 {
		t.Fatalf("expected discount=80 and total=350 (400+30-80), got %+v", cs)
	}
	emptyCartRaw := map[string]any{
		"cart": map[string]any{
			"cart_id":           "c_empty",
			"delivery_fee_inr":  25,
			"ui_banners":        []any{map[string]any{"name": "Free delivery above ₹199", "price_inr": 199}},
			"available_coupons": []any{map[string]any{"title": "SAVE50"}},
		},
	}
	emptyCS := providers.NormalizeCartPayload("swiggy_food", emptyCartRaw)
	if len(emptyCS.Items) != 0 || emptyCS.TotalINR != 0 {
		t.Fatalf("expected empty cart without banner leakage or synthetic delivery total, got %+v", emptyCS)
	}
	// Map-keyed cart items MUST preserve deterministic sorted order across repeated calls.
	mapCartRaw := map[string]any{
		"cart": map[string]any{
			"items": map[string]any{
				"k_z": map[string]any{"item_id": "z", "name": "Zinger", "qty": 1, "price_inr": 200},
				"k_a": map[string]any{"item_id": "a", "name": "Aloo Tikki", "qty": 1, "price_inr": 100},
				"k_m": map[string]any{"item_id": "m", "name": "Masala Fries", "qty": 1, "price_inr": 120},
			},
		},
	}
	for i := 0; i < 10; i++ {
		mcs := providers.NormalizeCartPayload("swiggy_food", mapCartRaw)
		if len(mcs.Items) != 3 || mcs.Items[0].ItemID != "a" || mcs.Items[1].ItemID != "m" || mcs.Items[2].ItemID != "z" {
			t.Fatalf("expected deterministic sorted map-keyed cart items, iter=%d got %+v", i, mcs.Items)
		}
	}

	// 4. Dine-in slots, dine-in book, checkout receipt, orders (with activeOnly + verticals), and Manager selectors/sorting.
	slots := providers.NormalizeDineinSlotsPayload("swiggy_dineout", "v1", map[string]any{
		"slots": []any{map[string]any{"slot_id": "s1", "time": "20:00", "cover_charge_inr": -50, "cancellation_fee_inr": 100}},
	})
	if len(slots) != 1 || slots[0].CoverChargeINR != 0 || slots[0].CancellationFeeINR != 100 {
		t.Fatalf("unexpected dinein slots: %+v", slots)
	}
	booked := providers.NormalizeDineinBookPayload("zomato", providers.DineinBookRequest{VenueID: "v1", Date: "2026-12-18", Time: "20:00", PartySize: 4}, map[string]any{
		"booking": map[string]any{"booking_id": "bk9", "venue_name": "Toit", "status": "confirmed", "cover_charge_inr": 500},
	})
	if booked.BookingID != "bk9" || booked.CoverChargeINR != 500 {
		t.Fatalf("unexpected dinein booking: %+v", booked)
	}
	rcpt := providers.NormalizeCheckoutPayload("swiggy_food", providers.CheckoutRequest{QuotedTotal: 340, PaymentMode: "UPI"}, map[string]any{
		"order": map[string]any{"order_id": "ord1", "status": "confirmed", "total_inr": 340, "eta_mins": 25},
	})
	if rcpt.OrderID != "ord1" || rcpt.ETAMins != 25 {
		t.Fatalf("unexpected checkout receipt: %+v", rcpt)
	}
	orders := providers.NormalizeOrdersPayload("swiggy_food", map[string]any{
		"orders": []any{
			map[string]any{"order_id": "o1", "restaurant_name": "Meghana", "status": "preparing", "total_inr": 340, "vertical": "food"},
			map[string]any{"order_id": "o2", "store_name": "Instamart", "status": "delivered", "total_inr": 210, "vertical": "grocery"},
			map[string]any{"order_id": "o3", "vendor_name": "Amazon", "status": "shipped", "total_inr": 1999, "vertical": "shopping"},
		},
	}, true, 10)
	if len(orders) != 2 || orders[0].OrderID != "o1" || orders[1].Vertical != providers.VerticalShopping {
		t.Fatalf("unexpected active orders normalization: %+v", orders)
	}

	// Manager selectors, aliases, and SortSearchItems.
	if got := providers.ExpandProviderSelector("swiggy"); len(got) != 4 {
		t.Fatalf("expected 4 swiggy providers, got %v", got)
	}
	if got := providers.ExpandProviderSelector("shopping"); len(got) != 2 {
		t.Fatalf("expected 2 shopping providers, got %v", got)
	}
	if got := providers.ExpandProviderSelector("all"); len(got) != 9 {
		t.Fatalf("expected 9 total providers, got %v", got)
	}
	if providers.NormalizeProviderID("amzn") != "amazon" || providers.NormalizeProviderID("fk") != "flipkart" || providers.NormalizeProviderID("im") != "swiggy_instamart" {
		t.Fatalf("unexpected provider alias normalization")
	}
	sortItems := []providers.SearchItem{
		{Name: "Slow", ProviderID: "a", PriceINR: 100, ETAMins: 40, Rating: 4.1},
		{Name: "Fast", ProviderID: "b", PriceINR: 150, ETAMins: 15, Rating: 4.9},
	}
	providers.SortSearchItems(sortItems, "eta")
	if sortItems[0].Name != "Fast" {
		t.Fatalf("expected Fast first on eta sort, got %+v", sortItems)
	}
	providers.SortSearchItems(sortItems, "rating")
	if sortItems[0].Name != "Fast" {
		t.Fatalf("expected highest rating first, got %+v", sortItems)
	}

	// DataDir-aware unconfigured error hint on PluggableAdapter.
	customDir := t.TempDir()
	bl := providers.NewBlinkitAdapter(customDir, nil, nil, nil)
	if _, err := bl.Search(context.Background(), providers.SearchRequest{Vertical: providers.VerticalGrocery, Query: "milk"}); err == nil || !strings.Contains(err.Error(), customDir) {
		t.Fatalf("expected dataDir-aware adapters.json hint, got %v", err)
	}
	// Verify all unconfigured adapter methods return ErrAdapterNotConfigured cleanly.
	if _, err := bl.Probe(context.Background()); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected Probe unconfigured error, got %v", err)
	}
	if _, err := bl.Tools(context.Background(), false); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected Tools unconfigured error, got %v", err)
	}
	if _, err := bl.GetMenu(context.Background(), providers.MenuRequest{}); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected GetMenu unconfigured error, got %v", err)
	}
	if _, err := bl.GetCart(context.Background()); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected GetCart unconfigured error, got %v", err)
	}
	if _, err := bl.MutateCart(context.Background(), providers.CartMutation{Action: "add"}); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected MutateCart unconfigured error, got %v", err)
	}
	if _, _, err := bl.ListDineinSlots(context.Background(), "", "", "", "", 2); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected ListDineinSlots unconfigured error, got %v", err)
	}
	if _, err := bl.BookDinein(context.Background(), providers.DineinBookRequest{}); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected BookDinein unconfigured error, got %v", err)
	}
	if _, err := bl.Checkout(context.Background(), providers.CheckoutRequest{}); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected Checkout unconfigured error, got %v", err)
	}
	if _, _, err := bl.ListOrders(context.Background(), false, 5); !errors.Is(err, providers.ErrAdapterNotConfigured) {
		t.Fatalf("expected ListOrders unconfigured error, got %v", err)
	}
	_ = bl.Close()
}

func TestMCPProviderFullLifecycleAndManagerFanOut(t *testing.T) {
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "full-mock", Version: "1.0"}, nil)
	addJSONTool := func(name, desc, payload string) {
		srv.AddTool(&sdkmcp.Tool{
			Name:        name,
			Description: desc,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"restaurant_id":{"type":"string"},"item_id":{"type":"string"},"qty":{"type":"integer"},"coupon":{"type":"string"},"address_id":{"type":"string"},"slot_id":{"type":"string"},"date":{"type":"string"},"time":{"type":"string"},"party_size":{"type":"integer"},"cart_id":{"type":"string"},"limit":{"type":"integer"}}}`),
		}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
			return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: payload}}}, nil
		})
	}
	addJSONTool("search_restaurants", "Search food restaurants", `{"restaurants":[{"id":"r1","name":"MTR","price_inr":180,"veg":true,"in_stock":true},{"id":"r2","name":"NonVeg Grill","price_inr":250,"veg":false,"in_stock":true}]}`)
	addJSONTool("get_menu", "Get restaurant menu", `{"restaurant_name":"MTR","items":[{"id":"m1","name":"Masala Dosa","price_inr":110,"veg":true},{"id":"m2","name":"Filter Coffee","price_inr":50,"veg":true}]}`)
	addJSONTool("get_cart", "View active cart", `{"cart_id":"c1","items":[{"item_id":"m1","name":"Masala Dosa","qty":1,"price_inr":110}],"total_inr":110}`)
	addJSONTool("add_to_cart", "Add item to cart", `{"cart_id":"c1","items":[{"item_id":"m1","name":"Masala Dosa","qty":1,"price_inr":110}],"total_inr":110}`)
	addJSONTool("update_cart", "Update cart item qty", `{"cart_id":"c1","items":[{"item_id":"m1","name":"Masala Dosa","qty":2,"price_inr":110}],"total_inr":220}`)
	addJSONTool("clear_cart", "Clear active cart", `{"cart_id":"c1","items":[],"total_inr":0}`)
	addJSONTool("apply_coupon", "Apply promo coupon", `{"cart_id":"c1","coupon_applied":"SAVE20","items":[{"item_id":"m1","name":"Masala Dosa","qty":2,"price_inr":110}],"discount_inr":20,"total_inr":200}`)
	addJSONTool("get_slots", "List dine-in slots", `{"slots":[{"slot_id":"s1","venue_id":"v1","time":"19:30","cover_charge_inr":0}]}`)
	addJSONTool("book_table", "Book dining table", `{"booking_id":"b1","venue_name":"MTR","status":"confirmed"}`)
	addJSONTool("place_order", "Place live checkout order", `{"order_id":"ord1","status":"confirmed","total_inr":200}`)
	addJSONTool("list_orders", "List orders", `{"orders":[{"order_id":"ord1","restaurant_name":"MTR","status":"preparing","total_inr":200}]}`)

	h := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return srv }, &sdkmcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	ts := httptest.NewServer(h)
	defer ts.Close()

	dir := t.TempDir()
	vault, _ := oauth.OpenVault(dir)
	cache, _ := mcpclient.OpenSchemaCache(dir)
	_ = vault.SaveToken(oauth.TokenRecord{ProviderID: "swiggy_food", AccessToken: "tok", ExpiresAt: time.Now().Add(time.Hour)})

	p := providers.NewMCPProvider(providers.ProviderSpec{
		ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood, providers.VerticalDinein},
		Endpoint: ts.URL, Official: true,
	}, vault, cache, ts.Client().Transport)
	defer func() { _ = p.Close() }()

	ctx := context.Background()
	if sr, err := p.Search(ctx, providers.SearchRequest{Vertical: providers.VerticalFood, Query: "Dosa", VegOnly: true, Limit: 5}); err != nil || len(sr.Items) != 1 || sr.Items[0].ID != "r1" {
		t.Fatalf("Search(VegOnly) failed: err=%v sr=%+v", err, sr)
	}
	if mr, err := p.GetMenu(ctx, providers.MenuRequest{RestaurantID: "r1", Query: "coffee", Limit: 5}); err != nil || len(mr.Items) != 1 || mr.Items[0].ID != "m2" {
		t.Fatalf("GetMenu(Query) failed: err=%v mr=%+v", err, mr)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "view"}); err != nil {
		t.Fatalf("MutateCart(view) failed: %v", err)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "add", RestaurantID: "r1", ItemID: "m1", Qty: 1, AddressID: "a1"}); err != nil {
		t.Fatalf("MutateCart(add) failed: %v", err)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "update", RestaurantID: "r1", ItemID: "m1", Qty: 2}); err != nil {
		t.Fatalf("MutateCart(update) failed: %v", err)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "coupon", Coupon: "SAVE20"}); err != nil {
		t.Fatalf("MutateCart(coupon) failed: %v", err)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "clear"}); err != nil {
		t.Fatalf("MutateCart(clear) failed: %v", err)
	}
	if _, err := p.MutateCart(ctx, providers.CartMutation{Action: "bogus"}); err == nil {
		t.Fatalf("expected unsupported cart action error")
	}
	if slots, _, err := p.ListDineinSlots(ctx, "v1", "MTR", "Indiranagar", "2026-12-18", 2); err != nil || len(slots) != 1 {
		t.Fatalf("ListDineinSlots failed: err=%v slots=%+v", err, slots)
	}
	if bk, err := p.BookDinein(ctx, providers.DineinBookRequest{VenueID: "v1", SlotID: "s1", Date: "2026-12-18", Time: "19:30", PartySize: 2}); err != nil || bk.BookingID != "b1" {
		t.Fatalf("BookDinein failed: err=%v bk=%+v", err, bk)
	}
	if rcpt, err := p.Checkout(ctx, providers.CheckoutRequest{CartID: "c1", AddressID: "a1", PaymentMode: "UPI", QuotedTotal: 200}); err != nil || rcpt.OrderID != "ord1" {
		t.Fatalf("Checkout failed: err=%v rcpt=%+v", err, rcpt)
	}
	if orders, _, err := p.ListOrders(ctx, true, 5); err != nil || len(orders) != 1 {
		t.Fatalf("ListOrders failed: err=%v orders=%+v", err, orders)
	}

	// Default NewManager + ListMeta + SelectProviders + FanOutSearch + Close.
	mgr := providers.NewManager(dir, vault, cache, ts.Client().Transport)
	if len(mgr.ListMeta(ctx)) != 9 {
		t.Fatalf("expected 9 registered providers in default manager, got %d", len(mgr.ListMeta(ctx)))
	}
	mgr.Register(p)
	targets := mgr.SelectProviders(ctx, []string{"swiggy_food"}, providers.VerticalFood, nil, true)
	if len(targets) != 1 {
		t.Fatalf("expected 1 selected provider, got %d", len(targets))
	}
	outcomes := mgr.FanOutSearch(ctx, targets, providers.SearchRequest{Vertical: providers.VerticalFood, Query: "Dosa", Limit: 5})
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("FanOutSearch failed: %+v", outcomes)
	}
	_ = mgr.Close()
}
