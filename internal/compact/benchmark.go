package compact

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/airalabs-hq/mercat/internal/compare"
	"github.com/airalabs-hq/mercat/internal/providers"
)

// BenchmarkRow records exact byte and token savings for a single MCP operation.
type BenchmarkRow struct {
	Operation     string  `json:"operation"`
	RawBytes      int     `json:"raw_bytes"`
	RawTokens     int     `json:"raw_tokens"`
	CompactBytes  int     `json:"compact_bytes"`
	CompactTokens int     `json:"compact_tokens"`
	SavingsPct    float64 `json:"savings_pct"`
}

// BenchmarkReport summarizes end-to-end token savings vs connecting 6 raw upstream MCP servers.
type BenchmarkReport struct {
	Rows             []BenchmarkRow `json:"rows"`
	TotalRawBytes    int            `json:"total_raw_bytes"`
	TotalRawTokens   int            `json:"total_raw_tokens"`
	TotalMercatBytes int            `json:"total_mercat_bytes"`
	TotalMercatToks  int            `json:"total_mercat_tokens"`
	OverallSavings   float64        `json:"overall_savings_pct"`
}

// MeasureSavings computes exact raw-vs-compact metrics for representative 6-upstream commerce payloads.
func MeasureSavings(mercatToolsListJSON []byte) BenchmarkReport {
	rawToolsJSON := buildSimulatedRaw6MCPToolList()
	rawSearchFood := buildSimulatedRawSearchPayload("food", 10)
	rawSearchGrocery := buildSimulatedRawSearchPayload("grocery", 10)
	rawSearchShopping := buildSimulatedRawSearchPayload("shopping", 10)
	rawMenu := buildSimulatedRawMenuPayload(18)
	rawCart := buildSimulatedRawCartPayload()

	// Build mercat equivalents from the exact same underlying normalized items!
	normFoodSwiggy := providers.NormalizeSearchPayload("swiggy_food", "Swiggy Food", providers.VerticalFood, decodeRawMap(rawSearchFood[0]), 10)
	normFoodZomato := providers.NormalizeSearchPayload("zomato", "Zomato", providers.VerticalFood, decodeRawMap(rawSearchFood[1]), 10)
	compareFoodOut := FormatCompare(compare.CompareReport{
		Vertical: providers.VerticalFood,
		Query:    "Biryani",
		Area:     "Indiranagar",
		SortBy:   "landed_cost",
		ProviderNotes: map[string]string{
			"swiggy_food": "10 hits (42ms)",
			"zomato":      "10 hits (48ms)",
		},
		Groups: buildSampleGroups(normFoodSwiggy, normFoodZomato),
	})

	normGrocIM := providers.NormalizeSearchPayload("swiggy_instamart", "Swiggy Instamart", providers.VerticalGrocery, decodeRawMap(rawSearchGrocery[0]), 10)
	normGrocZp := providers.NormalizeSearchPayload("zepto", "Zepto", providers.VerticalGrocery, decodeRawMap(rawSearchGrocery[1]), 10)
	compareGrocOut := FormatCompare(compare.CompareReport{
		Vertical: providers.VerticalGrocery,
		Query:    "Amul Milk",
		Area:     "Indiranagar",
		SortBy:   "landed_cost",
		ProviderNotes: map[string]string{
			"swiggy_instamart": "10 hits (38ms)",
			"zepto":            "10 hits (35ms)",
		},
		Groups: buildSampleGroups(normGrocIM, normGrocZp),
	})

	normShopAmz := providers.NormalizeSearchPayload("amazon", "Amazon India", providers.VerticalShopping, decodeRawMap(rawSearchShopping[0]), 10)
	normShopFk := providers.NormalizeSearchPayload("flipkart", "Flipkart", providers.VerticalShopping, decodeRawMap(rawSearchShopping[1]), 10)
	compareShopOut := FormatCompare(compare.CompareReport{
		Vertical: providers.VerticalShopping,
		Query:    "Sony WH-1000XM5",
		SortBy:   "landed_cost",
		ProviderNotes: map[string]string{
			"amazon":   "10 hits (61ms)",
			"flipkart": "10 hits (64ms)",
		},
		Groups: buildSampleGroups(normShopAmz, normShopFk),
	})

	menuOut := FormatMenu(providers.NormalizeMenuPayload("swiggy_food", "rest_meghana", decodeRawMap(rawMenu), false, 18))
	cartOut := FormatCart(providers.NormalizeCartPayload("swiggy_food", decodeRawMap(rawCart)))

	rows := []BenchmarkRow{
		measureRow("tools/list (6 MCPs vs 9 tools)", string(rawToolsJSON), string(mercatToolsListJSON)),
		measureRow("food compare (Swiggy+Zomato)", rawSearchFood[0]+"\n"+rawSearchFood[1], compareFoodOut),
		measureRow("grocery compare (IM+Zepto)", rawSearchGrocery[0]+"\n"+rawSearchGrocery[1], compareGrocOut),
		measureRow("shopping compare (Amz+FK)", rawSearchShopping[0]+"\n"+rawSearchShopping[1], compareShopOut),
		measureRow("catalog/menu (18 items)", rawMenu, menuOut),
		measureRow("cart & fee breakdown", rawCart, cartOut),
	}

	var rep BenchmarkReport
	rep.Rows = rows
	for _, r := range rows {
		rep.TotalRawBytes += r.RawBytes
		rep.TotalRawTokens += r.RawTokens
		rep.TotalMercatBytes += r.CompactBytes
		rep.TotalMercatToks += r.CompactTokens
	}
	if rep.TotalRawTokens > 0 {
		rep.OverallSavings = float64(rep.TotalRawTokens-rep.TotalMercatToks) * 100.0 / float64(rep.TotalRawTokens)
	}
	return rep
}

func measureRow(op, raw, compactStr string) BenchmarkRow {
	rt := EstimateTokens(raw)
	ct := EstimateTokens(compactStr)
	pct := 0.0
	if rt > 0 {
		pct = float64(rt-ct) * 100.0 / float64(rt)
	}
	return BenchmarkRow{
		Operation:     op,
		RawBytes:      len(raw),
		RawTokens:     rt,
		CompactBytes:  len(compactStr),
		CompactTokens: ct,
		SavingsPct:    pct,
	}
}

func decodeRawMap(s string) any {
	var v any
	_ = json.Unmarshal([]byte(s), &v)
	return v
}

func buildSampleGroups(a, b []providers.SearchItem) []compare.ComparisonGroup {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	groups := make([]compare.ComparisonGroup, 0, n)
	for i := 0; i < n; i++ {
		o1 := toBenchOffer(a[i])
		o2 := toBenchOffer(b[i])
		best, second := o1, o2
		if o2.LandedCostINR < o1.LandedCostINR {
			best, second = o2, o1
		}
		groups = append(groups, compare.ComparisonGroup{
			Label:       a[i].Name,
			Best:        best,
			Options:     []compare.OfferOption{best, second},
			SavingsINR:  second.LandedCostINR - best.LandedCostINR,
			FastestETA:  fmt.Sprintf("%dm", minInt(o1.ETAMins, o2.ETAMins)),
			CrossListed: true,
		})
	}
	return groups
}

func toBenchOffer(it providers.SearchItem) compare.OfferOption {
	unitLabel := ""
	if spec, ok := compare.ParsePackUnit(it.PackSize, it.Name); ok {
		_, unitLabel = spec.UnitPrice(it.PriceINR)
	}
	return compare.OfferOption{
		ProviderID:    it.ProviderID,
		ProviderName:  it.ProviderName,
		ItemID:        it.ID,
		ItemName:      it.Name,
		PackSize:      it.PackSize,
		BasePriceINR:  it.PriceINR,
		DeliveryFee:   it.DeliveryFee,
		PlatformFee:   it.PlatformFee,
		PackagingFee:  it.PackagingFee,
		DiscountINR:   it.BestDiscount,
		Coupon:        it.BestCoupon,
		LandedCostINR: it.LandedEstINR,
		UnitLabel:     unitLabel,
		ETAMins:       it.ETAMins,
		Rating:        it.Rating,
		InStock:       true,
	}
}

func minInt(a, b int) int {
	if a == 0 {
		return b
	}
	if b == 0 || a < b {
		return a
	}
	return b
}

// buildSimulatedRaw6MCPToolList models connecting all 6 raw upstream MCPs (72 tools across Swiggy Food/IM/Dineout/Scenes + Zomato + Zepto).
func buildSimulatedRaw6MCPToolList() []byte {
	services := []struct {
		prefix string
		count  int
	}{
		{"swiggy_food", 14},
		{"swiggy_instamart", 12},
		{"swiggy_dineout", 10},
		{"swiggy_scenes", 8},
		{"zomato", 16},
		{"zepto", 12},
	}
	var tools []map[string]any
	for _, svc := range services {
		for i := 0; i < svc.count; i++ {
			tools = append(tools, map[string]any{
				"name":        fmt.Sprintf("%s_operation_%02d", svc.prefix, i+1),
				"description": fmt.Sprintf("Execute upstream %s catalog, address, cart, coupon, tracking, or fulfillment action #%d with full storefront metadata and session parameters.", svc.prefix, i+1),
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query":           map[string]any{"type": "string", "description": "Search keyword or vendor slug for filtering results"},
						"latitude":        map[string]any{"type": "number", "description": "Delivery GPS latitude coordinate"},
						"longitude":       map[string]any{"type": "number", "description": "Delivery GPS longitude coordinate"},
						"address_id":      map[string]any{"type": "string", "description": "Saved user address identifier"},
						"vendor_id":       map[string]any{"type": "string", "description": "Restaurant, dark store, or venue identifier"},
						"catalog_item_id": map[string]any{"type": "string", "description": "SKU, dish, or slot identifier"},
						"quantity":        map[string]any{"type": "integer", "description": "Unit count for cart mutations"},
						"coupon_code":     map[string]any{"type": "string", "description": "Promotional discount code to evaluate"},
						"session_context": map[string]any{"type": "string", "description": "Upstream client session tracking context"},
					},
					"required": []string{"latitude", "longitude"},
				},
			})
		}
	}
	b, _ := json.Marshal(map[string]any{"tools": tools})
	return b
}

func buildSimulatedRawSearchPayload(vertical string, count int) []string {
	makeProv := func(prov string, priceOffset float64) string {
		rows := make([]map[string]any, 0, count)
		for i := 0; i < count; i++ {
			name := fmt.Sprintf("Meghana Special Biryani #%d", i+1)
			pack := ""
			if vertical == "grocery" {
				name = fmt.Sprintf("Amul Taaza Toned Milk #%d", i+1)
				pack = "1 L"
			} else if vertical == "shopping" {
				name = fmt.Sprintf("Sony WH-1000XM5 Wireless Headphones #%d", i+1)
			}
			rows = append(rows, map[string]any{
				"id":                fmt.Sprintf("%s_item_%d", prov, i+1),
				"name":              name,
				"pack_size":         pack,
				"cuisines":          []string{"Biryani", "Andhra", "North Indian", "South Indian"},
				"price_inr":         240 + priceOffset + float64(i*10),
				"mrp_inr":           280 + priceOffset + float64(i*10),
				"delivery_fee_inr":  29 + priceOffset,
				"platform_fee_inr":  6,
				"packaging_fee_inr": 15,
				"discount_inr":      40,
				"coupon_code":       strings.ToUpper(prov) + "SAVE",
				"eta_mins":          18 + i,
				"rating":            4.5,
				"veg":               vertical == "grocery",
				"in_stock":          true,
				"image_urls": []string{
					"https://media-assets.example.com/cdn-cgi/image/w=660,q=85/v1/product_hero_01.jpg",
					"https://media-assets.example.com/cdn-cgi/image/w=330,q=80/v1/product_thumb_02.jpg",
					"https://media-assets.example.com/cdn-cgi/image/w=120,q=75/v1/product_mini_03.jpg",
				},
				"analytics": map[string]any{
					"impression_id": "imp_9847239847293847293847",
					"widget_id":     "collection_carousel_top_picks_v4",
					"rank":          i + 1,
					"ab_experiment": "ranking_v12_rerank_treatment_b",
				},
				"badges": []map[string]any{
					{"text": "TOP RATED", "lottie_url": "https://cdn.example.com/lottie/top_rated_v2.json", "bg_color": "#FFE8D6"},
					{"text": "SUPERFAST", "lottie_url": "https://cdn.example.com/lottie/fast_v2.json", "bg_color": "#E6F4EA"},
				},
				"seo_slug": fmt.Sprintf("/city/bengaluru/indiranagar/item-%s-%d-best-delivery-offers", prov, i+1),
			})
		}
		b, _ := json.Marshal(map[string]any{"provider": prov, "restaurants": rows})
		return string(b)
	}
	return []string{makeProv("swiggy", 0), makeProv("rival", 15)}
}

func buildSimulatedRawMenuPayload(count int) string {
	items := make([]map[string]any, 0, count)
	for i := 0; i < count; i++ {
		items = append(items, map[string]any{
			"id":          fmt.Sprintf("dish_%02d", i+1),
			"name":        fmt.Sprintf("Signature Dish Item %02d", i+1),
			"category":    "Recommended",
			"description": "Slow cooked aromatic spices with long grain basmati rice served with raita and mirchi ka salan.",
			"price_inr":   260 + float64(i*15),
			"rating":      4.4,
			"veg":         i%2 == 0,
			"in_stock":    true,
			"bestseller":  i < 4,
			"image_urls":  []string{"https://media-assets.example.com/menu/dish_large.jpg", "https://media-assets.example.com/menu/dish_small.jpg"},
			"nutrition":   map[string]any{"kcal": 620, "protein_g": 24, "carbs_g": 68, "fat_g": 19},
			"addons": []map[string]any{
				{"group": "Spice Level", "options": []string{"Mild", "Medium", "Andhra Spicy"}},
				{"group": "Extra Side", "options": []string{"Salna", "Boiled Egg", "Gulab Jamun"}},
			},
			"tracking": map[string]any{"entity_type": "MENU_ITEM", "source": "carousel_v3"},
		})
	}
	b, _ := json.Marshal(map[string]any{
		"restaurant_id":   "rest_meghana",
		"restaurant_name": "Meghana Foods",
		"area":            "Indiranagar",
		"eta_mins":        24,
		"items":           items,
	})
	return string(b)
}

func buildSimulatedRawCartPayload() string {
	b, _ := json.Marshal(map[string]any{
		"cart_id":          "cart_99812",
		"restaurant_id":    "rest_meghana",
		"restaurant_name":  "Meghana Foods",
		"address_tag":      "Home",
		"address_text":     "12th Main, HAL 2nd Stage, Indiranagar, Bengaluru 560038",
		"coupon_applied":   "SWIGGYIT",
		"item_total_inr":   580,
		"delivery_fee_inr": 29,
		"packaging_fee_inr": 20,
		"platform_fee_inr": 6,
		"tax_inr":          29,
		"discount_inr":     80,
		"total_inr":        584,
		"eta_mins":         26,
		"items": []map[string]any{
			{"item_id": "d1", "name": "Boneless Chicken Biryani", "qty": 1, "unit_inr": 360, "total_inr": 360, "image_url": "https://cdn.example.com/d1.jpg", "addons_meta": map[string]any{"id": "a1"}},
			{"item_id": "d2", "name": "Gobi 65 Starter", "qty": 1, "unit_inr": 220, "total_inr": 220, "image_url": "https://cdn.example.com/d2.jpg", "addons_meta": map[string]any{"id": "a2"}},
		},
		"ui_banners": []map[string]any{
			{"type": "upsell", "title": "Add Coke 300ml", "lottie": "https://cdn.example.com/coke.json", "image_url": "https://cdn.example.com/coke.png"},
			{"type": "membership", "title": "Save delivery fee with One", "cta": "JOIN_NOW", "deeplink": "swiggy://one/join"},
		},
		"available_coupons": []map[string]any{
			{"code": "SWIGGYIT", "title": "Flat ₹80 OFF", "description": "Valid on orders above ₹299", "tnc": []string{"Max once per user", "Select banks"}},
			{"code": "HDFC100", "title": "₹100 OFF on HDFC", "description": "Valid on credit cards above ₹499", "tnc": []string{"Weekend only"}},
		},
		"delivery_instructions": []map[string]any{
			{"id": "leave_at_door", "label": "Leave at door", "icon": "https://cdn.example.com/i1.png"},
			{"id": "avoid_ringing", "label": "Avoid ringing bell", "icon": "https://cdn.example.com/i2.png"},
		},
		"analytics_session": map[string]any{"cart_session_uuid": "8d921923-abcd-4123-9823-001122334455", "surge_debug": false},
	})
	return string(b)
}
