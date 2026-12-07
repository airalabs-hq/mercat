package providers_test

import (
	"context"
	"errors"
	"strings"
	"testing"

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
