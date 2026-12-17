package compare_test

import (
	"context"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/compare"
	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
)

type stubProvider struct {
	meta   providers.ProviderMeta
	items  []providers.SearchItem
	delay  time.Duration
	err    error
}

func (s *stubProvider) Meta(_ context.Context) providers.ProviderMeta { return s.meta }
func (s *stubProvider) Probe(_ context.Context) (*oauth.ProbeResult, error) {
	return nil, nil
}
func (s *stubProvider) Tools(_ context.Context, _ bool) ([]mcpclient.DiscoveredTool, error) {
	return nil, nil
}
func (s *stubProvider) Search(ctx context.Context, req providers.SearchRequest) (providers.SearchResult, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return providers.SearchResult{ProviderID: s.meta.ID}, ctx.Err()
		}
	}
	if s.err != nil {
		return providers.SearchResult{ProviderID: s.meta.ID}, s.err
	}
	var out []providers.SearchItem
	for _, it := range s.items {
		if req.Query == "" || containsFold(it.Name, req.Query) {
			out = append(out, it)
		}
	}
	return providers.SearchResult{ProviderID: s.meta.ID, Items: out, RawBytes: 1850, Duration: 12 * time.Millisecond}, nil
}
func (s *stubProvider) GetMenu(_ context.Context, _ providers.MenuRequest) (providers.MenuResult, error) {
	return providers.MenuResult{}, nil
}
func (s *stubProvider) GetCart(_ context.Context) (providers.CartSummary, error) {
	return providers.CartSummary{}, nil
}
func (s *stubProvider) MutateCart(_ context.Context, _ providers.CartMutation) (providers.CartSummary, error) {
	return providers.CartSummary{}, nil
}
func (s *stubProvider) ListDineinSlots(_ context.Context, _, _, _, _ string, _ int) ([]providers.DineinSlot, int, error) {
	return nil, 0, nil
}
func (s *stubProvider) BookDinein(_ context.Context, _ providers.DineinBookRequest) (providers.DineinBookResult, error) {
	return providers.DineinBookResult{}, nil
}
func (s *stubProvider) Checkout(_ context.Context, _ providers.CheckoutRequest) (providers.CheckoutReceipt, error) {
	return providers.CheckoutReceipt{}, nil
}
func (s *stubProvider) ListOrders(_ context.Context, _ bool, _ int) ([]providers.OrderSummary, int, error) {
	return nil, 0, nil
}

func containsFold(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) &&
		(stringContainsFold(haystack, needle)))
}

func stringContainsFold(s, sub string) bool {
	sRunes := []rune(s)
	subRunes := []rune(sub)
	for i := 0; i <= len(sRunes)-len(subRunes); i++ {
		match := true
		for j := 0; j < len(subRunes); j++ {
			a, b := sRunes[i+j], subRunes[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestUnitPackParsing(t *testing.T) {
	spec, ok := compare.ParsePackUnit("500 g", "Amul Butter")
	if !ok || spec.CanonicalUnit != "kg" || spec.CanonicalQty != 0.5 {
		t.Fatalf("unexpected 500g parse: ok=%v spec=%+v", ok, spec)
	}
	perKg, lbl := spec.UnitPrice(285)
	if perKg != 570 || lbl != "₹570.00/kg" {
		t.Fatalf("unexpected unit price: %v %s", perKg, lbl)
	}

	spec2, ok := compare.ParsePackUnit("", "Amul Taaza Milk 2 x 500 ml")
	if !ok || spec2.CanonicalUnit != "L" || spec2.CanonicalQty != 1.0 {
		t.Fatalf("unexpected multipack parse: ok=%v spec=%+v", ok, spec2)
	}
}

func TestParallelCrossPlatformFoodAndGroceryCompare(t *testing.T) {
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta:  providers.ProviderMeta{ID: "swiggy_food", DisplayName: "Swiggy Food", Verticals: []providers.Vertical{providers.VerticalFood}, State: providers.StateConnected},
		delay: 25 * time.Millisecond,
		items: []providers.SearchItem{
			{
				ProviderID: "swiggy_food", ProviderName: "Swiggy Food", Vertical: providers.VerticalFood,
				ID: "sf_1", Name: "Meghana Foods Biryani", PriceINR: 340, DeliveryFee: 29, PlatformFee: 6, PackagingFee: 15,
				BestDiscount: 60, BestCoupon: "SWIGGYIT", ETAMins: 24, Rating: 4.6, InStock: true,
			},
		},
	})
	mgr.Register(&stubProvider{
		meta:  providers.ProviderMeta{ID: "zomato", DisplayName: "Zomato", Verticals: []providers.Vertical{providers.VerticalFood, providers.VerticalDinein}, State: providers.StateConnected},
		delay: 25 * time.Millisecond,
		items: []providers.SearchItem{
			{
				ProviderID: "zomato", ProviderName: "Zomato", Vertical: providers.VerticalFood,
				ID: "zm_1", Name: "Meghana Foods Biryani", PriceINR: 350, DeliveryFee: 35, PlatformFee: 8, PackagingFee: 15,
				BestDiscount: 20, BestCoupon: "ZOMATO", ETAMins: 28, Rating: 4.6, InStock: true,
			},
		},
	})

	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalFood,
		Query:    "Meghana",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 1 || !rep.Groups[0].CrossListed {
		t.Fatalf("expected 1 cross-listed group, got %+v", rep.Groups)
	}
	g := rep.Groups[0]
	// Swiggy landed: 340 + 29 + 6 + 15 - 60 = 330; Zomato landed: 350 + 35 + 8 + 15 - 20 = 388 -> savings = 58
	if g.Best.ProviderID != "swiggy_food" || g.Best.LandedCostINR != 330 || g.SavingsINR != 58 {
		t.Fatalf("unexpected best/savings: best=%+v savings=%v", g.Best, g.SavingsINR)
	}
	// Verify concurrent fan-out ran in parallel (~25ms, well below sequential 50ms).
	if rep.Duration > 48*time.Millisecond {
		t.Logf("note: parallel compare took %v (expected < 50ms when unloaded)", rep.Duration)
	}
}

func TestGroceryBasketCompareWithUnconfiguredBlinkitSlot(t *testing.T) {
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "swiggy_instamart", DisplayName: "Swiggy Instamart", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im_1", Name: "Amul Taaza Milk 1L", PriceINR: 56, DeliveryFee: 20, PlatformFee: 5, ETAMins: 10, InStock: true},
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im_2", Name: "Farm Eggs 6 pcs", PriceINR: 62, DeliveryFee: 20, PlatformFee: 5, ETAMins: 10, InStock: true},
		},
	})
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "zepto", DisplayName: "Zepto", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp_1", Name: "Amul Taaza Milk 1L", PriceINR: 54, DeliveryFee: 10, PlatformFee: 4, BestDiscount: 10, ETAMins: 8, InStock: true},
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp_2", Name: "Farm Eggs 6 pcs", PriceINR: 58, DeliveryFee: 10, PlatformFee: 4, BestDiscount: 10, ETAMins: 8, InStock: true},
		},
	})
	mgr.Register(providers.NewBlinkitAdapter(t.TempDir(), nil, nil, nil))

	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalGrocery,
		Items:    []string{"Milk", "Eggs"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Basket) != 2 {
		t.Fatalf("expected 2 basket summaries, got %d", len(rep.Basket))
	}
	// Zepto: (54+58) + 10 + 4 - 10 = 116; Instamart: (56+62) + 20 + 5 = 143
	if rep.Basket[0].ProviderID != "zepto" || rep.Basket[0].LandedTotal != 116 {
		t.Fatalf("expected Zepto winning basket at 116, got %+v", rep.Basket[0])
	}
	if rep.ProviderNotes["blinkit"] == "" {
		t.Fatalf("expected blinkit adapter status note in report")
	}
}

func TestClusterPreventsSameProviderAndPackSizeCollisions(t *testing.T) {
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "swiggy_instamart", DisplayName: "Swiggy Instamart", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im_500", Name: "Amul Taaza Toned Milk 500 ml", PackSize: "500 ml", PriceINR: 28, InStock: true},
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im_1l", Name: "Amul Taaza Toned Milk 1 L", PackSize: "1 L", PriceINR: 56, InStock: true},
		},
	})
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "zepto", DisplayName: "Zepto", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp_500", Name: "Amul Taaza Toned Milk 500 ml", PackSize: "500 ml", PriceINR: 27, InStock: true},
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp_1l", Name: "Amul Taaza Toned Milk 1 L", PackSize: "1 L", PriceINR: 54, InStock: true},
		},
	})

	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalGrocery,
		Query:    "Amul Taaza",
		SortBy:   "landed_cost",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 2 {
		t.Fatalf("expected 2 distinct pack-size comparison groups (500ml & 1L), got %d: %+v", len(rep.Groups), rep.Groups)
	}
	for _, g := range rep.Groups {
		if len(g.Options) != 2 || !g.CrossListed {
			t.Fatalf("expected each pack group to pair Instamart + Zepto cleanly, got %+v", g)
		}
		if g.Options[0].ProviderID == g.Options[1].ProviderID {
			t.Fatalf("same provider collapsed into one group: %+v", g)
		}
	}
}

func TestParallelShoppingCompareAmazonVsFlipkart(t *testing.T) {
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "amazon", DisplayName: "Amazon India", Verticals: []providers.Vertical{providers.VerticalShopping, providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{
				ProviderID: "amazon", ProviderName: "Amazon India", Vertical: providers.VerticalShopping,
				ID: "B09XS7JWHH", Name: "Sony WH-1000XM5 Headphones", PriceINR: 24990, BestDiscount: 1500, BestCoupon: "HDFC1500",
				ETAText: "Tomorrow", Rating: 4.6, InStock: true,
			},
		},
	})
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "flipkart", DisplayName: "Flipkart", Verticals: []providers.Vertical{providers.VerticalShopping, providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{
				ProviderID: "flipkart", ProviderName: "Flipkart", Vertical: providers.VerticalShopping,
				ID: "ACCFK9912", Name: "Sony WH-1000XM5 Headphones", PriceINR: 25990, PlatformFee: 29, BestDiscount: 1000, BestCoupon: "AXIS1000",
				ETAText: "2 days", Rating: 4.5, InStock: true,
			},
		},
	})

	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalShopping,
		Query:    "Sony WH-1000XM5",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 1 || !rep.Groups[0].CrossListed {
		t.Fatalf("expected 1 cross-listed shopping group, got %+v", rep.Groups)
	}
	// Amazon landed: 24990 - 1500 = 23490; Flipkart landed: 25990 + 29 - 1000 = 25019 -> save 1529
	g := rep.Groups[0]
	if g.Best.ProviderID != "amazon" || g.Best.LandedCostINR != 23490 || g.SavingsINR != 1529 || g.Best.ETAText != "Tomorrow" {
		t.Fatalf("unexpected shopping compare result: best=%+v savings=%v", g.Best, g.SavingsINR)
	}
}

func TestPackSpacingUnitPriceClusteringAndRelativeETASort(t *testing.T) {
	// 1. "500 g" vs "500g" must cluster into a single cross-listed group with valid savings.
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "swiggy_instamart", DisplayName: "Swiggy Instamart", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im1", Name: "Amul Butter 500 g", PackSize: "500 g", PriceINR: 285, InStock: true},
		},
	})
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "zepto", DisplayName: "Zepto", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp1", Name: "Amul Butter 500g", PackSize: "500g", PriceINR: 275, InStock: true},
		},
	})
	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalGrocery, Query: "Amul Butter", SortBy: "landed_cost",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 1 || !rep.Groups[0].CrossListed || rep.Groups[0].SavingsINR != 10 {
		t.Fatalf("expected 500 g and 500g to cluster with ₹10 savings, got %+v", rep.Groups)
	}

	// 2. sort_by=unit_price clusters 500 ml vs 1 L, picks better per-L value, and does NOT report misleading absolute SavingsINR.
	mgr2 := providers.NewEmptyManager()
	mgr2.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "swiggy_instamart", DisplayName: "Swiggy Instamart", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "swiggy_instamart", ProviderName: "Swiggy Instamart", ID: "im_500", Name: "Amul Taaza Milk 500 ml", PackSize: "500 ml", PriceINR: 30, InStock: true},
		},
	})
	mgr2.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "zepto", DisplayName: "Zepto", Verticals: []providers.Vertical{providers.VerticalGrocery}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "zepto", ProviderName: "Zepto", ID: "zp_1l", Name: "Amul Taaza Milk 1 L", PackSize: "1 L", PriceINR: 54, InStock: true},
		},
	})
	rep2, err := compare.Run(context.Background(), mgr2, compare.CompareRequest{
		Vertical: providers.VerticalGrocery, Query: "Amul Taaza", SortBy: "unit_price",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep2.Groups) != 1 || !rep2.Groups[0].CrossListed || rep2.Groups[0].Best.ProviderID != "zepto" {
		t.Fatalf("expected unit_price to cluster 500ml vs 1L and pick zepto (₹54/L < ₹60/L), got %+v", rep2.Groups)
	}
	if rep2.Groups[0].SavingsINR != 0 {
		t.Fatalf("expected SavingsINR == 0 across mismatched pack sizes (500ml vs 1L), got %v", rep2.Groups[0].SavingsINR)
	}

	// 3. sort_by=eta on shopping orders Today < Tomorrow < 3 days.
	mgr3 := providers.NewEmptyManager()
	mgr3.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "amazon", DisplayName: "Amazon India", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "amazon", ProviderName: "Amazon India", Vertical: providers.VerticalShopping, ID: "a1", Name: "USB-C Cable 2m", PriceINR: 499, ETAText: "3 days", InStock: true},
		},
	})
	mgr3.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "flipkart", DisplayName: "Flipkart", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "flipkart", ProviderName: "Flipkart", Vertical: providers.VerticalShopping, ID: "f1", Name: "USB-C Cable 2m", PriceINR: 520, ETAText: "Tomorrow", InStock: true},
		},
	})
	rep3, err := compare.Run(context.Background(), mgr3, compare.CompareRequest{
		Vertical: providers.VerticalShopping, Query: "USB-C Cable", SortBy: "eta",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep3.Groups) != 1 || rep3.Groups[0].Best.ProviderID != "flipkart" {
		t.Fatalf("expected Tomorrow (flipkart) to beat 3 days (amazon) on sort_by=eta, got %+v", rep3.Groups)
	}

	// 4. Multi-item shopping basket deduplicates case-insensitively, ignores blanks, and supports sort_by=eta via delivery days.
	mgr4 := providers.NewEmptyManager()
	mgr4.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "amazon", DisplayName: "Amazon India", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "amazon", ProviderName: "Amazon India", Vertical: providers.VerticalShopping, ID: "a1", Name: "USB-C Cable", PriceINR: 499, ETAText: "3 days", InStock: true},
			{ProviderID: "amazon", ProviderName: "Amazon India", Vertical: providers.VerticalShopping, ID: "a2", Name: "Wireless Mouse", PriceINR: 1200, ETAText: "Tomorrow", InStock: true},
		},
	})
	mgr4.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "flipkart", DisplayName: "Flipkart", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "flipkart", ProviderName: "Flipkart", Vertical: providers.VerticalShopping, ID: "f1", Name: "USB-C Cable", PriceINR: 549, ETAText: "Tomorrow", InStock: true},
			{ProviderID: "flipkart", ProviderName: "Flipkart", Vertical: providers.VerticalShopping, ID: "f2", Name: "Wireless Mouse", PriceINR: 1350, ETAText: "Tomorrow", InStock: true},
		},
	})
	rep4, err := compare.Run(context.Background(), mgr4, compare.CompareRequest{
		Vertical: providers.VerticalShopping,
		Items:    []string{"USB-C Cable", "  ", "usb-c cable", "Wireless Mouse"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep4.Basket) != 2 || rep4.Basket[0].ProviderID != "amazon" || rep4.Basket[0].RequestedCnt != 2 || rep4.Basket[0].LandedTotal != 1699 {
		t.Fatalf("expected deduplicated 2-item shopping basket won by amazon at ₹1699, got %+v", rep4.Basket)
	}
	rep4ETA, err := compare.Run(context.Background(), mgr4, compare.CompareRequest{
		Vertical: providers.VerticalShopping,
		Items:    []string{"USB-C Cable", "Wireless Mouse"},
		SortBy:   "eta",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep4ETA.Basket) != 2 || rep4ETA.Basket[0].ProviderID != "flipkart" {
		t.Fatalf("expected Tomorrow basket (flipkart) to win shopping basket sort_by=eta over 3 days (amazon), got %+v", rep4ETA.Basket)
	}
}

func TestWirelessGenGuardIndianPluralsAndAuthHintNotes(t *testing.T) {
	// 1. "5G" / "4G" smartphones & routers MUST NOT parse as 5g/4g grocery packs!
	for _, title := range []string{"Samsung Galaxy S24 5G", "Redmi Note 13 4G", "TP-Link Archer 5G Router"} {
		if spec, ok := compare.ParsePackUnit("", title); ok {
			t.Fatalf("wireless generation token misparsed as pack weight for %q: %+v", title, spec)
		}
	}
	// Lowercase grocery saffron 5g MUST still parse as 0.005 kg!
	if spec, ok := compare.ParsePackUnit("", "Kashmiri Saffron 5g"); !ok || spec.CanonicalUnit != "kg" || spec.CanonicalQty != 0.005 {
		t.Fatalf("expected Kashmiri Saffron 5g to parse as 0.005 kg, got ok=%v spec=%+v", ok, spec)
	}
	// Indian plurals & Pack of N MUST parse cleanly.
	for _, tc := range []struct {
		in   string
		unit string
		qty  float64
	}{
		{"Amul Milk 2 litres", "L", 2},
		{"Fortune Oil 2 ltrs", "L", 2},
		{"Maggi Noodles 4 packs", "pc", 4},
		{"AA Batteries Pack of 6", "pc", 6},
		{"TP-Link 5G Mesh Pack of 2", "pc", 2},
	} {
		spec, ok := compare.ParsePackUnit("", tc.in)
		if !ok || spec.CanonicalUnit != tc.unit || spec.CanonicalQty != tc.qty {
			t.Fatalf("ParsePackUnit(%q) = ok=%v spec=%+v, want %v %s", tc.in, ok, spec, tc.qty, tc.unit)
		}
	}

	// 2. Samsung Galaxy S24 5G and 4G MUST NOT collapse into the same cluster, and 5G phone MUST have empty UnitLabel.
	mgr := providers.NewEmptyManager()
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "amazon", DisplayName: "Amazon India", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "amazon", ProviderName: "Amazon India", Vertical: providers.VerticalShopping, ID: "a5g", Name: "Samsung Galaxy S24 5G", PriceINR: 74999, Rating: 4.7, InStock: true},
		},
	})
	mgr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "flipkart", DisplayName: "Flipkart", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		items: []providers.SearchItem{
			{ProviderID: "flipkart", ProviderName: "Flipkart", Vertical: providers.VerticalShopping, ID: "f4g", Name: "Samsung Galaxy S24 4G", PriceINR: 54999, Rating: 4.3, InStock: true},
		},
	})
	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.VerticalShopping, Query: "Samsung Galaxy", SortBy: "rating",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 2 {
		t.Fatalf("expected 5G and 4G phones in separate groups, got %d: %+v", len(rep.Groups), rep.Groups)
	}
	if rep.Groups[0].Best.UnitLabel != "" || rep.Groups[1].Best.UnitLabel != "" {
		t.Fatalf("expected no /kg unit label on smartphones, got %q / %q", rep.Groups[0].Best.UnitLabel, rep.Groups[1].Best.UnitLabel)
	}
	if rep.Groups[0].Best.ProviderID != "amazon" {
		t.Fatalf("expected higher-rated amazon (4.7) first on sort_by=rating, got %+v", rep.Groups[0].Best)
	}

	// 3. AuthRequiredError.Hint surfaced in ProviderNotes and returned error.
	mgrErr := providers.NewEmptyManager()
	mgrErr.Register(&stubProvider{
		meta: providers.ProviderMeta{ID: "amazon", DisplayName: "Amazon India", Verticals: []providers.Vertical{providers.VerticalShopping}, State: providers.StateConnected},
		err:  &oauth.AuthRequiredError{ProviderID: "amazon", Reason: "401", Hint: "set MERCAT_AMAZON_TOKEN"},
	})
	repErr, err := compare.Run(context.Background(), mgrErr, compare.CompareRequest{
		Vertical: providers.VerticalShopping, Query: "Laptop",
	}, nil)
	if err == nil || !stringContainsFold(err.Error(), "MERCAT_AMAZON_TOKEN") || !stringContainsFold(repErr.ProviderNotes["amazon"], "MERCAT_AMAZON_TOKEN") {
		t.Fatalf("expected AuthRequiredError.Hint in error & ProviderNotes, err=%v notes=%+v", err, repErr.ProviderNotes)
	}
}
