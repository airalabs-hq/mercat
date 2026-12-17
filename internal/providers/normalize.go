package providers

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	etaMinuteRe    = regexp.MustCompile(`(?i)\b(\d+)\s*(?:-\s*(\d+)\s*)?(?:mins?|minutes?)\b|\b(\d+)m\b`)
	etaHourRe      = regexp.MustCompile(`(?i)\b(\d{1,2}(?:\.\d+)?)\s*(?:hrs?|hours?)\b|\b(\d{1,2}(?:\.\d+)?)h\b`)
	priceExtractRe = regexp.MustCompile(`(?:₹|rs\.?|inr)?\s*([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)`)
	offerPctRe     = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*%`)
	offerUpToRe    = regexp.MustCompile(`(?i)(?:up\s*to|upto|max(?:imum)?)\s*(?:₹|rs\.?|inr)?\s*([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)`)
	offerFlatRe    = regexp.MustCompile(`(?i)(?:flat|save|extra)\s*(?:₹|rs\.?|inr)?\s*([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)|get\s*(?:₹|rs\.?|inr)\s*([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)|(?:₹|rs\.?|inr)\s*([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)\s*(?:off|cashback|discount)\b|([0-9]+(?:,[0-9]+)*(?:\.[0-9]+)?)\s*(?:₹|rs\.?|inr)?\s*off\b`)
)

// DecodePayload parses upstream text/structured output into generic JSON values.
func DecodePayload(rawText string, structured any) any {
	if structured != nil {
		return structured
	}
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" {
		return nil
	}
	var v any
	if json.Unmarshal([]byte(trimmed), &v) == nil {
		return v
	}
	return map[string]any{"text": trimmed}
}

// NormalizeSearchPayload extracts compact SearchItem records while stripping image arrays, tracking blobs, and SEO metadata.
func NormalizeSearchPayload(providerID, providerName string, vertical Vertical, raw any, limit int) []SearchItem {
	maps := collectCandidateMaps(raw, []string{"restaurants", "items", "products", "results", "venues", "events", "scenes", "listings", "data", "cards"})
	out := make([]SearchItem, 0, len(maps))
	seen := map[string]bool{}

	for _, m := range maps {
		// Unwrap common Swiggy/Zomato nested info wrappers (e.g. card.card.info or info).
		m = unwrapNestedInfo(m)
		name := pickString(m, "name", "title", "restaurant_name", "product_name", "item_name", "venue_name", "display_name")
		if name == "" {
			continue
		}
		// Skip pure section/category container maps that hold child slices without price/rating/id.
		if isPureContainerMap(m) {
			continue
		}
		id := pickString(m, "id", "asin", "fsn", "restaurant_id", "res_id", "product_id", "sku_id", "venue_id", "item_id", "slug")
		key := id + "|" + strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true

		price := pickNonNegativePrice(m, "price_inr", "price", "selling_price", "discounted_price", "deal_price", "cost_for_two", "costForTwo", "avg_cost", "fee")
		mrp := pickNonNegativePrice(m, "mrp_inr", "mrp", "original_price", "list_price")
		delFee := pickNonNegativePrice(m, "delivery_fee_inr", "delivery_fee", "delivery_charge", "shipping_fee_inr", "shipping_fee")
		platFee := pickNonNegativePrice(m, "platform_fee_inr", "platform_fee", "handling_fee", "protect_promise_fee")
		packFee := pickNonNegativePrice(m, "packaging_fee_inr", "packaging_fee", "packing_charge")
		disc := pickDiscount(m, "discount_inr", "best_discount_inr", "bank_discount_inr", "discount", "savings")
		coupon := pickString(m, "best_coupon", "coupon_code", "promo_code", "bank_offer_code", "coupon")
		offer := pickString(m, "offer_summary", "bank_offer", "offer", "discount_text", "promo_text", "header_offer")
		if offer == "" {
			if agg, ok := m["aggregatedDiscountInfoV3"].(map[string]any); ok {
				offer = strings.TrimSpace(pickString(agg, "header") + " " + pickString(agg, "subHeader"))
			}
		}
		if disc == 0 && offer != "" && price > 0 {
			disc = estimateOfferDiscount(offer, price)
		}

		etaMins, etaText := pickETA(m)
		sub := pickString(m, "subtitle", "cuisines", "cuisine", "brand", "locality", "areaName", "area", "category")
		if sub == "" {
			sub = pickStringSliceJoined(m, "cuisines", 3)
		}

		inStock := true
		if b, ok := pickBool(m, "in_stock", "available", "is_open", "isOpen", "serviceable"); ok {
			inStock = b
		}
		var vegPtr *bool
		if b, ok := pickBool(m, "veg", "is_veg", "isVeg", "vegetarian", "pure_veg"); ok {
			vegPtr = &b
		}

		landed := pickNonNegativePrice(m, "landed_est_inr", "landed_cost")
		if landed == 0 && price > 0 {
			landed = round2(math.Max(0, price+delFee+platFee+packFee-disc))
		}

		item := SearchItem{
			ProviderID:   providerID,
			ProviderName: providerName,
			Vertical:     vertical,
			ID:           id,
			RestaurantID: pickString(m, "restaurant_id", "res_id", "store_id", "seller_id", "venue_id"),
			Name:         name,
			Brand:        pickString(m, "brand", "manufacturer"),
			Seller:       pickString(m, "seller", "seller_name", "merchant_name"),
			Subtitle:     sub,
			PackSize:     pickString(m, "pack_size", "weight", "quantity_label", "unit", "variant", "size"),
			PriceINR:     round2(price),
			MRP:          round2(mrp),
			DeliveryFee:  round2(delFee),
			PlatformFee:  round2(platFee),
			PackagingFee: round2(packFee),
			BestDiscount: round2(disc),
			BestCoupon:   coupon,
			LandedEstINR: round2(landed),
			ETAMins:      etaMins,
			ETAText:      etaText,
			Rating:       pickFloat(m, "rating", "avg_rating", "avgRating", "star_rating"),
			RatingCount:  pickString(m, "rating_count", "total_ratings", "totalRatingsString"),
			Veg:          vegPtr,
			InStock:      inStock,
			OfferSummary: offer,
			Cancellation: round2(pickNonNegativePrice(m, "cancellation_fee_inr", "cancellation_fee")),
			CoverCharge:  round2(pickNonNegativePrice(m, "cover_charge_inr", "cover_charge", "booking_fee")),
			DistanceKM:   pickFloat(m, "distance_km", "distance"),
		}
		out = append(out, item)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// NormalizeMenuPayload extracts compact MenuItem rows and restaurant metadata.
func NormalizeMenuPayload(providerID, restaurantID string, raw any, vegOnly bool, limit int) MenuResult {
	res := MenuResult{
		ProviderID:   providerID,
		RestaurantID: restaurantID,
	}
	if m, ok := raw.(map[string]any); ok {
		res.RestaurantName = pickString(m, "restaurant_name", "name", "title", "store_name")
		res.Area = pickString(m, "area", "locality", "address")
		res.ETAMins, _ = pickETA(m)
		if rID := pickString(m, "restaurant_id", "id"); rID != "" && res.RestaurantID == "" {
			res.RestaurantID = rID
		}
	}
	maps := collectCandidateMaps(raw, []string{"items", "menu", "dishes", "products", "categories", "sections", "data"})
	for _, m := range maps {
		name := pickString(m, "name", "dish_name", "item_name", "title", "product_name")
		if name == "" {
			continue
		}
		// Skip pure container objects that have nested items/products/menu without a price.
		price := pickNonNegativePrice(m, "price_inr", "price", "selling_price", "final_price")
		if price == 0 && (m["items"] != nil || m["dishes"] != nil || m["products"] != nil || m["menu"] != nil) {
			continue
		}
		var vegPtr *bool
		if b, ok := pickBool(m, "veg", "is_veg", "vegetarian"); ok {
			vegPtr = &b
			if vegOnly && !b {
				continue
			}
		}
		inStock := true
		if b, ok := pickBool(m, "in_stock", "available"); ok {
			inStock = b
		}
		bestseller, _ := pickBool(m, "bestseller", "is_bestseller", "recommended")
		res.Items = append(res.Items, MenuItem{
			ID:          pickString(m, "id", "item_id", "dish_id", "sku_id"),
			Name:        name,
			Category:    pickString(m, "category", "section", "group"),
			Description: truncateText(pickString(m, "description", "desc"), 90),
			PackSize:    pickString(m, "pack_size", "weight", "unit", "variant"),
			PriceINR:    round2(price),
			OriginalINR: round2(pickNonNegativePrice(m, "original_price", "mrp_inr", "mrp")),
			Rating:      pickFloat(m, "rating", "avg_rating"),
			Veg:         vegPtr,
			InStock:     inStock,
			Bestseller:  bestseller,
		})
		if limit > 0 && len(res.Items) >= limit {
			break
		}
	}
	return res
}

// NormalizeCartPayload extracts CartSummary with exact fee/coupon breakdown.
func NormalizeCartPayload(providerID string, raw any) CartSummary {
	cs := CartSummary{ProviderID: providerID}
	root := unwrapMap(raw, "cart", "basket", "data")
	if root == nil {
		return cs
	}
	cs.CartID = pickString(root, "cart_id", "id", "basket_id")
	cs.RestaurantID = pickString(root, "restaurant_id", "res_id", "store_id", "vendor_id")
	cs.RestaurantName = pickString(root, "restaurant_name", "store_name", "vendor_name", "merchant_name")
	cs.AddressID = pickString(root, "address_id", "delivery_address_id", "addr_id")
	cs.AddressTag = pickString(root, "address_tag", "address_label")
	cs.AddressText = pickString(root, "address_text", "delivery_address", "address")
	cs.CouponApplied = pickString(root, "coupon_applied", "coupon", "coupon_code", "promo_code")
	cs.ItemTotalINR = round2(pickNonNegativePrice(root, "item_total_inr", "item_total", "subtotal"))
	cs.DeliveryFeeINR = round2(pickNonNegativePrice(root, "delivery_fee_inr", "delivery_fee", "delivery_charge"))
	cs.PackagingINR = round2(pickNonNegativePrice(root, "packaging_fee_inr", "packaging_fee", "restaurant_charges"))
	cs.PlatformFeeINR = round2(pickNonNegativePrice(root, "platform_fee_inr", "platform_fee", "handling_fee"))
	cs.TaxINR = round2(pickNonNegativePrice(root, "tax_inr", "tax", "gst", "taxes"))
	cs.DiscountINR = round2(pickDiscount(root, "discount_inr", "discount", "coupon_discount"))
	cs.TotalINR = round2(pickNonNegativePrice(root, "total_inr", "to_pay", "grand_total", "payable_amount", "total"))
	cs.ETAMins, _ = pickETA(root)

	if addrObj, ok := root["address"].(map[string]any); ok {
		if cs.AddressID == "" {
			cs.AddressID = pickString(addrObj, "id", "address_id", "addr_id")
		}
		if cs.AddressTag == "" {
			cs.AddressTag = pickString(addrObj, "tag", "label", "type")
		}
		if cs.AddressText == "" {
			cs.AddressText = pickString(addrObj, "formatted", "address_line", "text", "full_address")
		}
	}

	lineMaps := collectCartLineMaps(root)
	var sumItems float64
	for _, lm := range lineMaps {
		name := pickString(lm, "name", "item_name", "product_name", "title")
		if name == "" {
			continue
		}
		qty := pickInt(lm, "qty", "quantity", "count")
		if qty <= 0 {
			qty = 1
		}
		unit := pickNonNegativePrice(lm, "unit_inr", "unit_price", "price_inr", "price")
		tot := pickNonNegativePrice(lm, "total_inr", "line_total", "final_price")
		if tot == 0 && unit > 0 {
			tot = unit * float64(qty)
		}
		if unit == 0 && tot > 0 {
			unit = tot / float64(qty)
		}
		var vegPtr *bool
		if b, ok := pickBool(lm, "veg", "is_veg"); ok {
			vegPtr = &b
		}
		cs.Items = append(cs.Items, CartLine{
			ItemID:   pickString(lm, "item_id", "id", "sku_id", "dish_id"),
			Name:     name,
			Qty:      qty,
			UnitINR:  round2(unit),
			TotalINR: round2(tot),
			PackSize: pickString(lm, "pack_size", "weight", "variant"),
			Veg:      vegPtr,
		})
		sumItems += tot
	}
	if cs.ItemTotalINR == 0 && sumItems > 0 {
		cs.ItemTotalINR = round2(sumItems)
	}
	if cs.TotalINR == 0 && (len(cs.Items) > 0 || cs.ItemTotalINR > 0) {
		cs.TotalINR = round2(math.Max(0, cs.ItemTotalINR+cs.DeliveryFeeINR+cs.PackagingINR+cs.PlatformFeeINR+cs.TaxINR-cs.DiscountINR))
	}
	return cs
}

// NormalizeDineinSlotsPayload extracts dining slots & offer terms.
func NormalizeDineinSlotsPayload(providerID, venueID string, raw any) []DineinSlot {
	maps := collectCandidateMaps(raw, []string{"slots", "time_slots", "availability", "venues", "data"})
	out := make([]DineinSlot, 0, len(maps))
	for _, m := range maps {
		tm := pickString(m, "time", "slot_time", "start_time", "label")
		if tm == "" {
			continue
		}
		out = append(out, DineinSlot{
			ProviderID:         providerID,
			VenueID:            firstNonEmptyStr(pickString(m, "venue_id", "restaurant_id"), venueID),
			VenueName:          pickString(m, "venue_name", "restaurant_name", "name"),
			Area:               pickString(m, "area", "locality"),
			SlotID:             pickString(m, "slot_id", "id"),
			Date:               pickString(m, "date", "booking_date"),
			Time:               tm,
			DiscountLabel:      pickString(m, "discount_label", "offer", "offer_text", "deal"),
			DiscountPct:        pickFloat(m, "discount_pct", "discount_percent"),
			CoverChargeINR:     round2(pickNonNegativePrice(m, "cover_charge_inr", "cover_charge", "booking_fee")),
			CancellationFeeINR: round2(pickNonNegativePrice(m, "cancellation_fee_inr", "cancellation_fee", "no_show_fee")),
			SeatsAvailable:     pickInt(m, "seats_available", "available_seats", "tables_left"),
		})
	}
	return out
}

// NormalizeDineinBookPayload extracts reservation confirmation data.
func NormalizeDineinBookPayload(providerID string, req DineinBookRequest, raw any) DineinBookResult {
	root := unwrapMap(raw, "booking", "reservation", "data")
	res := DineinBookResult{
		ProviderID: providerID,
		VenueName:  req.VenueID,
		Date:       req.Date,
		Time:       req.Time,
		PartySize:  req.PartySize,
		Status:     "confirmed",
	}
	if root == nil {
		return res
	}
	res.BookingID = pickString(root, "booking_id", "reservation_id", "id")
	if v := pickString(root, "venue_name", "restaurant_name", "name"); v != "" {
		res.VenueName = v
	}
	if d := pickString(root, "date", "booking_date"); d != "" {
		res.Date = d
	}
	if t := pickString(root, "time", "slot_time"); t != "" {
		res.Time = t
	}
	if s := pickString(root, "status", "state"); s != "" {
		res.Status = s
	}
	res.OfferApplied = pickString(root, "offer_applied", "offer", "discount_label")
	res.CoverChargeINR = round2(pickNonNegativePrice(root, "cover_charge_inr", "cover_charge", "booking_fee"))
	res.CancellationFeeINR = round2(pickNonNegativePrice(root, "cancellation_fee_inr", "cancellation_fee"))
	return res
}

// NormalizeCheckoutPayload extracts order confirmation details.
func NormalizeCheckoutPayload(providerID string, req CheckoutRequest, raw any) CheckoutReceipt {
	root := unwrapMap(raw, "order", "checkout", "data")
	out := CheckoutReceipt{
		ProviderID:  providerID,
		Status:      "placed",
		TotalINR:    req.QuotedTotal,
		PaymentMode: req.PaymentMode,
		AddressText: req.AddressText,
	}
	if root == nil {
		return out
	}
	out.OrderID = pickString(root, "order_id", "id")
	if s := pickString(root, "status", "order_status"); s != "" {
		out.Status = s
	}
	if tot := pickNonNegativePrice(root, "total_inr", "total", "paid_amount"); tot > 0 {
		out.TotalINR = round2(tot)
	}
	out.ETAMins, _ = pickETA(root)
	if pm := pickString(root, "payment_mode", "payment_method"); pm != "" {
		out.PaymentMode = pm
	}
	return out
}

// NormalizeOrdersPayload extracts compact OrderSummary rows.
func NormalizeOrdersPayload(providerID string, raw any, activeOnly bool, limit int) []OrderSummary {
	maps := collectCandidateMaps(raw, []string{"orders", "bookings", "reservations", "history", "data"})
	out := make([]OrderSummary, 0, len(maps))
	for _, m := range maps {
		oid := pickString(m, "order_id", "booking_id", "id")
		vendor := pickString(m, "vendor_name", "restaurant_name", "store_name", "venue_name", "name")
		if oid == "" && vendor == "" {
			continue
		}
		st := pickString(m, "status", "order_status", "state")
		if activeOnly && isTerminalOrderStatus(st) {
			continue
		}
		v := VerticalFood
		switch strings.ToLower(pickString(m, "vertical", "category", "order_type")) {
		case "grocery", "instamart", "zepto", "blinkit":
			v = VerticalGrocery
		case "shopping", "retail", "ecommerce", "amazon", "flipkart":
			v = VerticalShopping
		case "dinein", "dineout", "reservation":
			v = VerticalDinein
		case "scenes", "experiences":
			v = VerticalExperiences
		}
		eta, _ := pickETA(m)
		out = append(out, OrderSummary{
			ProviderID: providerID,
			OrderID:    oid,
			Vertical:   v,
			VendorName: vendor,
			Status:     st,
			ItemsBrief: truncateText(pickString(m, "items_brief", "summary", "items_summary"), 80),
			TotalINR:   round2(pickNonNegativePrice(m, "total_inr", "total", "amount")),
			ETAMins:    eta,
			PlacedAt:   pickString(m, "placed_at", "created_at", "order_time"),
		})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func isTerminalOrderStatus(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return l == "delivered" || l == "cancelled" || l == "canceled" || l == "completed" || l == "failed"
}

func unwrapMap(raw any, keys ...string) map[string]any {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	for _, k := range keys {
		if sub, ok := m[k].(map[string]any); ok {
			return sub
		}
	}
	return m
}

// collectCartLineMaps extracts line items strictly from explicit cart line-item arrays,
// avoiding misparsing UI banners or available_coupons on empty carts.
func collectCartLineMaps(root map[string]any) []map[string]any {
	var out []map[string]any
	for _, key := range []string{"items", "lines", "cart_items", "products"} {
		rawList, ok := root[key]
		if !ok || rawList == nil {
			continue
		}
		switch arr := rawList.(type) {
		case []any:
			for _, elem := range arr {
				if m, ok := elem.(map[string]any); ok {
					out = append(out, m)
				}
			}
		case map[string]any:
			mapKeys := make([]string, 0, len(arr))
			for k := range arr {
				mapKeys = append(mapKeys, k)
			}
			sort.Strings(mapKeys)
			for _, k := range mapKeys {
				if m, ok := arr[k].(map[string]any); ok {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func collectCandidateMaps(raw any, preferredKeys []string) []map[string]any {
	var out []map[string]any
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > 6 {
			return
		}
		switch v := node.(type) {
		case []any:
			for _, elem := range v {
				if m, ok := elem.(map[string]any); ok {
					out = append(out, m)
					// Also inspect nested arrays (e.g. menu categories -> items)
					for _, pk := range preferredKeys {
						if child, exists := m[pk]; exists {
							walk(child, depth+1)
						}
					}
				}
			}
		case map[string]any:
			matchedChild := false
			for _, pk := range preferredKeys {
				if child, exists := v[pk]; exists {
					matchedChild = true
					walk(child, depth+1)
				}
			}
			if !matchedChild {
				for _, child := range v {
					switch child.(type) {
					case []any, map[string]any:
						walk(child, depth+1)
					}
				}
			}
		}
	}
	walk(raw, 0)
	return out
}

func unwrapNestedInfo(m map[string]any) map[string]any {
	cur := m
	for depth := 0; depth < 4; depth++ {
		if pickString(cur, "name", "title", "restaurant_name", "product_name", "item_name", "venue_name", "display_name") != "" {
			return cur
		}
		advanced := false
		for _, k := range []string{"card", "info", "restaurant", "venue", "product", "item", "dish"} {
			if sub, ok := cur[k].(map[string]any); ok {
				cur = sub
				advanced = true
				break
			}
		}
		if !advanced {
			return cur
		}
	}
	return cur
}

func isPureContainerMap(m map[string]any) bool {
	hasNestedList := false
	for _, k := range []string{"items", "dishes", "restaurants", "products", "cards", "venues", "results"} {
		if _, ok := m[k].([]any); ok {
			hasNestedList = true
			break
		}
	}
	if !hasNestedList {
		return false
	}
	return pickPrice(m, "price_inr", "price", "selling_price", "cost_for_two", "costForTwo") == 0 &&
		pickFloat(m, "rating", "avg_rating", "avgRating") == 0
}

func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch s := v.(type) {
			case string:
				if t := strings.TrimSpace(s); t != "" {
					return t
				}
			case float64:
				if s == math.Trunc(s) {
					return strconv.FormatInt(int64(s), 10)
				}
				return strconv.FormatFloat(s, 'f', -1, 64)
			case int:
				return strconv.Itoa(s)
			case int64:
				return strconv.FormatInt(s, 10)
			case json.Number:
				if t := strings.TrimSpace(s.String()); t != "" {
					return t
				}
			case fmt.Stringer:
				if t := strings.TrimSpace(s.String()); t != "" {
					return t
				}
			}
		}
	}
	return ""
}

func pickStringSliceJoined(m map[string]any, key string, max int) string {
	arr, ok := m[key].([]any)
	if !ok || len(arr) == 0 {
		return ""
	}
	var parts []string
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			parts = append(parts, strings.TrimSpace(s))
			if max > 0 && len(parts) >= max {
				break
			}
		}
	}
	return strings.Join(parts, ", ")
}

func pickFloat(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case float64:
			if !math.IsNaN(n) && !math.IsInf(n, 0) {
				return n
			}
		case int:
			return float64(n)
		case int64:
			return float64(n)
		case json.Number:
			if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f
			}
		case string:
			cleaned := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(n, "₹"), "Rs."))
			if f, err := strconv.ParseFloat(strings.ReplaceAll(cleaned, ",", ""), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f
			}
			if sub := priceExtractRe.FindStringSubmatch(strings.ToLower(n)); len(sub) >= 2 {
				if f, err := strconv.ParseFloat(strings.ReplaceAll(sub[1], ",", ""), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
					return f
				}
			}
		}
	}
	return 0
}

func pickPrice(m map[string]any, keys ...string) float64 {
	// Check explicit *_paise variant first if present.
	for _, k := range keys {
		if p := pickFloat(m, k+"_paise"); p != 0 {
			return p / 100.0
		}
	}
	return pickFloat(m, keys...)
}

func pickNonNegativePrice(m map[string]any, keys ...string) float64 {
	v := pickPrice(m, keys...)
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func pickDiscount(m map[string]any, keys ...string) float64 {
	v := pickPrice(m, keys...)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Abs(v)
}

func pickInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(math.Round(n))
		case string:
			if x, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
				return x
			}
		}
	}
	return 0
}

func pickBool(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch b := v.(type) {
		case bool:
			return b, true
		case string:
			l := strings.ToLower(strings.TrimSpace(b))
			if l == "true" || l == "yes" || l == "veg" {
				return true, true
			}
			if l == "false" || l == "no" || l == "non-veg" || l == "non_veg" {
				return false, true
			}
		}
	}
	return false, false
}

func pickETA(m map[string]any) (int, string) {
	if mins := pickInt(m, "eta_mins", "delivery_time_mins", "deliveryTime", "sla_mins", "eta_minutes"); mins > 0 {
		return mins, fmt.Sprintf("%dm", mins)
	}
	if slaMap, ok := m["sla"].(map[string]any); ok {
		if mins, txt := pickETA(slaMap); mins > 0 || txt != "" {
			return mins, txt
		}
	}
	txt := pickString(m, "eta_text", "eta", "delivery_time", "delivery_date", "estimated_delivery", "sla", "slaString")
	if txt != "" {
		totalMins := 0
		if hm := etaHourRe.FindStringSubmatch(txt); len(hm) >= 3 {
			hStr := hm[1]
			if hStr == "" {
				hStr = hm[2]
			}
			if h, err := strconv.ParseFloat(hStr, 64); err == nil && h > 0 && !math.IsNaN(h) && !math.IsInf(h, 0) {
				totalMins += int(math.Round(h * 60))
			}
		}
		if match := etaMinuteRe.FindStringSubmatch(txt); len(match) >= 4 {
			numStr := match[1]
			if numStr == "" {
				numStr = match[3]
			}
			if v, err := strconv.Atoi(numStr); err == nil && v > 0 {
				totalMins += v
			}
		}
		if totalMins > 0 {
			return totalMins, txt
		}
		return 0, txt
	}
	return 0, ""
}

func parseCommaFloat(s string) float64 {
	v, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(s), ",", ""), 64)
	if err != nil {
		return 0
	}
	return v
}

func estimateOfferDiscount(offer string, basePrice float64) float64 {
	low := strings.ToLower(offer)
	// Handle percentage offers: "20% off up to ₹1,500" / "10% instant discount upto Rs. 1,000".
	if m := offerPctRe.FindStringSubmatch(low); len(m) >= 2 {
		pct := parseCommaFloat(m[1])
		if pct > 0 && pct <= 100 {
			disc := basePrice * (pct / 100.0)
			if cm := offerUpToRe.FindStringSubmatch(low); len(cm) >= 2 {
				if capVal := parseCommaFloat(cm[1]); capVal > 0 && disc > capVal {
					disc = capVal
				}
			}
			return round2(disc)
		}
	}
	// Handle flat offers anchored near flat/save/extra/get+currency/off so min-order thresholds and "Buy 1 Get 1 Free" are not misread.
	if m := offerFlatRe.FindStringSubmatch(low); len(m) >= 5 {
		numStr := ""
		for _, g := range m[1:5] {
			if g != "" {
				numStr = g
				break
			}
		}
		if val := parseCommaFloat(numStr); val > 0 && val <= basePrice {
			return round2(val)
		}
	}
	return 0
}

func truncateText(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if max <= 0 || len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "..."
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
