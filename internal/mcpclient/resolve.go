package mcpclient

import (
	"sort"
	"strings"
)

// Capability identifies a provider-agnostic commerce intent that resolves dynamically to upstream tools.
type Capability string

const (
	CapSearchFood     Capability = "search_food"
	CapSearchGrocery  Capability = "search_grocery"
	CapSearchShopping Capability = "search_shopping"
	CapSearchDinein   Capability = "search_dinein"
	CapSearchScenes   Capability = "search_scenes"
	CapGetMenu        Capability = "get_menu"
	CapCartView       Capability = "cart_view"
	CapCartAdd        Capability = "cart_add"
	CapCartUpdate     Capability = "cart_update"
	CapCartClear      Capability = "cart_clear"
	CapApplyCoupon    Capability = "apply_coupon"
	CapDineinSlots    Capability = "dinein_slots"
	CapDineinBook     Capability = "dinein_book"
	CapCheckout       Capability = "checkout"
	CapOrdersList     Capability = "orders_list"
	CapOrderTrack     Capability = "order_track"
	CapAddressesList  Capability = "addresses_list"
	CapLocationSearch Capability = "location_search"
)

type capabilityRule struct {
	ExactNames   []string
	MustAny      []string
	PreferTokens []string
	AvoidTokens  []string
	RequireRead  bool
	RequireWrite bool
}

var defaultCapabilityRules = map[Capability]capabilityRule{
	CapSearchFood: {
		ExactNames:   []string{"search_restaurants", "find_restaurants", "search_food", "get_restaurants_for_keyword", "search_dishes"},
		MustAny:      []string{"search", "find", "discover", "query", "browse"},
		PreferTokens: []string{"restaurant", "food", "dish", "menu", "meal", "eat"},
		AvoidTokens:  []string{"cart", "order", "checkout", "pay", "book", "table", "dine", "dineout", "dinein"},
		RequireRead:  true,
	},
	CapSearchGrocery: {
		ExactNames:   []string{"search_products", "search_items", "search_catalog", "catalog_search", "search_instamart", "search_groceries"},
		MustAny:      []string{"search", "find", "lookup", "browse", "catalog"},
		PreferTokens: []string{"product", "item", "grocery", "instamart", "catalog", "sku", "store"},
		AvoidTokens:  []string{"cart", "order", "checkout", "pay"},
		RequireRead:  true,
	},
	CapSearchShopping: {
		ExactNames:   []string{"search_products", "search_shopping", "product_search", "search_items", "search_catalog", "search_amazon", "search_flipkart"},
		MustAny:      []string{"search", "find", "lookup", "browse", "catalog"},
		PreferTokens: []string{"product", "item", "shopping", "catalog", "asin", "fsn", "sku", "deal"},
		AvoidTokens:  []string{"cart", "order", "checkout", "pay", "book", "table"},
		RequireRead:  true,
	},
	CapSearchDinein: {
		ExactNames:   []string{"search_dineout", "search_dining", "find_tables", "search_dinein", "search_restaurants_dinein"},
		MustAny:      []string{"search", "find", "list", "browse"},
		PreferTokens: []string{"dine", "dineout", "dinein", "dining", "table", "reservation", "venue", "restaurant"},
		AvoidTokens:  []string{"book", "booking", "reserve", "confirm", "cart", "checkout"},
		RequireRead:  true,
	},
	CapSearchScenes: {
		ExactNames:   []string{"search_scenes", "search_events", "discover_experiences", "list_scenes"},
		MustAny:      []string{"search", "find", "list", "discover"},
		PreferTokens: []string{"scene", "event", "experience", "show", "ticket"},
		AvoidTokens:  []string{"book", "booking", "checkout", "pay"},
		RequireRead:  true,
	},
	CapGetMenu: {
		ExactNames:   []string{"get_menu", "fetch_menu", "restaurant_menu", "get_restaurant_menu", "product_details", "catalog_lookup"},
		MustAny:      []string{"menu", "detail", "lookup", "info", "item"},
		PreferTokens: []string{"restaurant", "menu", "catalog", "product", "item", "dish"},
		AvoidTokens:  []string{"cart", "checkout", "order"},
		RequireRead:  true,
	},
	CapCartView: {
		ExactNames:   []string{"get_cart", "view_cart", "fetch_cart", "cart_summary", "get_active_cart"},
		MustAny:      []string{"cart", "basket"},
		PreferTokens: []string{"get", "view", "fetch", "show", "read", "summary", "active"},
		AvoidTokens:  []string{"add", "update", "modify", "edit", "set", "apply", "clear", "remove", "delete", "checkout", "place"},
		RequireRead:  true,
	},
	CapCartAdd: {
		ExactNames:   []string{"add_to_cart", "cart_add", "add_item_to_cart", "update_cart_item"},
		MustAny:      []string{"cart", "basket"},
		PreferTokens: []string{"add", "insert", "put", "item"},
		AvoidTokens:  []string{"clear", "empty", "checkout", "place", "order"},
		RequireWrite: true,
	},
	CapCartUpdate: {
		ExactNames:   []string{"update_cart", "modify_cart", "update_cart_item", "set_cart_quantity", "remove_from_cart"},
		MustAny:      []string{"cart", "basket"},
		PreferTokens: []string{"update", "modify", "edit", "set", "remove", "qty", "quantity"},
		AvoidTokens:  []string{"clear", "checkout", "place"},
		RequireWrite: true,
	},
	CapCartClear: {
		ExactNames:   []string{"clear_cart", "empty_cart", "reset_cart"},
		MustAny:      []string{"cart", "basket"},
		PreferTokens: []string{"clear", "empty", "reset", "delete"},
		AvoidTokens:  []string{"checkout", "place"},
		RequireWrite: true,
	},
	CapApplyCoupon: {
		ExactNames:   []string{"apply_coupon", "apply_promo", "list_coupons", "apply_offer"},
		MustAny:      []string{"coupon", "promo", "offer", "discount"},
		PreferTokens: []string{"apply", "coupon", "promo", "offer", "cart"},
		AvoidTokens:  []string{"checkout", "pay"},
		RequireWrite: true,
	},
	CapDineinSlots: {
		ExactNames:   []string{"get_slots", "list_slots", "dinein_slots", "check_availability", "get_time_slots"},
		MustAny:      []string{"slot", "availability", "available", "time", "table"},
		PreferTokens: []string{"get", "list", "check", "dine", "dineout", "dinein", "table", "slot", "offer"},
		AvoidTokens:  []string{"book", "booking", "confirm", "reserve", "reservation", "cancel", "pay"},
		RequireRead:  true,
	},
	CapDineinBook: {
		ExactNames:   []string{"book_table", "reserve_table", "create_booking", "confirm_reservation"},
		MustAny:      []string{"book", "booking", "reserve", "reservation"},
		PreferTokens: []string{"table", "slot", "dine", "dineout", "dinein", "guest", "party"},
		AvoidTokens:  []string{"search", "list", "availability", "cancel"},
		RequireWrite: true,
	},
	CapCheckout: {
		ExactNames:   []string{"place_order", "checkout", "create_order", "confirm_order", "submit_checkout"},
		MustAny:      []string{"checkout", "place", "submit", "confirm", "pay"},
		PreferTokens: []string{"order", "checkout", "place", "confirm", "payment"},
		AvoidTokens:  []string{"view", "list", "history", "track", "status", "get"},
		RequireWrite: true,
	},
	CapOrdersList: {
		ExactNames:   []string{"get_orders", "list_orders", "order_history", "active_orders", "recent_orders"},
		MustAny:      []string{"order", "booking"},
		PreferTokens: []string{"list", "get", "history", "recent", "active", "past"},
		AvoidTokens:  []string{"create", "place", "checkout", "cancel"},
		RequireRead:  true,
	},
	CapOrderTrack: {
		ExactNames:   []string{"track_order", "get_order_status", "order_tracking"},
		MustAny:      []string{"track", "tracking", "status"},
		PreferTokens: []string{"order", "delivery", "eta", "live"},
		AvoidTokens:  []string{"create", "place", "checkout"},
		RequireRead:  true,
	},
	CapAddressesList: {
		ExactNames:   []string{"get_addresses", "list_addresses", "saved_addresses", "user_addresses"},
		MustAny:      []string{"address", "location"},
		PreferTokens: []string{"get", "list", "saved", "user", "delivery"},
		AvoidTokens:  []string{"search", "autocomplete"},
		RequireRead:  true,
	},
	CapLocationSearch: {
		ExactNames:   []string{"search_location", "resolve_location", "geocode_location"},
		MustAny:      []string{"location", "area", "pincode", "geocode"},
		PreferTokens: []string{"search", "find", "resolve", "set"},
		AvoidTokens:  []string{"saved", "user"},
		RequireRead:  true,
	},
}

// IsReadOnlyCapability reports whether cap is a safe read-only intent (eligible for transparent session-reconnect retry).
func IsReadOnlyCapability(cap Capability) bool {
	return defaultCapabilityRules[cap].RequireRead
}

// ResolveTool picks the best matching discovered upstream tool for a capability,
// adapting cleanly even if upstream tool names shift across versions.
func ResolveTool(tools []DiscoveredTool, cap Capability, aliases map[Capability][]string) (DiscoveredTool, bool) {
	if len(tools) == 0 {
		return DiscoveredTool{}, false
	}
	rule := defaultCapabilityRules[cap]

	// 1. Check explicit provider aliases first.
	if aliases != nil {
		for _, want := range aliases[cap] {
			for _, t := range tools {
				if strings.EqualFold(t.Name, want) {
					return t, true
				}
			}
		}
	}

	// 2. Check exact well-known names.
	for _, want := range rule.ExactNames {
		for _, t := range tools {
			if strings.EqualFold(t.Name, want) {
				return t, true
			}
		}
	}

	// 3. Token-scored dynamic match across name, description, and schema properties.
	bestScore := 0
	var best DiscoveredTool
	for _, t := range tools {
		// Never resolve an explicitly read-only tool for a mutating capability.
		if rule.RequireWrite && t.ReadOnly {
			continue
		}
		nameTokens := tokenize(t.Name)
		descTokens := tokenize(t.Description)
		propTokens := make([]string, 0, len(t.Properties))
		for k := range t.Properties {
			propTokens = append(propTokens, tokenize(k)...)
		}

		allTokens := append([]string{}, nameTokens...)
		allTokens = append(allTokens, descTokens...)

		mustHit := len(rule.MustAny) == 0
		for _, m := range rule.MustAny {
			if hasToken(allTokens, m) {
				mustHit = true
				break
			}
		}
		if !mustHit {
			continue
		}

		score := 1
		if rule.RequireRead && t.ReadOnly {
			score += 5
		}
		for _, p := range rule.PreferTokens {
			if hasToken(nameTokens, p) {
				score += 10
			} else if hasToken(descTokens, p) {
				score += 4
			} else if hasToken(propTokens, p) {
				score += 3
			}
		}
		for _, av := range rule.AvoidTokens {
			if hasToken(nameTokens, av) {
				score -= 18
			} else if hasToken(descTokens, av) {
				score -= 5
			}
		}
		if score > bestScore {
			bestScore = score
			best = t
		}
	}
	return best, bestScore > 0
}

var canonicalParamAliases = map[string][]string{
	"query":         {"query", "q", "search_query", "keyword", "search_term", "term", "text", "name"},
	"area":          {"area", "location", "address", "city", "locality", "pincode", "zip", "place"},
	"lat":           {"lat", "latitude"},
	"lng":           {"lng", "lon", "longitude"},
	"restaurant_id": {"restaurant_id", "vendor_id", "res_id", "outlet_id", "store_id", "merchant_id", "venue_id", "product_id", "asin", "fsn", "id"},
	"item_id":       {"item_id", "product_id", "asin", "fsn", "dish_id", "sku_id", "sku", "variant_id", "catalog_id"},
	"qty":           {"qty", "quantity", "count", "units"},
	"cart_id":       {"cart_id", "basket_id", "checkout_id"},
	"coupon":        {"coupon", "coupon_code", "promo_code", "offer_code", "code"},
	"address_id":    {"address_id", "delivery_address_id", "addr_id"},
	"date":          {"date", "booking_date", "reservation_date"},
	"time":          {"time", "slot_time", "booking_time", "time_slot"},
	"slot_id":       {"slot_id", "time_slot_id"},
	"party_size":    {"party_size", "guests", "pax", "guest_count", "num_guests", "people"},
	"order_id":      {"order_id", "booking_id", "reservation_id"},
	"veg_only":      {"veg_only", "is_veg", "veg", "vegetarian"},
	"limit":         {"limit", "max_results", "count", "top_k", "page_size"},
	"payment_mode":  {"payment_mode", "payment_method", "pay_mode"},
	"notes":         {"notes", "instructions", "special_requests"},
}

// TranslateArgs maps canonical mercat parameters onto whatever property names the discovered upstream InputSchema uses.
func TranslateArgs(tool DiscoveredTool, canonical map[string]any) map[string]any {
	out := make(map[string]any)
	if len(canonical) == 0 {
		return out
	}
	if len(tool.Properties) == 0 {
		for k, v := range canonical {
			out[k] = v
		}
		return out
	}

	propLookup := make(map[string]string, len(tool.Properties))
	for prop := range tool.Properties {
		propLookup[strings.ToLower(prop)] = prop
	}

	keys := make([]string, 0, len(canonical))
	for k := range canonical {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Pass 1: exact property name matches always take precedence.
	remaining := make([]string, 0, len(keys))
	for _, canonKey := range keys {
		val := canonical[canonKey]
		if val == nil {
			continue
		}
		if exact, ok := propLookup[strings.ToLower(canonKey)]; ok {
			out[exact] = val
			continue
		}
		remaining = append(remaining, canonKey)
	}

	// Pass 2: deterministic alias fallback without clobbering exact matches.
	for _, canonKey := range remaining {
		val := canonical[canonKey]
		matched := false
		for _, alias := range canonicalParamAliases[canonKey] {
			if target, ok := propLookup[strings.ToLower(alias)]; ok {
				if _, already := out[target]; !already {
					out[target] = val
				}
				matched = true
				break
			}
		}
		if !matched && canonKey == "extra" {
			if extraMap, ok := val.(map[string]any); ok {
				for ek, ev := range extraMap {
					if _, already := out[ek]; !already {
						out[ek] = ev
					}
				}
			}
		}
	}
	return out
}

func tokenize(s string) []string {
	var parts []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			parts = append(parts, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			cur.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			flush()
			cur.WriteRune(r + ('a' - 'A'))
		default:
			flush()
		}
	}
	flush()
	return parts
}

func hasToken(tokens []string, needle string) bool {
	needle = strings.ToLower(needle)
	if needle == "" {
		return false
	}
	var pluralIES string
	if len(needle) >= 4 && strings.HasSuffix(needle, "y") {
		pluralIES = needle[:len(needle)-1] + "ies"
	}
	for _, t := range tokens {
		if t == needle {
			return true
		}
		if len(needle) >= 4 {
			if t == needle+"s" || t == needle+"es" || (pluralIES != "" && t == pluralIES) {
				return true
			}
		}
	}
	return false
}
