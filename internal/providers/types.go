package providers

import (
	"context"
	"time"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
)

// Vertical represents a commerce category supported by mercat.
type Vertical string

const (
	VerticalFood        Vertical = "food"
	VerticalGrocery     Vertical = "grocery"
	VerticalShopping    Vertical = "shopping"
	VerticalDinein      Vertical = "dinein"
	VerticalExperiences Vertical = "experiences"
)

// ConnectionState describes the runtime status of a provider.
type ConnectionState string

const (
	StateConnected     ConnectionState = "connected"
	StateAuthRequired  ConnectionState = "auth_required"
	StateNotConfigured ConnectionState = "not_configured"
	StateBlocked       ConnectionState = "blocked"
	StateError         ConnectionState = "error"
)

// ProviderMeta describes a platform connector or pluggable adapter.
type ProviderMeta struct {
	ID              string          `json:"id"`
	DisplayName     string          `json:"display_name"`
	Verticals       []Vertical      `json:"verticals"`
	Endpoint        string          `json:"endpoint,omitempty"`
	Transport       string          `json:"transport"` // "streamable-http" | "pluggable-adapter" | "mock"
	Official        bool            `json:"official"`
	AuthIssuer      string          `json:"auth_issuer,omitempty"`
	State           ConnectionState `json:"state"`
	DiscoveredTools int             `json:"discovered_tools"`
	Note            string          `json:"note,omitempty"`
}

// SearchRequest holds normalized cross-vertical search inputs.
type SearchRequest struct {
	Vertical Vertical `json:"vertical"`
	Query    string   `json:"query"`
	Area     string   `json:"area,omitempty"`
	Lat      float64  `json:"lat,omitempty"`
	Lng      float64  `json:"lng,omitempty"`
	VegOnly  bool     `json:"veg_only,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

// SearchItem represents a normalized restaurant, grocery SKU, dining venue, or scene experience.
type SearchItem struct {
	ProviderID    string   `json:"provider_id"`
	ProviderName  string   `json:"provider_name"`
	Vertical      Vertical `json:"vertical"`
	ID            string   `json:"id"`
	RestaurantID  string   `json:"restaurant_id,omitempty"`
	Name          string   `json:"name"`
	Brand         string   `json:"brand,omitempty"`
	Seller        string   `json:"seller,omitempty"`
	Subtitle      string   `json:"subtitle,omitempty"` // cuisine, brand, or locality
	PackSize      string   `json:"pack_size,omitempty"`
	PriceINR      float64  `json:"price_inr"`
	MRP           float64  `json:"mrp_inr,omitempty"`
	DeliveryFee   float64  `json:"delivery_fee_inr,omitempty"`
	PlatformFee   float64  `json:"platform_fee_inr,omitempty"`
	PackagingFee  float64  `json:"packaging_fee_inr,omitempty"`
	BestDiscount  float64  `json:"best_discount_inr,omitempty"`
	BestCoupon    string   `json:"best_coupon,omitempty"`
	LandedEstINR  float64  `json:"landed_est_inr,omitempty"`
	ETAMins       int      `json:"eta_mins,omitempty"`
	ETAText       string   `json:"eta_text,omitempty"`
	Rating        float64  `json:"rating,omitempty"`
	RatingCount   string   `json:"rating_count,omitempty"`
	Veg           *bool    `json:"veg,omitempty"`
	InStock       bool     `json:"in_stock"`
	OfferSummary  string   `json:"offer_summary,omitempty"`
	Cancellation  float64  `json:"cancellation_fee_inr,omitempty"`
	CoverCharge   float64  `json:"cover_charge_inr,omitempty"`
	DistanceKM    float64  `json:"distance_km,omitempty"`
	RawBytes      int      `json:"-"`
}

// SearchResult wraps normalized search hits and raw upstream metrics.
type SearchResult struct {
	ProviderID string
	Items      []SearchItem
	RawBytes   int
	ToolUsed   string
	Duration   time.Duration
}

// MenuRequest requests menu items or SKU/product details.
type MenuRequest struct {
	RestaurantID string `json:"restaurant_id,omitempty"`
	ProductID    string `json:"product_id,omitempty"`
	Query        string `json:"query,omitempty"`
	VegOnly      bool   `json:"veg_only,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

// MenuItem is a single normalized dish or catalog item.
type MenuItem struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Category    string  `json:"category,omitempty"`
	Description string  `json:"description,omitempty"`
	PackSize    string  `json:"pack_size,omitempty"`
	PriceINR    float64 `json:"price_inr"`
	OriginalINR float64 `json:"original_inr,omitempty"`
	Rating      float64 `json:"rating,omitempty"`
	Veg         *bool   `json:"veg,omitempty"`
	InStock     bool    `json:"in_stock"`
	Bestseller  bool    `json:"bestseller,omitempty"`
}

// MenuResult holds normalized restaurant/catalog items.
type MenuResult struct {
	ProviderID     string
	RestaurantID   string
	RestaurantName string
	Area           string
	ETAMins        int
	Items          []MenuItem
	RawBytes       int
	ToolUsed       string
}

// CartLine represents a single line item in a cart.
type CartLine struct {
	ItemID   string  `json:"item_id"`
	Name     string  `json:"name"`
	Qty      int     `json:"qty"`
	UnitINR  float64 `json:"unit_inr"`
	TotalINR float64 `json:"total_inr"`
	PackSize string  `json:"pack_size,omitempty"`
	Veg      *bool   `json:"veg,omitempty"`
}

// CartSummary holds normalized cart items and fee breakdown.
type CartSummary struct {
	ProviderID     string     `json:"provider_id"`
	CartID         string     `json:"cart_id,omitempty"`
	RestaurantID   string     `json:"restaurant_id,omitempty"`
	RestaurantName string     `json:"restaurant_name,omitempty"`
	AddressID      string     `json:"address_id,omitempty"`
	AddressTag     string     `json:"address_tag,omitempty"`
	AddressText    string     `json:"address_text,omitempty"`
	Items          []CartLine `json:"items"`
	ItemTotalINR   float64    `json:"item_total_inr"`
	DeliveryFeeINR float64    `json:"delivery_fee_inr"`
	PackagingINR   float64    `json:"packaging_fee_inr"`
	PlatformFeeINR float64    `json:"platform_fee_inr"`
	TaxINR         float64    `json:"tax_inr"`
	DiscountINR    float64    `json:"discount_inr"`
	CouponApplied  string     `json:"coupon_applied,omitempty"`
	TotalINR       float64    `json:"total_inr"`
	ETAMins        int        `json:"eta_mins,omitempty"`
	RawBytes       int        `json:"-"`
}

// CartMutation specifies a cart edit action.
type CartMutation struct {
	Action       string `json:"action"` // view, add, update, remove, clear, coupon
	RestaurantID string `json:"restaurant_id,omitempty"`
	ItemID       string `json:"item_id,omitempty"`
	Qty          int    `json:"qty,omitempty"`
	Coupon       string `json:"coupon,omitempty"`
	AddressID    string `json:"address_id,omitempty"`
}

// DineinSlot represents an available table reservation slot & offer.
type DineinSlot struct {
	ProviderID         string  `json:"provider_id"`
	VenueID            string  `json:"venue_id"`
	VenueName          string  `json:"venue_name"`
	Area               string  `json:"area,omitempty"`
	SlotID             string  `json:"slot_id"`
	Date               string  `json:"date"`
	Time               string  `json:"time"`
	DiscountLabel      string  `json:"discount_label,omitempty"`
	DiscountPct        float64 `json:"discount_pct,omitempty"`
	CoverChargeINR     float64 `json:"cover_charge_inr,omitempty"`
	CancellationFeeINR float64 `json:"cancellation_fee_inr,omitempty"`
	SeatsAvailable     int     `json:"seats_available,omitempty"`
	RawBytes           int     `json:"-"`
}

// DineinBookRequest describes a table reservation request.
type DineinBookRequest struct {
	VenueID    string `json:"venue_id"`
	SlotID     string `json:"slot_id,omitempty"`
	Date       string `json:"date"`
	Time       string `json:"time"`
	PartySize  int    `json:"party_size"`
	GuestName  string `json:"guest_name,omitempty"`
	GuestPhone string `json:"guest_phone,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

// DineinBookResult captures reservation confirmation or booking terms.
type DineinBookResult struct {
	ProviderID         string  `json:"provider_id"`
	BookingID          string  `json:"booking_id"`
	VenueName          string  `json:"venue_name"`
	Date               string  `json:"date"`
	Time               string  `json:"time"`
	PartySize          int     `json:"party_size"`
	Status             string  `json:"status"`
	OfferApplied       string  `json:"offer_applied,omitempty"`
	CoverChargeINR     float64 `json:"cover_charge_inr,omitempty"`
	CancellationFeeINR float64 `json:"cancellation_fee_inr,omitempty"`
	RawBytes           int     `json:"-"`
}

// CheckoutRequest represents a confirmed live checkout request (gated by firewall).
type CheckoutRequest struct {
	CartID      string  `json:"cart_id,omitempty"`
	AddressID   string  `json:"address_id,omitempty"`
	AddressText string  `json:"address_text,omitempty"`
	PaymentMode string  `json:"payment_mode,omitempty"`
	QuotedTotal float64 `json:"quoted_total_inr"`
	Notes       string  `json:"notes,omitempty"`
}

// CheckoutReceipt represents a completed order confirmation.
type CheckoutReceipt struct {
	ProviderID  string  `json:"provider_id"`
	OrderID     string  `json:"order_id"`
	Status      string  `json:"status"`
	TotalINR    float64 `json:"total_inr"`
	ETAMins     int     `json:"eta_mins,omitempty"`
	PaymentMode string  `json:"payment_mode,omitempty"`
	AddressText string  `json:"address_text,omitempty"`
	RawBytes    int     `json:"-"`
}

// OrderSummary represents a past or active order/booking.
type OrderSummary struct {
	ProviderID string   `json:"provider_id"`
	OrderID    string   `json:"order_id"`
	Vertical   Vertical `json:"vertical"`
	VendorName string   `json:"vendor_name"`
	Status     string   `json:"status"`
	ItemsBrief string   `json:"items_brief,omitempty"`
	TotalINR   float64  `json:"total_inr"`
	ETAMins    int      `json:"eta_mins,omitempty"`
	PlacedAt   string   `json:"placed_at,omitempty"`
	RawBytes   int      `json:"-"`
}

// Provider is the pluggable Go interface implemented by official MCP connectors
// (Swiggy Food/Instamart/Dineout/Scenes, Zomato, Zepto) and pluggable retail/grocery adapters
// (Blinkit, Amazon India, Flipkart).
type Provider interface {
	Meta(ctx context.Context) ProviderMeta
	Probe(ctx context.Context) (*oauth.ProbeResult, error)
	Tools(ctx context.Context, refresh bool) ([]mcpclient.DiscoveredTool, error)
	Search(ctx context.Context, req SearchRequest) (SearchResult, error)
	GetMenu(ctx context.Context, req MenuRequest) (MenuResult, error)
	GetCart(ctx context.Context) (CartSummary, error)
	MutateCart(ctx context.Context, mut CartMutation) (CartSummary, error)
	ListDineinSlots(ctx context.Context, venueID, query, area, date string, partySize int) ([]DineinSlot, int, error)
	BookDinein(ctx context.Context, req DineinBookRequest) (DineinBookResult, error)
	Checkout(ctx context.Context, req CheckoutRequest) (CheckoutReceipt, error)
	ListOrders(ctx context.Context, activeOnly bool, limit int) ([]OrderSummary, int, error)
}
