package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
)

// ProviderSpec defines an official or configured MCP provider endpoint.
type ProviderSpec struct {
	ID           string
	DisplayName  string
	Verticals    []Vertical
	Endpoint     string
	AuthIssuer   string
	Official     bool
	OptionalAuth bool
	StaticToken  string
	AuthHint     string
	Aliases      map[mcpclient.Capability][]string
}

// OfficialSpecs lists the 6 first-class official Indian commerce Streamable HTTP MCP servers.
func OfficialSpecs() []ProviderSpec {
	return []ProviderSpec{
		{
			ID:          "swiggy_food",
			DisplayName: "Swiggy Food",
			Verticals:   []Vertical{VerticalFood},
			Endpoint:    "https://mcp.swiggy.com/food",
			AuthIssuer:  "https://mcp.swiggy.com/auth",
			Official:    true,
		},
		{
			ID:          "swiggy_instamart",
			DisplayName: "Swiggy Instamart",
			Verticals:   []Vertical{VerticalGrocery},
			Endpoint:    "https://mcp.swiggy.com/im",
			AuthIssuer:  "https://mcp.swiggy.com/auth",
			Official:    true,
		},
		{
			ID:          "swiggy_dineout",
			DisplayName: "Swiggy Dineout",
			Verticals:   []Vertical{VerticalDinein},
			Endpoint:    "https://mcp.swiggy.com/dineout",
			AuthIssuer:  "https://mcp.swiggy.com/auth",
			Official:    true,
		},
		{
			ID:          "swiggy_scenes",
			DisplayName: "Swiggy Scenes",
			Verticals:   []Vertical{VerticalExperiences},
			Endpoint:    "https://mcp.swiggy.com/scenes",
			AuthIssuer:  "https://mcp.swiggy.com/auth",
			Official:    true,
		},
		{
			ID:          "zomato",
			DisplayName: "Zomato",
			Verticals:   []Vertical{VerticalFood, VerticalDinein},
			Endpoint:    "https://mcp-server.zomato.com/mcp",
			AuthIssuer:  "https://mcp-server.zomato.com/",
			Official:    true,
		},
		{
			ID:          "zepto",
			DisplayName: "Zepto",
			Verticals:   []Vertical{VerticalGrocery},
			Endpoint:    "https://mcp.zepto.co.in/mcp",
			AuthIssuer:  "https://auth.zepto.co.in",
			Official:    true,
		},
	}
}

// MCPProvider connects to an official Streamable HTTP MCP upstream via mcpclient + OAuth vault.
type MCPProvider struct {
	spec          ProviderSpec
	vault         *oauth.Vault
	cache         *mcpclient.SchemaCache
	client        *mcpclient.Client
	baseTransport http.RoundTripper
}

// NewMCPProvider constructs an MCPProvider from a spec, vault, and schema cache.
func NewMCPProvider(spec ProviderSpec, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *MCPProvider {
	return &MCPProvider{
		spec: spec,
		vault: vault,
		cache: cache,
		client: mcpclient.NewClientWithOptions(spec.ID, spec.Endpoint, spec.AuthIssuer, mcpclient.ClientOptions{
			OptionalAuth: spec.OptionalAuth,
			StaticToken:  spec.StaticToken,
			AuthHint:     spec.AuthHint,
		}, vault, cache, baseTransport, spec.Aliases),
		baseTransport: baseTransport,
	}
}

func (p *MCPProvider) Meta(_ context.Context) ProviderMeta {
	state := StateAuthRequired
	note := "Run: mercat connect " + p.spec.ID
	if p.spec.OptionalAuth || strings.TrimSpace(p.spec.StaticToken) != "" {
		state = StateConnected
		note = "Adapter ready"
		if strings.TrimSpace(p.spec.StaticToken) != "" {
			note = "Adapter ready (authenticated)"
		}
	} else if p.vault != nil {
		if tok, ok := p.vault.GetToken(p.spec.ID, p.spec.AuthIssuer); ok && strings.TrimSpace(tok.AccessToken) != "" {
			if tok.IsExpired(time.Now().UTC(), 15*time.Second) && tok.RefreshToken == "" {
				state = StateAuthRequired
				note = "Token expired; run: mercat connect " + p.spec.ID
			} else {
				state = StateConnected
				note = "OAuth ready"
			}
		}
	}
	toolCount := 0
	if p.cache != nil {
		if entry, ok := p.cache.Get(p.spec.ID); ok {
			toolCount = len(entry.Tools)
		}
	}
	return ProviderMeta{
		ID:              p.spec.ID,
		DisplayName:     p.spec.DisplayName,
		Verticals:       p.spec.Verticals,
		Endpoint:        p.spec.Endpoint,
		Transport:       "streamable-http",
		Official:        p.spec.Official,
		AuthIssuer:      p.spec.AuthIssuer,
		State:           state,
		DiscoveredTools: toolCount,
		Note:            note,
	}
}

// ResetSession detaches any pooled upstream MCP session so the next call re-handshakes with fresh auth credentials.
func (p *MCPProvider) ResetSession() {
	if p.client != nil {
		p.client.ResetSession()
	}
}

// Close closes any persistent upstream MCP session held by this provider.
func (p *MCPProvider) Close() error {
	if p.client != nil {
		return p.client.Close()
	}
	return nil
}

func (p *MCPProvider) Probe(ctx context.Context) (*oauth.ProbeResult, error) {
	hc := &http.Client{Timeout: 12 * time.Second, Transport: p.baseTransport}
	return oauth.Discover(ctx, hc, p.spec.Endpoint)
}

func (p *MCPProvider) Tools(ctx context.Context, refresh bool) ([]mcpclient.DiscoveredTool, error) {
	return p.client.EnsureTools(ctx, refresh)
}

func (p *MCPProvider) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	cap := mcpclient.CapSearchFood
	switch req.Vertical {
	case VerticalGrocery:
		cap = mcpclient.CapSearchGrocery
	case VerticalShopping:
		cap = mcpclient.CapSearchShopping
	case VerticalDinein:
		cap = mcpclient.CapSearchDinein
	case VerticalExperiences:
		cap = mcpclient.CapSearchScenes
	}
	args := map[string]any{
		"query": req.Query,
		"limit": req.Limit,
	}
	if req.Area != "" {
		args["area"] = req.Area
	}
	if req.Lat != 0 {
		args["lat"] = req.Lat
	}
	if req.Lng != 0 {
		args["lng"] = req.Lng
	}
	if req.VegOnly {
		args["veg_only"] = true
	}

	out, err := p.client.CallCapability(ctx, cap, args)
	if err != nil {
		return SearchResult{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return SearchResult{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	decoded := DecodePayload(out.RawText, out.Structured)
	fetchLim := req.Limit
	if req.VegOnly && fetchLim > 0 {
		fetchLim = fetchLim * 3
	}
	items := NormalizeSearchPayload(p.spec.ID, p.spec.DisplayName, req.Vertical, decoded, fetchLim)
	if req.VegOnly {
		filtered := items[:0]
		for _, it := range items {
			if it.Veg != nil && !*it.Veg {
				continue
			}
			filtered = append(filtered, it)
			if req.Limit > 0 && len(filtered) >= req.Limit {
				break
			}
		}
		items = filtered
	}
	for i := range items {
		items[i].RawBytes = out.RawBytes
	}
	return SearchResult{
		ProviderID: p.spec.ID,
		Items:      items,
		RawBytes:   out.RawBytes,
		ToolUsed:   out.ToolName,
		Duration:   out.Duration,
	}, nil
}

func (p *MCPProvider) GetMenu(ctx context.Context, req MenuRequest) (MenuResult, error) {
	args := map[string]any{}
	if req.RestaurantID != "" {
		args["restaurant_id"] = req.RestaurantID
	}
	if req.ProductID != "" {
		args["item_id"] = req.ProductID
		if req.RestaurantID == "" {
			args["restaurant_id"] = req.ProductID
		}
	}
	if req.Query != "" {
		args["query"] = req.Query
	}
	if req.VegOnly {
		args["veg_only"] = true
	}
	if req.Limit > 0 {
		args["limit"] = req.Limit
	}
	out, err := p.client.CallCapability(ctx, mcpclient.CapGetMenu, args)
	if err != nil {
		return MenuResult{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return MenuResult{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	decoded := DecodePayload(out.RawText, out.Structured)
	fetchLim := req.Limit
	if req.Query != "" && fetchLim > 0 {
		fetchLim = fetchLim * 3
	}
	targetID := req.RestaurantID
	if targetID == "" {
		targetID = req.ProductID
	}
	res := NormalizeMenuPayload(p.spec.ID, targetID, decoded, req.VegOnly, fetchLim)
	if q := strings.ToLower(strings.TrimSpace(req.Query)); q != "" {
		matched := make([]MenuItem, 0, len(res.Items))
		for _, it := range res.Items {
			hay := strings.ToLower(it.Name + " " + it.Category + " " + it.Description)
			if strings.Contains(hay, q) {
				matched = append(matched, it)
				if req.Limit > 0 && len(matched) >= req.Limit {
					break
				}
			}
		}
		if len(matched) > 0 {
			res.Items = matched
		} else if req.Limit > 0 && len(res.Items) > req.Limit {
			res.Items = res.Items[:req.Limit]
		}
	}
	res.RawBytes = out.RawBytes
	res.ToolUsed = out.ToolName
	return res, nil
}

func (p *MCPProvider) GetCart(ctx context.Context) (CartSummary, error) {
	out, err := p.client.CallCapability(ctx, mcpclient.CapCartView, nil)
	if err != nil {
		return CartSummary{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return CartSummary{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	cs := NormalizeCartPayload(p.spec.ID, DecodePayload(out.RawText, out.Structured))
	cs.RawBytes = out.RawBytes
	return cs, nil
}

func (p *MCPProvider) MutateCart(ctx context.Context, mut CartMutation) (CartSummary, error) {
	var cap mcpclient.Capability
	args := map[string]any{}
	switch strings.ToLower(strings.TrimSpace(mut.Action)) {
	case "", "view":
		return p.GetCart(ctx)
	case "add":
		cap = mcpclient.CapCartAdd
		args["restaurant_id"] = mut.RestaurantID
		args["item_id"] = mut.ItemID
		qty := mut.Qty
		if qty <= 0 {
			qty = 1
		}
		args["qty"] = qty
	case "update":
		cap = mcpclient.CapCartUpdate
		args["item_id"] = mut.ItemID
		args["qty"] = mut.Qty
		if mut.RestaurantID != "" {
			args["restaurant_id"] = mut.RestaurantID
		}
	case "remove":
		cap = mcpclient.CapCartUpdate
		args["item_id"] = mut.ItemID
		args["qty"] = 0
		if mut.RestaurantID != "" {
			args["restaurant_id"] = mut.RestaurantID
		}
	case "clear":
		cap = mcpclient.CapCartClear
	case "coupon":
		cap = mcpclient.CapApplyCoupon
		args["coupon"] = mut.Coupon
	default:
		return CartSummary{}, fmt.Errorf("unsupported cart action %q", mut.Action)
	}
	if mut.AddressID != "" {
		args["address_id"] = mut.AddressID
	}

	out, err := p.client.CallCapability(ctx, cap, args)
	if err != nil {
		return CartSummary{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return CartSummary{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	cs := NormalizeCartPayload(p.spec.ID, DecodePayload(out.RawText, out.Structured))
	cs.RawBytes = out.RawBytes
	if len(cs.Items) == 0 && cs.TotalINR == 0 && mut.Action != "clear" && mut.Action != "remove" {
		if refreshed, gErr := p.GetCart(ctx); gErr == nil {
			refreshed.RawBytes += out.RawBytes
			return refreshed, nil
		}
	}
	return cs, nil
}

func (p *MCPProvider) ListDineinSlots(ctx context.Context, venueID, query, area, date string, partySize int) ([]DineinSlot, int, error) {
	args := map[string]any{
		"restaurant_id": venueID,
		"query":         query,
		"area":          area,
		"date":          date,
	}
	if partySize > 0 {
		args["party_size"] = partySize
	}
	out, err := p.client.CallCapability(ctx, mcpclient.CapDineinSlots, args)
	if err != nil {
		return nil, 0, err
	}
	if out.IsToolError {
		return nil, 0, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	slots := NormalizeDineinSlotsPayload(p.spec.ID, venueID, DecodePayload(out.RawText, out.Structured))
	for i := range slots {
		slots[i].RawBytes = out.RawBytes
	}
	return slots, out.RawBytes, nil
}

func (p *MCPProvider) BookDinein(ctx context.Context, req DineinBookRequest) (DineinBookResult, error) {
	args := map[string]any{
		"restaurant_id": req.VenueID,
		"slot_id":       req.SlotID,
		"date":          req.Date,
		"time":          req.Time,
		"party_size":    req.PartySize,
		"notes":         req.Notes,
	}
	out, err := p.client.CallCapability(ctx, mcpclient.CapDineinBook, args)
	if err != nil {
		return DineinBookResult{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return DineinBookResult{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	res := NormalizeDineinBookPayload(p.spec.ID, req, DecodePayload(out.RawText, out.Structured))
	res.RawBytes = out.RawBytes
	return res, nil
}

func (p *MCPProvider) Checkout(ctx context.Context, req CheckoutRequest) (CheckoutReceipt, error) {
	args := map[string]any{
		"cart_id":      req.CartID,
		"address_id":   req.AddressID,
		"payment_mode": req.PaymentMode,
		"notes":        req.Notes,
	}
	out, err := p.client.CallCapability(ctx, mcpclient.CapCheckout, args)
	if err != nil {
		return CheckoutReceipt{ProviderID: p.spec.ID}, err
	}
	if out.IsToolError {
		return CheckoutReceipt{ProviderID: p.spec.ID}, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	receipt := NormalizeCheckoutPayload(p.spec.ID, req, DecodePayload(out.RawText, out.Structured))
	receipt.RawBytes = out.RawBytes
	return receipt, nil
}

func (p *MCPProvider) ListOrders(ctx context.Context, activeOnly bool, limit int) ([]OrderSummary, int, error) {
	args := map[string]any{}
	if limit > 0 {
		args["limit"] = limit
	}
	out, err := p.client.CallCapability(ctx, mcpclient.CapOrdersList, args)
	if err != nil {
		return nil, 0, err
	}
	if out.IsToolError {
		return nil, 0, fmt.Errorf("%s error: %s", p.spec.DisplayName, out.RawText)
	}
	orders := NormalizeOrdersPayload(p.spec.ID, DecodePayload(out.RawText, out.Structured), activeOnly, limit)
	for i := range orders {
		orders[i].RawBytes = out.RawBytes
	}
	return orders, out.RawBytes, nil
}
