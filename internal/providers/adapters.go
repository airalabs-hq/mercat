package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
)

// AdapterHookConfig defines a user-supplied pluggable external MCP or HTTP adapter entry in ~/.mercat/adapters.json.
type AdapterHookConfig struct {
	Endpoint string `json:"endpoint"`
	Token    string `json:"token,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// ErrAdapterNotConfigured is wrapped when a pluggable slot (Blinkit, Amazon India, Flipkart) has no external adapter configured.
var ErrAdapterNotConfigured = errors.New("adapter is not configured (no scraping or anti-bot bypass is bundled)")

// PluggableAdapterSpec defines metadata and configuration env/keys for an external commerce adapter slot.
type PluggableAdapterSpec struct {
	ID          string
	DisplayName string
	Verticals   []Vertical
	EnvEndpoint string
	EnvToken    string
	ConfigKey   string
}

// PluggableSpecs returns the built-in pluggable adapter slots (Blinkit, Amazon India, Flipkart).
func PluggableSpecs() []PluggableAdapterSpec {
	return []PluggableAdapterSpec{
		{
			ID:          "blinkit",
			DisplayName: "Blinkit",
			Verticals:   []Vertical{VerticalGrocery},
			EnvEndpoint: "MERCAT_BLINKIT_ENDPOINT",
			EnvToken:    "MERCAT_BLINKIT_TOKEN",
			ConfigKey:   "blinkit",
		},
		{
			ID:          "amazon",
			DisplayName: "Amazon India",
			Verticals:   []Vertical{VerticalShopping, VerticalGrocery},
			EnvEndpoint: "MERCAT_AMAZON_ENDPOINT",
			EnvToken:    "MERCAT_AMAZON_TOKEN",
			ConfigKey:   "amazon",
		},
		{
			ID:          "flipkart",
			DisplayName: "Flipkart",
			Verticals:   []Vertical{VerticalShopping, VerticalGrocery},
			EnvEndpoint: "MERCAT_FLIPKART_ENDPOINT",
			EnvToken:    "MERCAT_FLIPKART_TOKEN",
			ConfigKey:   "flipkart",
		},
	}
}

// PluggableAdapter implements Provider as a clean drop-in external MCP slot.
// Defaults to StateNotConfigured without brittle HTML scraping or anti-bot bypasses,
// and delegates seamlessly when configured via env var or ~/.mercat/adapters.json.
type PluggableAdapter struct {
	spec     PluggableAdapterSpec
	delegate *MCPProvider
	endpoint string
	note     string
}

// NewPluggableAdapter initializes a pluggable adapter slot from env vars or <dataDir>/adapters.json.
func NewPluggableAdapter(spec PluggableAdapterSpec, dataDir string, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *PluggableAdapter {
	ep := strings.TrimSpace(os.Getenv(spec.EnvEndpoint))
	tok := strings.TrimSpace(os.Getenv(spec.EnvToken))

	if ep == "" && dataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(dataDir, "adapters.json")); err == nil {
			var m map[string]AdapterHookConfig
			if json.Unmarshal(raw, &m) == nil {
				if cfg, ok := m[spec.ConfigKey]; ok && cfg.Enabled && strings.TrimSpace(cfg.Endpoint) != "" {
					ep = strings.TrimSpace(cfg.Endpoint)
					if tok == "" {
						tok = strings.TrimSpace(cfg.Token)
					}
				}
			}
		}
	}

	if ep == "" {
		return &PluggableAdapter{
			spec: spec,
			note: fmt.Sprintf("Pluggable adapter slot (not configured; set %s or ~/.mercat/adapters.json)", spec.EnvEndpoint),
		}
	}

	if tok != "" && vault != nil {
		_ = vault.SaveToken(oauth.TokenRecord{
			ProviderID:  spec.ID,
			AccessToken: tok,
		})
	}
	mcpSpec := ProviderSpec{
		ID:          spec.ID,
		DisplayName: spec.DisplayName + " (Adapter)",
		Verticals:   spec.Verticals,
		Endpoint:    ep,
		Official:    false,
	}
	return &PluggableAdapter{
		spec:     spec,
		delegate: NewMCPProvider(mcpSpec, vault, cache, baseTransport),
		endpoint: ep,
		note:     "Pluggable external MCP adapter configured",
	}
}

// NewBlinkitAdapter creates the Blinkit pluggable grocery adapter slot.
func NewBlinkitAdapter(dataDir string, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *PluggableAdapter {
	return NewPluggableAdapter(PluggableSpecs()[0], dataDir, vault, cache, baseTransport)
}

// NewAmazonAdapter creates the Amazon India pluggable shopping/grocery adapter slot.
func NewAmazonAdapter(dataDir string, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *PluggableAdapter {
	return NewPluggableAdapter(PluggableSpecs()[1], dataDir, vault, cache, baseTransport)
}

// NewFlipkartAdapter creates the Flipkart pluggable shopping/grocery adapter slot.
func NewFlipkartAdapter(dataDir string, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *PluggableAdapter {
	return NewPluggableAdapter(PluggableSpecs()[2], dataDir, vault, cache, baseTransport)
}

func (a *PluggableAdapter) unconfiguredErr() error {
	return fmt.Errorf("%s %w; set %s or configure ~/.mercat/adapters.json", a.spec.ID, ErrAdapterNotConfigured, a.spec.EnvEndpoint)
}

func (a *PluggableAdapter) Meta(ctx context.Context) ProviderMeta {
	if a.delegate == nil {
		return ProviderMeta{
			ID:          a.spec.ID,
			DisplayName: a.spec.DisplayName,
			Verticals:   a.spec.Verticals,
			Transport:   "pluggable-adapter",
			Official:    false,
			State:       StateNotConfigured,
			Note:        a.note,
		}
	}
	m := a.delegate.Meta(ctx)
	m.Transport = "pluggable-adapter"
	return m
}

func (a *PluggableAdapter) Probe(ctx context.Context) (*oauth.ProbeResult, error) {
	if a.delegate == nil {
		return nil, a.unconfiguredErr()
	}
	return a.delegate.Probe(ctx)
}

func (a *PluggableAdapter) Tools(ctx context.Context, refresh bool) ([]mcpclient.DiscoveredTool, error) {
	if a.delegate == nil {
		return nil, a.unconfiguredErr()
	}
	return a.delegate.Tools(ctx, refresh)
}

func (a *PluggableAdapter) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	if a.delegate == nil {
		return SearchResult{ProviderID: a.spec.ID}, a.unconfiguredErr()
	}
	return a.delegate.Search(ctx, req)
}

func (a *PluggableAdapter) GetMenu(ctx context.Context, req MenuRequest) (MenuResult, error) {
	if a.delegate == nil {
		return MenuResult{ProviderID: a.spec.ID}, a.unconfiguredErr()
	}
	return a.delegate.GetMenu(ctx, req)
}

func (a *PluggableAdapter) GetCart(ctx context.Context) (CartSummary, error) {
	if a.delegate == nil {
		return CartSummary{ProviderID: a.spec.ID}, a.unconfiguredErr()
	}
	return a.delegate.GetCart(ctx)
}

func (a *PluggableAdapter) MutateCart(ctx context.Context, mut CartMutation) (CartSummary, error) {
	if a.delegate == nil {
		return CartSummary{ProviderID: a.spec.ID}, a.unconfiguredErr()
	}
	return a.delegate.MutateCart(ctx, mut)
}

func (a *PluggableAdapter) ListDineinSlots(_ context.Context, _, _, _, _ string, _ int) ([]DineinSlot, int, error) {
	return nil, 0, a.unconfiguredErr()
}

func (a *PluggableAdapter) BookDinein(_ context.Context, _ DineinBookRequest) (DineinBookResult, error) {
	return DineinBookResult{ProviderID: a.spec.ID}, a.unconfiguredErr()
}

func (a *PluggableAdapter) Checkout(ctx context.Context, req CheckoutRequest) (CheckoutReceipt, error) {
	if a.delegate == nil {
		return CheckoutReceipt{ProviderID: a.spec.ID}, a.unconfiguredErr()
	}
	return a.delegate.Checkout(ctx, req)
}

func (a *PluggableAdapter) ListOrders(ctx context.Context, activeOnly bool, limit int) ([]OrderSummary, int, error) {
	if a.delegate == nil {
		return nil, 0, a.unconfiguredErr()
	}
	return a.delegate.ListOrders(ctx, activeOnly, limit)
}
