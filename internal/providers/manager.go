package providers

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
)

// Manager manages all official MCP connectors and pluggable adapters with concurrent fan-out.
type Manager struct {
	mu        sync.RWMutex
	order     []string
	providers map[string]Provider
	vault     *oauth.Vault
	cache     *mcpclient.SchemaCache
}

// NewManager constructs the default provider registry with 6 official MCPs + 3 pluggable slots (Blinkit, Amazon India, Flipkart).
func NewManager(dataDir string, vault *oauth.Vault, cache *mcpclient.SchemaCache, baseTransport http.RoundTripper) *Manager {
	m := &Manager{
		providers: make(map[string]Provider),
		vault:     vault,
		cache:     cache,
	}
	for _, spec := range OfficialSpecs() {
		m.Register(NewMCPProvider(spec, vault, cache, baseTransport))
	}
	for _, pspec := range PluggableSpecs() {
		m.Register(NewPluggableAdapter(pspec, dataDir, vault, cache, baseTransport))
	}
	return m
}

// NewEmptyManager builds an empty manager (useful for custom/mock provider registration in tests).
func NewEmptyManager() *Manager {
	return &Manager{providers: make(map[string]Provider)}
}

// Vault returns the OAuth vault backing this provider manager (may be nil for mock managers).
func (m *Manager) Vault() *oauth.Vault { return m.vault }

// Close releases any persistent upstream MCP sessions held by registered providers.
func (m *Manager) Close() error {
	m.mu.RLock()
	ps := make([]Provider, 0, len(m.providers))
	for _, p := range m.providers {
		ps = append(ps, p)
	}
	m.mu.RUnlock()
	for _, p := range ps {
		if c, ok := p.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}
	return nil
}

// Register adds or replaces a provider in the registry.
func (m *Manager) Register(p Provider) {
	meta := p.Meta(context.Background())
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.providers[meta.ID]; !exists {
		m.order = append(m.order, meta.ID)
	}
	m.providers[meta.ID] = p
}

// Get resolves a provider by exact ID or friendly alias (e.g. "im" -> "swiggy_instamart").
func (m *Manager) Get(id string) (Provider, bool) {
	norm := NormalizeProviderID(id)
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.providers[norm]
	return p, ok
}

// ListMeta returns metadata for all registered providers in stable order.
func (m *Manager) ListMeta(ctx context.Context) []ProviderMeta {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	ps := make([]Provider, 0, len(ids))
	for _, id := range ids {
		ps = append(ps, m.providers[id])
	}
	m.mu.RUnlock()

	out := make([]ProviderMeta, len(ps))
	for i, p := range ps {
		out[i] = p.Meta(ctx)
	}
	return out
}

// SelectProviders returns providers matching the requested IDs or vertical, filtering blocked providers.
func (m *Manager) SelectProviders(ctx context.Context, requested []string, vertical Vertical, blocked map[string]bool, onlyConnected bool) []Provider {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	pmap := make(map[string]Provider, len(m.providers))
	for k, v := range m.providers {
		pmap[k] = v
	}
	m.mu.RUnlock()

	var picked []Provider
	seen := map[string]bool{}
	add := func(id string, p Provider) {
		if seen[id] || (blocked != nil && blocked[id]) {
			return
		}
		meta := p.Meta(ctx)
		if onlyConnected && meta.State != StateConnected {
			return
		}
		if vertical != "" && !hasVertical(meta.Verticals, vertical) {
			return
		}
		seen[id] = true
		picked = append(picked, p)
	}

	if len(requested) > 0 {
		for _, r := range requested {
			for _, id := range ExpandProviderSelector(r) {
				if p, ok := pmap[id]; ok {
					add(id, p)
				}
			}
		}
		return picked
	}
	for _, id := range ids {
		add(id, pmap[id])
	}
	return picked
}

// FanOutSearch executes Search concurrently across selected providers, preserving partial successes.
type ProviderSearchOutcome struct {
	ProviderID string
	Result     SearchResult
	Err        error
}

func (m *Manager) FanOutSearch(ctx context.Context, targets []Provider, req SearchRequest) []ProviderSearchOutcome {
	outcomes := make([]ProviderSearchOutcome, len(targets))
	var wg sync.WaitGroup
	for i, p := range targets {
		wg.Add(1)
		go func(idx int, prov Provider) {
			defer wg.Done()
			id := prov.Meta(ctx).ID
			res, err := prov.Search(ctx, req)
			outcomes[idx] = ProviderSearchOutcome{ProviderID: id, Result: res, Err: err}
		}(i, p)
	}
	wg.Wait()
	return outcomes
}

// NormalizeProviderID resolves friendly aliases to canonical provider IDs.
func NormalizeProviderID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "_")
	switch s {
	case "swiggy", "food", "swiggyfood":
		return "swiggy_food"
	case "im", "instamart", "swiggy_im", "swiggyinstamart":
		return "swiggy_instamart"
	case "dineout", "swiggy_dine", "swiggydineout":
		return "swiggy_dineout"
	case "scenes", "swiggyscenes":
		return "swiggy_scenes"
	case "zomato_food", "zomato_dinein":
		return "zomato"
	case "zepto_now":
		return "zepto"
	case "amazon_in", "amazon.in", "amzn", "amazon_india":
		return "amazon"
	case "fk", "flipkart_in", "flipkart_minutes":
		return "flipkart"
	default:
		return s
	}
}

// ExpandProviderSelector expands umbrella names (e.g. "swiggy" -> all 4 Swiggy MCPs, "shopping" -> amazon+flipkart) when filtering.
func ExpandProviderSelector(raw string) []string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "swiggy":
		return []string{"swiggy_food", "swiggy_instamart", "swiggy_dineout", "swiggy_scenes"}
	case "shopping", "retail", "ecommerce":
		return []string{"amazon", "flipkart"}
	case "all":
		return []string{"swiggy_food", "swiggy_instamart", "swiggy_dineout", "swiggy_scenes", "zomato", "zepto", "blinkit", "amazon", "flipkart"}
	default:
		return []string{NormalizeProviderID(s)}
	}
}

func hasVertical(vs []Vertical, target Vertical) bool {
	for _, v := range vs {
		if v == target {
			return true
		}
	}
	return false
}

// SortSearchItems orders items deterministically by price or rating.
func SortSearchItems(items []SearchItem, by string) {
	sort.SliceStable(items, func(i, j int) bool {
		switch strings.ToLower(by) {
		case "eta":
			ei, ej := items[i].ETAMins, items[j].ETAMins
			if ei > 0 && ej > 0 && ei != ej {
				return ei < ej
			}
		case "rating":
			if items[i].Rating != items[j].Rating {
				return items[i].Rating > items[j].Rating
			}
		}
		li, lj := items[i].LandedEstINR, items[j].LandedEstINR
		if li == 0 {
			li = items[i].PriceINR
		}
		if lj == 0 {
			lj = items[j].PriceINR
		}
		if li != lj {
			return li < lj
		}
		return fmt.Sprintf("%s|%s", items[i].Name, items[i].ProviderID) < fmt.Sprintf("%s|%s", items[j].Name, items[j].ProviderID)
	})
}
