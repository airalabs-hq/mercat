package mcpclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/filelock"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/version"
)

// DiscoveredTool captures normalized schema metadata for an upstream MCP tool.
type DiscoveredTool struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
	Required    []string          `json:"required,omitempty"`
	ReadOnly    bool              `json:"read_only,omitempty"`
	RawSchema   json.RawMessage   `json:"raw_schema,omitempty"`
}

// CachedProviderSchema stores discovered server capabilities and tools for one provider.
type CachedProviderSchema struct {
	ProviderID    string           `json:"provider_id"`
	Endpoint      string           `json:"endpoint"`
	ServerName    string           `json:"server_name,omitempty"`
	ServerVersion string           `json:"server_version,omitempty"`
	Tools         []DiscoveredTool `json:"tools"`
	DiscoveredAt  time.Time        `json:"discovered_at"`
}

// SchemaCache persists discovered upstream MCP schemas in 0600 JSON on disk and syncs across processes.
type SchemaCache struct {
	mu          sync.Mutex
	path        string
	lastInfo    os.FileInfo
	lastModTime time.Time
	lastSize    int64
	entries     map[string]CachedProviderSchema
}

// OpenSchemaCache loads or creates the local upstream tool schema cache.
func OpenSchemaCache(dataDir string) (*SchemaCache, error) {
	if strings.TrimSpace(dataDir) == "" {
		return &SchemaCache{entries: make(map[string]CachedProviderSchema)}, nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	sc := &SchemaCache{
		path:    filepath.Join(dataDir, "schema_cache.json"),
		entries: make(map[string]CachedProviderSchema),
	}
	sc.syncFromDiskLocked(true)
	return sc, nil
}

func (c *SchemaCache) syncFromDiskLocked(force bool) {
	if c.path == "" {
		return
	}
	fi, err := os.Stat(c.path)
	if err != nil {
		return
	}
	if !force && c.lastInfo != nil && os.SameFile(fi, c.lastInfo) && fi.ModTime().Equal(c.lastModTime) && fi.Size() == c.lastSize {
		return
	}
	raw, err := os.ReadFile(c.path)
	if err != nil || len(raw) == 0 {
		return
	}
	var m map[string]CachedProviderSchema
	if json.Unmarshal(raw, &m) == nil && m != nil {
		c.entries = m
		c.lastInfo = fi
		c.lastModTime = fi.ModTime()
		c.lastSize = fi.Size()
	}
}

// Get returns cached schema metadata for providerID if present.
func (c *SchemaCache) Get(providerID string) (CachedProviderSchema, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.syncFromDiskLocked(false)
	e, ok := c.entries[providerID]
	return e, ok
}

// Put updates and atomically flushes the schema cache under a cross-process advisory file lock.
func (c *SchemaCache) Put(entry CachedProviderSchema) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	run := func() error {
		c.syncFromDiskLocked(true)
		c.entries[entry.ProviderID] = entry
		if c.path == "" {
			return nil
		}
		b, err := json.MarshalIndent(c.entries, "", "  ")
		if err != nil {
			return err
		}
		var rb [4]byte
		_, _ = rand.Read(rb[:])
		tmp := fmt.Sprintf("%s.mercat.%d.%s.tmp", c.path, os.Getpid(), hex.EncodeToString(rb[:]))
		if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, c.path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Chmod(c.path, 0o600); err != nil {
			return err
		}
		if fi, err := os.Stat(c.path); err == nil {
			c.lastInfo = fi
			c.lastModTime = fi.ModTime()
			c.lastSize = fi.Size()
		}
		return nil
	}
	if c.path == "" {
		return run()
	}
	return filelock.WithLock(c.path+".lock", run)
}

// CallOutcome holds both the parsed payload and exact raw upstream wire/text bytes for benchmarking.
type CallOutcome struct {
	ToolName    string
	RawText     string
	Structured  any
	RawBytes    int
	Duration    time.Duration
	IsToolError bool
}

// Client is a dynamic Streamable HTTP MCP client backed by OAuth vault + SchemaCache.
type Client struct {
	ProviderID string
	Endpoint   string
	Issuer     string
	Vault      *oauth.Vault
	Cache      *SchemaCache
	HTTPClient *http.Client
	Aliases    map[Capability][]string

	discoverMu sync.Mutex
}

// ClientOptions configures optional static/unauthenticated adapter transport behavior.
type ClientOptions struct {
	OptionalAuth bool
	StaticToken  string
	AuthHint     string
}

// NewClient creates a dynamic Streamable HTTP MCP client for a provider endpoint.
func NewClient(providerID, endpoint, issuer string, vault *oauth.Vault, cache *SchemaCache, baseTransport http.RoundTripper, aliases map[Capability][]string) *Client {
	return NewClientWithOptions(providerID, endpoint, issuer, ClientOptions{}, vault, cache, baseTransport, aliases)
}

// NewClientWithOptions creates a dynamic Streamable HTTP MCP client with optional static-token/local-adapter support.
func NewClientWithOptions(providerID, endpoint, issuer string, opts ClientOptions, vault *oauth.Vault, cache *SchemaCache, baseTransport http.RoundTripper, aliases map[Capability][]string) *Client {
	if baseTransport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := dt.Clone()
			cloned.MaxIdleConns = 16
			cloned.MaxIdleConnsPerHost = 6
			cloned.IdleConnTimeout = 90 * time.Second
			baseTransport = cloned
		} else {
			baseTransport = http.DefaultTransport
		}
	}
	rt := &oauth.BearerTransport{
		Base:         baseTransport,
		Vault:        vault,
		ProviderID:   providerID,
		Endpoint:     endpoint,
		Issuer:       issuer,
		OptionalAuth: opts.OptionalAuth,
		StaticToken:  opts.StaticToken,
		AuthHint:     opts.AuthHint,
	}
	hc := &http.Client{Timeout: 20 * time.Second, Transport: rt}
	rt.HTTPClient = &http.Client{Timeout: 12 * time.Second, Transport: baseTransport}
	return &Client{
		ProviderID: providerID,
		Endpoint:   endpoint,
		Issuer:     issuer,
		Vault:      vault,
		Cache:      cache,
		HTTPClient: hc,
		Aliases:    aliases,
	}
}

func (c *Client) connect(ctx context.Context) (*sdkmcp.ClientSession, error) {
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "mercat", Version: version.Version}, nil)
	return cli.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             c.Endpoint,
		HTTPClient:           c.HTTPClient,
		DisableStandaloneSSE: true,
	}, nil)
}

// Discover connects to the upstream MCP server, negotiates capabilities, lists tools, and updates the cache.
func (c *Client) Discover(ctx context.Context) (CachedProviderSchema, error) {
	cCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	sess, err := c.connect(cCtx)
	if err != nil {
		return CachedProviderSchema{}, err
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.ListTools(cCtx, nil)
	if err != nil {
		return CachedProviderSchema{}, fmt.Errorf("%s tools/list: %w", c.ProviderID, err)
	}
	tools := make([]DiscoveredTool, 0, len(res.Tools))
	for _, t := range res.Tools {
		tools = append(tools, parseDiscoveredTool(t))
	}
	entry := CachedProviderSchema{
		ProviderID:   c.ProviderID,
		Endpoint:     c.Endpoint,
		Tools:        tools,
		DiscoveredAt: time.Now().UTC(),
	}
	if initRes := sess.InitializeResult(); initRes != nil && initRes.ServerInfo != nil {
		entry.ServerName = initRes.ServerInfo.Name
		entry.ServerVersion = initRes.ServerInfo.Version
	}
	if c.Cache != nil {
		_ = c.Cache.Put(entry)
	}
	return entry, nil
}

// EnsureTools returns cached tools or discovers them live if cache is empty or stale (> 15m).
// Serializes discovery per provider to avoid concurrent thundering-herd tools/list storms during fan-out.
func (c *Client) EnsureTools(ctx context.Context, forceRefresh bool) ([]DiscoveredTool, error) {
	if !forceRefresh && c.Cache != nil {
		if entry, ok := c.Cache.Get(c.ProviderID); ok && len(entry.Tools) > 0 && time.Since(entry.DiscoveredAt) < 15*time.Minute {
			return entry.Tools, nil
		}
	}
	c.discoverMu.Lock()
	defer c.discoverMu.Unlock()
	// Double-check after acquiring lock in case a concurrent caller already populated the cache.
	if !forceRefresh && c.Cache != nil {
		if entry, ok := c.Cache.Get(c.ProviderID); ok && len(entry.Tools) > 0 && time.Since(entry.DiscoveredAt) < 15*time.Minute {
			return entry.Tools, nil
		}
	}
	entry, err := c.Discover(ctx)
	if err != nil {
		// Never mask authentication/401 failures behind stale cached schemas.
		var authErr *oauth.AuthRequiredError
		if errors.As(err, &authErr) {
			return nil, err
		}
		if c.Cache != nil {
			if fallback, ok := c.Cache.Get(c.ProviderID); ok && len(fallback.Tools) > 0 {
				return fallback.Tools, nil
			}
		}
		return nil, err
	}
	return entry.Tools, nil
}

// CallCapability resolves the matching upstream tool dynamically, translates canonical args, and executes it.
func (c *Client) CallCapability(ctx context.Context, cap Capability, canonicalArgs map[string]any) (CallOutcome, error) {
	tools, err := c.EnsureTools(ctx, false)
	if err != nil {
		return CallOutcome{}, err
	}
	tool, ok := ResolveTool(tools, cap, c.Aliases)
	if !ok {
		// Refresh once in case upstream added or renamed tools since last discovery.
		refreshed, rErr := c.EnsureTools(ctx, true)
		if rErr != nil {
			var authErr *oauth.AuthRequiredError
			if errors.As(rErr, &authErr) {
				return CallOutcome{}, rErr
			}
		} else {
			tools = refreshed
			tool, ok = ResolveTool(tools, cap, c.Aliases)
		}
	}
	if !ok {
		return CallOutcome{}, fmt.Errorf("%s does not advertise a tool for capability %q (%d upstream tools cached)", c.ProviderID, cap, len(tools))
	}

	mapped := TranslateArgs(tool, canonicalArgs)
	return c.CallExactTool(ctx, tool.Name, mapped)
}

// CallExactTool invokes a specific upstream MCP tool name directly.
func (c *Client) CallExactTool(ctx context.Context, toolName string, args map[string]any) (CallOutcome, error) {
	cCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	sess, err := c.connect(cCtx)
	if err != nil {
		return CallOutcome{}, err
	}
	defer func() { _ = sess.Close() }()

	if args == nil {
		args = map[string]any{}
	}
	res, err := sess.CallTool(cCtx, &sdkmcp.CallToolParams{Name: toolName, Arguments: args})
	dur := time.Since(start)
	if err != nil {
		return CallOutcome{}, fmt.Errorf("%s call %s: %w", c.ProviderID, toolName, err)
	}
	if res == nil {
		return CallOutcome{}, errors.New("upstream returned nil CallToolResult")
	}

	var txtBuf strings.Builder
	for _, item := range res.Content {
		if tc, ok := item.(*sdkmcp.TextContent); ok && tc.Text != "" {
			if txtBuf.Len() > 0 {
				txtBuf.WriteByte('\n')
			}
			txtBuf.WriteString(tc.Text)
		}
	}
	rawStr := txtBuf.String()
	rawBytes := len(rawStr)
	if res.StructuredContent != nil {
		if b, mErr := json.Marshal(res.StructuredContent); mErr == nil {
			if len(b) > rawBytes {
				rawBytes = len(b)
			}
			if rawStr == "" {
				rawStr = string(b)
			}
		}
	}

	return CallOutcome{
		ToolName:    toolName,
		RawText:     rawStr,
		Structured:  res.StructuredContent,
		RawBytes:    rawBytes,
		Duration:    dur,
		IsToolError: res.IsError,
	}, nil
}

func parseDiscoveredTool(t *sdkmcp.Tool) DiscoveredTool {
	dt := DiscoveredTool{
		Name:        t.Name,
		Description: t.Description,
		Properties:  make(map[string]string),
	}
	if t.Annotations != nil && t.Annotations.ReadOnlyHint {
		dt.ReadOnly = true
	}
	if t.InputSchema != nil {
		if raw, err := json.Marshal(t.InputSchema); err == nil {
			dt.RawSchema = raw
			var parsed struct {
				Properties map[string]struct {
					Type        string `json:"type"`
					Description string `json:"description"`
				} `json:"properties"`
				Required []string `json:"required"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				for k, v := range parsed.Properties {
					desc := v.Type
					if v.Description != "" {
						desc = v.Type + ": " + v.Description
					}
					dt.Properties[k] = desc
				}
				dt.Required = parsed.Required
			}
		}
	}
	return dt
}
