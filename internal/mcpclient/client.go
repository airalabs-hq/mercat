package mcpclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type pooledSession struct {
	sess    *sdkmcp.ClientSession
	refs    int
	retired bool
	tokenFP string
}

// Client is a dynamic Streamable HTTP MCP client backed by OAuth vault + SchemaCache + refcounted persistent session reuse.
type Client struct {
	ProviderID string
	Endpoint   string
	Issuer     string
	Vault      *oauth.Vault
	Cache      *SchemaCache
	HTTPClient *http.Client
	Aliases    map[Capability][]string

	discoverMu sync.Mutex

	sessMu      sync.Mutex
	sess        *pooledSession
	closed      bool
	closeCtx    context.Context
	closeCancel context.CancelFunc

	resolveMu     sync.RWMutex
	resolvedStamp time.Time
	resolved      map[Capability]DiscoveredTool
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
	closeCtx, closeCancel := context.WithCancel(context.Background())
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
	closeRT := &closeAwareRoundTripper{base: rt, closeCtx: closeCtx}
	hc := &http.Client{Timeout: 20 * time.Second, Transport: closeRT}
	rt.HTTPClient = &http.Client{Timeout: 12 * time.Second, Transport: &closeAwareRoundTripper{base: baseTransport, closeCtx: closeCtx}}
	return &Client{
		ProviderID:  providerID,
		Endpoint:    endpoint,
		Issuer:      issuer,
		Vault:       vault,
		Cache:       cache,
		HTTPClient:  hc,
		Aliases:     aliases,
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
	}
}

type closeAwareRoundTripper struct {
	base     http.RoundTripper
	closeCtx context.Context
}

func (t *closeAwareRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.closeCtx == nil {
		return t.base.RoundTrip(req)
	}
	if err := t.closeCtx.Err(); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.closeCtx, cancel)
	resp, err := t.base.RoundTrip(req.Clone(reqCtx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	if resp != nil && resp.Body != nil {
		resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, stop: stop, cancel: cancel}
	} else {
		stop()
		cancel()
	}
	return resp, nil
}

type cancelOnCloseBody struct {
	io.ReadCloser
	once   sync.Once
	stop   func() bool
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		if b.stop != nil {
			b.stop()
		}
		if b.cancel != nil {
			b.cancel()
		}
	})
	return err
}

func (c *Client) connect(ctx context.Context) (*sdkmcp.ClientSession, error) {
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "mercat", Version: version.Version}, nil)
	return cli.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             c.Endpoint,
		HTTPClient:           c.HTTPClient,
		DisableStandaloneSSE: true,
	}, nil)
}

func (c *Client) currentTokenFP() string {
	if c.Vault == nil {
		return ""
	}
	tok, ok := c.Vault.GetToken(c.ProviderID, c.Issuer)
	if !ok || strings.TrimSpace(tok.AccessToken) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(tok.AccessToken))
	return hex.EncodeToString(sum[:8])
}

func (c *Client) acquireSession(ctx context.Context) (*pooledSession, bool, error) {
	curFP := c.currentTokenFP()

	c.sessMu.Lock()
	if c.closed {
		c.sessMu.Unlock()
		return nil, false, errors.New("mcpclient: client closed")
	}
	if c.closeCtx == nil {
		c.closeCtx, c.closeCancel = context.WithCancel(context.Background())
	}
	closeCtx := c.closeCtx
	var staleToClose *sdkmcp.ClientSession
	if c.sess != nil {
		if c.sess.tokenFP == curFP {
			ps := c.sess
			ps.refs++
			c.sessMu.Unlock()
			return ps, true, nil
		}
		// Access token changed (e.g. account switch or external CLI re-auth): detach old session safely.
		old := c.sess
		c.sess = nil
		old.retired = true
		if old.refs <= 0 {
			staleToClose = old.sess
		}
	}
	c.sessMu.Unlock()

	if staleToClose != nil {
		_ = staleToClose.Close()
	}

	// Dial completely outside sessMu so slow upstreams never block Close() or concurrent operations.
	dialCtx, dialCancel := context.WithCancel(ctx)
	stopWatch := context.AfterFunc(closeCtx, dialCancel)
	rawSess, err := c.connect(dialCtx)
	stopWatch()
	dialCancel()
	if err != nil {
		return nil, false, err
	}

	// Re-read token fingerprint after connect in case BearerTransport refreshed an expired token during handshake.
	finalFP := c.currentTokenFP()

	c.sessMu.Lock()
	if c.closed {
		c.sessMu.Unlock()
		_ = rawSess.Close()
		return nil, false, errors.New("mcpclient: client closed")
	}
	if c.sess != nil && c.sess.tokenFP == finalFP {
		existing := c.sess
		existing.refs++
		c.sessMu.Unlock()
		_ = rawSess.Close()
		return existing, true, nil
	}
	var replaceClose *sdkmcp.ClientSession
	if c.sess != nil {
		old := c.sess
		old.retired = true
		if old.refs <= 0 {
			replaceClose = old.sess
		}
	}
	ps := &pooledSession{sess: rawSess, refs: 1, tokenFP: finalFP}
	c.sess = ps
	c.sessMu.Unlock()

	if replaceClose != nil {
		_ = replaceClose.Close()
	}
	return ps, false, nil
}

func (c *Client) releaseSession(ps *pooledSession, invalidate bool) {
	if ps == nil {
		return
	}
	c.sessMu.Lock()
	ps.refs--
	if invalidate {
		ps.retired = true
		if c.sess == ps {
			c.sess = nil
		}
	}
	shouldClose := ps.retired && ps.refs <= 0
	c.sessMu.Unlock()

	if shouldClose {
		_ = ps.sess.Close()
	}
}

// ResetSession detaches any pooled upstream session (e.g. after OAuth re-authentication)
// without aborting in-flight RPCs on the previous session.
func (c *Client) ResetSession() {
	c.sessMu.Lock()
	old := c.sess
	c.sess = nil
	var closeNow *sdkmcp.ClientSession
	if old != nil {
		old.retired = true
		if old.refs <= 0 {
			closeNow = old.sess
		}
	}
	c.sessMu.Unlock()
	if closeNow != nil {
		_ = closeNow.Close()
	}
	c.clearResolvedCache()
}

// Close cancels any in-progress upstream handshakes and closes any pooled MCP session without blocking on dials.
func (c *Client) Close() error {
	c.sessMu.Lock()
	c.closed = true
	cancel := c.closeCancel
	old := c.sess
	c.sess = nil
	if old != nil {
		old.retired = true
	}
	c.sessMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if old != nil {
		return old.sess.Close()
	}
	return nil
}

func (c *Client) clearResolvedCache() {
	c.resolveMu.Lock()
	c.resolved = nil
	c.resolvedStamp = time.Time{}
	c.resolveMu.Unlock()
}

// Discover connects to the upstream MCP server, negotiates capabilities, lists tools, and updates the cache.
func (c *Client) Discover(ctx context.Context) (CachedProviderSchema, error) {
	cCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ps, reused, err := c.acquireSession(cCtx)
	if err != nil {
		return CachedProviderSchema{}, err
	}

	res, err := ps.sess.ListTools(cCtx, nil)
	if err != nil && reused && cCtx.Err() == nil {
		var authErr *oauth.AuthRequiredError
		if !errors.As(err, &authErr) {
			c.releaseSession(ps, true)
			ps, _, err = c.acquireSession(cCtx)
			if err != nil {
				return CachedProviderSchema{}, err
			}
			res, err = ps.sess.ListTools(cCtx, nil)
		}
	}
	if err != nil {
		c.releaseSession(ps, true)
		return CachedProviderSchema{}, fmt.Errorf("%s tools/list: %w", c.ProviderID, err)
	}
	initRes := ps.sess.InitializeResult()
	c.releaseSession(ps, false)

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
	if initRes != nil && initRes.ServerInfo != nil {
		entry.ServerName = initRes.ServerInfo.Name
		entry.ServerVersion = initRes.ServerInfo.Version
	}
	if c.Cache != nil {
		_ = c.Cache.Put(entry)
	}
	c.clearResolvedCache()
	return entry, nil
}

// EnsureTools returns cached tools or discovers them live if cache is empty or stale (> 15m).
// Serializes discovery per provider to avoid concurrent thundering-herd tools/list storms during fan-out.
func (c *Client) EnsureTools(ctx context.Context, forceRefresh bool) ([]DiscoveredTool, error) {
	tools, _, err := c.ensureToolsStamped(ctx, forceRefresh)
	return tools, err
}

func (c *Client) ensureToolsStamped(ctx context.Context, forceRefresh bool) ([]DiscoveredTool, time.Time, error) {
	if !forceRefresh && c.Cache != nil {
		if entry, ok := c.Cache.Get(c.ProviderID); ok && len(entry.Tools) > 0 && time.Since(entry.DiscoveredAt) < 15*time.Minute {
			return entry.Tools, entry.DiscoveredAt, nil
		}
	}
	c.discoverMu.Lock()
	defer c.discoverMu.Unlock()
	// Double-check after acquiring lock in case a concurrent caller already populated the cache.
	if !forceRefresh && c.Cache != nil {
		if entry, ok := c.Cache.Get(c.ProviderID); ok && len(entry.Tools) > 0 && time.Since(entry.DiscoveredAt) < 15*time.Minute {
			return entry.Tools, entry.DiscoveredAt, nil
		}
	}
	entry, err := c.Discover(ctx)
	if err != nil {
		// Never mask authentication/401 failures behind stale cached schemas.
		var authErr *oauth.AuthRequiredError
		if errors.As(err, &authErr) {
			return nil, time.Time{}, err
		}
		if c.Cache != nil {
			if fallback, ok := c.Cache.Get(c.ProviderID); ok && len(fallback.Tools) > 0 {
				return fallback.Tools, fallback.DiscoveredAt, nil
			}
		}
		return nil, time.Time{}, err
	}
	return entry.Tools, entry.DiscoveredAt, nil
}

func (c *Client) resolveCached(tools []DiscoveredTool, stamp time.Time, cap Capability) (DiscoveredTool, bool) {
	if !stamp.IsZero() {
		c.resolveMu.RLock()
		if c.resolvedStamp.Equal(stamp) && c.resolved != nil {
			if t, ok := c.resolved[cap]; ok {
				c.resolveMu.RUnlock()
				return t, true
			}
		}
		c.resolveMu.RUnlock()
	}
	tool, ok := ResolveTool(tools, cap, c.Aliases)
	if ok && !stamp.IsZero() {
		c.resolveMu.Lock()
		if !c.resolvedStamp.Equal(stamp) || c.resolved == nil {
			c.resolved = make(map[Capability]DiscoveredTool, 8)
			c.resolvedStamp = stamp
		}
		c.resolved[cap] = tool
		c.resolveMu.Unlock()
	}
	return tool, ok
}

// CallCapability resolves the matching upstream tool dynamically, translates canonical args, and executes it.
func (c *Client) CallCapability(ctx context.Context, cap Capability, canonicalArgs map[string]any) (CallOutcome, error) {
	tools, stamp, err := c.ensureToolsStamped(ctx, false)
	if err != nil {
		return CallOutcome{}, err
	}
	tool, ok := c.resolveCached(tools, stamp, cap)
	if !ok {
		// Refresh once in case upstream added or renamed tools since last discovery.
		refreshed, rStamp, rErr := c.ensureToolsStamped(ctx, true)
		if rErr != nil {
			var authErr *oauth.AuthRequiredError
			if errors.As(rErr, &authErr) {
				return CallOutcome{}, rErr
			}
		} else {
			tools = refreshed
			stamp = rStamp
			tool, ok = c.resolveCached(tools, stamp, cap)
		}
	}
	if !ok {
		return CallOutcome{}, fmt.Errorf("%s does not advertise a tool for capability %q (%d upstream tools cached)", c.ProviderID, cap, len(tools))
	}

	mapped := TranslateArgs(tool, canonicalArgs)
	return c.callExactTool(ctx, tool.Name, mapped, IsReadOnlyCapability(cap))
}

// CallExactTool invokes a specific upstream MCP tool name directly without automatic retry on mutation failures.
func (c *Client) CallExactTool(ctx context.Context, toolName string, args map[string]any) (CallOutcome, error) {
	return c.callExactTool(ctx, toolName, args, false)
}

func (c *Client) callExactTool(ctx context.Context, toolName string, args map[string]any, allowReconnectRetry bool) (CallOutcome, error) {
	cCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	ps, reused, err := c.acquireSession(cCtx)
	if err != nil {
		return CallOutcome{}, err
	}

	if args == nil {
		args = map[string]any{}
	}
	res, err := ps.sess.CallTool(cCtx, &sdkmcp.CallToolParams{Name: toolName, Arguments: args})
	if err != nil && reused && allowReconnectRetry && cCtx.Err() == nil {
		var authErr *oauth.AuthRequiredError
		if !errors.As(err, &authErr) {
			c.releaseSession(ps, true)
			ps, _, err = c.acquireSession(cCtx)
			if err != nil {
				return CallOutcome{}, err
			}
			res, err = ps.sess.CallTool(cCtx, &sdkmcp.CallToolParams{Name: toolName, Arguments: args})
		}
	}
	dur := time.Since(start)
	if err != nil {
		// Always detach errored sessions (including 401/AuthRequiredError) so stale Mcp-Session-Id never lingers.
		c.releaseSession(ps, true)
		return CallOutcome{}, fmt.Errorf("%s call %s: %w", c.ProviderID, toolName, err)
	}
	c.releaseSession(ps, false)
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
