package setup_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/airalabs-hq/mercat/internal/setup"
)

func TestConfigureAll18AgentsPreservesExistingConfigs(t *testing.T) {
	home := t.TempDir()
	// Pre-populate ~/.claude.json with another MCP server to verify non-destructive merge.
	_ = os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"waconnect":{"type":"http","url":"http://127.0.0.1:18742/mcp"}}}`), 0o600)

	for _, target := range setup.SupportedTargets {
		res := setup.ConfigureTargetForProfile(target, home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_test_tok_123456", "", false)
		if !res.Applied || res.Error != "" {
			t.Fatalf("failed to configure %s: %+v", target, res)
		}
	}
	raw, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"waconnect"`) || !strings.Contains(string(raw), `"mercat"`) {
		t.Fatalf("expected existing waconnect server preserved alongside mercat: %s", string(raw))
	}
}

func TestJSONCCommentsTrailingCommasAntigravityPriorityAndSavedPort(t *testing.T) {
	home := t.TempDir()

	// 1. Zed settings.json with // comments, /* block */ comments, URL containing //, and trailing commas.
	zedPath := filepath.Join(home, ".config", "zed", "settings.json")
	if err := os.MkdirAll(filepath.Dir(zedPath), 0o700); err != nil {
		t.Fatal(err)
	}
	jsonc := `{
  // Zed editor config with comments
  "theme": "One Dark",
  /* Multi-line
     block comment */
  "homepage": "https://zed.dev//docs",
  "context_servers": {
    "existing": {
      "url": "http://127.0.0.1:9999/mcp",
    },
  },
}
`
	if err := os.WriteFile(zedPath, []byte(jsonc), 0o600); err != nil {
		t.Fatal(err)
	}
	res := setup.ConfigureTargetForProfile("zed", home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_tok_123456", "", false)
	if !res.Applied || res.Error != "" {
		t.Fatalf("expected JSONC Zed config to succeed, got %+v", res)
	}
	updated, err := os.ReadFile(zedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), `"https://zed.dev//docs"`) || !strings.Contains(string(updated), `"existing"`) || !strings.Contains(string(updated), `"mercat"`) {
		t.Fatalf("expected URLs and existing servers preserved in Zed config: %s", string(updated))
	}

	// 2. Antigravity prefers legacy mcp_config.json if v2 file doesn't exist yet, and v2 when it does.
	legacyDir := filepath.Join(home, ".gemini", "antigravity")
	v2Dir := filepath.Join(home, ".gemini", "config")
	_ = os.MkdirAll(legacyDir, 0o700)
	_ = os.MkdirAll(v2Dir, 0o700)
	legacyPath := filepath.Join(legacyDir, "mcp_config.json")
	_ = os.WriteFile(legacyPath, []byte(`{"mcpServers":{"other":{"serverUrl":"http://127.0.0.1:9000/mcp"}}}`), 0o600)

	agRes := setup.ConfigureTargetForProfile("antigravity", home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_tok_123456", "", false)
	if !agRes.Applied || agRes.ConfigPath != legacyPath {
		t.Fatalf("expected antigravity to target existing legacy mcp_config.json when v2 file absent, got %+v", agRes)
	}
	v2Path := filepath.Join(v2Dir, "mcp_config.json")
	_ = os.WriteFile(v2Path, []byte(`{"mcpServers":{}}`), 0o600)
	agRes2 := setup.ConfigureTargetForProfile("antigravity", home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_tok_123456", "", false)
	if !agRes2.Applied || agRes2.ConfigPath != v2Path {
		t.Fatalf("expected antigravity to target v2 mcp_config.json when present, got %+v", agRes2)
	}

	// 3. Fallback port persisted in config.json survives daemon stop/restart.
	dataDir := t.TempDir()
	if err := setup.SaveBindAddr(dataDir, "127.0.0.1:18749"); err != nil {
		t.Fatal(err)
	}
	cfg, err := setup.LoadConfig(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddr != "127.0.0.1:18749" {
		t.Fatalf("expected LoadConfig to pick up persisted bind_addr, got %s", cfg.BindAddr)
	}
}

func TestStopDaemonGracefulHTTPAndStalePIDCleanup(t *testing.T) {
	// 1. Stale daemon.json pointing to closed loopback port cleans metadata without signaling arbitrary PID.
	staleDir := t.TempDir()
	_ = setup.WriteDaemonMeta(staleDir, setup.DaemonMeta{PID: 999999, BindAddr: "127.0.0.1:1", Version: "0.1.0"})
	msg, err := setup.StopDaemon(context.Background(), staleDir, "127.0.0.1:1")
	if err != nil || !strings.Contains(msg, "Cleaned up stale") {
		t.Fatalf("expected stale daemon metadata cleanup, got err=%v msg=%q", err, msg)
	}
	if _, err := setup.ReadDaemonMeta(staleDir); err == nil {
		t.Fatalf("expected stale daemon.json removed")
	}

	// 2. Live daemon responds to authenticated POST /shutdown and stops cleanly.
	liveDir := t.TempDir()
	toks, err := setup.LoadOrCreateTokens(liveDir)
	if err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stopped.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": "mercat", "version": "0.1.0"})
		case "/shutdown":
			if r.Header.Get("Authorization") != "Bearer "+toks.Full {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			stopped.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "stopping": true})
		}
	}))
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")
	_ = setup.WriteDaemonMeta(liveDir, setup.DaemonMeta{PID: os.Getpid(), BindAddr: addr, Version: "0.1.0"})
	msg2, err := setup.StopDaemon(context.Background(), liveDir, addr)
	if err != nil || !stopped.Load() || !strings.Contains(msg2, "Stopped mercat daemon") {
		t.Fatalf("expected graceful HTTP /shutdown stop, got err=%v stopped=%v msg=%q", err, stopped.Load(), msg2)
	}

	// 3. Cross-profile HTTP 401 on /shutdown MUST refuse to signal PID (using os.Getpid() proves no signal is sent!).
	otherDir := t.TempDir()
	_, _ = setup.LoadOrCreateTokens(otherDir)
	unauthTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": "mercat", "version": "0.1.0"})
		case "/shutdown":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer unauthTS.Close()
	unauthAddr := strings.TrimPrefix(unauthTS.URL, "http://")
	_ = setup.WriteDaemonMeta(otherDir, setup.DaemonMeta{PID: os.Getpid(), BindAddr: unauthAddr, Version: "0.1.0"})
	if _, err := setup.StopDaemon(context.Background(), otherDir, unauthAddr); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected StopDaemon to fail cleanly on 401 without signaling PID, got err=%v", err)
	}
}

func TestLoadOrCreateTokensConcurrentAtomic(t *testing.T) {
	dir := t.TempDir()
	const workers = 16
	fulls := make([]string, workers)
	ros := make([]string, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			toks, err := setup.LoadOrCreateTokens(dir)
			if err != nil {
				t.Errorf("worker %d failed: %v", idx, err)
				return
			}
			fulls[idx] = toks.Full
			ros[idx] = toks.ReadOnly
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 1; i < workers; i++ {
		if fulls[i] == "" || fulls[i] != fulls[0] || ros[i] != ros[0] {
			t.Fatalf("concurrent LoadOrCreateTokens diverged: [0]=%q/%q [%d]=%q/%q", fulls[0], ros[0], i, fulls[i], ros[i])
		}
	}
}
