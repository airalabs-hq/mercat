package setup_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/airalabs-hq/mercat/internal/setup"
	"github.com/airalabs-hq/mercat/internal/version"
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

func TestMultiProfileIsolationLoopbackValidationMarkersAndJSONCBOM(t *testing.T) {
	// 1. ValidateLoopbackAddr rejects wildcard and non-loopback addresses, accepts IPv4/IPv6/localhost loopback.
	for _, bad := range []string{"0.0.0.0:18743", ":18743", "[::]:18743", "192.168.1.5:18743", "evil.example:18743", "127.0.0.1:99999", "not-an-addr"} {
		if err := setup.ValidateLoopbackAddr(bad); err == nil {
			t.Fatalf("expected ValidateLoopbackAddr(%q) to fail", bad)
		}
		if _, err := setup.LoadConfig(t.TempDir(), bad); err == nil {
			t.Fatalf("expected LoadConfig(%q) to reject non-loopback address", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:18743", "localhost:18743", "[::1]:18743", "127.0.0.2:0"} {
		if err := setup.ValidateLoopbackAddr(good); err != nil {
			t.Fatalf("expected ValidateLoopbackAddr(%q) to pass, got %v", good, err)
		}
	}

	// 2. ProfileHash + CheckHealthForDir prevent named profile ("work") from hijacking default profile's daemon!
	defaultDir := t.TempDir()
	workDir := t.TempDir()
	if setup.ProfileHash(defaultDir) == "" || setup.ProfileHash(defaultDir) == setup.ProfileHash(workDir) {
		t.Fatalf("expected distinct non-empty ProfileHash values")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":           true,
				"service":      "mercat",
				"version":      "0.2.0",
				"profile_hash": setup.ProfileHash(defaultDir),
			})
		}
	}))
	defer ts.Close()
	if _, err := setup.CheckHealthForDir(context.Background(), ts.URL, defaultDir); err != nil {
		t.Fatalf("expected default profile health check to succeed: %v", err)
	}
	if _, err := setup.CheckHealthForDir(context.Background(), ts.URL, workDir); err == nil || !strings.Contains(err.Error(), "different profile") {
		t.Fatalf("expected CheckHealthForDir to reject cross-profile daemon, got %v", err)
	}

	// 3. Codex TOML & Goose YAML multi-profile marker isolation: writing --profile work FIRST, then default MUST NOT corrupt work!
	home := t.TempDir()
	for _, agent := range []string{"codex", "goose"} {
		rWork := setup.ConfigureTargetForProfile(agent, home, "/usr/local/bin/mercat", "http://127.0.0.1:18744/mcp", "mcr_work_tok", "work", false)
		if !rWork.Applied || rWork.Error != "" {
			t.Fatalf("failed %s work config: %+v", agent, rWork)
		}
		rDef := setup.ConfigureTargetForProfile(agent, home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_def_tok", "", false)
		if !rDef.Applied || rDef.Error != "" {
			t.Fatalf("failed %s default config: %+v", agent, rDef)
		}
		// Re-update default again to verify exact-line replacement leaves work completely untouched.
		rDef2 := setup.ConfigureTargetForProfile(agent, home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_def_tok_2", "", false)
		if !rDef2.Applied || rDef2.Error != "" {
			t.Fatalf("failed %s second default config: %+v", agent, rDef2)
		}
		raw, err := os.ReadFile(rDef2.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		content := string(raw)
		if !strings.Contains(content, "# BEGIN mercat-work") || !strings.Contains(content, "# END mercat-work") ||
			!strings.Contains(content, "mcr_work_tok") || !strings.Contains(content, "mcr_def_tok_2") {
			t.Fatalf("%s multi-profile markers corrupted:\n%s", agent, content)
		}
		if strings.Contains(content, "mcr_def_tok\"") {
			t.Fatalf("%s old default token not replaced cleanly:\n%s", agent, content)
		}
	}

	// 4. JSONC file with UTF-8 BOM and comment-only content parses cleanly without error.
	zedPath := filepath.Join(home, ".config", "zed", "settings.json")
	_ = os.MkdirAll(filepath.Dir(zedPath), 0o700)
	bomCommentOnly := append([]byte{0xEF, 0xBB, 0xBF}, []byte("// Only a comment in this Zed settings file\n")...)
	if err := os.WriteFile(zedPath, bomCommentOnly, 0o600); err != nil {
		t.Fatal(err)
	}
	rZed := setup.ConfigureTargetForProfile("zed", home, "/usr/local/bin/mercat", "http://127.0.0.1:18743/mcp", "mcr_bom_tok", "", false)
	if !rZed.Applied || rZed.Error != "" {
		t.Fatalf("expected UTF-8 BOM comment-only JSONC to succeed, got %+v", rZed)
	}

	// 5. Profile helpers & ListProfiles.
	if p, err := setup.NormalizeProfile("Default"); err != nil || p != "" {
		t.Fatalf("expected default normalized to empty, got %q %v", p, err)
	}
	if _, err := setup.NormalizeProfile("../escape"); err == nil {
		t.Fatalf("expected path-traversal profile name rejected")
	}
	if setup.ProfileServerName("work") != "mercat-work" || setup.ProfileServerName("") != "mercat" {
		t.Fatalf("unexpected ProfileServerName")
	}
	baseDir := t.TempDir()
	_, _ = setup.LoadOrCreateTokens(baseDir)
	workSub := filepath.Join(baseDir, "profiles", "work")
	_, _ = setup.LoadOrCreateTokens(workSub)
	_ = setup.WriteDaemonMeta(baseDir, setup.DaemonMeta{PID: 123, BindAddr: strings.TrimPrefix(ts.URL, "http://"), Version: "0.2.0"})
	profs, err := setup.ListProfiles(context.Background(), baseDir)
	if err != nil || len(profs) != 2 {
		t.Fatalf("expected 2 profiles from ListProfiles, err=%v profs=%+v", err, profs)
	}
	// DetectInstalledTargets picks up home configs we created above.
	if detected := setup.DetectInstalledTargets(home); len(detected) < 2 {
		t.Fatalf("expected DetectInstalledTargets to find codex/goose/zed, got %v", detected)
	}

	// 6. DefaultDataDir, ProfileDataDir, Config path helpers, PickAvailableLoopbackAddr fallback, and EnsureDaemonRunning fast-path.
	customRoot := t.TempDir()
	t.Setenv("MERCAT_DIR", customRoot)
	if dd, err := setup.DefaultDataDir(); err != nil || dd != customRoot {
		t.Fatalf("unexpected DefaultDataDir: %q %v", dd, err)
	}
	if pd, np, err := setup.ProfileDataDir("", "work"); err != nil || np != "work" || pd != filepath.Join(customRoot, "profiles", "work") {
		t.Fatalf("unexpected ProfileDataDir: %q %q %v", pd, np, err)
	}
	cfg, err := setup.LoadConfig(defaultDir, strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(cfg.TokensPath(), "tokens.json") || !strings.HasSuffix(cfg.MetaPath(), "daemon.json") ||
		!strings.HasSuffix(cfg.LogPath(), "daemon.log") || cfg.MCPURL() != ts.URL+"/mcp" {
		t.Fatalf("unexpected Config helper paths: %+v", cfg)
	}
	// Occupied port triggers PickAvailableLoopbackAddr fallback to another free loopback port.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busyLn.Close() }()
	picked, err := setup.PickAvailableLoopbackAddr(busyLn.Addr().String())
	if err != nil || picked == busyLn.Addr().String() {
		t.Fatalf("expected PickAvailableLoopbackAddr to pick free fallback port, busy=%s picked=%s err=%v", busyLn.Addr().String(), picked, err)
	}
	// EnsureDaemonRunning fast-path succeeds when version & profile_hash match.
	tsMatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":           true,
				"service":      "mercat",
				"version":      version.Version,
				"profile_hash": setup.ProfileHash(defaultDir),
			})
		}
	}))
	defer tsMatch.Close()
	cfgMatch, _ := setup.LoadConfig(defaultDir, strings.TrimPrefix(tsMatch.URL, "http://"))
	h, started, err := setup.EnsureDaemonRunning(context.Background(), cfgMatch, "")
	if err != nil || started || !h.OK {
		t.Fatalf("expected EnsureDaemonRunning fast path to reuse matching daemon, h=%+v started=%v err=%v", h, started, err)
	}
	// ConfigureTargetForProfile with --no-write returns snippets without writing files and rejects unknown targets.
	noWriteRes := setup.ConfigureTargetForProfile("claude-code", home, "/usr/local/bin/mercat", tsMatch.URL+"/mcp", "mcr_tok", "", true)
	if noWriteRes.Applied || noWriteRes.Error != "" || noWriteRes.HTTPConfig == nil {
		t.Fatalf("unexpected no-write target result: %+v", noWriteRes)
	}
	customRes := setup.ConfigureTargetForProfile("custom-mcp-host", home, "/usr/local/bin/mercat", tsMatch.URL+"/mcp", "mcr_tok", "", false)
	if customRes.Applied || customRes.HTTPConfig == nil || customRes.StdioConfig == nil || !strings.Contains(customRes.ReloadHint, "http_config") {
		t.Fatalf("expected custom agent target to emit generic http/stdio snippets, got %+v", customRes)
	}
}
