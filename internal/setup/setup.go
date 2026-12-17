package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/airalabs-hq/mercat/internal/filelock"
	"github.com/airalabs-hq/mercat/internal/server"
	"github.com/airalabs-hq/mercat/internal/version"
)

const DefaultBindAddr = "127.0.0.1:18743"

type Config struct {
	DataDir      string
	BindAddr     string
	ExplicitAddr bool
}

type DaemonMeta struct {
	PID      int    `json:"pid"`
	BindAddr string `json:"bind_addr"`
	Version  string `json:"version"`
}

type Health struct {
	OK           bool    `json:"ok"`
	Service      string  `json:"service"`
	Version      string  `json:"version"`
	ProfileHash  string  `json:"profile_hash,omitempty"`
	Connected    int     `json:"connected"`
	Providers    int     `json:"providers"`
	CheckoutMode string  `json:"checkout_mode"`
	MaxSpendINR  float64 `json:"max_spend_inr"`
}

// ProfileHash returns the non-sensitive 16-hex-char fingerprint identifying a profile's data directory.
func ProfileHash(dataDir string) string {
	return server.ProfileHash(dataDir)
}

// ValidateLoopbackAddr rejects wildcard or non-loopback bind addresses (e.g. 0.0.0.0, :18743, LAN IPs).
func ValidateLoopbackAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid loopback bind address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("refusing wildcard bind address %q (loopback 127.0.0.1, localhost, or ::1 required)", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q in bind address %q", portStr, addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback bind address %q (use 127.0.0.1, localhost, or [::1])", addr)
	}
	return nil
}

type TargetResult struct {
	Agent       string         `json:"agent"`
	Transport   string         `json:"transport"`
	ServerName  string         `json:"server_name,omitempty"`
	ConfigPath  string         `json:"config_path,omitempty"`
	Applied     bool           `json:"applied"`
	ReloadHint  string         `json:"reload_hint,omitempty"`
	Error       string         `json:"error,omitempty"`
	HTTPConfig  map[string]any `json:"http_config,omitempty"`
	StdioConfig map[string]any `json:"stdio_config,omitempty"`
}

type ProfileInfo struct {
	Name         string `json:"name"`
	DataDir      string `json:"data_dir"`
	BindAddr     string `json:"bind_addr,omitempty"`
	Running      bool   `json:"running"`
	Connected    int    `json:"connected"`
	Providers    int    `json:"providers"`
	CheckoutMode string `json:"checkout_mode,omitempty"`
}

var SupportedTargets = []string{
	"claude-code", "claude-desktop", "cursor", "antigravity",
	"codex", "gemini-cli", "vscode", "openclaw",
	"windsurf", "opencode", "zed", "cline", "kiro",
	"trae", "roo-code", "amp", "goose", "lmstudio",
}

func DefaultDataDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("MERCAT_DIR")); env != "" {
		return filepath.Clean(env), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mercat"), nil
}

func NormalizeProfile(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" || p == "default" {
		return "", nil
	}
	if len(p) > 32 {
		return "", fmt.Errorf("profile name %q exceeds 32 characters", raw)
	}
	for _, r := range p {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return "", fmt.Errorf("invalid profile name %q (use lowercase letters, digits, '-' or '_')", raw)
		}
	}
	return p, nil
}

func ProfileDataDir(explicitDir, profile string) (dataDir string, normProfile string, err error) {
	if strings.TrimSpace(profile) == "" && strings.TrimSpace(explicitDir) == "" {
		profile = strings.TrimSpace(os.Getenv("MERCAT_PROFILE"))
	}
	normProfile, err = NormalizeProfile(profile)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(explicitDir) != "" {
		return filepath.Clean(explicitDir), normProfile, nil
	}
	base, err := DefaultDataDir()
	if err != nil {
		return "", "", err
	}
	if normProfile == "" {
		return base, "", nil
	}
	return filepath.Join(base, "profiles", normProfile), normProfile, nil
}

func ProfileServerName(profile string) string {
	p, err := NormalizeProfile(profile)
	if err != nil || p == "" {
		return "mercat"
	}
	return "mercat-" + p
}

func ListProfiles(ctx context.Context, baseDir string) ([]ProfileInfo, error) {
	if strings.TrimSpace(baseDir) == "" {
		var err error
		baseDir, err = DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	inspect := func(name, dir string) ProfileInfo {
		pi := ProfileInfo{Name: name, DataDir: dir, CheckoutMode: "stopped"}
		if m, err := ReadDaemonMeta(dir); err == nil && strings.TrimSpace(m.BindAddr) != "" {
			pi.BindAddr = strings.TrimSpace(m.BindAddr)
			if h, hErr := CheckHealthForDir(ctx, "http://"+pi.BindAddr, dir); hErr == nil {
				pi.Running = true
				pi.Connected = h.Connected
				pi.Providers = h.Providers
				pi.CheckoutMode = h.CheckoutMode
			}
		}
		return pi
	}

	var out []ProfileInfo
	if fileExists(filepath.Join(baseDir, "tokens.json")) || fileExists(filepath.Join(baseDir, "vault.json.enc")) || fileExists(filepath.Join(baseDir, "daemon.json")) {
		out = append(out, inspect("default", baseDir))
	}
	profRoot := filepath.Join(baseDir, "profiles")
	if entries, err := os.ReadDir(profRoot); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			out = append(out, inspect(name, filepath.Join(profRoot, name)))
		}
	}
	return out, nil
}

func LoadConfig(dataDir, bindAddr string) (*Config, error) {
	if strings.TrimSpace(dataDir) == "" {
		var err error
		dataDir, err = DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	explicit := strings.TrimSpace(bindAddr) != "" || strings.TrimSpace(os.Getenv("MERCAT_ADDR")) != ""
	if strings.TrimSpace(bindAddr) == "" {
		if env := strings.TrimSpace(os.Getenv("MERCAT_ADDR")); env != "" {
			bindAddr = env
		} else {
			bindAddr = DefaultBindAddr
		}
	}
	if err := ValidateLoopbackAddr(bindAddr); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	cfg := &Config{DataDir: dataDir, BindAddr: bindAddr, ExplicitAddr: explicit}
	if !explicit {
		if m, err := ReadDaemonMeta(dataDir); err == nil && strings.TrimSpace(m.BindAddr) != "" && ValidateLoopbackAddr(m.BindAddr) == nil {
			cfg.BindAddr = strings.TrimSpace(m.BindAddr)
		} else if savedAddr := readSavedBindAddr(dataDir); savedAddr != "" && ValidateLoopbackAddr(savedAddr) == nil {
			cfg.BindAddr = savedAddr
		}
	}
	return cfg, nil
}

func readSavedBindAddr(dataDir string) string {
	raw, err := os.ReadFile(filepath.Join(dataDir, "config.json"))
	if err != nil {
		return ""
	}
	var c struct {
		BindAddr string `json:"bind_addr"`
	}
	if json.Unmarshal(raw, &c) == nil {
		return strings.TrimSpace(c.BindAddr)
	}
	return ""
}

// SaveBindAddr persists a chosen loopback bind address in config.json so HTTP hosts remain synced across daemon restarts.
func SaveBindAddr(dataDir, bindAddr string) error {
	b, _ := json.MarshalIndent(map[string]string{"bind_addr": strings.TrimSpace(bindAddr)}, "", "  ")
	return atomicWriteFile(filepath.Join(dataDir, "config.json"), append(b, '\n'), 0o600)
}

func (c *Config) TokensPath() string { return filepath.Join(c.DataDir, "tokens.json") }
func (c *Config) MetaPath() string   { return filepath.Join(c.DataDir, "daemon.json") }
func (c *Config) LogPath() string    { return filepath.Join(c.DataDir, "daemon.log") }
func (c *Config) BaseURL() string    { return "http://" + c.BindAddr }
func (c *Config) MCPURL() string     { return c.BaseURL() + "/mcp" }

func LoadOrCreateTokens(dataDir string) (server.Tokens, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return server.Tokens{}, err
	}
	p := filepath.Join(dataDir, "tokens.json")
	var out server.Tokens
	err := filelock.WithLock(filepath.Join(dataDir, "tokens.lock"), func() error {
		if raw, err := os.ReadFile(p); err == nil {
			var t server.Tokens
			if json.Unmarshal(raw, &t) == nil && len(t.Full) >= 32 && len(t.ReadOnly) >= 32 {
				out = t
				return nil
			}
		}
		t := server.Tokens{Full: randToken("mcr"), ReadOnly: randToken("mcr_ro")}
		b, _ := json.MarshalIndent(t, "", "  ")
		if err := atomicWriteFile(p, append(b, '\n'), 0o600); err != nil {
			return err
		}
		out = t
		return nil
	})
	return out, err
}

func randToken(prefix string) string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("setup: crypto/rand failed: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func WriteDaemonMeta(dataDir string, m DaemonMeta) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return atomicWriteFile(filepath.Join(dataDir, "daemon.json"), append(b, '\n'), 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	tmp := fmt.Sprintf("%s.mcr.%d.%s.tmp", path, os.Getpid(), hex.EncodeToString(rb[:]))
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, perm)
}

func ReadDaemonMeta(dataDir string) (*DaemonMeta, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "daemon.json"))
	if err != nil {
		return nil, err
	}
	var m DaemonMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func RemoveDaemonMetaIfSelf(dataDir string, myPID int) {
	m, err := ReadDaemonMeta(dataDir)
	if err == nil && m.PID == myPID {
		_ = os.Remove(filepath.Join(dataDir, "daemon.json"))
	}
}

func CheckHealth(ctx context.Context, baseURL string) (*Health, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/healthz", nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("healthz HTTP %d", resp.StatusCode)
	}
	var h Health
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&h); err != nil {
		return nil, err
	}
	if !h.OK || h.Service != "mercat" {
		return nil, fmt.Errorf("non-mercat service at %s", baseURL)
	}
	return &h, nil
}

// CheckHealthForDir verifies that a healthy mercat daemon is listening at baseURL AND belongs to dataDir's profile.
func CheckHealthForDir(ctx context.Context, baseURL, dataDir string) (*Health, error) {
	h, err := CheckHealth(ctx, baseURL)
	if err != nil {
		return nil, err
	}
	want := ProfileHash(dataDir)
	if want != "" && h.ProfileHash != "" && h.ProfileHash != want {
		return nil, fmt.Errorf("mercat daemon at %s belongs to a different profile", baseURL)
	}
	return h, nil
}

func PickAvailableLoopbackAddr(addr string) (string, error) {
	if isAddrFree(addr) {
		return addr, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		host = "127.0.0.1"
	}
	base, err := strconv.Atoi(portStr)
	if err != nil || base <= 0 {
		base = 18743
	}
	for off := 1; off <= 40; off++ {
		cand := net.JoinHostPort(host, strconv.Itoa(base+off))
		if isAddrFree(cand) {
			return cand, nil
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return "", err
	}
	picked := ln.Addr().String()
	_ = ln.Close()
	return picked, nil
}

func isAddrFree(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// ShutdownHTTPError reports a non-200 HTTP status returned by POST /shutdown.
type ShutdownHTTPError struct {
	StatusCode int
}

func (e *ShutdownHTTPError) Error() string {
	return fmt.Sprintf("shutdown HTTP %d", e.StatusCode)
}

func isShutdownAuthRejected(err error) bool {
	var shErr *ShutdownHTTPError
	return errors.As(err, &shErr) && (shErr.StatusCode == http.StatusUnauthorized || shErr.StatusCode == http.StatusForbidden)
}

func isShutdownLegacy404(err error) bool {
	var shErr *ShutdownHTTPError
	return errors.As(err, &shErr) && shErr.StatusCode == http.StatusNotFound
}

// RequestShutdown asks a running mercat loopback daemon to shut down gracefully using its full Bearer token.
func RequestShutdown(ctx context.Context, baseURL, fullToken string) error {
	if strings.TrimSpace(fullToken) == "" {
		return fmt.Errorf("missing bearer token for graceful shutdown")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/shutdown", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(fullToken))
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &ShutdownHTTPError{StatusCode: resp.StatusCode}
	}
	return nil
}

// StopDaemon gracefully stops a verified running mercat daemon on macOS, Linux, and Windows without signaling recycled or cross-profile PIDs.
func StopDaemon(ctx context.Context, dataDir, bindAddr string) (string, error) {
	m, mErr := ReadDaemonMeta(dataDir)
	baseURL := "http://" + strings.TrimSpace(bindAddr)
	if mErr == nil && strings.TrimSpace(m.BindAddr) != "" {
		baseURL = "http://" + strings.TrimSpace(m.BindAddr)
	}
	if _, hErr := CheckHealthForDir(ctx, baseURL, dataDir); hErr != nil {
		if mErr == nil {
			RemoveDaemonMetaIfSelf(dataDir, m.PID)
			return fmt.Sprintf("Cleaned up stale daemon metadata (pid %d was not responding for this profile at %s)", m.PID, baseURL), nil
		}
		return "", fmt.Errorf("no running mercat daemon found for this profile at %s", baseURL)
	}

	// 1. Prefer authenticated HTTP /shutdown (works identically on macOS, Linux, and Windows).
	var shutErr error
	if tokens, tErr := LoadOrCreateTokens(dataDir); tErr == nil {
		shutErr = RequestShutdown(ctx, baseURL, tokens.Full)
	} else {
		shutErr = tErr
	}
	if isShutdownAuthRejected(shutErr) {
		return "", fmt.Errorf("daemon at %s rejected this profile's bearer token (%v); refusing to signal unverified PID", baseURL, shutErr)
	}
	if shutErr == nil {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, hErr := CheckHealthForDir(ctx, baseURL, dataDir); hErr != nil {
				if mErr == nil {
					RemoveDaemonMetaIfSelf(dataDir, m.PID)
					return fmt.Sprintf("Stopped mercat daemon (pid %d)", m.PID), nil
				}
				return "Stopped mercat daemon", nil
			}
			time.Sleep(40 * time.Millisecond)
		}
	}

	// 2. Only fall back to OS signal when daemon metadata matches baseURL AND ownership was verified (200 OK or legacy 404).
	metaMatchesURL := mErr == nil && m.PID > 0 && "http://"+strings.TrimSpace(m.BindAddr) == baseURL
	if metaMatchesURL && (shutErr == nil || isShutdownLegacy404(shutErr)) {
		if err := terminateProcess(m.PID); err != nil {
			return "", fmt.Errorf("stop pid %d: %w", m.PID, err)
		}
		deadline2 := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline2) {
			if _, hErr := CheckHealthForDir(ctx, baseURL, dataDir); hErr != nil {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		RemoveDaemonMetaIfSelf(dataDir, m.PID)
		return fmt.Sprintf("Stopped mercat daemon (pid %d)", m.PID), nil
	}
	return "", fmt.Errorf("mercat daemon at %s did not stop cleanly (%v)", baseURL, shutErr)
}

func EnsureDaemonRunning(ctx context.Context, cfg *Config, exePath string) (*Health, bool, error) {
	if err := ValidateLoopbackAddr(cfg.BindAddr); err != nil {
		return nil, false, err
	}
	// Fast path without lock when this profile's daemon is already healthy and version-matched.
	if h, err := CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir); err == nil && (h.Version == "" || h.Version == version.Version) {
		return h, false, nil
	}
	var (
		health  *Health
		started bool
	)
	err := filelock.WithLock(filepath.Join(cfg.DataDir, "daemon.lock"), func() error {
		// Re-check inside lock so concurrent stdio hosts never spawn duplicate daemons.
		if !cfg.ExplicitAddr {
			if m, mErr := ReadDaemonMeta(cfg.DataDir); mErr == nil && strings.TrimSpace(m.BindAddr) != "" && ValidateLoopbackAddr(m.BindAddr) == nil {
				cfg.BindAddr = strings.TrimSpace(m.BindAddr)
			}
		}
		if h, err := CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir); err == nil {
			if h.Version == "" || h.Version == version.Version {
				health = h
				return nil
			}
			// Gracefully stop outdated daemon version via authenticated /shutdown first.
			var shutErr error
			if tokens, tErr := LoadOrCreateTokens(cfg.DataDir); tErr == nil {
				shutErr = RequestShutdown(ctx, cfg.BaseURL(), tokens.Full)
			} else {
				shutErr = tErr
			}
			if !isShutdownAuthRejected(shutErr) {
				stopDeadline := time.Now().Add(2500 * time.Millisecond)
				stopped := false
				if shutErr == nil {
					for time.Now().Before(stopDeadline) {
						if _, hErr := CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir); hErr != nil {
							stopped = true
							break
						}
						time.Sleep(40 * time.Millisecond)
					}
				}
				if !stopped && (shutErr == nil || isShutdownLegacy404(shutErr)) {
					if m, mErr := ReadDaemonMeta(cfg.DataDir); mErr == nil && m.PID > 0 && strings.TrimSpace(m.BindAddr) == cfg.BindAddr {
						_ = terminateProcess(m.PID)
						fbDeadline := time.Now().Add(1500 * time.Millisecond)
						for time.Now().Before(fbDeadline) {
							if _, hErr := CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir); hErr != nil {
								break
							}
							time.Sleep(40 * time.Millisecond)
						}
					}
				}
			}
		}
		if !cfg.ExplicitAddr {
			picked, pErr := PickAvailableLoopbackAddr(cfg.BindAddr)
			if pErr != nil {
				return fmt.Errorf("pick loopback bind address: %w", pErr)
			}
			cfg.BindAddr = picked
			if picked != DefaultBindAddr {
				_ = SaveBindAddr(cfg.DataDir, picked)
			}
		} else if !isAddrFree(cfg.BindAddr) {
			return fmt.Errorf("address %s is already in use", cfg.BindAddr)
		}
		if exePath == "" {
			var err error
			if exePath, err = os.Executable(); err != nil {
				return err
			}
		}
		logFile, err := os.OpenFile(cfg.LogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		devNull, _ := os.Open(os.DevNull)
		cmd := exec.Command(exePath, "serve", "--dir", cfg.DataDir, "--addr", cfg.BindAddr)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devNull, logFile, logFile
		detachProcess(cmd)
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			if devNull != nil {
				_ = devNull.Close()
			}
			return err
		}
		_ = cmd.Process.Release()
		_ = logFile.Close()
		if devNull != nil {
			_ = devNull.Close()
		}
		started = true

		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if h, err := CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir); err == nil {
				health = h
				return nil
			}
			time.Sleep(40 * time.Millisecond)
		}
		return fmt.Errorf("daemon failed to become healthy at %s (check %s)", cfg.BaseURL(), cfg.LogPath())
	})
	return health, started, err
}

func DetectInstalledTargets(home string) []string {
	var found []string
	seen := map[string]bool{}
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			found = append(found, name)
		}
	}
	if os.Getenv("CLAUDECODE") != "" || os.Getenv("CLAUDE_CODE_ENTRYPOINT") != "" {
		add("claude-code")
	}
	if os.Getenv("CURSOR_TRACE_ID") != "" || os.Getenv("CURSOR_AGENT") != "" {
		add("cursor")
	}
	if os.Getenv("CODEX_SANDBOX") != "" || os.Getenv("CODEX_HOME") != "" {
		add("codex")
	}
	if os.Getenv("ANTIGRAVITY_CLI") != "" || dirExists(filepath.Join(home, ".gemini", "config")) || dirExists(filepath.Join(home, ".gemini", "antigravity")) {
		add("antigravity")
	}
	if _, err := exec.LookPath("claude"); err == nil || fileExists(filepath.Join(home, ".claude.json")) {
		add("claude-code")
	}
	if dirExists(filepath.Dir(claudeDesktopConfigPath(home))) {
		add("claude-desktop")
	}
	if dirExists(filepath.Join(home, ".cursor")) {
		add("cursor")
	}
	if _, err := exec.LookPath("codex"); err == nil || dirExists(filepath.Join(home, ".codex")) {
		add("codex")
	}
	if _, err := exec.LookPath("gemini"); err == nil || fileExists(filepath.Join(home, ".gemini", "settings.json")) {
		add("gemini-cli")
	}
	if dirExists(filepath.Dir(vscodeMCPConfigPath(home))) {
		add("vscode")
	}
	if _, err := exec.LookPath("openclaw"); err == nil || dirExists(filepath.Join(home, ".openclaw")) {
		add("openclaw")
	}
	if dirExists(filepath.Join(home, ".codeium", "windsurf")) {
		add("windsurf")
	}
	if _, err := exec.LookPath("opencode"); err == nil || dirExists(filepath.Join(home, ".config", "opencode")) {
		add("opencode")
	}
	if _, err := exec.LookPath("zed"); err == nil || dirExists(filepath.Dir(zedConfigPath(home))) {
		add("zed")
	}
	if clineInstalled(home) {
		add("cline")
	}
	if _, err := exec.LookPath("kiro"); err == nil || dirExists(filepath.Join(home, ".kiro")) {
		add("kiro")
	}
	if dirExists(filepath.Dir(traeMCPConfigPath(home))) {
		add("trae")
	}
	if dirExists(filepath.Dir(filepath.Dir(rooCodeMCPConfigPath(home)))) {
		add("roo-code")
	}
	if _, err := exec.LookPath("amp"); err == nil || dirExists(filepath.Join(home, ".config", "amp")) {
		add("amp")
	}
	if _, err := exec.LookPath("goose"); err == nil || dirExists(filepath.Dir(gooseConfigPath(home))) {
		add("goose")
	}
	if dirExists(filepath.Join(home, ".lmstudio")) {
		add("lmstudio")
	}
	if len(found) == 0 {
		found = append(found, "generic")
	}
	return found
}

func ConfigureTargetForProfile(target, home, exePath, mcpURL, token, profile string, dryRun bool) TargetResult {
	target = normalizeTarget(target)
	normProf, _ := NormalizeProfile(profile)
	serverName := ProfileServerName(normProf)

	httpSnippet := map[string]any{
		"type": "http", "url": mcpURL,
		"headers": map[string]string{"Authorization": "Bearer " + token},
	}
	stdioArgs := []string{"stdio"}
	stdioEnv := map[string]string{"MERCAT_TOKEN": token}
	if normProf != "" {
		stdioArgs = append(stdioArgs, "--profile", normProf)
		stdioEnv["MERCAT_PROFILE"] = normProf
	}
	stdioSnippet := map[string]any{
		"command": exePath,
		"args":    stdioArgs,
		"env":     stdioEnv,
	}
	res := TargetResult{Agent: target, ServerName: serverName, HTTPConfig: httpSnippet, StdioConfig: stdioSnippet}

	applyJSON := func(transport, cfgPath, rootKey string, entry map[string]any, hint string) {
		res.Transport, res.ConfigPath, res.ReloadHint = transport, cfgPath, hint
		if !dryRun {
			if err := upsertJSON(cfgPath, rootKey, serverName, entry); err != nil {
				res.Error = err.Error()
			} else {
				res.Applied = true
			}
		}
	}

	switch target {
	case "claude-code":
		applyJSON("http", filepath.Join(home, ".claude.json"), "mcpServers", httpSnippet, "Open a new Claude Code session (or run /mcp).")
	case "claude-desktop":
		applyJSON("stdio", claudeDesktopConfigPath(home), "mcpServers", stdioSnippet, "Restart Claude Desktop to load "+serverName+".")
	case "cursor":
		applyJSON("http", filepath.Join(home, ".cursor", "mcp.json"), "mcpServers", httpSnippet, "Cursor auto-reloads ~/.cursor/mcp.json.")
	case "antigravity":
		applyJSON("stdio", antigravityMCPConfigPath(home), "mcpServers", stdioSnippet, "Reload MCP servers in Antigravity.")
	case "gemini-cli":
		entry := map[string]any{"httpUrl": mcpURL, "headers": map[string]string{"Authorization": "Bearer " + token}}
		res.HTTPConfig = entry
		applyJSON("http", filepath.Join(home, ".gemini", "settings.json"), "mcpServers", entry, "Start a new Gemini CLI session (or run /mcp).")
	case "vscode":
		applyJSON("http", vscodeMCPConfigPath(home), "servers", httpSnippet, "Open VS Code Copilot Chat → MCP Servers and start "+serverName+".")
	case "codex":
		res.Transport, res.ConfigPath = "stdio", filepath.Join(home, ".codex", "config.toml")
		res.ReloadHint = "Start a new Codex session."
		if !dryRun {
			if err := upsertCodexTOML(res.ConfigPath, serverName, normProf, exePath, token); err != nil {
				res.Error = err.Error()
			} else {
				res.Applied = true
			}
		}
	case "openclaw":
		applyJSON("http", filepath.Join(home, ".openclaw", "mcp.json"), "mcpServers", httpSnippet, "Reload OpenClaw MCP configuration.")
	case "windsurf":
		applyJSON("stdio", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), "mcpServers", stdioSnippet, "Refresh MCP servers in Windsurf Cascade.")
	case "opencode":
		ocCmd := append([]string{exePath}, stdioArgs...)
		entry := map[string]any{"type": "local", "command": ocCmd, "environment": stdioEnv, "enabled": true}
		res.StdioConfig = entry
		applyJSON("stdio", filepath.Join(home, ".config", "opencode", "opencode.json"), "mcp", entry, "Start a new OpenCode session.")
	case "zed":
		applyJSON("stdio", zedConfigPath(home), "context_servers", stdioSnippet, "Restart Zed or reload context servers in Assistant.")
	case "cline":
		entry := map[string]any{"command": exePath, "args": stdioArgs, "env": stdioEnv, "disabled": false}
		res.StdioConfig = entry
		applyJSON("stdio", clineMCPConfigPath(home), "mcpServers", entry, "Reload MCP Servers in Cline.")
	case "kiro":
		applyJSON("stdio", filepath.Join(home, ".kiro", "settings", "mcp.json"), "mcpServers", stdioSnippet, "Reconnect MCP servers in Kiro.")
	case "trae":
		applyJSON("stdio", traeMCPConfigPath(home), "mcpServers", stdioSnippet, "Reload MCP servers in Trae.")
	case "roo-code":
		entry := map[string]any{"command": exePath, "args": stdioArgs, "env": stdioEnv, "disabled": false}
		res.StdioConfig = entry
		applyJSON("stdio", rooCodeMCPConfigPath(home), "mcpServers", entry, "Reload MCP Servers in Roo Code.")
	case "amp":
		applyJSON("stdio", filepath.Join(home, ".config", "amp", "settings.json"), "amp.mcpServers", stdioSnippet, "Start a new Amp session.")
	case "goose":
		res.Transport, res.ConfigPath = "stdio", gooseConfigPath(home)
		res.ReloadHint = "Start a new Goose session."
		if !dryRun {
			if err := upsertGooseYAML(res.ConfigPath, serverName, normProf, exePath, token); err != nil {
				res.Error = err.Error()
			} else {
				res.Applied = true
			}
		}
	case "lmstudio":
		applyJSON("stdio", filepath.Join(home, ".lmstudio", "mcp.json"), "mcpServers", stdioSnippet, "Reload MCP servers in LM Studio.")
	default:
		res.Transport = "http"
		res.ReloadHint = "Add http_config or stdio_config to your agent's MCP config."
	}
	return res
}

func normalizeTarget(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "claude", "claudecode", "claude_code":
		return "claude-code"
	case "claudedesktop", "claude_desktop":
		return "claude-desktop"
	case "gemini", "geminicli", "gemini_cli":
		return "gemini-cli"
	case "vs-code", "copilot":
		return "vscode"
	case "agy":
		return "antigravity"
	case "codeium":
		return "windsurf"
	case "open-code", "open_code":
		return "opencode"
	case "zed-editor":
		return "zed"
	case "claude-dev":
		return "cline"
	case "aws-kiro":
		return "kiro"
	case "trae-ide":
		return "trae"
	case "roo", "roocode", "roo_code":
		return "roo-code"
	case "ampcode", "sourcegraph-amp":
		return "amp"
	case "block-goose":
		return "goose"
	case "lm-studio", "lm_studio":
		return "lmstudio"
	case "":
		return "generic"
	default:
		return strings.ToLower(strings.TrimSpace(t))
	}
}

func antigravityMCPConfigPath(home string) string {
	v2Path := filepath.Join(home, ".gemini", "config", "mcp_config.json")
	if fileExists(v2Path) {
		return v2Path
	}
	legacyPath := filepath.Join(home, ".gemini", "antigravity", "mcp_config.json")
	if fileExists(legacyPath) || dirExists(filepath.Join(home, ".gemini", "antigravity")) {
		return legacyPath
	}
	return v2Path
}

func claudeDesktopConfigPath(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Claude", "claude_desktop_config.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
	default:
		return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
	}
}

func vscodeUserDir(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Code", "User")
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Code", "User")
		}
		return filepath.Join(home, "AppData", "Roaming", "Code", "User")
	default:
		return filepath.Join(home, ".config", "Code", "User")
	}
}

func vscodeMCPConfigPath(home string) string { return filepath.Join(vscodeUserDir(home), "mcp.json") }

func zedConfigPath(home string) string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Zed", "settings.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Zed", "settings.json")
	}
	return filepath.Join(home, ".config", "zed", "settings.json")
}

func clineInstalled(home string) bool {
	if dirExists(filepath.Join(home, ".cline", "data")) {
		return true
	}
	return dirExists(filepath.Join(vscodeUserDir(home), "globalStorage", "saoudrizwan.claude-dev"))
}

func clineMCPConfigPath(home string) string {
	vscodePath := filepath.Join(vscodeUserDir(home), "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")
	if fileExists(vscodePath) || dirExists(filepath.Dir(filepath.Dir(vscodePath))) {
		return vscodePath
	}
	return filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json")
}

func rooCodeMCPConfigPath(home string) string {
	return filepath.Join(vscodeUserDir(home), "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json")
}

func traeMCPConfigPath(home string) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Trae", "User", "mcp.json")
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Trae", "User", "mcp.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Trae", "User", "mcp.json")
	default:
		return filepath.Join(home, ".config", "Trae", "User", "mcp.json")
	}
}

func gooseConfigPath(home string) string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Block", "goose", "config", "config.yaml")
		}
		return filepath.Join(home, "AppData", "Roaming", "Block", "goose", "config", "config.yaml")
	}
	return filepath.Join(home, ".config", "goose", "config.yaml")
}

func upsertGooseYAML(path, serverName, profile, exePath, token string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	beginMarker := "  # BEGIN mercat"
	endMarker := "  # END mercat"
	argsYAML := "      - stdio\n"
	extraEnv := ""
	if profile != "" {
		beginMarker = "  # BEGIN mercat-" + profile
		endMarker = "  # END mercat-" + profile
		argsYAML = fmt.Sprintf("      - stdio\n      - --profile\n      - %s\n", profile)
		extraEnv = fmt.Sprintf("      MERCAT_PROFILE: %q\n", profile)
	}
	block := fmt.Sprintf(
		"%s\n  %s:\n    name: %s\n    type: stdio\n    cmd: %q\n    args:\n%s    envs:\n      MERCAT_TOKEN: %q\n%s    enabled: true\n    timeout: 300\n%s\n",
		beginMarker, serverName, serverName, exePath, argsYAML, token, extraEnv, endMarker,
	)

	existing := ""
	if raw, err := os.ReadFile(path); err == nil {
		existing = string(raw)
	}
	if updated, ok := replaceMarkedBlock(existing, beginMarker, endMarker, block); ok {
		return atomicWriteFile(path, []byte(updated), 0o600)
	}
	if idx := findYAMLTopKey(existing, "extensions:"); idx != -1 {
		lineEnd := strings.IndexByte(existing[idx:], '\n')
		if lineEnd == -1 {
			return atomicWriteFile(path, []byte(existing+"\n"+block), 0o600)
		}
		insertAt := idx + lineEnd + 1
		return atomicWriteFile(path, []byte(existing[:insertAt]+block+existing[insertAt:]), 0o600)
	}
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	if existing != "" {
		existing += "\n"
	}
	return atomicWriteFile(path, []byte(existing+"extensions:\n"+block), 0o600)
}

func findYAMLTopKey(doc, key string) int {
	offset := 0
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, key) {
			return offset
		}
		offset += len(line) + 1
	}
	return -1
}

func upsertJSON(path, rootKey, name string, entry map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		cleaned := bytes.TrimSpace(stripJSONC(raw))
		if len(cleaned) > 0 {
			if err := json.Unmarshal(cleaned, &doc); err != nil {
				return fmt.Errorf("invalid JSON in %s: %w", path, err)
			}
		}
	}
	servers, _ := doc[rootKey].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	servers[name] = entry
	doc[rootKey] = servers
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(out, '\n'), 0o600)
}

// stripJSONC removes // line comments, /* */ block comments (outside string literals), and trailing commas
// so configs like Zed settings.json, VS Code mcp.json, and OpenCode opencode.json parse reliably.
func stripJSONC(in []byte) []byte {
	// Strip UTF-8 BOM if present (common on Windows editors).
	in = bytes.TrimPrefix(in, []byte{0xEF, 0xBB, 0xBF})
	// Pass 1: strip // and /* */ comments while preserving string literals verbatim.
	noComments := make([]byte, 0, len(in))
	inStr := false
	escaped := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inStr {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			i += 2
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				noComments = append(noComments, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		noComments = append(noComments, c)
	}

	// Pass 2: strip trailing commas before '}' or ']' outside string literals.
	out := make([]byte, 0, len(noComments))
	inStr = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inStr {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func upsertCodexTOML(path, serverName, profile, exePath, token string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tomlKey := strings.ReplaceAll(serverName, "-", "_")
	beginMarker := "# BEGIN mercat"
	endMarker := "# END mercat"
	argsTOML := `["stdio"]`
	extraEnv := ""
	if profile != "" {
		beginMarker = "# BEGIN mercat-" + profile
		endMarker = "# END mercat-" + profile
		argsTOML = fmt.Sprintf(`["stdio", "--profile", %q]`, profile)
		extraEnv = fmt.Sprintf("MERCAT_PROFILE = %q\n", profile)
	}
	block := fmt.Sprintf("%s\n[mcp_servers.%s]\ncommand = %q\nargs = %s\n\n[mcp_servers.%s.env]\nMERCAT_TOKEN = %q\n%s%s\n",
		beginMarker, tomlKey, exePath, argsTOML, tomlKey, token, extraEnv, endMarker)

	existing := ""
	if raw, err := os.ReadFile(path); err == nil {
		existing = string(raw)
	}
	if updated, ok := replaceMarkedBlock(existing, beginMarker, endMarker, block); ok {
		return atomicWriteFile(path, []byte(updated), 0o600)
	}
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	if existing != "" {
		existing += "\n"
	}
	return atomicWriteFile(path, []byte(existing+block), 0o600)
}

// replaceMarkedBlock replaces a block bounded by exact whole-line beginMarker and endMarker
// so `# BEGIN mercat` never matches `# BEGIN mercat-work` across multi-profile configs.
func replaceMarkedBlock(existing, beginMarker, endMarker, replacement string) (string, bool) {
	offset := 0
	startIdx := -1
	for offset <= len(existing) {
		nl := strings.IndexByte(existing[offset:], '\n')
		var lineEnd, nextOffset int
		if nl == -1 {
			lineEnd = len(existing)
			nextOffset = len(existing) + 1
		} else {
			lineEnd = offset + nl
			nextOffset = lineEnd + 1
		}
		line := strings.TrimSuffix(existing[offset:lineEnd], "\r")
		if startIdx == -1 {
			if line == beginMarker {
				startIdx = offset
			}
		} else if line == endMarker {
			endIdx := lineEnd
			if nl != -1 {
				endIdx = nextOffset
			}
			return existing[:startIdx] + replacement + existing[endIdx:], true
		}
		offset = nextOffset
	}
	return "", false
}

func fileExists(p string) bool {
	i, err := os.Stat(p)
	return err == nil && !i.IsDir()
}

func dirExists(p string) bool {
	i, err := os.Stat(p)
	return err == nil && i.IsDir()
}
