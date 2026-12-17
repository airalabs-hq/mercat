package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airalabs-hq/mercat/internal/compact"
	"github.com/airalabs-hq/mercat/internal/compare"
	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/mcpclient"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
	"github.com/airalabs-hq/mercat/internal/server"
	"github.com/airalabs-hq/mercat/internal/setup"
	"github.com/airalabs-hq/mercat/internal/version"
)

func main() {
	if code := runCLI(os.Args[1:]); code != 0 {
		os.Exit(code)
	}
}

func runCLI(argv []string) int {
	if len(argv) < 1 {
		printUsage()
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(argv[0]))
	args := argv[1:]
	var err error
	switch sub {
	case "connect":
		err = cmdConnect(args)
	case "disconnect":
		err = cmdDisconnect(args)
	case "probe":
		err = cmdProbe(args)
	case "status":
		err = cmdStatus(args)
	case "compare":
		err = cmdCompare(args)
	case "firewall":
		err = cmdFirewall(args)
	case "benchmark":
		err = cmdBenchmark(args)
	case "profiles":
		err = cmdProfiles(args)
	case "stdio":
		err = cmdStdio(args)
	case "serve":
		err = cmdServe(args)
	case "stop":
		err = cmdStop(args)
	case "version", "-v", "--version":
		fmt.Printf("mercat %s\n", version.Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Printf(`mercat %s - Token-optimized, firewall-gated food, grocery, shopping & dine-in MCP hub

Usage:
  mercat connect [provider|flags]  Connect OAuth provider (swiggy, zomato, zepto) or wire AI agents (--agent auto)
  mercat disconnect <provider>     Remove stored OAuth tokens for a provider
  mercat probe [provider]          Run standard RFC 9728/8414 OAuth & MCP discovery probe
  mercat status [flags]            Check local daemon, provider links, and firewall state
  mercat compare <query> [flags]   Compare landed cost, unit price, and ETA across food, grocery, shopping & dine-in
  mercat firewall <cmd>            Manage spend firewall (status, lock, unlock, cap, allow-address, approve, reject, revoke, audit)
  mercat benchmark [--json]        Measure schema & payload token compression vs 6 raw MCPs
  mercat profiles [flags]          List configured account profiles (--profile <name>)
  mercat stdio [flags]             Self-healing stdio-to-HTTP MCP proxy shim
  mercat serve [flags]             Run the local MCP + ACP daemon in foreground
  mercat stop                      Stop the background daemon
  mercat version                   Print version
`, version.Version)
}

// reorderFlags allows flags to appear after positional arguments (e.g. `mercat compare "milk" --vertical grocery`).
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	knownFlags := make(map[string]bool)
	boolFlags := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		knownFlags[f.Name] = true
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	var flags, pos []string
	sawDashDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			sawDashDash = true
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			trimmed := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
				flags = append(flags, a)
				continue
			}
			if boolFlags[trimmed] {
				flags = append(flags, a)
				continue
			}
			if knownFlags[trimmed] {
				flags = append(flags, a)
				if i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
				continue
			}
			flags = append(flags, a)
			continue
		}
		pos = append(pos, a)
	}
	if sawDashDash {
		return append(append(flags, "--"), pos...)
	}
	return append(flags, pos...)
}

func parseFlags(fs *flag.FlagSet, args []string) (bool, error) {
	err := fs.Parse(reorderFlags(fs, args))
	if errors.Is(err, flag.ErrHelp) {
		return true, nil
	}
	return false, err
}

func openRuntime(dataDir string) (*oauth.Vault, *mcpclient.SchemaCache, *firewall.Engine, *providers.Manager, error) {
	vault, err := oauth.OpenVault(dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cache, err := mcpclient.OpenSchemaCache(dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	fw, err := firewall.Open(dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mgr := providers.NewManager(dataDir, vault, cache, nil)
	return vault, cache, fw, mgr, nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory (default ~/.mercat)")
	profile := fs.String("profile", "", "Account profile name")
	addr := fs.String("addr", "", "Loopback bind address (default 127.0.0.1:18743)")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	cfg, err := setup.LoadConfig(dataDir, *addr)
	if err != nil {
		return err
	}
	if err := setup.ValidateLoopbackAddr(cfg.BindAddr); err != nil {
		return err
	}
	if !cfg.ExplicitAddr {
		if picked, err := setup.PickAvailableLoopbackAddr(cfg.BindAddr); err == nil {
			cfg.BindAddr = picked
			if picked != setup.DefaultBindAddr {
				_ = setup.SaveBindAddr(cfg.DataDir, picked)
			}
		}
	}
	ln, err := net.Listen("tcp", cfg.BindAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.BindAddr, err)
	}
	defer func() { _ = ln.Close() }()
	cfg.BindAddr = ln.Addr().String()

	tokens, err := setup.LoadOrCreateTokens(cfg.DataDir)
	if err != nil {
		return err
	}
	_, _, fw, mgr, err := openRuntime(cfg.DataDir)
	if err != nil {
		return err
	}

	svc := server.New(mgr, fw, tokens, cfg.DataDir)
	defer svc.Close()
	srv := &http.Server{
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      65 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	myPID := os.Getpid()
	_ = setup.WriteDaemonMeta(cfg.DataDir, setup.DaemonMeta{PID: myPID, BindAddr: cfg.BindAddr, Version: version.Version})
	defer setup.RemoveDaemonMetaIfSelf(cfg.DataDir, myPID)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	svc.SetShutdownFunc(stop)
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		svc.Close()
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
	}()

	logger := log.New(os.Stderr, "[mercat] ", log.LstdFlags)
	logger.Printf("listening on %s (MCP: %s, ACP: %s/acp/challenges)", cfg.BindAddr, cfg.MCPURL(), cfg.BaseURL())
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	stop()
	<-shutdownDone
	return err
}

func cmdConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	agentFlag := fs.String("agent", "auto", "Target AI agent: auto, all, "+strings.Join(setup.SupportedTargets, ", "))
	mode := fs.String("mode", "full", "MCP scope: full (9 tools, checkout firewall-gated) or read_only (5 read/compare tools)")
	dir := fs.String("dir", "", "Data directory (default ~/.mercat)")
	profile := fs.String("profile", "", "Account profile name")
	addr := fs.String("addr", "", "Loopback bind address")
	noWrite := fs.Bool("no-write", false, "Print agent config snippets without editing files")
	noBrowser := fs.Bool("no-browser", false, "Print OAuth URL without launching browser")
	force := fs.Bool("force", false, "Force fresh OAuth re-authentication even if a token exists")
	reauth := fs.Bool("reauth", false, "Alias for --force")
	clientID := fs.String("client-id", "", "Optional pre-registered OAuth client_id")
	manualToken := fs.String("token", "", "Optional pre-issued OAuth bearer token for headless setup")
	asJSON := fs.Bool("json", false, "Emit strict JSON output")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	providerArg := ""
	if fs.NArg() > 0 {
		providerArg = strings.TrimSpace(fs.Arg(0))
	}

	dataDir, normProfile, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	cfg, err := setup.LoadConfig(dataDir, *addr)
	if err != nil {
		return err
	}
	if err := setup.ValidateLoopbackAddr(cfg.BindAddr); err != nil {
		return err
	}

	if providerArg != "" {
		return connectProviders(cfg.DataDir, providerArg, *clientID, *manualToken, *noBrowser, *force || *reauth, *asJSON)
	}

	if *mode != "full" && *mode != "read_only" {
		return fmt.Errorf("invalid --mode %q (expected full or read_only)", *mode)
	}

	tokens, err := setup.LoadOrCreateTokens(cfg.DataDir)
	if err != nil {
		return err
	}
	tok := tokens.Full
	if *mode == "read_only" {
		tok = tokens.ReadOnly
	}
	exePath, _ := os.Executable()
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	ctx := context.Background()
	health, startedDaemon, err := setup.EnsureDaemonRunning(ctx, cfg, exePath)
	if err != nil {
		return err
	}
	verifiedTools, err := server.ListTools(ctx, cfg.MCPURL(), tok)
	if err != nil {
		return fmt.Errorf("MCP verification failed: %w", err)
	}

	var targets []string
	switch strings.ToLower(strings.TrimSpace(*agentFlag)) {
	case "", "auto":
		targets = setup.DetectInstalledTargets(home)
	case "all":
		targets = append([]string(nil), setup.SupportedTargets...)
	default:
		for _, p := range strings.Split(*agentFlag, ",") {
			if t := strings.TrimSpace(p); t != "" {
				targets = append(targets, t)
			}
		}
	}

	results := make([]setup.TargetResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			results[idx] = setup.ConfigureTargetForProfile(target, home, exePath, cfg.MCPURL(), tok, normProfile, *noWrite)
		}(i, t)
	}
	wg.Wait()

	summary := map[string]any{
		"status":            "connected",
		"daemon_started":    startedDaemon,
		"mcp_url":           cfg.MCPURL(),
		"mode":              *mode,
		"checkout_mode":     health.CheckoutMode,
		"verified_tools":    verifiedTools,
		"configured_agents": results,
		"next_step":         "Connect providers via OAuth: `mercat connect swiggy`, `mercat connect zomato`, `mercat connect zepto`.",
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}

	fmt.Printf("mercat %s\n", version.Version)
	fmt.Printf("MCP URL:    %s (%d tools verified, mode=%s, firewall=%s)\n", cfg.MCPURL(), len(verifiedTools), *mode, health.CheckoutMode)
	fmt.Println("\nConfigured agents:")
	for _, r := range results {
		st := "snippet only"
		if r.Applied {
			st = "configured -> " + r.ConfigPath
		}
		if r.Error != "" {
			st = "error: " + r.Error
		}
		fmt.Printf("  - %-15s [%s] %s\n", r.Agent, r.Transport, st)
	}
	fmt.Println("\nNext step:  Connect official commerce MCPs:")
	fmt.Println("  mercat connect swiggy    # Swiggy Food, Instamart, Dineout & Scenes")
	fmt.Println("  mercat connect zomato    # Zomato Food & Dining")
	fmt.Println("  mercat connect zepto     # Zepto Quick Commerce")
	return nil
}

func connectProviders(dataDir, selector, clientID, manualToken string, noBrowser, force, asJSON bool) error {
	vault, cache, _, mgr, err := openRuntime(dataDir)
	if err != nil {
		return err
	}
	normSel := strings.ToLower(strings.TrimSpace(selector))
	for _, ps := range providers.PluggableSpecs() {
		if normSel == ps.ID || providers.NormalizeProviderID(normSel) == ps.ID {
			return fmt.Errorf("%s uses a pluggable adapter slot (no scraping). Set %s or configure %s/adapters.json", ps.ID, ps.EnvEndpoint, dataDir)
		}
	}

	var specs []providers.ProviderSpec
	for _, sp := range providers.OfficialSpecs() {
		if normSel == "all" || (normSel == "swiggy" && strings.HasPrefix(sp.ID, "swiggy_")) || sp.ID == providers.NormalizeProviderID(normSel) {
			specs = append(specs, sp)
		}
	}
	if len(specs) == 0 {
		return fmt.Errorf("unknown provider %q (use swiggy, swiggy_food, swiggy_instamart, swiggy_dineout, swiggy_scenes, zomato, zepto, or all)", selector)
	}

	progressOut := os.Stdout
	if asJSON {
		progressOut = os.Stderr
	}

	ctx := context.Background()
	type connectOut struct {
		ProviderID      string `json:"provider_id"`
		DisplayName     string `json:"display_name"`
		Connected       bool   `json:"connected"`
		DiscoveredTools int    `json:"discovered_tools"`
		Note            string `json:"note,omitempty"`
	}
	var out []connectOut
	authedIssuers := map[string]bool{}
	retriedProviders := map[string]bool{}

	runLoopback := func(sp providers.ProviderSpec) error {
		fmt.Fprintf(progressOut, "Connecting %s (%s)...\n", sp.DisplayName, sp.Endpoint)
		_, _, lErr := oauth.ConnectLoopback(ctx, vault, nil, oauth.ConnectOptions{
			ProviderID:  sp.ID,
			DisplayName: sp.DisplayName,
			Endpoint:    sp.Endpoint,
			ClientID:    clientID,
			NoBrowser:   noBrowser,
			OnPrompt: func(authURL string) {
				fmt.Fprintf(progressOut, "Authorize %s in your browser:\n  %s\n", sp.DisplayName, authURL)
			},
		})
		if lErr == nil {
			authedIssuers[sp.AuthIssuer] = true
		}
		return lErr
	}

	for _, sp := range specs {
		if manualToken != "" {
			if err := vault.SaveToken(oauth.TokenRecord{
				ProviderID:  sp.ID,
				Issuer:      sp.AuthIssuer,
				AccessToken: strings.TrimSpace(manualToken),
			}); err != nil {
				return err
			}
		} else if !authedIssuers[sp.AuthIssuer] {
			needAuth := force
			if !needAuth {
				tok, ok := vault.GetToken(sp.ID, sp.AuthIssuer)
				if !ok || strings.TrimSpace(tok.AccessToken) == "" || (tok.IsExpired(time.Now().UTC(), 30*time.Second) && tok.RefreshToken == "") {
					needAuth = true
				}
			}
			if needAuth {
				if err := runLoopback(sp); err != nil {
					return err
				}
			}
		}

		p, _ := mgr.Get(sp.ID)
		tools, dErr := p.Tools(ctx, true)
		var authErr *oauth.AuthRequiredError
		if dErr != nil && errors.As(dErr, &authErr) && manualToken == "" && !retriedProviders[sp.ID] {
			retriedProviders[sp.ID] = true
			fmt.Fprintf(progressOut, "Stored token for %s was rejected by upstream; re-authenticating...\n", sp.DisplayName)
			if err := runLoopback(sp); err != nil {
				return err
			}
			tools, dErr = p.Tools(ctx, true)
		}
		connected := true
		note := "OAuth connected & tools cached"
		if dErr != nil {
			if errors.As(dErr, &authErr) {
				connected = false
			}
			note = "OAuth connected; tools/list pending (" + dErr.Error() + ")"
			if !connected {
				note = dErr.Error()
			}
		}
		_ = cache
		out = append(out, connectOut{
			ProviderID:      sp.ID,
			DisplayName:     sp.DisplayName,
			Connected:       connected,
			DiscoveredTools: len(tools),
			Note:            note,
		})
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	for _, r := range out {
		statusWord := "Connected"
		if !r.Connected {
			statusWord = "AuthRequired"
		}
		fmt.Printf("%-12s %-16s (%d tools cached) | %s\n", statusWord, r.ProviderID, r.DiscoveredTools, r.Note)
	}
	return nil
}

func cmdDisconnect(args []string) error {
	fs := flag.NewFlagSet("disconnect", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: mercat disconnect <provider>")
	}
	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	vault, err := oauth.OpenVault(dataDir)
	if err != nil {
		return err
	}
	raw := strings.TrimSpace(fs.Arg(0))
	normRaw := strings.ToLower(raw)
	id := providers.NormalizeProviderID(raw)

	var issuer, prefix string
	includeIssuer := false
	if normRaw == "swiggy" {
		id = "swiggy_food"
		issuer = "https://mcp.swiggy.com/auth"
		prefix = "swiggy_"
		includeIssuer = true
	} else {
		for _, sp := range providers.OfficialSpecs() {
			if sp.ID == id {
				issuer = sp.AuthIssuer
				if !strings.HasPrefix(sp.ID, "swiggy_") {
					includeIssuer = true
				}
				break
			}
		}
	}
	if err := vault.DeleteProviderTokens(id, issuer, prefix, includeIssuer); err != nil {
		return err
	}
	label := id
	if normRaw == "swiggy" {
		label = "swiggy (all verticals)"
	}
	fmt.Printf("Disconnected %s from %s/vault.json.enc\n", label, dataDir)
	if strings.HasPrefix(id, "swiggy_") && normRaw != "swiggy" {
		if _, ok := vault.GetToken(id, issuer); ok {
			fmt.Println("Note: a shared Swiggy OAuth token is still stored under another vertical; run `mercat disconnect swiggy` to remove all Swiggy tokens.")
		}
	}
	return nil
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	asJSON := fs.Bool("json", false, "Emit strict JSON")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	_, _, _, mgr, err := openRuntime(dataDir)
	if err != nil {
		return err
	}
	var req []string
	if fs.NArg() > 0 {
		req = []string{fs.Arg(0)}
	}
	targets := mgr.SelectProviders(context.Background(), req, "", nil, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	type probeEntry struct {
		Provider providers.ProviderMeta `json:"provider"`
		Probe    *oauth.ProbeResult     `json:"probe,omitempty"`
		Error    string                 `json:"error,omitempty"`
	}
	entries := make([]probeEntry, len(targets))
	var wg sync.WaitGroup
	for i, p := range targets {
		wg.Add(1)
		go func(idx int, prov providers.Provider) {
			defer wg.Done()
			meta := prov.Meta(ctx)
			pr, err := prov.Probe(ctx)
			e := probeEntry{Provider: meta, Probe: pr}
			if err != nil {
				e.Error = err.Error()
			}
			entries[idx] = e
		}(i, p)
	}
	wg.Wait()

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	for _, e := range entries {
		if e.Probe != nil && e.Probe.AuthServer != nil {
			fmt.Printf("%-16s | HTTP %d | auth=%s | pkce_s256=%v | dcr=%v\n",
				e.Provider.ID, e.Probe.HTTPStatus, e.Probe.AuthServer.AuthorizationEndpoint,
				e.Probe.SupportsPKCES256, e.Probe.SupportsDCR)
		} else {
			fmt.Printf("%-16s | %s | %s\n", e.Provider.ID, e.Provider.State, e.Error)
		}
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	addr := fs.String("addr", "", "Daemon address")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	cfg, err := setup.LoadConfig(dataDir, *addr)
	if err != nil {
		return err
	}
	if err := setup.ValidateLoopbackAddr(cfg.BindAddr); err != nil {
		return err
	}
	_, _, fw, mgr, err := openRuntime(cfg.DataDir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	h, hErr := setup.CheckHealthForDir(ctx, cfg.BaseURL(), cfg.DataDir)
	metas := mgr.ListMeta(ctx)
	pol, pending, activeTokens := fw.Snapshot()

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"daemon_running": hErr == nil,
			"base_url":       cfg.BaseURL(),
			"health":         h,
			"providers":      metas,
			"firewall":       pol,
		})
	}
	daemonState := "stopped"
	if hErr == nil {
		daemonState = fmt.Sprintf("running (%s, v%s)", cfg.BaseURL(), h.Version)
	}
	fmt.Printf("Daemon:    %s\n", daemonState)
	fmt.Println(compact.FormatStatus(metas, pol, "cli", activeTokens, len(pending)))
	return nil
}

func cmdCompare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	vertical := fs.String("vertical", "food", "Vertical: food, grocery, shopping, dinein, experiences")
	area := fs.String("area", "", "Delivery area or locality")
	sortBy := fs.String("sort", "landed_cost", "Sort by: landed_cost, eta, rating, unit_price")
	vegOnly := fs.Bool("veg", false, "Vegetarian only")
	limit := fs.Int("limit", 8, "Max groups")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" {
		return errors.New("usage: mercat compare <query> [--vertical food|grocery|shopping|dinein] [--area <area>]")
	}
	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	_, _, fw, mgr, err := openRuntime(dataDir)
	if err != nil {
		return err
	}
	rep, err := compare.Run(context.Background(), mgr, compare.CompareRequest{
		Vertical: providers.Vertical(strings.ToLower(*vertical)),
		Query:    query,
		Area:     *area,
		SortBy:   *sortBy,
		VegOnly:  *vegOnly,
		Limit:    *limit,
	}, fw.BlockedProviderMap())
	if err != nil {
		return err
	}
	fmt.Println(compact.FormatCompare(rep))
	return nil
}

func cmdFirewall(args []string) error {
	fs := flag.NewFlagSet("firewall", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	maxAmt := fs.Float64("max", 0, "Max INR spend override for approval token")
	provFlag := fs.String("provider", "", "Provider ID for manual token minting")
	addrBind := fs.String("address", "", "Optional delivery address rule to bind to manual token")
	ttl := fs.Duration("ttl", 180*time.Second, "Approval token TTL")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	action := "status"
	rest := fs.Args()
	if len(rest) > 0 {
		action = strings.ToLower(strings.TrimSpace(rest[0]))
		rest = rest[1:]
	}

	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	fw, err := firewall.Open(dataDir)
	if err != nil {
		return err
	}

	switch action {
	case "status", "list":
		fmt.Println(compact.FormatFirewall(fw.Policy(), fw.ListPendingChallenges(), fw.ActiveTokenCount()))
	case "lock":
		if err := fw.LockAll(); err != nil {
			return err
		}
		fmt.Println("Firewall locked: all live orders and paid bookings paused.")
	case "unlock":
		if err := fw.Unlock(); err != nil {
			return err
		}
		fmt.Println("Firewall restored to confirm_required safe mode.")
	case "cap":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall cap <rupees>")
		}
		val, pErr := strconv.ParseFloat(rest[0], 64)
		if pErr != nil {
			return pErr
		}
		if err := fw.SetMaxSpendINR(val); err != nil {
			return err
		}
		fmt.Printf("Max spend cap updated to %s\n", compact.FormatINR(val))
	case "allow-address":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall allow-address <tag-or-area>")
		}
		rule := strings.Join(rest, " ")
		if err := fw.AllowAddress(rule); err != nil {
			return err
		}
		fmt.Printf("Allowed delivery address rule: %s\n", rule)
	case "remove-address":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall remove-address <tag-or-area>")
		}
		rule := strings.Join(rest, " ")
		if err := fw.RemoveAddress(rule); err != nil {
			return err
		}
		fmt.Printf("Removed delivery address rule: %s\n", rule)
	case "block-provider":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall block-provider <provider>")
		}
		pid := providers.NormalizeProviderID(rest[0])
		if err := fw.BlockProvider(pid); err != nil {
			return err
		}
		fmt.Printf("Blocked provider: %s\n", pid)
	case "unblock-provider":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall unblock-provider <provider>")
		}
		pid := providers.NormalizeProviderID(rest[0])
		if err := fw.UnblockProvider(pid); err != nil {
			return err
		}
		fmt.Printf("Unblocked provider: %s\n", pid)
	case "approve":
		if len(rest) > 0 && strings.HasPrefix(rest[0], "ch_") {
			tok, err := fw.ApproveChallenge(rest[0], *maxAmt, "cli", *ttl)
			if err != nil {
				return err
			}
			fmt.Printf("Approved challenge %s\nConfirmation token: %s\nCap: %s | Expires: %s\n",
				rest[0], tok.Token, compact.FormatINR(tok.MaxAmountINR), tok.ExpiresAt.Format(time.RFC3339))
			return nil
		}
		if *provFlag != "" && *maxAmt > 0 {
			tok, err := fw.MintToken(providers.NormalizeProviderID(*provFlag), "checkout", *maxAmt, *addrBind, *ttl)
			if err != nil {
				return err
			}
			fmt.Printf("Minted confirmation token: %s\nProvider: %s | Cap: %s | Expires: %s\n",
				tok.Token, tok.ProviderID, compact.FormatINR(tok.MaxAmountINR), tok.ExpiresAt.Format(time.RFC3339))
			return nil
		}
		return errors.New("usage: mercat firewall approve <challenge_id> [--max 500]  OR  mercat firewall approve --provider swiggy_food --max 500 [--address Home]")
	case "reject":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall reject <challenge_id>")
		}
		if err := fw.RejectChallenge(rest[0], "cli"); err != nil {
			return err
		}
		fmt.Printf("Rejected challenge %s\n", rest[0])
	case "revoke":
		if len(rest) < 1 {
			return errors.New("usage: mercat firewall revoke <confirmation_token>")
		}
		if err := fw.RevokeToken(rest[0], "cli"); err != nil {
			return err
		}
		fmt.Println("Revoked confirmation token.")
	case "audit":
		entries := fw.ReadAudit(25)
		fmt.Printf("Firewall audit entries (%d):\n", len(entries))
		for _, e := range entries {
			fmt.Printf("- %s | %-18s | %-15s | %-7s | %s\n",
				e.Timestamp.Format("15:04:05"), e.Event, e.ProviderID, compact.FormatINR(e.AmountINR), e.Decision)
		}
	default:
		return fmt.Errorf("unknown firewall action %q", action)
	}
	return nil
}

func cmdBenchmark(args []string) error {
	fs := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit strict JSON output")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "mercat-bench-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	fw, err := firewall.Open(dir)
	if err != nil {
		return err
	}
	mgr := providers.NewEmptyManager()
	svc := server.New(mgr, fw, server.Tokens{Full: "mcr_bench", ReadOnly: "mcr_ro_bench"}, dir)
	defer svc.Close()

	// Measure real HTTP tools/list wire JSON from mercat's live MCP handler!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: svc.Handler()}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	req, _ := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Header.Set("Authorization", "Bearer mcr_bench")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var toolsListBytes []byte
	toolsListBytes, _ = readAllLimit(resp.Body, 1<<20)

	rep := compact.MeasureSavings(toolsListBytes)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Printf("mercat %s Token Compression Benchmark (live mercat wire vs modeled 6-MCP upstream fixtures)\n\n", version.Version)
	for _, r := range rep.Rows {
		fmt.Printf("%-32s | raw: %5d tok (%6d B) -> mercat: %4d tok (%5d B) | saved: %5.1f%%\n",
			r.Operation, r.RawTokens, r.RawBytes, r.CompactTokens, r.CompactBytes, r.SavingsPct)
	}
	fmt.Printf("\nTOTAL: %d -> %d tokens (%.1f%% saved, %d -> %d bytes)\n",
		rep.TotalRawTokens, rep.TotalMercatToks, rep.OverallSavings, rep.TotalRawBytes, rep.TotalMercatBytes)
	return nil
}

func readAllLimit(r interface{ Read([]byte) (int, error) }, max int) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	for len(out) < max {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	return out, nil
}

func cmdProfiles(args []string) error {
	fs := flag.NewFlagSet("profiles", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit strict JSON output")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	profs, err := setup.ListProfiles(context.Background(), "")
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(profs)
	}
	if len(profs) == 0 {
		fmt.Println("No mercat profiles initialized yet. Run: mercat connect --agent auto")
		return nil
	}
	for _, p := range profs {
		fmt.Printf("- %-10s | running=%-5v | providers=%d/%d | mode=%s | dir=%s\n",
			p.Name, p.Running, p.Connected, p.Providers, p.CheckoutMode, p.DataDir)
	}
	return nil
}

func cmdStdio(args []string) error {
	fs := flag.NewFlagSet("stdio", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "Optional explicit daemon MCP URL")
	token := fs.String("token", "", "Bearer token (or MERCAT_TOKEN env)")
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	addr := fs.String("addr", "", "Loopback bind address")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("MERCAT_TOKEN"))
	}
	if tok == "" {
		return fmt.Errorf("--token (or MERCAT_TOKEN) is required")
	}

	resolvedDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	resolveEp := func() string {
		if ep := strings.TrimSpace(*endpoint); ep != "" {
			return ep
		}
		if cfg, err := setup.LoadConfig(resolvedDir, *addr); err == nil {
			return cfg.MCPURL()
		}
		return "http://" + setup.DefaultBindAddr + "/mcp"
	}
	ensureDaemon := func() (string, error) {
		if ep := strings.TrimSpace(*endpoint); ep != "" && !strings.HasPrefix(ep, "http://127.0.0.1") && !strings.HasPrefix(ep, "http://localhost") && !strings.HasPrefix(ep, "http://[::1]") {
			return ep, nil
		}
		cfg, err := setup.LoadConfig(resolvedDir, *addr)
		if err != nil {
			return "", err
		}
		exePath, _ := os.Executable()
		if _, _, err := setup.EnsureDaemonRunning(context.Background(), cfg, exePath); err != nil {
			return "", err
		}
		return cfg.MCPURL(), nil
	}
	refreshToken := func() string {
		t, err := setup.LoadOrCreateTokens(resolvedDir)
		if err != nil {
			return ""
		}
		if strings.HasPrefix(tok, "mcr_ro_") {
			return t.ReadOnly
		}
		return t.Full
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return server.RunStdioProxy(ctx, resolveEp, ensureDaemon, refreshToken, tok, os.Stdin, os.Stdout)
}

func cmdStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	dir := fs.String("dir", "", "Data directory")
	profile := fs.String("profile", "", "Account profile name")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}
	dataDir, _, err := setup.ProfileDataDir(*dir, *profile)
	if err != nil {
		return err
	}
	cfg, err := setup.LoadConfig(dataDir, "")
	if err != nil {
		return err
	}
	msg, err := setup.StopDaemon(context.Background(), cfg.DataDir, cfg.BindAddr)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// Compile-time guard verifying sdkmcp usage stays synced if helpers expand.
var _ = (*sdkmcp.CallToolResult)(nil)
