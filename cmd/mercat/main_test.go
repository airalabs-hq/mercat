package main

import (
	"flag"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
	"github.com/airalabs-hq/mercat/internal/server"
	"github.com/airalabs-hq/mercat/internal/setup"
	"github.com/airalabs-hq/mercat/internal/version"
)

func TestCLIBenchmarkVersionAndFirewall(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "version")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "mercat "+version.Version) {
		t.Fatalf("version failed: err=%v out=%s", err, string(out))
	}

	// Verify -ldflags -X version stamping works end-to-end.
	stampCmd := exec.Command("go", "run", "-ldflags", "-X github.com/airalabs-hq/mercat/internal/version.Version=9.8.7", ".", "version")
	stampOut, err := stampCmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(stampOut)) != "mercat 9.8.7" {
		t.Fatalf("ldflags version stamping failed: err=%v out=%q", err, string(stampOut))
	}

	bCmd := exec.Command("go", "run", ".", "benchmark")
	bOut, err := bCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(bOut), "Token Compression Benchmark") || !strings.Contains(string(bOut), "saved:") {
		t.Fatalf("benchmark CLI failed: err=%v out=%s", err, string(bOut))
	}
	t.Log("\n" + string(bOut))

	dir := t.TempDir()
	for _, tc := range []struct {
		args []string
		want string
	}{
		// Include BOTH leading-flag and trailing-flag invocations!
		{[]string{"firewall", "cap", "650", "--dir", dir}, "₹650"},
		{[]string{"firewall", "allow-address", "Home", "--dir", dir}, "Home"},
		{[]string{"firewall", "approve", "--provider", "swiggy_food", "--max", "500", "--address", "Home", "--dir", dir}, "mconf_"},
		{[]string{"firewall", "status", "--dir", dir}, "Allowed addresses: Home"},
		{[]string{"status", "--dir", dir}, "swiggy_food"},
	} {
		c := exec.Command("go", append([]string{"run", "."}, tc.args...)...)
		res, cErr := c.CombinedOutput()
		if cErr != nil || !strings.Contains(string(res), tc.want) {
			t.Fatalf("cli %v failed: err=%v out=%s", tc.args, cErr, string(res))
		}
	}

	// Verify trailing flags on challenge approval (`mercat firewall approve ch_xxx --max 340 --dir ...`).
	fw, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := fw.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: 340, AddressTag: "Home",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdFirewall([]string{"approve", ch.ID, "--max", "340", "--dir", dir}); err != nil {
		t.Fatalf("trailing-flag firewall approve failed: %v", err)
	}
	if len(fw.ListPendingChallenges()) != 0 {
		t.Fatalf("expected challenge %s approved via trailing flags", ch.ID)
	}

	// Verify trailing flags on `mercat disconnect swiggy --dir ...` clears swiggy_instamart too!
	vault, err := oauth.OpenVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.SaveToken(oauth.TokenRecord{
		ProviderID:  "swiggy_instamart",
		Issuer:      "https://mcp.swiggy.com/auth",
		AccessToken: "sw_tok_live",
		ExpiresAt:   time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := cmdDisconnect([]string{"swiggy", "--dir", dir}); err != nil {
		t.Fatalf("trailing-flag disconnect swiggy failed: %v", err)
	}
	if _, ok := vault.GetToken("swiggy_instamart", "https://mcp.swiggy.com/auth"); ok {
		t.Fatalf("expected `mercat disconnect swiggy` to remove swiggy_instamart token")
	}

	// Verify CLI token revoke works with trailing --dir flag.
	mintCmd := exec.Command("go", "run", ".", "firewall", "approve", "--dir", dir, "--provider", "zomato", "--max", "400")
	mintOut, err := mintCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mint failed: %v %s", err, string(mintOut))
	}
	var tok string
	for _, field := range strings.Fields(string(mintOut)) {
		if strings.HasPrefix(field, "mconf_") {
			tok = field
			break
		}
	}
	if tok == "" {
		t.Fatalf("could not extract minted token from: %s", string(mintOut))
	}
	revCmd := exec.Command("go", "run", ".", "firewall", "revoke", tok, "--dir", dir)
	revOut, err := revCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(revOut), "Revoked confirmation token") {
		t.Fatalf("revoke failed: err=%v out=%s", err, string(revOut))
	}
}

func TestReorderFlagsPreservesDashDashSentinel(t *testing.T) {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	vert := fs.String("vertical", "food", "")
	veg := fs.Bool("veg", false, "")
	if help, err := parseFlags(fs, []string{"--vertical", "grocery", "--veg", "--", "-discounted", "-50"}); help || err != nil {
		t.Fatalf("expected -- sentinel to preserve hyphen-prefixed positional args, got help=%v err=%v", help, err)
	}
	if *vert != "grocery" || !*veg {
		t.Fatalf("expected flags parsed before --, got vert=%q veg=%v", *vert, *veg)
	}
	got := fs.Args()
	if len(got) != 2 || got[0] != "-discounted" || got[1] != "-50" {
		t.Fatalf("expected positional [-discounted -50], got %v", got)
	}
}

func TestCLIInProcessCoverageAndHardening(t *testing.T) {
	dir := t.TempDir()

	// 1. Firewall CLI subcommands (status, cap, NaN/Inf/0 rejection, lock/unlock, allow/remove-address, block/unblock, approve/reject/revoke, audit).
	for _, badCap := range []string{"0", "NaN", "Inf", "abc"} {
		if err := cmdFirewall([]string{"cap", badCap, "--dir", dir}); err == nil {
			t.Fatalf("expected firewall cap %q to fail", badCap)
		}
	}
	if err := cmdFirewall([]string{"cap", "--dir", dir, "--", "-10"}); err == nil {
		t.Fatalf("expected negative firewall cap -10 to fail")
	}
	for _, args := range [][]string{
		{"status", "--dir", dir},
		{"cap", "750", "--dir", dir},
		{"allow-address", "Home", "--dir", dir},
		{"remove-address", "Home", "--dir", dir},
		{"block-provider", "zomato", "--dir", dir},
		{"unblock-provider", "zomato", "--dir", dir},
		{"lock", "--dir", dir},
		{"unlock", "--dir", dir},
		{"approve", "--provider", "swiggy_food", "--max", "400", "--dir", dir},
		{"audit", "--dir", dir},
	} {
		if err := cmdFirewall(args); err != nil {
			t.Fatalf("cmdFirewall(%v) failed: %v", args, err)
		}
	}
	if err := cmdFirewall([]string{"unknown_sub", "--dir", dir}); err == nil {
		t.Fatalf("expected unknown firewall action to fail")
	}

	// Challenge reject + manual approve + token revoke in-process.
	fw, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := fw.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: 220,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdFirewall([]string{"reject", ch.ID, "--dir", dir}); err != nil {
		t.Fatalf("cmdFirewall reject failed: %v", err)
	}
	tok, err := fw.MintToken("swiggy_food", "checkout", 300, "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdFirewall([]string{"revoke", tok.Token, "--dir", dir}); err != nil {
		t.Fatalf("cmdFirewall revoke failed: %v", err)
	}

	// 2. cmdStatus (text + JSON), cmdBenchmark (text + JSON), cmdProfiles (text + JSON).
	if err := cmdStatus([]string{"--dir", dir}); err != nil {
		t.Fatalf("cmdStatus text failed: %v", err)
	}
	if err := cmdStatus([]string{"--dir", dir, "--json"}); err != nil {
		t.Fatalf("cmdStatus json failed: %v", err)
	}
	if err := cmdBenchmark([]string{}); err != nil {
		t.Fatalf("cmdBenchmark text failed: %v", err)
	}
	if err := cmdBenchmark([]string{"--json"}); err != nil {
		t.Fatalf("cmdBenchmark json failed: %v", err)
	}
	if err := cmdProfiles([]string{}); err != nil {
		t.Fatalf("cmdProfiles text failed: %v", err)
	}
	if err := cmdProfiles([]string{"--json"}); err != nil {
		t.Fatalf("cmdProfiles json failed: %v", err)
	}

	// 3. cmdServe MUST refuse non-loopback bind addresses (P0-5).
	if err := cmdServe([]string{"--dir", dir, "--addr", "0.0.0.0:18743"}); err == nil {
		t.Fatalf("expected cmdServe to reject 0.0.0.0 bind address")
	}
	if err := cmdServe([]string{"--dir", dir, "--addr", ":18743"}); err == nil {
		t.Fatalf("expected cmdServe to reject wildcard :18743 bind address")
	}

	// 4. cmdCompare validation, cmdStdio missing token, cmdStop no daemon, cmdDisconnect missing arg.
	if err := cmdCompare([]string{"--dir", dir}); err == nil {
		t.Fatalf("expected cmdCompare without query to fail")
	}
	t.Setenv("MERCAT_TOKEN", "")
	if err := cmdStdio([]string{"--dir", dir}); err == nil {
		t.Fatalf("expected cmdStdio without token to fail")
	}
	if err := cmdStop([]string{"--dir", dir}); err == nil {
		t.Fatalf("expected cmdStop with no running daemon to fail cleanly")
	}
	if err := cmdDisconnect([]string{"--dir", dir}); err == nil {
		t.Fatalf("expected cmdDisconnect without provider arg to fail")
	}

	// 5. Help flag handling and unknown command dispatch.
	if code := runCLI([]string{}); code != 0 {
		t.Fatalf("runCLI() returned %d", code)
	}
	if code := runCLI([]string{"help"}); code != 0 {
		t.Fatalf("runCLI(help) returned %d", code)
	}
	if code := runCLI([]string{"version"}); code != 0 {
		t.Fatalf("runCLI(version) returned %d", code)
	}
	if code := runCLI([]string{"nonexistent-cmd"}); code != 2 {
		t.Fatalf("expected exit code 2 for unknown command, got %d", code)
	}

	// 6. cmdConnect against a live in-process daemon (--no-write --json) + invalid --mode rejection.
	if err := cmdConnect([]string{"--dir", dir, "--mode", "bogus"}); err == nil {
		t.Fatalf("expected invalid --mode to fail")
	}
	toks, err := setup.LoadOrCreateTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc := server.New(providers.NewEmptyManager(), fw, toks, dir)
	defer svc.Close()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")
	if err := cmdConnect([]string{"--dir", dir, "--addr", addr, "--agent", "claude-code", "--no-write", "--json"}); err != nil {
		t.Fatalf("cmdConnect --no-write --json failed: %v", err)
	}
	if err := cmdConnect([]string{"--dir", dir, "--addr", addr, "--agent", "cursor", "--mode", "read_only", "--no-write"}); err != nil {
		t.Fatalf("cmdConnect read_only --no-write failed: %v", err)
	}
}
