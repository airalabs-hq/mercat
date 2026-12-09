package main

import (
	"flag"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/oauth"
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
