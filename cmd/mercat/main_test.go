package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCLIBenchmarkVersionAndFirewall(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "version")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "mercat 0.1.0") {
		t.Fatalf("version failed: err=%v out=%s", err, string(out))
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
		{[]string{"firewall", "cap", "--dir", dir, "650"}, "₹650"},
		{[]string{"firewall", "allow-address", "--dir", dir, "Home"}, "Home"},
		{[]string{"firewall", "approve", "--dir", dir, "--provider", "swiggy_food", "--max", "500", "--address", "Home"}, "mconf_"},
		{[]string{"firewall", "status", "--dir", dir}, "Allowed addresses: Home"},
		{[]string{"status", "--dir", dir}, "swiggy_food"},
	} {
		c := exec.Command("go", append([]string{"run", "."}, tc.args...)...)
		res, cErr := c.CombinedOutput()
		if cErr != nil || !strings.Contains(string(res), tc.want) {
			t.Fatalf("cli %v failed: err=%v out=%s", tc.args, cErr, string(res))
		}
	}

	// Verify CLI token revoke works end-to-end.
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
	revCmd := exec.Command("go", "run", ".", "firewall", "revoke", "--dir", dir, tok)
	revOut, err := revCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(revOut), "Revoked confirmation token") {
		t.Fatalf("revoke failed: err=%v out=%s", err, string(revOut))
	}
}
