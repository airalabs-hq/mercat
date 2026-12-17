package firewall_test

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airalabs-hq/mercat/internal/firewall"
)

func TestSafeByDefaultBlocksUnapprovedCheckoutAndReplays(t *testing.T) {
	eng, err := firewall.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Default policy must block direct checkout without human confirmation token.
	err = eng.AuthorizeAndConsume("checkout", "swiggy_food", "", 380, "Home", "Indiranagar")
	var de *firewall.DeniedError
	if !errors.As(err, &de) || de.Code != "CONFIRMATION_REQUIRED" {
		t.Fatalf("expected CONFIRMATION_REQUIRED, got %v", err)
	}

	// 2. Allowlist address guardrail check.
	if err := eng.AllowAddress("Home"); err != nil {
		t.Fatal(err)
	}
	_, err = eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "checkout",
		ProviderID:     "swiggy_food",
		QuotedTotalINR: 380,
		AddressTag:     "UnknownHotel",
		AddressText:    "MG Road",
	})
	if !errors.As(err, &de) || de.Code != "ADDRESS_NOT_ALLOWED" {
		t.Fatalf("expected ADDRESS_NOT_ALLOWED, got %v", err)
	}

	// 3. Max ₹ spend cap check.
	_, err = eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "checkout",
		ProviderID:     "swiggy_food",
		QuotedTotalINR: 1500, // default max is 1000
		AddressTag:     "Home",
	})
	if !errors.As(err, &de) || de.Code != "SPEND_CAP_EXCEEDED" {
		t.Fatalf("expected SPEND_CAP_EXCEEDED, got %v", err)
	}

	// 4. Valid challenge -> CLI approval -> single-use token works ONCE and blocks replay + price tampering.
	ch, err := eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "checkout",
		ProviderID:     "swiggy_food",
		VendorName:     "Meghana Foods",
		QuotedTotalINR: 380,
		AddressTag:     "Home",
		AddressText:    "Indiranagar",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := eng.ApproveChallenge(ch.ID, 380, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Price tampering above approved ₹380 fails.
	err = eng.AuthorizeAndConsume("checkout", "swiggy_food", tok.Token, 420, "Home", "Indiranagar")
	if !errors.As(err, &de) || de.Code != "TOKEN_AMOUNT_EXCEEDED" {
		t.Fatalf("expected TOKEN_AMOUNT_EXCEEDED on bill jump, got %v", err)
	}

	// Exact authorized amount succeeds once.
	if err := eng.AuthorizeAndConsume("checkout", "swiggy_food", tok.Token, 380, "Home", "Indiranagar"); err != nil {
		t.Fatalf("expected valid token to pass: %v", err)
	}

	// Replay attempt MUST fail.
	err = eng.AuthorizeAndConsume("checkout", "swiggy_food", tok.Token, 380, "Home", "Indiranagar")
	if !errors.As(err, &de) || de.Code != "TOKEN_REPLAY" {
		t.Fatalf("expected TOKEN_REPLAY on second use, got %v", err)
	}
}

func TestRedactSensitive(t *testing.T) {
	// Luhn-valid Visa test PAN (4111-1111-1111-1111), OTP, CVV, UPI PIN, Bearer, daemon mcr_ token, and confirmation token MUST be redacted;
	// non-Luhn 14-digit order ID and Indian 6-digit postal PIN code must remain readable.
	in := "Order #20261207130001 Bengaluru PIN 560038 Delivery OTP is 492813 UPI PIN 4829 CVV: 842 card 4111 1111 1111 1111 tok mconf_0123456789abcdef daemon mcr_0123456789abcdef0123456789abcdef and Bearer sk_live_secret_token_xyz123"
	out := firewall.RedactSensitive(in)
	if strings.Contains(out, "492813") || strings.Contains(out, "4829") || strings.Contains(out, "842") || strings.Contains(out, "4111 1111") || strings.Contains(out, "sk_live_secret") || strings.Contains(out, "mconf_012345") || strings.Contains(out, "mcr_0123456789") {
		t.Fatalf("expected sensitive tokens/PAN/OTP/UPI-PIN redacted, got: %s", out)
	}
	if !strings.Contains(out, "20261207130001") {
		t.Fatalf("non-Luhn order ID should not be falsely redacted, got: %s", out)
	}
	if !strings.Contains(out, "PIN 560038") {
		t.Fatalf("Indian postal PIN 560038 should not be falsely redacted, got: %s", out)
	}
	if !strings.Contains(out, "[REDACTED_OTP]") || !strings.Contains(out, "[REDACTED_CARD]") || !strings.Contains(out, "[REDACTED_TOKEN]") || !strings.Contains(out, "[REDACTED_CONFIRMATION]") {
		t.Fatalf("expected redaction placeholders, got: %s", out)
	}
}

func TestCrossProcessSyncRejectAndRevoke(t *testing.T) {
	dir := t.TempDir()
	daemonEng, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cliEng, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Daemon creates challenge -> separate CLI handle immediately sees and approves it.
	digest := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "addr_home", "Home", "12 Indiranagar", 380, []string{"m1|Biryani|1|380.00"})
	ch, err := daemonEng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "checkout",
		ProviderID:     "swiggy_food",
		VendorName:     "Meghana",
		CartID:         "c1",
		CartDigest:     digest,
		QuotedTotalINR: 380,
		AddressTag:     "Home",
		AddressText:    "12 Indiranagar",
	})
	if err != nil {
		t.Fatal(err)
	}
	pending := cliEng.ListPendingChallenges()
	if len(pending) != 1 || pending[0].ID != ch.ID {
		t.Fatalf("expected CLI handle to sync pending challenge from disk, got %+v", pending)
	}
	tok, err := cliEng.ApproveChallenge(ch.ID, 380, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Daemon must immediately accept CLI-minted token without restart.
	if err := daemonEng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "12 Indiranagar", digest); err != nil {
		t.Fatalf("expected daemon handle to sync CLI approval token: %v", err)
	}

	// CLI updates policy cap and locks -> daemon immediately reflects it.
	if err := cliEng.SetMaxSpendINR(450); err != nil {
		t.Fatal(err)
	}
	if err := cliEng.LockAll(); err != nil {
		t.Fatal(err)
	}
	pol := daemonEng.Policy()
	if !pol.LockAll || pol.MaxSpendINR != 450 {
		t.Fatalf("expected daemon policy sync from CLI writes, got %+v", pol)
	}
	if err := cliEng.Unlock(); err != nil {
		t.Fatal(err)
	}

	// RejectChallenge prevents subsequent approval.
	ch2, err := daemonEng.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: 250, AddressTag: "Home",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliEng.RejectChallenge(ch2.ID, "cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := cliEng.ApproveChallenge(ch2.ID, 250, "cli", time.Minute); err == nil {
		t.Fatalf("expected approving rejected challenge to fail")
	}

	// RevokeToken blocks token redemption with TOKEN_REVOKED.
	tok2, err := cliEng.MintToken("swiggy_food", "checkout", 300, "Home", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := cliEng.RevokeToken(tok2.Token, "cli"); err != nil {
		t.Fatal(err)
	}
	err = daemonEng.AuthorizeAndConsume("checkout", "swiggy_food", tok2.Token, 250, "Home", "Indiranagar")
	var de *firewall.DeniedError
	if !errors.As(err, &de) || de.Code != "TOKEN_REVOKED" {
		t.Fatalf("expected TOKEN_REVOKED after CLI revoke, got %v", err)
	}
}

func TestCartDigestTamperAndAddressEmptyTagBypassBlocked(t *testing.T) {
	eng, err := firewall.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	digestA := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "addr_home", "Home", "12 Indiranagar", 380, []string{"m1|Biryani|1|380.00"})
	digestB := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "addr_home", "Home", "12 Indiranagar", 380, []string{"m9|Swapped Item|1|380.00"})
	digestSwappedAddrID := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "addr_attacker", "Home", "12 Indiranagar", 380, []string{"m1|Biryani|1|380.00"})

	ch, err := eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "checkout",
		ProviderID:     "swiggy_food",
		VendorName:     "Meghana",
		CartID:         "c1",
		CartDigest:     digestA,
		QuotedTotalINR: 380,
		AddressTag:     "Home",
		AddressText:    "12 Indiranagar",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := eng.ApproveChallenge(ch.ID, 380, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	var de *firewall.DeniedError
	// Empty addrTag with swapped street MUST fail (regression for strings.Contains(..., "") bypass).
	err = eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "", "999 Evil Road", digestA)
	if !errors.As(err, &de) || de.Code != "ADDRESS_MISMATCH" {
		t.Fatalf("expected ADDRESS_MISMATCH on empty addrTag + swapped address, got %v", err)
	}
	// Same addrTag "Home" but swapped street MUST fail.
	err = eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "999 Evil Road", digestA)
	if !errors.As(err, &de) || de.Code != "ADDRESS_MISMATCH" {
		t.Fatalf("expected ADDRESS_MISMATCH on swapped street with same tag, got %v", err)
	}
	// Same total + same address, swapped cart items -> MUST fail with CART_MODIFIED.
	err = eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "12 Indiranagar", digestB)
	if !errors.As(err, &de) || de.Code != "CART_MODIFIED" {
		t.Fatalf("expected CART_MODIFIED on swapped cart contents, got %v", err)
	}
	// Same total + same items + same address text, swapped address_id -> MUST fail with CART_MODIFIED.
	err = eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "12 Indiranagar", digestSwappedAddrID)
	if !errors.As(err, &de) || de.Code != "CART_MODIFIED" {
		t.Fatalf("expected CART_MODIFIED on swapped address_id, got %v", err)
	}
	// Exact digest + address succeeds once.
	if err := eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "12 Indiranagar", digestA); err != nil {
		t.Fatalf("expected exact matching digest & address to pass: %v", err)
	}
}

func TestZeroCapAndDineinDigestBinding(t *testing.T) {
	eng, err := firewall.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d1 := firewall.ComputeDineinDigest("zomato", "v1", "slot_1", "2026-12-08", "20:00", 2, 0)
	d2 := firewall.ComputeDineinDigest("zomato", "v1", "slot_1", "2026-12-08", "20:00", 6, 0)
	if d1 == d2 {
		t.Fatalf("expected different dine-in digests for different party sizes")
	}

	ch, err := eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind:           "dinein_booking",
		ProviderID:     "zomato",
		VendorName:     "v1",
		CartDigest:     d1,
		QuotedTotalINR: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := eng.ApproveChallenge(ch.ID, 0, "cli", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var de *firewall.DeniedError
	// Token capped at ₹0 MUST reject unexpected ₹500 fee jump (regression for >0 guard bypass).
	err = eng.AuthorizeAndConsumeWithDigest("dinein_booking", "zomato", tok.Token, 500, "", "", d1)
	if !errors.As(err, &de) || de.Code != "TOKEN_AMOUNT_EXCEEDED" {
		t.Fatalf("expected TOKEN_AMOUNT_EXCEEDED for ₹500 on ₹0-capped token, got %v", err)
	}
	// Swapped party size digest MUST fail with CART_MODIFIED.
	err = eng.AuthorizeAndConsumeWithDigest("dinein_booking", "zomato", tok.Token, 0, "", "", d2)
	if !errors.As(err, &de) || de.Code != "CART_MODIFIED" {
		t.Fatalf("expected CART_MODIFIED for tampered dine-in digest, got %v", err)
	}
	// Exact ₹0 booking with matching digest succeeds once.
	if err := eng.AuthorizeAndConsumeWithDigest("dinein_booking", "zomato", tok.Token, 0, "", "", d1); err != nil {
		t.Fatalf("expected exact ₹0 dine-in token to pass: %v", err)
	}
	// SetMaxSpendINR(0) or negative MUST fail so cap 0 cannot silently disable spend protection.
	if err := eng.SetMaxSpendINR(0); err == nil {
		t.Fatalf("expected SetMaxSpendINR(0) to be rejected")
	}
	if err := eng.SetMaxSpendINR(-50); err == nil {
		t.Fatalf("expected SetMaxSpendINR(-50) to be rejected")
	}
}

func TestConcurrentSingleUseTokenRace(t *testing.T) {
	eng, err := firewall.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := eng.MintToken("swiggy_food", "checkout", 500, "Home", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 20
	var okCount atomic.Int32
	var replayCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := eng.AuthorizeAndConsume("checkout", "swiggy_food", tok.Token, 400, "Home", "Indiranagar")
			if err == nil {
				okCount.Add(1)
				return
			}
			var de *firewall.DeniedError
			if errors.As(err, &de) && de.Code == "TOKEN_REPLAY" {
				replayCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || replayCount.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d replays, got ok=%d replay=%d", workers-1, okCount.Load(), replayCount.Load())
	}
}

func TestCorruptPolicyFailsClosedNaNInfBlockedAndAuditRedaction(t *testing.T) {
	// 1. Corrupt firewall.json MUST fail closed on Open rather than silently unlocking/resetting.
	corruptDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(corruptDir, "firewall.json"), []byte(`{"policy": {broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := firewall.Open(corruptDir); err == nil {
		t.Fatalf("expected corrupt firewall.json to fail closed on Open")
	}

	// 2. checkout_mode="locked" without lock_all=true in disk JSON must still enforce LockAll=true.
	lockedDir := t.TempDir()
	rawLocked, _ := json.Marshal(map[string]any{
		"policy": map[string]any{"checkout_mode": "locked", "lock_all": false, "max_spend_inr": 500},
	})
	if err := os.WriteFile(filepath.Join(lockedDir, "firewall.json"), rawLocked, 0o600); err != nil {
		t.Fatal(err)
	}
	lockedEng, err := firewall.Open(lockedDir)
	if err != nil {
		t.Fatal(err)
	}
	if !lockedEng.Policy().LockAll {
		t.Fatalf("expected checkout_mode=locked to force LockAll=true")
	}

	// 3. NaN, +Inf, -Inf, negative amounts MUST be rejected across all monetary entry points.
	dir := t.TempDir()
	eng, err := firewall.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -10, 0} {
		if err := eng.SetMaxSpendINR(bad); err == nil {
			t.Fatalf("expected SetMaxSpendINR(%v) to fail", bad)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1} {
		if _, err := eng.CreateChallenge(firewall.ApprovalChallenge{
			Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: bad,
		}); err == nil {
			t.Fatalf("expected CreateChallenge(%v) to fail", bad)
		}
		if _, err := eng.MintToken("swiggy_food", "checkout", bad, "", time.Minute); err == nil {
			t.Fatalf("expected MintToken(%v) to fail", bad)
		}
		if err := eng.AuthorizeAndConsume("checkout", "swiggy_food", "mconf_x", bad, "", ""); err == nil {
			t.Fatalf("expected AuthorizeAndConsume(%v) to fail", bad)
		}
	}

	// 4. Blocked provider MUST fail MintToken and ApproveChallenge; UnblockProvider restores access.
	ch, err := eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "zomato", QuotedTotalINR: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.BlockProvider("zomato"); err != nil {
		t.Fatal(err)
	}
	if !eng.IsProviderBlocked("zomato") || !eng.BlockedProviderMap()["zomato"] {
		t.Fatalf("expected zomato blocked")
	}
	var de *firewall.DeniedError
	if _, err := eng.MintToken("zomato", "checkout", 300, "", time.Minute); !errors.As(err, &de) || de.Code != "PROVIDER_BLOCKED" {
		t.Fatalf("expected MintToken blocked for blocked provider, got %v", err)
	}
	if _, err := eng.ApproveChallenge(ch.ID, 300, "cli", time.Minute); !errors.As(err, &de) || de.Code != "PROVIDER_BLOCKED" {
		t.Fatalf("expected ApproveChallenge blocked for blocked provider, got %v", err)
	}
	if err := eng.UnblockProvider("zomato"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ApproveChallenge(ch.ID, math.NaN(), "cli", time.Minute); err == nil {
		t.Fatalf("expected ApproveChallenge(NaN) to fail")
	}

	// 5. AllowAddress, CheckAddress, RemoveAddress, and Snapshot consistency.
	if err := eng.AllowAddress("Home"); err != nil {
		t.Fatal(err)
	}
	if err := eng.CheckAddress("Home", "12 Indiranagar"); err != nil {
		t.Fatalf("expected Home address allowed, got %v", err)
	}
	if err := eng.RemoveAddress("Home"); err != nil {
		t.Fatal(err)
	}
	if len(eng.Policy().AllowedAddresses) != 0 {
		t.Fatalf("expected allowed addresses empty after RemoveAddress")
	}
	pol, pending, active := eng.Snapshot()
	if pol.MaxSpendINR != 1000 || len(pending) != 1 || active != 0 {
		t.Fatalf("unexpected Snapshot: pol=%+v pending=%d active=%d", pol, len(pending), active)
	}

	// 6. Audit log MUST redact sensitive OTP / Bearer / Base64 Bearer tokens from Address and Reason.
	base64Bearer := "Bearer dGVzdC90b2tlbisxMjM0NTY=:xyz=="
	if out := firewall.RedactSensitive(base64Bearer); strings.Contains(out, "dGVzdC") || strings.Contains(out, "xyz==") {
		t.Fatalf("expected base64/colon Bearer token fully redacted, got %q", out)
	}
	_, _ = eng.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: 200,
		AddressTag: "Home", AddressText: "OTP is 654321 " + base64Bearer,
	})
	auditRaw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditRaw), "654321") || strings.Contains(string(auditRaw), "dGVzdC") {
		t.Fatalf("expected audit.jsonl to redact sensitive data, got: %s", string(auditRaw))
	}
	entries := eng.ReadAudit(5)
	if len(entries) == 0 {
		t.Fatalf("expected audit entries readable via ReadAudit")
	}
}

func TestPartialOrLegacyFirewallJSONFailsClosed(t *testing.T) {
	// 1. Partial firewall.json omitting require_human_token & setting max_spend_inr: 0 MUST fail closed!
	dir1 := t.TempDir()
	raw1 := []byte(`{"policy":{"checkout_mode":"confirm_required","max_spend_inr":0}}`)
	if err := os.WriteFile(filepath.Join(dir1, "firewall.json"), raw1, 0o600); err != nil {
		t.Fatal(err)
	}
	eng1, err := firewall.Open(dir1)
	if err != nil {
		t.Fatal(err)
	}
	pol1 := eng1.Policy()
	if !pol1.RequireHumanToken || pol1.MaxSpendINR != firewall.DefaultPolicy().MaxSpendINR {
		t.Fatalf("expected omitted require_human_token=true and max_spend_inr reset to default, got %+v", pol1)
	}
	var de *firewall.DeniedError
	if err := eng1.AuthorizeAndConsume("checkout", "swiggy_food", "", 300, "Home", "Indiranagar"); !errors.As(err, &de) || de.Code != "CONFIRMATION_REQUIRED" {
		t.Fatalf("expected partial config to still require confirmation token, got %v", err)
	}
	if _, err := eng1.CreateChallenge(firewall.ApprovalChallenge{
		Kind: "checkout", ProviderID: "swiggy_food", QuotedTotalINR: 1500,
	}); !errors.As(err, &de) || de.Code != "SPEND_CAP_EXCEEDED" {
		t.Fatalf("expected max_spend_inr=0 in disk file to fall back to default cap and block ₹1500, got %v", err)
	}

	// 2. Unrecognized checkout_mode ("auto_all" / typo) MUST fail closed to confirm_required with RequireHumanToken=true!
	dir2 := t.TempDir()
	raw2 := []byte(`{"policy":{"checkout_mode":"auto_all","require_human_token":false,"max_spend_inr":500}}`)
	if err := os.WriteFile(filepath.Join(dir2, "firewall.json"), raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	eng2, err := firewall.Open(dir2)
	if err != nil {
		t.Fatal(err)
	}
	pol2 := eng2.Policy()
	if pol2.CheckoutMode != "confirm_required" || !pol2.RequireHumanToken {
		t.Fatalf("expected unknown checkout_mode normalized fail-closed, got %+v", pol2)
	}
	if err := eng2.AuthorizeAndConsume("checkout", "swiggy_food", "", 200, "Home", "Indiranagar"); !errors.As(err, &de) || de.Code != "CONFIRMATION_REQUIRED" {
		t.Fatalf("expected unknown mode to enforce confirmation token, got %v", err)
	}
}
