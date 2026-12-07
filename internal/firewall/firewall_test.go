package firewall_test

import (
	"errors"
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
	// Luhn-valid Visa test PAN (4111-1111-1111-1111), OTP, CVV, Bearer, and confirmation token MUST be redacted;
	// non-Luhn 14-digit order ID must remain readable.
	in := "Order #20261207130001 Delivery OTP is 492813 CVV: 842 card 4111 1111 1111 1111 tok mconf_0123456789abcdef and Bearer sk_live_secret_token_xyz123"
	out := firewall.RedactSensitive(in)
	if strings.Contains(out, "492813") || strings.Contains(out, "842") || strings.Contains(out, "4111 1111") || strings.Contains(out, "sk_live_secret") || strings.Contains(out, "mconf_012345") {
		t.Fatalf("expected sensitive tokens/PAN/OTP redacted, got: %s", out)
	}
	if !strings.Contains(out, "20261207130001") {
		t.Fatalf("non-Luhn order ID should not be falsely redacted, got: %s", out)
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
	digest := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "Home", "12 Indiranagar", 380, []string{"m1|Biryani|1|380.00"})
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
	digestA := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "Home", "12 Indiranagar", 380, []string{"m1|Biryani|1|380.00"})
	digestB := firewall.ComputeCartDigest("swiggy_food", "Meghana", "c1", "Home", "12 Indiranagar", 380, []string{"m9|Swapped Item|1|380.00"})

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
	// Exact digest + address succeeds once.
	if err := eng.AuthorizeAndConsumeWithDigest("checkout", "swiggy_food", tok.Token, 380, "Home", "12 Indiranagar", digestA); err != nil {
		t.Fatalf("expected exact matching digest & address to pass: %v", err)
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
