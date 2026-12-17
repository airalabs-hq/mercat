package compact

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"

	"github.com/airalabs-hq/mercat/internal/compare"
	"github.com/airalabs-hq/mercat/internal/firewall"
	"github.com/airalabs-hq/mercat/internal/providers"
)

var safeTextReplacer = strings.NewReplacer(
	"\r", " ",
	"\n", " ",
	"<", "[",
	">", "]",
)

// FormatINR formats rupee values concisely without unnecessary trailing .00.
func FormatINR(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "₹0"
	}
	rounded := math.Round(v*100) / 100
	if math.Abs(rounded-math.Round(rounded)) < 0.005 {
		return fmt.Sprintf("₹%.0f", rounded)
	}
	return fmt.Sprintf("₹%.2f", rounded)
}

func safeText(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	// Neutralize newlines and angle brackets so untrusted vendor strings can never break out of <mercat_vendor_data>.
	return firewall.RedactSensitive(safeTextReplacer.Replace(trimmed))
}

func vegTag(v *bool) string {
	if v == nil {
		return ""
	}
	if *v {
		return "[V]"
	}
	return "[NV]"
}

// FormatStatus formats provider connections, discovered tools, and firewall state concisely.
func FormatStatus(metas []providers.ProviderMeta, pol firewall.Policy, mode string, activeTokens, pending int) string {
	var b strings.Builder
	conn := 0
	totalTools := 0
	for _, m := range metas {
		if m.State == providers.StateConnected {
			conn++
		}
		totalTools += m.DiscoveredTools
	}
	fmt.Fprintf(&b, "MERCAT | mode=%s | providers=%d/%d ready | cached_upstream_tools=%d | firewall=%s cap=%s active_tokens=%d pending=%d\n",
		mode, conn, len(metas), totalTools, pol.CheckoutMode, FormatINR(pol.MaxSpendINR), activeTokens, pending)
	if len(pol.AllowedAddresses) > 0 {
		fmt.Fprintf(&b, "Allowed addresses: %s\n", strings.Join(pol.AllowedAddresses, ", "))
	}
	if len(pol.BlockedProviders) > 0 {
		fmt.Fprintf(&b, "Blocked providers: %s\n", strings.Join(pol.BlockedProviders, ", "))
	}
	b.WriteString("Providers:\n")
	for _, m := range metas {
		verts := make([]string, len(m.Verticals))
		for i, v := range m.Verticals {
			verts[i] = string(v)
		}
		fmt.Fprintf(&b, "- %-16s | %-13s | tools=%-2d | [%s] | %s\n",
			m.ID, string(m.State), m.DiscoveredTools, strings.Join(verts, ","), safeText(m.Note))
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatSearch renders normalized search results cleanly inside <mercat_vendor_data>.
func FormatSearch(vertical providers.Vertical, query string, outcomes []providers.ProviderSearchOutcome) string {
	var b strings.Builder
	var notes []string
	var totalHits, rawBytes int
	for _, o := range outcomes {
		if o.Err != nil {
			notes = append(notes, fmt.Sprintf("%s=%s", o.ProviderID, safeText(o.Err.Error())))
			continue
		}
		totalHits += len(o.Result.Items)
		rawBytes += o.Result.RawBytes
		notes = append(notes, fmt.Sprintf("%s=%d", o.ProviderID, len(o.Result.Items)))
	}
	fmt.Fprintf(&b, "SEARCH %s %q | hits=%d\n<mercat_vendor_data>\n", vertical, safeText(query), totalHits)
	if len(notes) > 0 {
		fmt.Fprintf(&b, "Sources: %s\n", strings.Join(notes, " "))
	}
	for _, o := range outcomes {
		if o.Err != nil {
			continue
		}
		for _, it := range o.Result.Items {
			var parts []string
			parts = append(parts, fmt.Sprintf("[%s]", it.ProviderID))
			if vt := vegTag(it.Veg); vt != "" {
				parts = append(parts, vt)
			}
			parts = append(parts, safeText(it.Name))
			if it.PackSize != "" {
				parts = append(parts, "("+safeText(it.PackSize)+")")
			}
			if it.PriceINR > 0 {
				parts = append(parts, FormatINR(it.PriceINR))
			}
			if it.LandedEstINR > 0 && math.Abs(it.LandedEstINR-it.PriceINR) >= 1 {
				parts = append(parts, "landed:"+FormatINR(it.LandedEstINR))
			}
			if it.ETAMins > 0 {
				parts = append(parts, fmt.Sprintf("%dm", it.ETAMins))
			} else if it.ETAText != "" {
				parts = append(parts, safeText(it.ETAText))
			}
			if it.Rating > 0 {
				parts = append(parts, fmt.Sprintf("%.1f★", it.Rating))
			}
			if it.OfferSummary != "" {
				parts = append(parts, safeText(it.OfferSummary))
			}
			if it.ID != "" {
				parts = append(parts, "id:"+safeText(it.ID))
			}
			if !it.InStock {
				parts = append(parts, "[OOS]")
			}
			b.WriteString("- " + strings.Join(parts, " | ") + "\n")
		}
	}
	b.WriteString("</mercat_vendor_data>")
	return b.String()
}

// FormatCompare renders cross-platform landed-cost, unit-price, and ETA comparison concisely.
func FormatCompare(rep compare.CompareReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "COMPARE %s | sort=%s | %dms", rep.Vertical, rep.SortBy, rep.Duration.Milliseconds())
	if rep.Query != "" {
		fmt.Fprintf(&b, " | q=%q", rep.Query)
	}
	if rep.Area != "" {
		fmt.Fprintf(&b, " | area=%q", rep.Area)
	}
	b.WriteByte('\n')

	if len(rep.ProviderNotes) > 0 {
		keys := make([]string, 0, len(rep.ProviderNotes))
		for k := range rep.ProviderNotes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		notes := make([]string, 0, len(keys))
		for _, k := range keys {
			notes = append(notes, safeText(k)+":"+safeText(rep.ProviderNotes[k]))
		}
		b.WriteString("<mercat_vendor_data>\n")
		fmt.Fprintf(&b, "Sources: %s\n", strings.Join(notes, " | "))
	} else {
		b.WriteString("<mercat_vendor_data>\n")
	}
	if len(rep.Basket) > 0 {
		b.WriteString("Basket comparison:\n")
		for i, bs := range rep.Basket {
			eta := ""
			if bs.ETAMins > 0 {
				eta = fmt.Sprintf(" | %dm", bs.ETAMins)
			} else if bs.ETAText != "" {
				eta = " | " + safeText(bs.ETAText)
			}
			saveStr := ""
			if i == 0 && len(rep.Basket) > 1 && rep.Basket[1].MatchedItems == bs.MatchedItems && rep.Basket[1].LandedTotal > bs.LandedTotal {
				saveStr = fmt.Sprintf(" | BEST (save %s)", FormatINR(rep.Basket[1].LandedTotal-bs.LandedTotal))
			}
			fmt.Fprintf(&b, "%d. %-16s | %d/%d items | sub=%s fees=%s disc=-%s | landed=%s%s%s\n",
				i+1, bs.ProviderID, bs.MatchedItems, bs.RequestedCnt,
				FormatINR(bs.SubtotalINR), FormatINR(bs.FeesINR), FormatINR(bs.DiscountINR),
				FormatINR(bs.LandedTotal), eta, saveStr)
			if len(bs.LineSummaries) > 0 {
				fmt.Fprintf(&b, "   items: %s\n", safeText(strings.Join(bs.LineSummaries, ", ")))
			}
			if len(bs.MissingItems) > 0 {
				fmt.Fprintf(&b, "   missing: %s\n", safeText(strings.Join(bs.MissingItems, ", ")))
			}
		}
		b.WriteString("</mercat_vendor_data>")
		return b.String()
	}

	if len(rep.Groups) == 0 {
		b.WriteString("No matching items found.\n</mercat_vendor_data>")
		return b.String()
	}

	for idx, g := range rep.Groups {
		header := fmt.Sprintf("%d. %s", idx+1, safeText(g.Label))
		if g.SavingsINR > 0 {
			header += fmt.Sprintf(" -> BEST: %s @ %s (save %s)", g.Best.ProviderID, FormatINR(g.Best.LandedCostINR), FormatINR(g.SavingsINR))
		} else {
			header += fmt.Sprintf(" -> BEST: %s @ %s", g.Best.ProviderID, FormatINR(g.Best.LandedCostINR))
		}
		if g.FastestETA != "" {
			header += " | fastest:" + g.FastestETA
		}
		b.WriteString(header + "\n")
		for _, opt := range g.Options {
			fees := opt.DeliveryFee + opt.PlatformFee + opt.PackagingFee
			line := fmt.Sprintf("   - %-16s | base=%s fees=%s disc=-%s | landed=%s",
				opt.ProviderID, FormatINR(opt.BasePriceINR), FormatINR(fees), FormatINR(opt.DiscountINR), FormatINR(opt.LandedCostINR))
			if opt.UnitLabel != "" {
				line += " (" + opt.UnitLabel + ")"
			}
			if opt.ETAMins > 0 {
				line += fmt.Sprintf(" | %dm", opt.ETAMins)
			} else if opt.ETAText != "" {
				line += " | " + safeText(opt.ETAText)
			}
			if opt.Rating > 0 {
				line += fmt.Sprintf(" | %.1f★", opt.Rating)
			}
			if opt.Coupon != "" {
				line += " | code:" + safeText(opt.Coupon)
			}
			if opt.Cancellation > 0 {
				line += " | cancel_fee:" + FormatINR(opt.Cancellation)
			}
			if opt.ItemID != "" {
				line += " | id:" + safeText(opt.ItemID)
			}
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("</mercat_vendor_data>")
	return b.String()
}

// FormatMenu renders normalized restaurant menu or catalog items compactly.
func FormatMenu(m providers.MenuResult) string {
	var b strings.Builder
	title := m.RestaurantName
	if title == "" {
		title = m.RestaurantID
	}
	fmt.Fprintf(&b, "MENU [%s] | %d items\n<mercat_vendor_data>\n", m.ProviderID, len(m.Items))
	fmt.Fprintf(&b, "Vendor: %s", safeText(title))
	if m.Area != "" {
		fmt.Fprintf(&b, " (%s)", safeText(m.Area))
	}
	if m.ETAMins > 0 {
		fmt.Fprintf(&b, " | %dm", m.ETAMins)
	}
	b.WriteByte('\n')
	for _, it := range m.Items {
		prefix := "- "
		if vt := vegTag(it.Veg); vt != "" {
			prefix += vt + " "
		}
		line := fmt.Sprintf("%s%s | %s", prefix, safeText(it.Name), FormatINR(it.PriceINR))
		if it.PackSize != "" {
			line += " (" + safeText(it.PackSize) + ")"
		}
		if it.Bestseller {
			line += " | bestseller"
		}
		if !it.InStock {
			line += " | [OOS]"
		}
		if it.Description != "" {
			line += " | " + safeText(it.Description)
		}
		if it.ID != "" {
			line += " | id:" + safeText(it.ID)
		}
		b.WriteString(strings.TrimSpace(line) + "\n")
	}
	b.WriteString("</mercat_vendor_data>")
	return b.String()
}

// FormatCart renders a compact bill breakdown and line items.
func FormatCart(c providers.CartSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CART [%s]\n<mercat_vendor_data>\n", c.ProviderID)
	fmt.Fprintf(&b, "Vendor: %s", safeText(c.RestaurantName))
	if c.CartID != "" {
		fmt.Fprintf(&b, " (cart:%s)", safeText(c.CartID))
	}
	if c.ETAMins > 0 {
		fmt.Fprintf(&b, " | %dm", c.ETAMins)
	}
	b.WriteByte('\n')
	if c.AddressTag != "" || c.AddressText != "" {
		fmt.Fprintf(&b, "Deliver to: %s %s\n", safeText(c.AddressTag), safeText(c.AddressText))
	}
	if len(c.Items) == 0 {
		b.WriteString("(empty cart)\n")
	} else {
		for _, ln := range c.Items {
			fmt.Fprintf(&b, "- %dx %s = %s (id:%s)\n", ln.Qty, safeText(ln.Name), FormatINR(ln.TotalINR), safeText(ln.ItemID))
		}
	}
	fmt.Fprintf(&b, "Bill: items=%s del=%s pack=%s plat=%s tax=%s disc=-%s",
		FormatINR(c.ItemTotalINR), FormatINR(c.DeliveryFeeINR), FormatINR(c.PackagingINR),
		FormatINR(c.PlatformFeeINR), FormatINR(c.TaxINR), FormatINR(c.DiscountINR))
	if c.CouponApplied != "" {
		fmt.Fprintf(&b, " (%s)", safeText(c.CouponApplied))
	}
	fmt.Fprintf(&b, " -> TOTAL=%s\n</mercat_vendor_data>", FormatINR(c.TotalINR))
	return b.String()
}

// FormatDineinSlots formats dining availability & offer discounts cleanly.
func FormatDineinSlots(slots []providers.DineinSlot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "DINEIN SLOTS (%d)\n<mercat_vendor_data>\n", len(slots))
	for _, s := range slots {
		feeNote := "free_cancel"
		if s.CancellationFeeINR > 0 || s.CoverChargeINR > 0 {
			feeNote = fmt.Sprintf("cover=%s cancel_fee=%s (FIREWALL_TOKEN_REQ)", FormatINR(s.CoverChargeINR), FormatINR(s.CancellationFeeINR))
		}
		fmt.Fprintf(&b, "- [%s] %s | %s %s | offer:%s | %s | slot:%s\n",
			s.ProviderID, safeText(s.VenueName), safeText(s.Date), safeText(s.Time), safeText(s.DiscountLabel), feeNote, safeText(s.SlotID))
	}
	b.WriteString("</mercat_vendor_data>")
	return b.String()
}

// FormatDineinBooked formats a confirmed reservation.
func FormatDineinBooked(r providers.DineinBookResult) string {
	return fmt.Sprintf("BOOKED [%s]\n<mercat_vendor_data>\n%s | id:%s | %s %s | party:%d | status:%s | offer:%s | cover:%s\n</mercat_vendor_data>",
		r.ProviderID, safeText(r.VenueName), safeText(r.BookingID), safeText(r.Date), safeText(r.Time), r.PartySize, safeText(r.Status),
		safeText(r.OfferApplied), FormatINR(r.CoverChargeINR))
}

// FormatCheckoutChallenge formats the Phase-1 firewall preview & approval command / ACP metadata.
func FormatCheckoutChallenge(ch firewall.ApprovalChallenge, c providers.CartSummary) string {
	var b strings.Builder
	b.WriteString(FormatCart(c))
	fmt.Fprintf(&b, "\n\nAPPROVAL REQUIRED (Firewall Safe-by-Default)\n")
	fmt.Fprintf(&b, "Challenge: %s | Provider: %s | Total: %s | Expires: %s",
		ch.ID, ch.ProviderID, FormatINR(ch.QuotedTotalINR), ch.ExpiresAt.Format("15:04:05 UTC"))
	if ch.AddressID != "" {
		fmt.Fprintf(&b, " | AddressID: %s", safeText(ch.AddressID))
	}
	if ch.CartDigest != "" {
		fmt.Fprintf(&b, " | Pin: %s", ch.CartDigest)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Terminal approve: mercat firewall approve %s --max %.0f\n", ch.ID, math.Ceil(ch.QuotedTotalINR))
	if ch.AddressID != "" {
		fmt.Fprintf(&b, "Then call: mercat_checkout(action=\"place\", provider=%q, address_id=%q, confirmation_token=\"<token>\", quoted_total_inr=%.2f)",
			ch.ProviderID, safeText(ch.AddressID), ch.QuotedTotalINR)
	} else {
		fmt.Fprintf(&b, "Then call: mercat_checkout(action=\"place\", provider=%q, confirmation_token=\"<token>\", quoted_total_inr=%.2f)",
			ch.ProviderID, ch.QuotedTotalINR)
	}
	return b.String()
}

// FormatCheckoutReceipt formats a live placed order confirmation.
func FormatCheckoutReceipt(r providers.CheckoutReceipt) string {
	eta := ""
	if r.ETAMins > 0 {
		eta = fmt.Sprintf(" | eta:%dm", r.ETAMins)
	}
	return fmt.Sprintf("ORDER PLACED [%s]\n<mercat_vendor_data>\nid:%s | status:%s | total:%s%s | addr:%s\n</mercat_vendor_data>",
		r.ProviderID, safeText(r.OrderID), safeText(r.Status), FormatINR(r.TotalINR), eta, safeText(r.AddressText))
}

// FormatOrders formats order/booking history concisely.
func FormatOrders(orders []providers.OrderSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ORDERS (%d)\n<mercat_vendor_data>\n", len(orders))
	for _, o := range orders {
		eta := ""
		if o.ETAMins > 0 {
			eta = fmt.Sprintf(" | eta:%dm", o.ETAMins)
		}
		fmt.Fprintf(&b, "- [%s/%s] %s | %s | %s%s | %s | id:%s\n",
			o.ProviderID, o.Vertical, safeText(o.VendorName), safeText(o.Status), FormatINR(o.TotalINR), eta, safeText(o.ItemsBrief), safeText(o.OrderID))
	}
	b.WriteString("</mercat_vendor_data>")
	return b.String()
}

// FormatFirewall formats the current firewall rules & pending approvals.
func FormatFirewall(pol firewall.Policy, pending []firewall.ApprovalChallenge, activeTokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FIREWALL | mode=%s | lock_all=%v | require_token=%v | max_spend=%s | ttl=%ds | active_tokens=%d\n",
		pol.CheckoutMode, pol.LockAll, pol.RequireHumanToken, FormatINR(pol.MaxSpendINR), pol.TokenTTLSeconds, activeTokens)
	if len(pol.AllowedAddresses) > 0 {
		fmt.Fprintf(&b, "Allowed addresses: %s\n", strings.Join(pol.AllowedAddresses, ", "))
	} else {
		b.WriteString("Allowed addresses: (any saved address)\n")
	}
	if len(pol.BlockedProviders) > 0 {
		fmt.Fprintf(&b, "Blocked providers: %s\n", strings.Join(pol.BlockedProviders, ", "))
	}
	if len(pending) > 0 {
		fmt.Fprintf(&b, "Pending challenges (%d):\n", len(pending))
		for _, ch := range pending {
			fmt.Fprintf(&b, "- %s | %s | %s | %s | expires %s\n", ch.ID, ch.Kind, ch.ProviderID, FormatINR(ch.QuotedTotalINR), ch.ExpiresAt.Format("15:04:05"))
		}
	}
	b.WriteString("Note: Unlocking, raising max_spend, editing allowlist addresses, and minting approval tokens are CLI/ACP-only.")
	return b.String()
}

// EstimateTokens computes a deterministic BPE-calibrated token count for English + JSON/INR payloads.
// Tested against cl100k/o200k characteristics (~3.6 chars/token on dense JSON, ~4.0 chars/token on prose).
func EstimateTokens(s string) int {
	if len(s) == 0 {
		return 0
	}
	tokens := 0
	inWord := false
	wordLen := 0
	flushWord := func() {
		if wordLen > 0 {
			tokens += (wordLen + 3) / 4
			wordLen = 0
		}
		inWord = false
	}
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			flushWord()
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			inWord = true
			wordLen++
		default:
			if inWord {
				flushWord()
			}
			// Punctuation / JSON delimiters / currency symbols typically map to 1 token (pairs occasionally merge).
			tokens++
		}
	}
	flushWord()
	return tokens
}
