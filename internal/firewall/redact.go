package firewall

import (
	"regexp"
	"strings"
)

var (
	otpPhraseRe     = regexp.MustCompile(`(?i)\b(otp|verification\s*code|(?:upi|atm|card|debit|credit|wallet|security|m|t)[\s_-]*pin|passcode|cvv|cvc)\s*(?:is|:|=|-)?\s*([0-9]{3,8})\b`)
	bearerTokenRe   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}`)
	mercatConfirmRe = regexp.MustCompile(`\bmconf_[0-9a-fA-F]{12,}\b`)
	mercatDaemonRe  = regexp.MustCompile(`\bmcr_(?:ro_)?[0-9a-fA-F]{24,}\b`)
	cardPanCandRe   = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
)

// RedactSensitive scrubs verification OTPs, CVV/UPI PINs, Luhn-valid payment PANs, and raw bearer/confirmation/daemon tokens from untrusted merchant output.
// Preserves Indian postal PIN codes (e.g. "Bengaluru PIN 560038") and non-Luhn numeric order IDs.
func RedactSensitive(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	out := otpPhraseRe.ReplaceAllString(s, "$1 [REDACTED_OTP]")
	out = bearerTokenRe.ReplaceAllString(out, "Bearer [REDACTED_TOKEN]")
	out = mercatConfirmRe.ReplaceAllString(out, "[REDACTED_CONFIRMATION]")
	out = mercatDaemonRe.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = cardPanCandRe.ReplaceAllStringFunc(out, func(match string) string {
		digits := stripNonDigits(match)
		if len(digits) >= 13 && len(digits) <= 19 && passesLuhn(digits) {
			return "[REDACTED_CARD]"
		}
		return match
	})
	return out
}

func stripNonDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func passesLuhn(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
