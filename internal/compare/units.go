package compare

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	multiPackRe = regexp.MustCompile(`(?i)(\d+)\s*[x×]\s*(\d+(?:\.\d+)?)\s*(kg|g|gm|gms|grams?|l|ltrs?|litres?|liters?|ml|pcs?|pieces?|packs?|units?|tablets?|caps?|eggs?)\b`)
	packOfRe    = regexp.MustCompile(`(?i)\b(?:pack|set|box)\s+of\s+(\d+)\b`)
	singleQtyRe = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s*(kg|g|gm|gms|grams?|l|ltrs?|litres?|liters?|ml|pcs?|pieces?|packs?|units?|tablets?|caps?|eggs?)\b`)
)

// UnitSpec represents a parsed canonical quantity and unit ("kg", "L", or "pc").
type UnitSpec struct {
	CanonicalQty  float64
	CanonicalUnit string // "kg", "L", "pc"
	DisplayPack   string
}

// UnitPrice computes ₹ per canonical unit (e.g. ₹56.00/L) if quantity > 0.
func (u UnitSpec) UnitPrice(priceINR float64) (float64, string) {
	if u.CanonicalQty <= 0 || priceINR <= 0 || u.CanonicalUnit == "" {
		return 0, ""
	}
	perUnit := math.Round((priceINR/u.CanonicalQty)*100) / 100
	return perUnit, fmt.Sprintf("₹%.2f/%s", perUnit, u.CanonicalUnit)
}

// isWirelessGenToken returns true for mobile-network labels like "5G", "4G", "3G", "2G", "6G"
// so smartphones and routers are never misclassified as 5-gram grocery packs.
func isWirelessGenToken(orig string, qty float64, unitRaw string) bool {
	if unitRaw != "G" {
		return false
	}
	if strings.ContainsAny(orig, " \t") {
		return false
	}
	return qty >= 2 && qty <= 6 && qty == math.Trunc(qty)
}

// stripPackTokens strips pack-size expressions from a title for cross-platform clustering
// while preserving wireless generation tokens like "5G" and "4G".
func stripPackTokens(s string) string {
	stripped := multiPackRe.ReplaceAllString(s, " ")
	stripped = packOfRe.ReplaceAllString(stripped, " ")
	stripped = singleQtyRe.ReplaceAllStringFunc(stripped, func(match string) string {
		m := singleQtyRe.FindStringSubmatch(match)
		if len(m) == 3 {
			qty, _ := strconv.ParseFloat(m[1], 64)
			if isWirelessGenToken(m[0], qty, m[2]) {
				return match
			}
		}
		return " "
	})
	return stripped
}

// ParsePackUnit extracts canonical quantity/unit from explicit pack text or product name.
func ParsePackUnit(packSize, name string) (UnitSpec, bool) {
	candidates := []string{strings.TrimSpace(packSize), strings.TrimSpace(name)}
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		if m := multiPackRe.FindStringSubmatch(raw); len(m) == 4 {
			mult, _ := strconv.ParseFloat(m[1], 64)
			qty, _ := strconv.ParseFloat(m[2], 64)
			if mult > 0 && qty > 0 {
				if spec, ok := toCanonical(mult*qty, m[3], m[0]); ok {
					return spec, true
				}
			}
		}
		if m := packOfRe.FindStringSubmatch(raw); len(m) == 2 {
			qty, _ := strconv.ParseFloat(m[1], 64)
			if qty > 0 {
				return UnitSpec{CanonicalQty: qty, CanonicalUnit: "pc", DisplayPack: m[0]}, true
			}
		}
		for _, m := range singleQtyRe.FindAllStringSubmatch(raw, -1) {
			if len(m) != 3 {
				continue
			}
			qty, _ := strconv.ParseFloat(m[1], 64)
			if qty <= 0 || isWirelessGenToken(m[0], qty, m[2]) {
				continue
			}
			if spec, ok := toCanonical(qty, m[2], m[0]); ok {
				return spec, true
			}
		}
	}
	return UnitSpec{}, false
}

func toCanonical(qty float64, unitRaw, orig string) (UnitSpec, bool) {
	u := strings.ToLower(strings.TrimSpace(unitRaw))
	switch {
	case u == "kg":
		return UnitSpec{CanonicalQty: qty, CanonicalUnit: "kg", DisplayPack: orig}, true
	case u == "g" || u == "gm" || u == "gms" || strings.HasPrefix(u, "gram"):
		return UnitSpec{CanonicalQty: qty / 1000.0, CanonicalUnit: "kg", DisplayPack: orig}, true
	case u == "l" || strings.HasPrefix(u, "ltr") || strings.HasPrefix(u, "lit"):
		return UnitSpec{CanonicalQty: qty, CanonicalUnit: "L", DisplayPack: orig}, true
	case u == "ml":
		return UnitSpec{CanonicalQty: qty / 1000.0, CanonicalUnit: "L", DisplayPack: orig}, true
	case strings.HasPrefix(u, "pc") || strings.HasPrefix(u, "piece") || strings.HasPrefix(u, "pack") || strings.HasPrefix(u, "unit") || strings.HasPrefix(u, "egg") || strings.HasPrefix(u, "tab") || strings.HasPrefix(u, "cap"):
		return UnitSpec{CanonicalQty: qty, CanonicalUnit: "pc", DisplayPack: orig}, true
	default:
		return UnitSpec{}, false
	}
}
