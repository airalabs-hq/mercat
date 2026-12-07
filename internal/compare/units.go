package compare

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	multiPackRe = regexp.MustCompile(`(?i)(\d+)\s*[x×]\s*(\d+(?:\.\d+)?)\s*(kg|g|gm|gms|grams?|l|ltr|litre|liters?|ml|pcs?|pieces?|pack|units?|tablets?|caps?|eggs?)\b`)
	singleQtyRe = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s*(kg|g|gm|gms|grams?|l|ltr|litre|liters?|ml|pcs?|pieces?|pack|units?|tablets?|caps?|eggs?)\b`)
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
		if m := singleQtyRe.FindStringSubmatch(raw); len(m) == 3 {
			qty, _ := strconv.ParseFloat(m[1], 64)
			if qty > 0 {
				if spec, ok := toCanonical(qty, m[2], m[0]); ok {
					return spec, true
				}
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
	case u == "l" || u == "ltr" || strings.HasPrefix(u, "lit"):
		return UnitSpec{CanonicalQty: qty, CanonicalUnit: "L", DisplayPack: orig}, true
	case u == "ml":
		return UnitSpec{CanonicalQty: qty / 1000.0, CanonicalUnit: "L", DisplayPack: orig}, true
	case strings.HasPrefix(u, "pc") || strings.HasPrefix(u, "piece") || u == "pack" || strings.HasPrefix(u, "unit") || strings.HasPrefix(u, "egg") || strings.HasPrefix(u, "tab") || strings.HasPrefix(u, "cap"):
		return UnitSpec{CanonicalQty: qty, CanonicalUnit: "pc", DisplayPack: orig}, true
	default:
		return UnitSpec{}, false
	}
}
