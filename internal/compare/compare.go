package compare

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/airalabs-hq/mercat/internal/oauth"
	"github.com/airalabs-hq/mercat/internal/providers"
)

var relDaysRe = regexp.MustCompile(`(?i)\b(\d+)\s*days?\b`)

// CompareRequest specifies cross-platform comparison parameters.
type CompareRequest struct {
	Vertical  providers.Vertical `json:"vertical"`
	Query     string             `json:"query"`
	Items     []string           `json:"items,omitempty"` // optional multi-item grocery basket
	Area      string             `json:"area,omitempty"`
	Providers []string           `json:"providers,omitempty"`
	VegOnly   bool               `json:"veg_only,omitempty"`
	SortBy    string             `json:"sort_by,omitempty"` // landed_cost (default) | eta | rating | unit_price
	Limit     int                `json:"limit,omitempty"`
}

// OfferOption represents one provider's normalized entry inside a matched group.
type OfferOption struct {
	ProviderID    string  `json:"provider_id"`
	ProviderName  string  `json:"provider_name"`
	ItemID        string  `json:"item_id"`
	RestaurantID  string  `json:"restaurant_id,omitempty"`
	ItemName      string  `json:"item_name"`
	PackSize      string  `json:"pack_size,omitempty"`
	BasePriceINR  float64 `json:"base_price_inr"`
	DeliveryFee   float64 `json:"delivery_fee_inr"`
	PlatformFee   float64 `json:"platform_fee_inr"`
	PackagingFee  float64 `json:"packaging_fee_inr"`
	DiscountINR   float64 `json:"discount_inr"`
	Coupon        string  `json:"coupon,omitempty"`
	LandedCostINR float64 `json:"landed_cost_inr"`
	UnitPriceINR  float64 `json:"unit_price_inr,omitempty"`
	UnitLabel     string  `json:"unit_label,omitempty"`
	ETAMins       int     `json:"eta_mins,omitempty"`
	ETAText       string  `json:"eta_text,omitempty"`
	Rating        float64 `json:"rating,omitempty"`
	OfferSummary  string  `json:"offer_summary,omitempty"`
	Cancellation  float64 `json:"cancellation_fee_inr,omitempty"`
	CoverCharge   float64 `json:"cover_charge_inr,omitempty"`
	InStock       bool    `json:"in_stock"`
}

// ComparisonGroup clusters matched options for the same restaurant, SKU, or venue across providers.
type ComparisonGroup struct {
	Label       string        `json:"label"`
	Subtitle    string        `json:"subtitle,omitempty"`
	Best        OfferOption   `json:"best"`
	Options     []OfferOption `json:"options"`
	SavingsINR  float64       `json:"savings_inr,omitempty"`
	FastestETA  string        `json:"fastest_eta,omitempty"`
	CrossListed bool          `json:"cross_listed"`
}

// BasketSummary ranks full multi-item basket totals across grocery providers.
type BasketSummary struct {
	ProviderID    string   `json:"provider_id"`
	ProviderName  string   `json:"provider_name"`
	MatchedItems  int      `json:"matched_items"`
	RequestedCnt  int      `json:"requested_count"`
	SubtotalINR   float64  `json:"subtotal_inr"`
	FeesINR       float64  `json:"fees_inr"`
	DiscountINR   float64  `json:"discount_inr"`
	LandedTotal   float64  `json:"landed_total_inr"`
	ETAMins       int      `json:"eta_mins"`
	ETAText       string   `json:"eta_text,omitempty"`
	etaDays       int
	hasETADays    bool
	MissingItems  []string `json:"missing_items,omitempty"`
	LineSummaries []string `json:"line_summaries,omitempty"`
}

// CompareReport is the normalized cross-platform comparison output.
type CompareReport struct {
	Vertical      providers.Vertical `json:"vertical"`
	Query         string             `json:"query"`
	Area          string             `json:"area,omitempty"`
	SortBy        string             `json:"sort_by"`
	Groups        []ComparisonGroup  `json:"groups,omitempty"`
	Basket        []BasketSummary    `json:"basket,omitempty"`
	ProviderNotes map[string]string  `json:"provider_notes,omitempty"`
	RawTotalBytes int                `json:"raw_total_bytes"`
	Duration      time.Duration      `json:"duration"`
}

// Run executes parallel cross-platform search & normalization and computes landed cost / unit price / savings.
func Run(ctx context.Context, mgr *providers.Manager, req CompareRequest, blocked map[string]bool) (CompareReport, error) {
	start := time.Now()
	if req.Vertical == "" {
		req.Vertical = providers.VerticalFood
	}
	if req.SortBy == "" {
		req.SortBy = "landed_cost"
	}
	if req.Limit <= 0 {
		req.Limit = 10
	}

	targets := mgr.SelectProviders(ctx, req.Providers, req.Vertical, blocked, false)
	report := CompareReport{
		Vertical:      req.Vertical,
		Query:         req.Query,
		Area:          req.Area,
		SortBy:        req.SortBy,
		ProviderNotes: make(map[string]string),
	}
	if len(targets) == 0 {
		return report, fmt.Errorf("no enabled providers available for vertical %q", req.Vertical)
	}

	// Basket mode for multi-item list (grocery or shopping).
	if len(req.Items) > 0 && (req.Vertical == providers.VerticalGrocery || req.Vertical == providers.VerticalShopping || strings.TrimSpace(req.Query) == "") {
		const maxBasketItems = 20
		cleaned := make([]string, 0, len(req.Items))
		seen := make(map[string]bool, len(req.Items))
		for _, it := range req.Items {
			t := strings.TrimSpace(it)
			if t == "" {
				continue
			}
			key := strings.ToLower(t)
			if seen[key] {
				continue
			}
			seen[key] = true
			cleaned = append(cleaned, t)
			if len(cleaned) >= maxBasketItems {
				break
			}
		}
		if len(cleaned) == 0 {
			return report, errors.New("items[] contains no non-empty queries")
		}
		req.Items = cleaned
		return runBasketCompare(ctx, mgr, targets, req, report, start)
	}

	outcomes := mgr.FanOutSearch(ctx, targets, providers.SearchRequest{
		Vertical: req.Vertical,
		Query:    req.Query,
		Area:     req.Area,
		VegOnly:  req.VegOnly,
		Limit:    req.Limit,
	})

	var allOpts []OfferOption
	successProviders := 0
	for _, out := range outcomes {
		if out.Err != nil {
			report.ProviderNotes[out.ProviderID] = summarizeErr(out.Err)
			continue
		}
		successProviders++
		report.RawTotalBytes += out.Result.RawBytes
		if len(out.Result.Items) == 0 {
			report.ProviderNotes[out.ProviderID] = "0 matches"
			continue
		}
		report.ProviderNotes[out.ProviderID] = fmt.Sprintf("%d hits (%dms)", len(out.Result.Items), out.Result.Duration.Milliseconds())
		for _, item := range out.Result.Items {
			allOpts = append(allOpts, toOfferOption(item))
		}
	}

	if successProviders == 0 {
		report.Duration = time.Since(start)
		return report, fmt.Errorf("no connected providers succeeded for %s comparison (%v)", req.Vertical, formatNotes(report.ProviderNotes))
	}

	report.Groups = clusterAndRank(allOpts, req.SortBy, req.Limit)
	report.Duration = time.Since(start)
	return report, nil
}

func runBasketCompare(ctx context.Context, mgr *providers.Manager, targets []providers.Provider, req CompareRequest, report CompareReport, start time.Time) (CompareReport, error) {
	type hit struct {
		provider providers.ProviderMeta
		query    string
		item     *providers.SearchItem
		rawBytes int
		err      error
	}
	results := make([][]hit, len(targets))
	var wg sync.WaitGroup
	for ti, p := range targets {
		wg.Add(1)
		go func(tIdx int, prov providers.Provider) {
			defer wg.Done()
			meta := prov.Meta(ctx)
			row := make([]hit, len(req.Items))
			sem := make(chan struct{}, 4) // Bound per-provider concurrency to avoid upstream rate limits.
			var innerWG sync.WaitGroup
			for qi, q := range req.Items {
				innerWG.Add(1)
				go func(qIdx int, query string) {
					defer innerWG.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-ctx.Done():
						row[qIdx] = hit{provider: meta, query: query, err: ctx.Err()}
						return
					}
					sr, err := prov.Search(ctx, providers.SearchRequest{
						Vertical: req.Vertical,
						Query:    query,
						Area:     req.Area,
						VegOnly:  req.VegOnly,
						Limit:    3,
					})
					if err != nil {
						row[qIdx] = hit{provider: meta, query: query, err: err}
						return
					}
					var best *providers.SearchItem
					for idx := range sr.Items {
						cand := sr.Items[idx]
						if cand.InStock {
							best = &cand
							break
						}
					}
					if best == nil && len(sr.Items) > 0 {
						cand := sr.Items[0]
						best = &cand
					}
					row[qIdx] = hit{provider: meta, query: query, item: best, rawBytes: sr.RawBytes}
				}(qi, q)
			}
			innerWG.Wait()
			results[tIdx] = row
		}(ti, p)
	}
	wg.Wait()

	var summaries []BasketSummary
	successProviders := 0
	for ti, p := range targets {
		meta := p.Meta(ctx)
		row := results[ti]
		var firstErr error
		sum := BasketSummary{
			ProviderID:   meta.ID,
			ProviderName: meta.DisplayName,
			RequestedCnt: len(req.Items),
		}
		var maxDelivery, maxPlat, maxPack, bestDisc float64
		for _, h := range row {
			report.RawTotalBytes += h.rawBytes
			if h.err != nil {
				if firstErr == nil {
					firstErr = h.err
				}
				sum.MissingItems = append(sum.MissingItems, h.query)
				continue
			}
			if h.item == nil {
				sum.MissingItems = append(sum.MissingItems, h.query)
				continue
			}
			sum.MatchedItems++
			sum.SubtotalINR += h.item.PriceINR
			if h.item.DeliveryFee > maxDelivery {
				maxDelivery = h.item.DeliveryFee
			}
			if h.item.PlatformFee > maxPlat {
				maxPlat = h.item.PlatformFee
			}
			if h.item.PackagingFee > maxPack {
				maxPack = h.item.PackagingFee
			}
			if h.item.BestDiscount > bestDisc {
				bestDisc = h.item.BestDiscount
			}
			if h.item.ETAMins > sum.ETAMins {
				sum.ETAMins = h.item.ETAMins
			}
			if d, ok := parseDeliveryDays(h.item.ETAText); ok {
				if !sum.hasETADays || d > sum.etaDays {
					sum.hasETADays = true
					sum.etaDays = d
					sum.ETAText = h.item.ETAText
				}
			} else if sum.ETAText == "" && strings.TrimSpace(h.item.ETAText) != "" {
				sum.ETAText = h.item.ETAText
			}
			sum.LineSummaries = append(sum.LineSummaries, fmt.Sprintf("%s %s", h.item.Name, formatINRBrief(h.item.PriceINR)))
		}
		if sum.MatchedItems == 0 && firstErr != nil {
			report.ProviderNotes[meta.ID] = summarizeErr(firstErr)
			continue
		}
		successProviders++
		sum.SubtotalINR = round2(sum.SubtotalINR)
		sum.FeesINR = round2(maxDelivery + maxPlat + maxPack)
		sum.DiscountINR = round2(bestDisc)
		sum.LandedTotal = round2(math.Max(0, sum.SubtotalINR+sum.FeesINR-sum.DiscountINR))
		report.ProviderNotes[meta.ID] = fmt.Sprintf("%d/%d items", sum.MatchedItems, sum.RequestedCnt)
		summaries = append(summaries, sum)
	}

	if successProviders == 0 {
		report.Duration = time.Since(start)
		return report, fmt.Errorf("no connected %s providers succeeded (%v)", req.Vertical, formatNotes(report.ProviderNotes))
	}

	sort.SliceStable(summaries, func(i, j int) bool {
		if summaries[i].MatchedItems != summaries[j].MatchedItems {
			return summaries[i].MatchedItems > summaries[j].MatchedItems
		}
		if req.SortBy == "eta" {
			if summaries[i].ETAMins > 0 && summaries[j].ETAMins > 0 && summaries[i].ETAMins != summaries[j].ETAMins {
				return summaries[i].ETAMins < summaries[j].ETAMins
			}
			if summaries[i].hasETADays && summaries[j].hasETADays && summaries[i].etaDays != summaries[j].etaDays {
				return summaries[i].etaDays < summaries[j].etaDays
			}
			iHas := summaries[i].ETAMins > 0 || summaries[i].hasETADays
			jHas := summaries[j].ETAMins > 0 || summaries[j].hasETADays
			if iHas != jHas {
				return iHas
			}
		}
		return summaries[i].LandedTotal < summaries[j].LandedTotal
	})
	report.Basket = summaries
	report.Duration = time.Since(start)
	return report, nil
}

func toOfferOption(it providers.SearchItem) OfferOption {
	landed := it.LandedEstINR
	if landed == 0 && it.PriceINR > 0 {
		landed = round2(math.Max(0, it.PriceINR+it.DeliveryFee+it.PlatformFee+it.PackagingFee-it.BestDiscount))
	}
	opt := OfferOption{
		ProviderID:    it.ProviderID,
		ProviderName:  it.ProviderName,
		ItemID:        it.ID,
		RestaurantID:  it.RestaurantID,
		ItemName:      it.Name,
		PackSize:      it.PackSize,
		BasePriceINR:  round2(it.PriceINR),
		DeliveryFee:   round2(it.DeliveryFee),
		PlatformFee:   round2(it.PlatformFee),
		PackagingFee:  round2(it.PackagingFee),
		DiscountINR:   round2(it.BestDiscount),
		Coupon:        it.BestCoupon,
		LandedCostINR: round2(landed),
		ETAMins:       it.ETAMins,
		ETAText:       it.ETAText,
		Rating:        it.Rating,
		OfferSummary:  it.OfferSummary,
		Cancellation:  round2(it.Cancellation),
		CoverCharge:   round2(it.CoverCharge),
		InStock:       it.InStock,
	}
	if spec, ok := ParsePackUnit(it.PackSize, it.Name); ok {
		unitBase := it.PriceINR
		if unitBase == 0 {
			unitBase = landed
		}
		opt.UnitPriceINR, opt.UnitLabel = spec.UnitPrice(unitBase)
		if opt.PackSize == "" {
			opt.PackSize = spec.DisplayPack
		}
	}
	return opt
}

func clusterAndRank(opts []OfferOption, sortBy string, limit int) []ComparisonGroup {
	type cluster struct {
		label     string
		normKey   []string
		packSpec  *UnitSpec
		providers map[string]bool
		seenIDs   map[string]bool
		options   []OfferOption
	}
	var clusters []*cluster
	allowDiffPack := strings.EqualFold(strings.TrimSpace(sortBy), "unit_price")

	for _, opt := range opts {
		tokens := normalizeTitleTokens(opt.ItemName)
		var specPtr *UnitSpec
		if sp, ok := ParsePackUnit(opt.PackSize, opt.ItemName); ok {
			specCopy := sp
			specPtr = &specCopy
		}
		dedupeKey := opt.ProviderID + "|" + opt.ItemID + "|" + strings.ToLower(strings.TrimSpace(opt.ItemName))
		placed := false
		for _, cl := range clusters {
			if cl.seenIDs[dedupeKey] {
				placed = true
				break
			}
			// Never collapse two distinct items from the same provider into one comparison group.
			if cl.providers[opt.ProviderID] {
				continue
			}
			// Keep materially different pack sizes (e.g. 500ml vs 1L) separate unless comparing by unit_price.
			if !allowDiffPack && !compatiblePackSpec(cl.packSpec, specPtr) {
				continue
			}
			if tokenSimilarity(cl.normKey, tokens) >= 0.66 {
				cl.options = append(cl.options, opt)
				cl.providers[opt.ProviderID] = true
				cl.seenIDs[dedupeKey] = true
				placed = true
				break
			}
		}
		if !placed {
			clusters = append(clusters, &cluster{
				label:     opt.ItemName,
				normKey:   tokens,
				packSpec:  specPtr,
				providers: map[string]bool{opt.ProviderID: true},
				seenIDs:   map[string]bool{dedupeKey: true},
				options:   []OfferOption{opt},
			})
		}
	}

	groups := make([]ComparisonGroup, 0, len(clusters))
	for _, cl := range clusters {
		sortOptions(cl.options, sortBy)
		best := cl.options[0]
		provSeen := map[string]bool{}
		fastest := 0
		for _, o := range cl.options {
			provSeen[o.ProviderID] = true
			if o.ETAMins > 0 && (fastest == 0 || o.ETAMins < fastest) {
				fastest = o.ETAMins
			}
		}
		var savings float64
		if len(cl.options) >= 2 && best.LandedCostINR > 0 {
			var bestSpec *UnitSpec
			if sp, ok := ParsePackUnit(best.PackSize, best.ItemName); ok {
				cp := sp
				bestSpec = &cp
			}
			for _, other := range cl.options[1:] {
				if other.ProviderID != best.ProviderID && other.LandedCostINR > best.LandedCostINR {
					var otherSpec *UnitSpec
					if sp, ok := ParsePackUnit(other.PackSize, other.ItemName); ok {
						cp := sp
						otherSpec = &cp
					}
					if compatiblePackSpec(bestSpec, otherSpec) {
						savings = round2(other.LandedCostINR - best.LandedCostINR)
						break
					}
				}
			}
		}
		fastLabel := ""
		if fastest > 0 {
			fastLabel = fmt.Sprintf("%dm", fastest)
		}
		groups = append(groups, ComparisonGroup{
			Label:       cl.label,
			Best:        best,
			Options:     cl.options,
			SavingsINR:  savings,
			FastestETA:  fastLabel,
			CrossListed: len(provSeen) > 1,
		})
	}

	// Prioritize cross-platform matched groups first, then best metric.
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].CrossListed != groups[j].CrossListed {
			return groups[i].CrossListed
		}
		return optionLess(groups[i].Best, groups[j].Best, sortBy)
	})
	if limit > 0 && len(groups) > limit {
		groups = groups[:limit]
	}
	return groups
}

func sortOptions(opts []OfferOption, sortBy string) {
	sort.SliceStable(opts, func(i, j int) bool {
		return optionLess(opts[i], opts[j], sortBy)
	})
}

func optionLess(a, b OfferOption, sortBy string) bool {
	if a.InStock != b.InStock {
		return a.InStock
	}
	switch strings.ToLower(sortBy) {
	case "eta":
		if a.ETAMins > 0 && b.ETAMins > 0 && a.ETAMins != b.ETAMins {
			return a.ETAMins < b.ETAMins
		}
		da, oka := parseDeliveryDays(a.ETAText)
		db, okb := parseDeliveryDays(b.ETAText)
		if oka && okb && da != db {
			return da < db
		}
	case "rating":
		if a.Rating != b.Rating {
			return a.Rating > b.Rating
		}
	case "unit_price":
		if a.UnitPriceINR > 0 && b.UnitPriceINR > 0 && a.UnitPriceINR != b.UnitPriceINR {
			return a.UnitPriceINR < b.UnitPriceINR
		}
	}
	if a.LandedCostINR > 0 && b.LandedCostINR > 0 && a.LandedCostINR != b.LandedCostINR {
		return a.LandedCostINR < b.LandedCostINR
	}
	if a.BasePriceINR != b.BasePriceINR {
		return a.BasePriceINR < b.BasePriceINR
	}
	return a.ProviderID < b.ProviderID
}

var stopWords = map[string]bool{
	"the": true, "and": true, "pure": true, "veg": true, "fresh": true,
	"hotel": true, "restaurant": true, "co": true, "kitchen": true,
}

func normalizeTitleTokens(s string) []string {
	// Strip pack sizes before similarity clustering so "Amul Butter 500 g" matches "Amul Butter 500g",
	// and unit_price mode can compare 500ml vs 1L (compatiblePackSpec guards non-unit_price modes).
	stripped := multiPackRe.ReplaceAllString(s, " ")
	stripped = singleQtyRe.ReplaceAllString(stripped, " ")
	clean := strings.ToLower(stripped)
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			w := cur.String()
			cur.Reset()
			if !stopWords[w] {
				tokens = append(tokens, w)
			}
		}
	}
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

func tokenSimilarity(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	setA := make(map[string]bool, len(a))
	for _, t := range a {
		setA[t] = true
	}
	inter := 0
	unionSet := make(map[string]bool, len(a)+len(b))
	for _, t := range a {
		unionSet[t] = true
	}
	for _, t := range b {
		unionSet[t] = true
		if setA[t] {
			inter++
		}
	}
	if len(unionSet) == 0 {
		return 0
	}
	return float64(inter) / float64(len(unionSet))
}

func summarizeErr(err error) string {
	var authErr *oauth.AuthRequiredError
	if errors.As(err, &authErr) {
		if h := strings.TrimSpace(authErr.Hint); h != "" {
			return "auth_required (" + h + ")"
		}
		return "auth_required (call mercat_status(connect=\"" + authErr.ProviderID + "\") or run `mercat connect " + authErr.ProviderID + "`)"
	}
	if errors.Is(err, providers.ErrAdapterNotConfigured) {
		return "not_configured (pluggable adapter slot)"
	}
	return err.Error()
}

func formatNotes(m map[string]string) string {
	parts := make([]string, 0, len(m))
	for k, v := range m {
		parts = append(parts, k+": "+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

func compatiblePackSpec(a, b *UnitSpec) bool {
	if a == nil || b == nil {
		return true
	}
	if a.CanonicalUnit != b.CanonicalUnit {
		return false
	}
	if a.CanonicalQty <= 0 || b.CanonicalQty <= 0 {
		return true
	}
	ratio := a.CanonicalQty / b.CanonicalQty
	if ratio < 1 {
		ratio = 1 / ratio
	}
	return ratio <= 1.25
}

func parseDeliveryDays(etaText string) (int, bool) {
	low := strings.ToLower(strings.TrimSpace(etaText))
	if low == "" {
		return 0, false
	}
	if strings.Contains(low, "today") || strings.Contains(low, "same day") || strings.Contains(low, "same-day") {
		return 0, true
	}
	if strings.Contains(low, "tomorrow") || strings.Contains(low, "next day") || strings.Contains(low, "next-day") {
		return 1, true
	}
	if m := relDaysRe.FindStringSubmatch(low); len(m) >= 2 {
		if d, err := strconv.Atoi(m[1]); err == nil && d >= 0 {
			return d, true
		}
	}
	return 0, false
}

func formatINRBrief(v float64) string {
	rounded := round2(v)
	if math.Abs(rounded-math.Round(rounded)) < 0.005 {
		return fmt.Sprintf("₹%.0f", rounded)
	}
	return fmt.Sprintf("₹%.2f", rounded)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
