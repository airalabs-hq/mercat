package firewall

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/airalabs-hq/mercat/internal/filelock"
)

// Policy controls mercat's SAFE-BY-DEFAULT spend, address, and confirmation guardrails.
type Policy struct {
	CheckoutMode            string    `json:"checkout_mode"` // "confirm_required" (default) | "locked"
	LockAll                 bool      `json:"lock_all"`
	RequireHumanToken       bool      `json:"require_human_token"`
	MaxSpendINR             float64   `json:"max_spend_inr"`
	TokenTTLSeconds         int       `json:"token_ttl_seconds"`
	AllowedAddresses        []string  `json:"allowed_addresses,omitempty"`
	RequireAddressAllowlist bool      `json:"require_address_allowlist"`
	BlockedProviders        []string  `json:"blocked_providers,omitempty"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// DefaultPolicy returns the safe-by-default firewall configuration.
func DefaultPolicy() Policy {
	return Policy{
		CheckoutMode:      "confirm_required",
		LockAll:           false,
		RequireHumanToken: true,
		MaxSpendINR:       1000,
		TokenTTLSeconds:   180,
	}
}

// ApprovalChallenge represents a pending human approval card (for CLI or AiRA ACP host).
type ApprovalChallenge struct {
	ID                 string    `json:"id"`
	Kind               string    `json:"kind"` // "checkout" | "dinein_booking"
	ProviderID         string    `json:"provider_id"`
	VendorName         string    `json:"vendor_name,omitempty"`
	CartID             string    `json:"cart_id,omitempty"`
	CartDigest         string    `json:"cart_digest,omitempty"`
	QuotedTotalINR     float64   `json:"quoted_total_inr"`
	CancellationFeeINR float64   `json:"cancellation_fee_inr,omitempty"`
	AddressID          string    `json:"address_id,omitempty"`
	AddressTag         string    `json:"address_tag,omitempty"`
	AddressText        string    `json:"address_text,omitempty"`
	Summary            string    `json:"summary"`
	Status             string    `json:"status"` // "pending" | "approved" | "consumed" | "rejected" | "expired"
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// ConfirmationToken is a short-lived single-use approval token minted only by human CLI or ACP host.
type ConfirmationToken struct {
	Token        string    `json:"token"`
	ChallengeID  string    `json:"challenge_id,omitempty"`
	Kind         string    `json:"kind"`
	ProviderID   string    `json:"provider_id"`
	CartDigest   string    `json:"cart_digest,omitempty"`
	MaxAmountINR float64   `json:"max_amount_inr"`
	AddressBound string    `json:"address_bound,omitempty"`
	IssuedBy     string    `json:"issued_by"` // "cli" | "acp"
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Used         bool      `json:"used"`
	Revoked      bool      `json:"revoked,omitempty"`
	UsedAt       time.Time `json:"used_at,omitempty"`
}

// AuditEntry records every firewall decision (allow, deny, challenge, approve, lock) in audit.jsonl.
type AuditEntry struct {
	Timestamp  time.Time `json:"ts"`
	Event      string    `json:"event"`
	ProviderID string    `json:"provider_id,omitempty"`
	AmountINR  float64   `json:"amount_inr,omitempty"`
	Address    string    `json:"address,omitempty"`
	Decision   string    `json:"decision"`
	Reason     string    `json:"reason,omitempty"`
}

type persistedState struct {
	Policy     Policy                        `json:"policy"`
	Challenges map[string]*ApprovalChallenge `json:"challenges"`
	Tokens     map[string]*ConfirmationToken `json:"tokens"`
}

// Engine enforces firewall rules and persists state + audit logs in ~/.mercat/ (0600).
// State automatically synchronizes across concurrent CLI and daemon processes via atomic file checks.
type Engine struct {
	mu          sync.Mutex
	dir         string
	statePath   string
	lockPath    string
	auditPath   string
	lastInfo    os.FileInfo
	lastModTime time.Time
	lastSize    int64
	state       persistedState
}

// DeniedError marks an action hard-blocked by the firewall.
type DeniedError struct {
	Code    string
	Message string
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("FIREWALL_BLOCKED [%s]: %s", e.Code, e.Message)
}

// ComputeCartDigest produces a deterministic SHA-256 commitment over cart contents, total, address ID, and address text.
// Binding tokens to this digest blocks cart-swap and address_id redirection tampering between preview and place.
func ComputeCartDigest(providerID, vendorName, cartID, addressID, addrTag, addrText string, totalINR float64, itemSpecs []string) string {
	sortedItems := append([]string(nil), itemSpecs...)
	sort.Strings(sortedItems)
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
		_, _ = h.Write([]byte{0})
	}
	writePart(providerID)
	writePart(vendorName)
	writePart(cartID)
	writePart(addressID)
	writePart(addrTag)
	writePart(addrText)
	writePart(fmt.Sprintf("%.2f", totalINR))
	for _, it := range sortedItems {
		writePart(it)
	}
	return "cart_" + hex.EncodeToString(h.Sum(nil))[:16]
}

// ComputeDineinDigest produces a deterministic SHA-256 commitment over a table reservation's exact venue, slot, time, party size, and fee exposure.
func ComputeDineinDigest(providerID, venueID, slotID, date, timeStr string, partySize int, exposureINR float64) string {
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
		_, _ = h.Write([]byte{0})
	}
	writePart(providerID)
	writePart(venueID)
	writePart(slotID)
	writePart(date)
	writePart(timeStr)
	writePart(fmt.Sprintf("%d", partySize))
	writePart(fmt.Sprintf("%.2f", exposureINR))
	return "dine_" + hex.EncodeToString(h.Sum(nil))[:16]
}

const (
	maxAuditBytes  = 2 << 20 // 2 MiB rotation threshold for audit.jsonl
	keepAuditBytes = 1 << 20 // Retain latest ~1 MiB upon rotation
)

func isInvalidAmount(v float64) bool {
	return math.IsNaN(v) || math.IsInf(v, 0)
}

// Open opens or initializes the firewall engine in dataDir.
// Fails closed if an existing firewall.json is corrupted rather than silently resetting policies.
func Open(dataDir string) (*Engine, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("firewall: empty dataDir")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	e := &Engine{
		dir:       dataDir,
		statePath: filepath.Join(dataDir, "firewall.json"),
		lockPath:  filepath.Join(dataDir, "firewall.lock"),
		auditPath: filepath.Join(dataDir, "audit.jsonl"),
		state: persistedState{
			Policy:     DefaultPolicy(),
			Challenges: make(map[string]*ApprovalChallenge),
			Tokens:     make(map[string]*ConfirmationToken),
		},
	}
	if err := e.syncFromDiskLocked(true); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) withMutationLock(fn func() error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return filelock.WithLock(e.lockPath, func() error {
		if err := e.syncFromDiskLocked(true); err != nil {
			return err
		}
		return fn()
	})
}

// syncFromDiskLocked reloads firewall.json whenever another process (e.g. CLI vs daemon) atomically replaced it.
func (e *Engine) syncFromDiskLocked(force bool) error {
	fi, err := os.Stat(e.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !force && e.lastInfo != nil && os.SameFile(fi, e.lastInfo) && fi.ModTime().Equal(e.lastModTime) && fi.Size() == e.lastSize {
		return nil
	}
	raw, err := os.ReadFile(e.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("firewall: corrupt policy file %s: %w", e.statePath, err)
	}
	mode := strings.ToLower(strings.TrimSpace(ps.Policy.CheckoutMode))
	if ps.Policy.LockAll || mode == "locked" {
		ps.Policy.CheckoutMode = "locked"
		ps.Policy.LockAll = true
	} else {
		// Fail closed on empty or unrecognized checkout_mode; mercat always requires human confirmation tokens.
		ps.Policy.CheckoutMode = "confirm_required"
		ps.Policy.LockAll = false
	}
	ps.Policy.RequireHumanToken = true
	if ps.Policy.TokenTTLSeconds <= 0 {
		ps.Policy.TokenTTLSeconds = 180
	}
	if isInvalidAmount(ps.Policy.MaxSpendINR) || ps.Policy.MaxSpendINR <= 0 {
		ps.Policy.MaxSpendINR = DefaultPolicy().MaxSpendINR
	}
	if ps.Challenges == nil {
		ps.Challenges = make(map[string]*ApprovalChallenge)
	}
	if ps.Tokens == nil {
		ps.Tokens = make(map[string]*ConfirmationToken)
	}
	e.state = ps
	e.lastInfo = fi
	e.lastModTime = fi.ModTime()
	e.lastSize = fi.Size()
	return nil
}

func (e *Engine) saveLocked() error {
	e.pruneExpiredLocked(time.Now().UTC())
	b, err := json.MarshalIndent(e.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.mercat.%d.%s.tmp", e.statePath, os.Getpid(), randomHex(4))
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, e.statePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(e.statePath, 0o600); err != nil {
		return err
	}
	if fi, err := os.Stat(e.statePath); err == nil {
		e.lastInfo = fi
		e.lastModTime = fi.ModTime()
		e.lastSize = fi.Size()
	}
	return nil
}

func (e *Engine) appendAuditLocked(entry AuditEntry) {
	if e.auditPath == "" {
		return
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	if isInvalidAmount(entry.AmountINR) {
		entry.AmountINR = 0
	}
	entry.Address = RedactSensitive(entry.Address)
	entry.Reason = RedactSensitive(entry.Reason)
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	f, err := os.OpenFile(e.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
	if fi, err := os.Stat(e.auditPath); err == nil && fi.Size() > maxAuditBytes {
		e.rotateAuditLocked()
	}
}

func (e *Engine) rotateAuditLocked() {
	raw, err := os.ReadFile(e.auditPath)
	if err != nil || len(raw) <= keepAuditBytes {
		return
	}
	tail := raw[len(raw)-keepAuditBytes:]
	if nl := bytes.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
		tail = tail[nl+1:]
	}
	tmp := fmt.Sprintf("%s.mercat.%d.%s.tmp", e.auditPath, os.Getpid(), randomHex(4))
	if err := os.WriteFile(tmp, tail, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, e.auditPath); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Chmod(e.auditPath, 0o600)
}

func (e *Engine) pruneExpiredLocked(now time.Time) {
	for id, ch := range e.state.Challenges {
		if ch.Status == "pending" && now.After(ch.ExpiresAt) {
			ch.Status = "expired"
		}
		if now.Sub(ch.CreatedAt) > 24*time.Hour {
			delete(e.state.Challenges, id)
		}
	}
	for tok, rec := range e.state.Tokens {
		if now.Sub(rec.CreatedAt) > 24*time.Hour {
			delete(e.state.Tokens, tok)
		}
	}
}

func (e *Engine) findTokenLocked(candidate string) (string, *ConfirmationToken, bool) {
	candBytes := []byte(candidate)
	var matchedKey string
	var matched *ConfirmationToken
	for k, rec := range e.state.Tokens {
		if subtle.ConstantTimeCompare([]byte(k), candBytes) == 1 {
			matchedKey = k
			matched = rec
		}
	}
	if matched == nil {
		return "", nil, false
	}
	return matchedKey, matched, true
}

// Policy returns a copy of the active firewall policy.
func (e *Engine) Policy() Policy {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	return e.policyCopyLocked()
}

func (e *Engine) policyCopyLocked() Policy {
	p := e.state.Policy
	p.AllowedAddresses = append([]string(nil), p.AllowedAddresses...)
	p.BlockedProviders = append([]string(nil), p.BlockedProviders...)
	return p
}

// Snapshot returns the policy, pending challenges, and active token count under a single lock and stat check.
func (e *Engine) Snapshot() (Policy, []ApprovalChallenge, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	now := time.Now().UTC()
	e.pruneExpiredLocked(now)
	pol := e.policyCopyLocked()
	var pending []ApprovalChallenge
	for _, ch := range e.state.Challenges {
		if ch.Status == "pending" && now.Before(ch.ExpiresAt) {
			pending = append(pending, *ch)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		if !pending[i].CreatedAt.Equal(pending[j].CreatedAt) {
			return pending[i].CreatedAt.Before(pending[j].CreatedAt)
		}
		return pending[i].ID < pending[j].ID
	})
	active := 0
	for _, t := range e.state.Tokens {
		if !t.Used && now.Before(t.ExpiresAt) {
			active++
		}
	}
	return pol, pending, active
}

// BlockedProviderMap returns a set of blocked provider IDs.
func (e *Engine) BlockedProviderMap() map[string]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	out := make(map[string]bool, len(e.state.Policy.BlockedProviders))
	for _, p := range e.state.Policy.BlockedProviders {
		out[strings.ToLower(strings.TrimSpace(p))] = true
	}
	return out
}

// IsProviderBlocked reports whether providerID is blocked.
func (e *Engine) IsProviderBlocked(providerID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	return e.isBlockedLocked(providerID)
}

func (e *Engine) isBlockedLocked(providerID string) bool {
	norm := strings.ToLower(strings.TrimSpace(providerID))
	for _, b := range e.state.Policy.BlockedProviders {
		if strings.ToLower(strings.TrimSpace(b)) == norm {
			return true
		}
	}
	return false
}

// LockAll locks all live paid actions (allowed from both CLI and MCP as a tighten-only safety switch).
func (e *Engine) LockAll() error {
	return e.withMutationLock(func() error {
		e.state.Policy.LockAll = true
		e.state.Policy.CheckoutMode = "locked"
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "policy_lock", Decision: "locked"})
		return e.saveLocked()
	})
}

// Unlock restores confirm_required safe mode (CLI-only).
func (e *Engine) Unlock() error {
	return e.withMutationLock(func() error {
		e.state.Policy.LockAll = false
		e.state.Policy.CheckoutMode = "confirm_required"
		e.state.Policy.RequireHumanToken = true
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "policy_unlock", Decision: "confirm_required"})
		return e.saveLocked()
	})
}

// BlockProvider blocks a provider from all MCP access (allowed from both CLI and MCP).
func (e *Engine) BlockProvider(providerID string) error {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	if providerID == "" {
		return errors.New("provider_id is required")
	}
	return e.withMutationLock(func() error {
		if !e.isBlockedLocked(providerID) {
			e.state.Policy.BlockedProviders = append(e.state.Policy.BlockedProviders, providerID)
			e.state.Policy.UpdatedAt = time.Now().UTC()
			e.appendAuditLocked(AuditEntry{Event: "block_provider", ProviderID: providerID, Decision: "blocked"})
			return e.saveLocked()
		}
		return nil
	})
}

// UnblockProvider removes a provider from the blocklist (CLI-only).
func (e *Engine) UnblockProvider(providerID string) error {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	return e.withMutationLock(func() error {
		kept := make([]string, 0, len(e.state.Policy.BlockedProviders))
		for _, p := range e.state.Policy.BlockedProviders {
			if strings.ToLower(strings.TrimSpace(p)) != providerID {
				kept = append(kept, p)
			}
		}
		e.state.Policy.BlockedProviders = kept
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "unblock_provider", ProviderID: providerID, Decision: "unblocked"})
		return e.saveLocked()
	})
}

// SetMaxSpendINR updates the maximum INR spend cap per order (CLI-only).
func (e *Engine) SetMaxSpendINR(maxINR float64) error {
	if isInvalidAmount(maxINR) || maxINR <= 0 {
		return errors.New("max spend cap must be a finite positive number (use 'mercat firewall lock' to pause all spending)")
	}
	return e.withMutationLock(func() error {
		e.state.Policy.MaxSpendINR = maxINR
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "set_max_spend", AmountINR: maxINR, Decision: "updated"})
		return e.saveLocked()
	})
}

// AllowAddress adds an allowed delivery address tag or substring guardrail (CLI-only).
func (e *Engine) AllowAddress(rule string) error {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return errors.New("address rule cannot be empty")
	}
	return e.withMutationLock(func() error {
		for _, existing := range e.state.Policy.AllowedAddresses {
			if strings.EqualFold(existing, rule) {
				return nil
			}
		}
		e.state.Policy.AllowedAddresses = append(e.state.Policy.AllowedAddresses, rule)
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "allow_address", Address: rule, Decision: "updated"})
		return e.saveLocked()
	})
}

// RemoveAddress removes an address rule (CLI-only).
func (e *Engine) RemoveAddress(rule string) error {
	rule = strings.TrimSpace(rule)
	return e.withMutationLock(func() error {
		kept := make([]string, 0, len(e.state.Policy.AllowedAddresses))
		for _, existing := range e.state.Policy.AllowedAddresses {
			if !strings.EqualFold(existing, rule) {
				kept = append(kept, existing)
			}
		}
		e.state.Policy.AllowedAddresses = kept
		e.state.Policy.UpdatedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{Event: "remove_address", Address: rule, Decision: "updated"})
		return e.saveLocked()
	})
}

// CheckAddress verifies whether an address tag/text passes the allowed_addresses guardrail.
func (e *Engine) CheckAddress(tag, fullText string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	return e.checkAddressLocked(tag, fullText)
}

func (e *Engine) checkAddressLocked(tag, fullText string) error {
	rules := e.state.Policy.AllowedAddresses
	if len(rules) == 0 {
		if e.state.Policy.RequireAddressAllowlist {
			return &DeniedError{Code: "ADDRESS_REQUIRED", Message: "no allowed delivery addresses configured; run: mercat firewall allow-address <tag>"}
		}
		return nil
	}
	combined := strings.ToLower(strings.TrimSpace(tag + " " + fullText))
	if combined == "" {
		return &DeniedError{Code: "ADDRESS_MISSING", Message: "delivery address is required when allowed_addresses guardrail is active"}
	}
	for _, r := range rules {
		rl := strings.ToLower(strings.TrimSpace(r))
		if rl != "" && (strings.EqualFold(strings.TrimSpace(tag), rl) || strings.Contains(combined, rl)) {
			return nil
		}
	}
	return &DeniedError{
		Code:    "ADDRESS_NOT_ALLOWED",
		Message: fmt.Sprintf("delivery address %q does not match allowed_addresses (%s)", strings.TrimSpace(tag+" "+fullText), strings.Join(rules, ", ")),
	}
}

// CreateChallenge validates preflight guardrails and issues a pending approval challenge for CLI / ACP confirmation.
func (e *Engine) CreateChallenge(req ApprovalChallenge) (ApprovalChallenge, error) {
	var created ApprovalChallenge
	err := e.withMutationLock(func() error {
		now := time.Now().UTC()
		e.pruneExpiredLocked(now)

		if e.state.Policy.LockAll {
			e.appendAuditLocked(AuditEntry{Event: "challenge_denied", ProviderID: req.ProviderID, AmountINR: req.QuotedTotalINR, Decision: "denied", Reason: "firewall_locked"})
			return &DeniedError{
				Code:    "FIREWALL_LOCKED",
				Message: "all live orders and paid bookings are locked; unlock in terminal with: mercat firewall unlock",
			}
		}
		if e.isBlockedLocked(req.ProviderID) {
			e.appendAuditLocked(AuditEntry{Event: "challenge_denied", ProviderID: req.ProviderID, Decision: "denied", Reason: "provider_blocked"})
			return &DeniedError{
				Code:    "PROVIDER_BLOCKED",
				Message: fmt.Sprintf("provider %s is blocked by firewall", req.ProviderID),
			}
		}
		if req.Kind == "checkout" {
			if err := e.checkAddressLocked(req.AddressTag, req.AddressText); err != nil {
				e.appendAuditLocked(AuditEntry{Event: "challenge_denied", ProviderID: req.ProviderID, Address: req.AddressTag + " " + req.AddressText, Decision: "denied", Reason: err.Error()})
				return err
			}
		}
		if isInvalidAmount(req.QuotedTotalINR) || req.QuotedTotalINR < 0 || isInvalidAmount(req.CancellationFeeINR) || req.CancellationFeeINR < 0 {
			e.appendAuditLocked(AuditEntry{Event: "challenge_denied", ProviderID: req.ProviderID, Decision: "denied", Reason: "invalid_amount"})
			return &DeniedError{
				Code:    "INVALID_AMOUNT",
				Message: "quoted amount must be a finite non-negative number",
			}
		}
		if e.state.Policy.MaxSpendINR > 0 && req.QuotedTotalINR > e.state.Policy.MaxSpendINR {
			e.appendAuditLocked(AuditEntry{Event: "challenge_denied", ProviderID: req.ProviderID, AmountINR: req.QuotedTotalINR, Decision: "denied", Reason: "exceeds_max_spend"})
			return &DeniedError{
				Code:    "SPEND_CAP_EXCEEDED",
				Message: fmt.Sprintf("quoted total ₹%.2f exceeds max spend cap ₹%.2f (adjust via terminal: mercat firewall cap %.0f)", req.QuotedTotalINR, e.state.Policy.MaxSpendINR, req.QuotedTotalINR),
			}
		}

		ttl := time.Duration(e.state.Policy.TokenTTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 3 * time.Minute
		}
		ch := ApprovalChallenge{
			ID:                 "ch_" + randomHex(6),
			Kind:               req.Kind,
			ProviderID:         req.ProviderID,
			VendorName:         req.VendorName,
			CartID:             req.CartID,
			CartDigest:         req.CartDigest,
			QuotedTotalINR:     req.QuotedTotalINR,
			CancellationFeeINR: req.CancellationFeeINR,
			AddressID:          strings.TrimSpace(req.AddressID),
			AddressTag:         req.AddressTag,
			AddressText:        req.AddressText,
			Summary:            req.Summary,
			Status:             "pending",
			CreatedAt:          now,
			ExpiresAt:          now.Add(ttl),
		}
		e.state.Challenges[ch.ID] = &ch
		e.appendAuditLocked(AuditEntry{
			Event:      "approval_requested",
			ProviderID: ch.ProviderID,
			AmountINR:  ch.QuotedTotalINR,
			Address:    strings.TrimSpace(ch.AddressTag + " " + ch.AddressText),
			Decision:   "challenge_created",
			Reason:     ch.ID,
		})
		if err := e.saveLocked(); err != nil {
			return err
		}
		created = ch
		return nil
	})
	return created, err
}

// ListPendingChallenges returns active unapproved challenges sorted deterministically by creation time.
func (e *Engine) ListPendingChallenges() []ApprovalChallenge {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	now := time.Now().UTC()
	e.pruneExpiredLocked(now)
	var out []ApprovalChallenge
	for _, ch := range e.state.Challenges {
		if ch.Status == "pending" && now.Before(ch.ExpiresAt) {
			out = append(out, *ch)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RejectChallenge explicitly rejects a pending approval challenge (CLI/ACP-only).
func (e *Engine) RejectChallenge(challengeID, rejectedBy string) error {
	return e.withMutationLock(func() error {
		now := time.Now().UTC()
		e.pruneExpiredLocked(now)

		ch, ok := e.state.Challenges[strings.TrimSpace(challengeID)]
		if !ok {
			return fmt.Errorf("no challenge found for %q", challengeID)
		}
		if ch.Status != "pending" {
			return fmt.Errorf("challenge %s is already %s", ch.ID, ch.Status)
		}
		if rejectedBy == "" {
			rejectedBy = "cli"
		}
		ch.Status = "rejected"
		e.appendAuditLocked(AuditEntry{
			Event:      "challenge_rejected",
			ProviderID: ch.ProviderID,
			AmountINR:  ch.QuotedTotalINR,
			Decision:   "rejected",
			Reason:     ch.ID + " via " + rejectedBy,
		})
		return e.saveLocked()
	})
}

// RevokeToken invalidates an active unused confirmation token so it cannot be redeemed (CLI/ACP-only).
func (e *Engine) RevokeToken(tokenStr, revokedBy string) error {
	tKey := strings.TrimSpace(tokenStr)
	if tKey == "" {
		return errors.New("token is required")
	}
	return e.withMutationLock(func() error {
		_, tok, ok := e.findTokenLocked(tKey)
		if !ok {
			return fmt.Errorf("no confirmation token found")
		}
		if tok.Used {
			return errors.New("confirmation token is already consumed or revoked")
		}
		if revokedBy == "" {
			revokedBy = "cli"
		}
		tok.Used = true
		tok.Revoked = true
		tok.UsedAt = time.Now().UTC()
		e.appendAuditLocked(AuditEntry{
			Event:      "token_revoked",
			ProviderID: tok.ProviderID,
			AmountINR:  tok.MaxAmountINR,
			Decision:   "revoked",
			Reason:     "via " + revokedBy,
		})
		return e.saveLocked()
	})
}

// ApproveChallenge approves a pending challenge and mints a short-lived single-use confirmation token (CLI/ACP-only).
func (e *Engine) ApproveChallenge(challengeID string, maxAmountOverride float64, issuedBy string, ttl time.Duration) (ConfirmationToken, error) {
	var minted ConfirmationToken
	err := e.withMutationLock(func() error {
		now := time.Now().UTC()
		e.pruneExpiredLocked(now)

		if e.state.Policy.LockAll {
			return &DeniedError{
				Code:    "FIREWALL_LOCKED",
				Message: "firewall is locked; run `mercat firewall unlock` before approving challenges",
			}
		}

		ch, ok := e.state.Challenges[strings.TrimSpace(challengeID)]
		if !ok {
			return fmt.Errorf("no challenge found for %q", challengeID)
		}
		if ch.Status != "pending" || now.After(ch.ExpiresAt) {
			return fmt.Errorf("challenge %s is %s", ch.ID, ch.Status)
		}
		if e.isBlockedLocked(ch.ProviderID) {
			return &DeniedError{
				Code:    "PROVIDER_BLOCKED",
				Message: fmt.Sprintf("provider %s is blocked by firewall", ch.ProviderID),
			}
		}
		if isInvalidAmount(maxAmountOverride) || maxAmountOverride < 0 {
			return errors.New("approval cap must be a finite non-negative number")
		}
		capAmt := ch.QuotedTotalINR
		if maxAmountOverride > 0 {
			capAmt = maxAmountOverride
		}
		if isInvalidAmount(capAmt) || capAmt < 0 {
			return errors.New("approval cap must be a finite non-negative number")
		}
		if e.state.Policy.MaxSpendINR > 0 && capAmt > e.state.Policy.MaxSpendINR {
			return fmt.Errorf("approval cap ₹%.2f exceeds policy max_spend_inr ₹%.2f", capAmt, e.state.Policy.MaxSpendINR)
		}
		if ttl <= 0 {
			ttl = time.Duration(e.state.Policy.TokenTTLSeconds) * time.Second
		}
		if ttl <= 0 {
			ttl = 3 * time.Minute
		}
		if issuedBy == "" {
			issuedBy = "cli"
		}

		tok := ConfirmationToken{
			Token:        "mconf_" + randomHex(12),
			ChallengeID:  ch.ID,
			Kind:         ch.Kind,
			ProviderID:   ch.ProviderID,
			CartDigest:   ch.CartDigest,
			MaxAmountINR: capAmt,
			AddressBound: strings.TrimSpace(ch.AddressTag + " " + ch.AddressText),
			IssuedBy:     issuedBy,
			CreatedAt:    now,
			ExpiresAt:    now.Add(ttl),
		}
		ch.Status = "approved"
		e.state.Tokens[tok.Token] = &tok
		e.appendAuditLocked(AuditEntry{
			Event:      "challenge_approved",
			ProviderID: tok.ProviderID,
			AmountINR:  tok.MaxAmountINR,
			Decision:   "token_minted",
			Reason:     ch.ID + " via " + issuedBy,
		})
		if err := e.saveLocked(); err != nil {
			return err
		}
		minted = tok
		return nil
	})
	return minted, err
}

// MintToken mints a short-lived single-use confirmation token directly from terminal CLI for a provider.
func (e *Engine) MintToken(providerID, kind string, maxAmountINR float64, addressBound string, ttl time.Duration) (ConfirmationToken, error) {
	if strings.TrimSpace(providerID) == "" {
		return ConfirmationToken{}, errors.New("provider_id is required")
	}
	if kind == "" {
		kind = "checkout"
	}
	if kind == "checkout" && (isInvalidAmount(maxAmountINR) || maxAmountINR <= 0) {
		return ConfirmationToken{}, errors.New("max_amount_inr must be a finite positive number for checkout tokens")
	}
	if isInvalidAmount(maxAmountINR) || maxAmountINR < 0 {
		return ConfirmationToken{}, errors.New("max_amount_inr must be a finite non-negative number")
	}
	var minted ConfirmationToken
	err := e.withMutationLock(func() error {
		now := time.Now().UTC()
		if e.state.Policy.LockAll {
			return &DeniedError{
				Code:    "FIREWALL_LOCKED",
				Message: "firewall is locked; run `mercat firewall unlock` before minting tokens",
			}
		}
		if e.isBlockedLocked(providerID) {
			return &DeniedError{
				Code:    "PROVIDER_BLOCKED",
				Message: fmt.Sprintf("provider %s is blocked by firewall", providerID),
			}
		}
		if e.state.Policy.MaxSpendINR > 0 && maxAmountINR > e.state.Policy.MaxSpendINR {
			return fmt.Errorf("requested cap ₹%.2f exceeds policy max_spend_inr ₹%.2f", maxAmountINR, e.state.Policy.MaxSpendINR)
		}
		if ttl <= 0 {
			ttl = time.Duration(e.state.Policy.TokenTTLSeconds) * time.Second
		}
		if ttl <= 0 {
			ttl = 3 * time.Minute
		}
		tok := ConfirmationToken{
			Token:        "mconf_" + randomHex(12),
			Kind:         kind,
			ProviderID:   providerID,
			MaxAmountINR: maxAmountINR,
			AddressBound: strings.TrimSpace(addressBound),
			IssuedBy:     "cli",
			CreatedAt:    now,
			ExpiresAt:    now.Add(ttl),
		}
		e.state.Tokens[tok.Token] = &tok
		e.appendAuditLocked(AuditEntry{
			Event:      "manual_token_minted",
			ProviderID: providerID,
			AmountINR:  maxAmountINR,
			Address:    strings.TrimSpace(addressBound),
			Decision:   "token_minted",
		})
		if err := e.saveLocked(); err != nil {
			return err
		}
		minted = tok
		return nil
	})
	return minted, err
}

// AuthorizeAndConsume validates every firewall invariant and atomically consumes the single-use confirmation token.
func (e *Engine) AuthorizeAndConsume(kind, providerID, tokenStr string, quotedTotalINR float64, addrTag, addrText string) error {
	return e.AuthorizeAndConsumeWithDigest(kind, providerID, tokenStr, quotedTotalINR, addrTag, addrText, "")
}

// AuthorizeAndConsumeWithDigest validates policy, address, spend cap, single-use token, and optional SHA-256 cart/booking digest.
func (e *Engine) AuthorizeAndConsumeWithDigest(kind, providerID, tokenStr string, quotedTotalINR float64, addrTag, addrText, cartDigest string) error {
	return e.withMutationLock(func() error {
		now := time.Now().UTC()
		e.pruneExpiredLocked(now)

		deny := func(code, msg string) error {
			e.appendAuditLocked(AuditEntry{
				Event:      kind + "_execute",
				ProviderID: providerID,
				AmountINR:  quotedTotalINR,
				Address:    strings.TrimSpace(addrTag + " " + addrText),
				Decision:   "denied:" + code,
				Reason:     msg,
			})
			_ = e.saveLocked()
			return &DeniedError{Code: code, Message: msg}
		}

		if e.state.Policy.LockAll {
			return deny("FIREWALL_LOCKED", "live orders and paid bookings are locked; unlock via terminal: mercat firewall unlock")
		}
		if e.isBlockedLocked(providerID) {
			return deny("PROVIDER_BLOCKED", fmt.Sprintf("provider %s is blocked by firewall", providerID))
		}
		if kind == "checkout" {
			if err := e.checkAddressLocked(addrTag, addrText); err != nil {
				var de *DeniedError
				if errors.As(err, &de) {
					return deny(de.Code, de.Message)
				}
				return deny("ADDRESS_DENIED", err.Error())
			}
		}
		if isInvalidAmount(quotedTotalINR) || quotedTotalINR < 0 {
			return deny("INVALID_AMOUNT", "quoted amount must be a finite non-negative number")
		}
		if e.state.Policy.MaxSpendINR > 0 && quotedTotalINR > e.state.Policy.MaxSpendINR {
			return deny("SPEND_CAP_EXCEEDED", fmt.Sprintf("total ₹%.2f exceeds policy max spend cap ₹%.2f", quotedTotalINR, e.state.Policy.MaxSpendINR))
		}

		if e.state.Policy.RequireHumanToken {
			tKey := strings.TrimSpace(tokenStr)
			if tKey == "" {
				return deny("CONFIRMATION_REQUIRED", "missing confirmation_token; call preview first and approve via terminal (`mercat firewall approve`) or AiRA ACP card")
			}
			_, tok, ok := e.findTokenLocked(tKey)
			if !ok {
				return deny("INVALID_TOKEN", "confirmation_token is invalid or unrecognized")
			}
			if tok.Revoked {
				return deny("TOKEN_REVOKED", "confirmation_token was explicitly revoked")
			}
			if tok.Used {
				return deny("TOKEN_REPLAY", "confirmation_token was already used (single-use enforced)")
			}
			if now.After(tok.ExpiresAt) {
				return deny("TOKEN_EXPIRED", "confirmation_token expired; request a new preview and re-approve")
			}
			if !strings.EqualFold(tok.ProviderID, providerID) {
				return deny("PROVIDER_MISMATCH", fmt.Sprintf("confirmation_token is scoped to %s, not %s", tok.ProviderID, providerID))
			}
			if tok.Kind != "" && tok.Kind != kind {
				return deny("KIND_MISMATCH", fmt.Sprintf("confirmation_token is scoped to %s, not %s", tok.Kind, kind))
			}
			// Always enforce approved amount cap, including ₹0 caps for zero-fee dine-in approvals.
			if quotedTotalINR > tok.MaxAmountINR {
				return deny("TOKEN_AMOUNT_EXCEEDED", fmt.Sprintf("bill ₹%.2f exceeds approved token cap ₹%.2f", quotedTotalINR, tok.MaxAmountINR))
			}
			if bound := strings.ToLower(strings.TrimSpace(tok.AddressBound)); bound != "" && kind == "checkout" {
				combined := strings.ToLower(strings.TrimSpace(addrTag + " " + addrText))
				if combined == "" || !strings.Contains(combined, bound) {
					return deny("ADDRESS_MISMATCH", fmt.Sprintf("delivery address %q does not match token-bound address %q", combined, tok.AddressBound))
				}
			}
			if tok.CartDigest != "" {
				if strings.TrimSpace(cartDigest) == "" || subtle.ConstantTimeCompare([]byte(tok.CartDigest), []byte(strings.TrimSpace(cartDigest))) != 1 {
					return deny("CART_MODIFIED", "cart items, total, or delivery address changed after preview; run action='preview' again and re-approve")
				}
			}

			// Single-use atomic burn before returning approval!
			tok.Used = true
			tok.UsedAt = now
			if tok.ChallengeID != "" {
				if ch, ok := e.state.Challenges[tok.ChallengeID]; ok {
					ch.Status = "consumed"
				}
			}
		}

		e.appendAuditLocked(AuditEntry{
			Event:      kind + "_execute",
			ProviderID: providerID,
			AmountINR:  quotedTotalINR,
			Address:    strings.TrimSpace(addrTag + " " + addrText),
			Decision:   "allowed",
		})
		return e.saveLocked()
	})
}

// ActiveTokenCount returns the number of unexpired unused confirmation tokens.
func (e *Engine) ActiveTokenCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.syncFromDiskLocked(false)
	now := time.Now().UTC()
	cnt := 0
	for _, t := range e.state.Tokens {
		if !t.Used && now.Before(t.ExpiresAt) {
			cnt++
		}
	}
	return cnt
}

// ReadAudit returns up to the last limit audit log entries.
func (e *Engine) ReadAudit(limit int) []AuditEntry {
	raw, err := os.ReadFile(e.auditPath)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	var out []AuditEntry
	for _, l := range lines {
		var entry AuditEntry
		if json.Unmarshal([]byte(l), &entry) == nil {
			out = append(out, entry)
		}
	}
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("firewall: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
