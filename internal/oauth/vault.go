package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/airalabs-hq/mercat/internal/filelock"
)

// TokenRecord stores an OAuth 2.1 access/refresh token pair for a provider or shared issuer.
type TokenRecord struct {
	ProviderID   string    `json:"provider_id"`
	Issuer       string    `json:"issuer,omitempty"`
	Resource     string    `json:"resource,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
	ClientSecret string    `json:"client_secret,omitempty"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// IsExpired reports whether the access token is expired or within the skew window.
func (t TokenRecord) IsExpired(now time.Time, skew time.Duration) bool {
	if t.ExpiresAt.IsZero() {
		return false
	}
	return now.Add(skew).After(t.ExpiresAt)
}

// ClientRegistration stores RFC 7591 dynamic client registration metadata per issuer.
type ClientRegistration struct {
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret,omitempty"`
	RedirectURI  string    `json:"redirect_uri,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

type vaultPayload struct {
	Version int                           `json:"version"`
	Tokens  map[string]TokenRecord        `json:"tokens"`
	Clients map[string]ClientRegistration `json:"clients"`
}

// Vault persists OAuth tokens and DCR client credentials encrypted at rest using AES-256-GCM (0600).
// Vault state stays synchronized across CLI and daemon processes via atomic file checks.
type Vault struct {
	mu          sync.Mutex
	dir         string
	encPath     string
	lockPath    string
	keyPath     string
	key         [32]byte
	lastInfo    os.FileInfo
	lastModTime time.Time
	lastSize    int64
	data        vaultPayload
}

// OpenVault opens or initializes the encrypted 0600 token vault inside dataDir.
func OpenVault(dataDir string) (*Vault, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("oauth vault: empty dataDir")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault dir: %w", err)
	}
	v := &Vault{
		dir:      dataDir,
		encPath:  filepath.Join(dataDir, "vault.json.enc"),
		lockPath: filepath.Join(dataDir, "vault.lock"),
		keyPath:  filepath.Join(dataDir, ".vault.key"),
		data: vaultPayload{
			Version: 1,
			Tokens:  make(map[string]TokenRecord),
			Clients: make(map[string]ClientRegistration),
		},
	}
	var key [32]byte
	if err := filelock.WithLock(v.lockPath, func() error {
		var kErr error
		key, kErr = v.loadOrCreateKeyLocked()
		return kErr
	}); err != nil {
		return nil, err
	}
	v.key = key
	if err := v.reloadLocked(); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) loadOrCreateKeyLocked() ([32]byte, error) {
	var out [32]byte
	if env := strings.TrimSpace(os.Getenv("MERCAT_VAULT_KEY")); env != "" {
		return sha256.Sum256([]byte(env)), nil
	}
	raw, err := os.ReadFile(v.keyPath)
	if err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if decoded, dErr := hex.DecodeString(trimmed); dErr == nil && len(decoded) == 32 {
			copy(out[:], decoded)
			_ = os.Chmod(v.keyPath, 0o600)
			return out, nil
		}
		if len(raw) == 32 {
			copy(out[:], raw)
			_ = os.Chmod(v.keyPath, 0o600)
			return out, nil
		}
		// Never overwrite a corrupt .vault.key if an encrypted vault already exists; fail closed.
		if _, statErr := os.Stat(v.encPath); statErr == nil {
			return out, fmt.Errorf("corrupt vault key file %s while %s exists", v.keyPath, v.encPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return out, fmt.Errorf("read vault key: %w", err)
	}
	if _, err := rand.Read(out[:]); err != nil {
		return out, fmt.Errorf("generate vault key: %w", err)
	}
	encoded := []byte(hex.EncodeToString(out[:]) + "\n")
	if err := atomicWrite0600(v.keyPath, encoded); err != nil {
		return out, fmt.Errorf("write vault key: %w", err)
	}
	return out, nil
}

func (v *Vault) syncFromDiskLocked(force bool) {
	fi, err := os.Stat(v.encPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && v.lastInfo != nil {
			v.data = vaultPayload{
				Version: 1,
				Tokens:  make(map[string]TokenRecord),
				Clients: make(map[string]ClientRegistration),
			}
			v.lastInfo = nil
			v.lastModTime = time.Time{}
			v.lastSize = 0
		}
		return
	}
	if !force && v.lastInfo != nil && os.SameFile(fi, v.lastInfo) && fi.ModTime().Equal(v.lastModTime) && fi.Size() == v.lastSize {
		return
	}
	_ = v.reloadLocked()
}

func (v *Vault) reloadLocked() error {
	fi, statErr := os.Stat(v.encPath)
	if errors.Is(statErr, os.ErrNotExist) {
		return nil
	}
	raw, err := os.ReadFile(v.encPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read vault: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	plain, err := decryptGCM(v.key[:], raw)
	if err != nil {
		return fmt.Errorf("decrypt vault: %w", err)
	}
	var p vaultPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return fmt.Errorf("decode vault: %w", err)
	}
	if p.Tokens == nil {
		p.Tokens = make(map[string]TokenRecord)
	}
	if p.Clients == nil {
		p.Clients = make(map[string]ClientRegistration)
	}
	v.data = p
	if statErr == nil {
		v.lastInfo = fi
		v.lastModTime = fi.ModTime()
		v.lastSize = fi.Size()
	}
	return nil
}

func (v *Vault) saveLocked() error {
	v.data.Version = 1
	plain, err := json.Marshal(v.data)
	if err != nil {
		return err
	}
	sealed, err := encryptGCM(v.key[:], plain)
	if err != nil {
		return err
	}
	if err := atomicWrite0600(v.encPath, sealed); err != nil {
		return err
	}
	if fi, err := os.Stat(v.encPath); err == nil {
		v.lastInfo = fi
		v.lastModTime = fi.ModTime()
		v.lastSize = fi.Size()
	}
	return nil
}

// GetToken retrieves a token for providerID, falling back to a shared issuer token if present.
func (v *Vault) GetToken(providerID, issuer string) (TokenRecord, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.syncFromDiskLocked(false)
	if rec, ok := v.data.Tokens[providerID]; ok && strings.TrimSpace(rec.AccessToken) != "" {
		return rec, true
	}
	if normIss := normalizeURL(issuer); normIss != "" {
		var best TokenRecord
		var found bool
		for _, rec := range v.data.Tokens {
			if normalizeURL(rec.Issuer) == normIss && strings.TrimSpace(rec.AccessToken) != "" {
				if !found || rec.UpdatedAt.After(best.UpdatedAt) {
					best = rec
					found = true
				}
			}
		}
		if found {
			return best, true
		}
	}
	return TokenRecord{}, false
}

// SaveToken persists an OAuth token record into the encrypted vault under a cross-process file lock.
func (v *Vault) SaveToken(rec TokenRecord) error {
	if strings.TrimSpace(rec.ProviderID) == "" {
		return errors.New("oauth vault: empty provider_id")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return filelock.WithLock(v.lockPath, func() error {
		v.syncFromDiskLocked(true)
		rec.UpdatedAt = time.Now().UTC()
		v.data.Tokens[rec.ProviderID] = rec
		// Keep sibling entries sharing the same issuer synchronized (including ClientID/Secret/Resource).
		if normIss := normalizeURL(rec.Issuer); normIss != "" {
			for k, existing := range v.data.Tokens {
				if k != rec.ProviderID && normalizeURL(existing.Issuer) == normIss {
					existing.AccessToken = rec.AccessToken
					if rec.RefreshToken != "" {
						existing.RefreshToken = rec.RefreshToken
					}
					if rec.ClientID != "" {
						existing.ClientID = rec.ClientID
					}
					if rec.ClientSecret != "" {
						existing.ClientSecret = rec.ClientSecret
					}
					if rec.Resource != "" {
						existing.Resource = rec.Resource
					}
					existing.ExpiresAt = rec.ExpiresAt
					existing.UpdatedAt = rec.UpdatedAt
					v.data.Tokens[k] = existing
				}
			}
		}
		return v.saveLocked()
	})
}

// DeleteToken removes tokens for a provider (and optionally any tokens sharing its issuer).
func (v *Vault) DeleteToken(providerID string, includeIssuer bool) error {
	return v.DeleteProviderTokens(providerID, "", "", includeIssuer)
}

// DeleteProviderTokens removes tokens matching providerID, optional explicit issuer, or optional provider prefix.
func (v *Vault) DeleteProviderTokens(providerID, explicitIssuer, prefix string, includeIssuer bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return filelock.WithLock(v.lockPath, func() error {
		v.syncFromDiskLocked(true)
		rec, ok := v.data.Tokens[providerID]
		delete(v.data.Tokens, providerID)
		targetIssuer := normalizeURL(explicitIssuer)
		if targetIssuer == "" && ok && includeIssuer {
			targetIssuer = normalizeURL(rec.Issuer)
		}
		if includeIssuer && targetIssuer != "" {
			for k, existing := range v.data.Tokens {
				if normalizeURL(existing.Issuer) == targetIssuer {
					delete(v.data.Tokens, k)
				}
			}
		}
		if prefix != "" {
			for k := range v.data.Tokens {
				if strings.HasPrefix(strings.ToLower(k), strings.ToLower(prefix)) {
					delete(v.data.Tokens, k)
				}
			}
		}
		return v.saveLocked()
	})
}

// GetClient retrieves a cached RFC 7591 client registration for an issuer.
func (v *Vault) GetClient(issuer string) (ClientRegistration, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.syncFromDiskLocked(false)
	c, ok := v.data.Clients[normalizeURL(issuer)]
	return c, ok
}

// SaveClient stores an RFC 7591 client registration for an issuer.
func (v *Vault) SaveClient(reg ClientRegistration) error {
	key := normalizeURL(reg.Issuer)
	if key == "" || strings.TrimSpace(reg.ClientID) == "" {
		return errors.New("oauth vault: invalid client registration")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return filelock.WithLock(v.lockPath, func() error {
		v.syncFromDiskLocked(true)
		reg.RegisteredAt = time.Now().UTC()
		v.data.Clients[key] = reg
		return v.saveLocked()
	})
}

// TokenSummary is a safe, redacted view of stored credentials (never exposes token secrets).
type TokenSummary struct {
	ProviderID  string    `json:"provider_id"`
	Issuer      string    `json:"issuer,omitempty"`
	Scope       string    `json:"scope,omitempty"`
	HasRefresh  bool      `json:"has_refresh"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Expired     bool      `json:"expired"`
	UpdatedAt   time.Time `json:"updated_at"`
	TokenPrefix string    `json:"token_prefix,omitempty"`
}

// ListSummaries returns redacted summaries of all saved provider tokens sorted by provider ID.
func (v *Vault) ListSummaries(now time.Time) []TokenSummary {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.syncFromDiskLocked(false)
	out := make([]TokenSummary, 0, len(v.data.Tokens))
	for _, rec := range v.data.Tokens {
		prefix := ""
		if len(rec.AccessToken) > 8 {
			prefix = rec.AccessToken[:6] + "..."
		}
		out = append(out, TokenSummary{
			ProviderID:  rec.ProviderID,
			Issuer:      rec.Issuer,
			Scope:       rec.Scope,
			HasRefresh:  rec.RefreshToken != "",
			ExpiresAt:   rec.ExpiresAt,
			Expired:     rec.IsExpired(now, 30*time.Second),
			UpdatedAt:   rec.UpdatedAt,
			TokenPrefix: prefix,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ProviderID < out[j].ProviderID
	})
	return out
}

func encryptGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptGCM(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, sealed[:ns], sealed[ns:], nil)
}

func atomicWrite0600(path string, data []byte) error {
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	tmp := fmt.Sprintf("%s.mercat.%d.%s.tmp", path, os.Getpid(), hex.EncodeToString(rb[:]))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}

func normalizeURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}
