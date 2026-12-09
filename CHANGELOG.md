# Changelog

All notable changes to `mercat` are documented in this file.

The release workflow automatically publishes the matching version section below as the GitHub Release notes (and falls back to categorized Conventional Commit notes if a tag has no entry here yet).

## [v0.2.0] - MCP-Initiated OAuth, Spend Firewall Hardening & Local Shopping Adapters

### Zero-Friction OAuth & CLI
- **MCP-initiated OAuth login (`mercat_status` & `POST /oauth/start`):** Start allowlisted official OAuth 2.1 PKCE logins for Swiggy, Zomato, or Zepto directly inside AI agent chat (`mercat_status(connect="swiggy")`) without blocking the MCP call. Active sessions are deduplicated per issuer, auto-discover sibling upstream tools on callback completion, and emit `provider_connected` on `/events`.
- **Automatic re-authentication & clean Swiggy disconnect:** Added `--force` / `--reauth` to `mercat connect`, prevented stale `schema_cache.json` entries from masking HTTP 401 errors during `EnsureTools` or `CallCapability`, propagated post-refresh HTTP 401 failures as `*oauth.AuthRequiredError`, and fixed `mercat disconnect swiggy` to remove tokens across all Swiggy verticals.
- **Trailing CLI flags & JSONC support:** Added flag reordering across all CLI commands (preserving `--` end-of-flags sentinels) so trailing flags like `mercat compare "milk" --vertical grocery --sort unit_price` and `mercat firewall approve ch_xxx --max 340` parse cleanly. Added pure-Go JSONC stripping (`//`, `/* */`, trailing commas) so Zed, VS Code, and OpenCode configs merge non-destructively, plus Antigravity v2 config priority and `config.json` port persistence.

### Security & Spend Firewall
- **Fail-closed checkout & dine-in verification:** Bound `address_id` into `ComputeCartDigest`, validated live upstream `CartSummary.AddressID` at preview and place (`ADDRESS_SPOOF_BLOCKED`), failed closed on zero/unverified cart totals (`UNVERIFIED_CART_TOTAL`) and missing live addresses under allowlists (`UNVERIFIED_ADDRESS`), and enforced `--max 0` caps unconditionally.
- **Dine-in conflict & digest protection:** Matched dine-in bookings strictly by `slot_id` (rejecting conflicting `time`/`date` with `SLOT_CONFLICT`), scanned all time-matched slots for worst-case cover/cancellation fees, rejected negative fee inputs, and bound venue/slot/time/party-size/exposure via `ComputeDineinDigest`.
- **Safe `cap` guard, redaction & prompt isolation:** Rejected `mercat firewall cap 0` so zero never disables spend caps (pointing users to `mercat firewall lock`), preserved Indian 6-digit postal PIN codes while redacting UPI/ATM PINs and `mcr_` daemon tokens, neutralized `<`/`>` tags inside `<mercat_vendor_data>` and `formatProviderErr`, and enforced HTTPS/scheme validation (`ValidateEndpointURL`) across all OAuth and adapter URLs.

### Cross-Platform Daemon, Adapters & Commerce
- **Local pluggable adapters without token & secret isolation:** Fixed unauthenticated loopback adapters (Amazon India, Flipkart, Blinkit via `adapters.json`) to connect cleanly with `OptionalAuth`, kept static adapter tokens strictly in-memory (never persisted to `vault.json.enc`), and surfaced actionable `MERCAT_<NAME>_TOKEN` / `adapters.json` hints on HTTP 401.
- **Cross-platform locking & graceful `POST /shutdown`:** Added pure-Go advisory file locks (`internal/filelock` for Unix and Windows) across vault, firewall, schema cache, tokens, and daemon startup. Added authenticated `POST /shutdown` and instant `/events` SSE teardown (`s.closing`), eliminating 5s shutdown hangs and preventing cross-profile or recycled-PID signaling on macOS, Linux, and Windows.
- **Commerce normalization, shopping baskets & stdio SSE:** Fixed date/clock ETA parsing (`"Mon, 9 Dec"`, `"1 hr 15 mins"`), comma-INR and BOGO offer parsing (`"Flat ₹1,500 off"`, `"Buy 1 Get 1 Free"`), pack-size spacing (`500 g` vs `500g`), `unit_price` savings guards, deduplicated multi-item grocery and shopping baskets with delivery-day ETA sorting, parallelized `mercat://carts` and `mercat_status(refresh=true)`, added `mercat_cart` input validation, and unwrapped `text/event-stream` SSE frames cleanly in `RunStdioProxy`.

### Packaging & Release Automation
- **Version stamping & mandatory SHA-256 verification:** Added single-source `internal/version` stamped via `-ldflags -X` in `Makefile` and GitHub Actions, enforced fail-closed SHA-256 verification in `install.sh` and `install.ps1`, added `packaging/generate-release-notes.sh`, and synced live benchmark metrics (`89.4%` overall / `92.6%` schema / `4,698 B`) across docs and dual-theme SVGs.

## [v0.1.0] - Initial Release: Unified Indian Commerce & Shopping MCP Gateway

### Core Capabilities
- **9 orthogonal MCP tools (5 in `--mode read_only`):** Consolidates Swiggy Food, Swiggy Instamart, Swiggy Dineout, Swiggy Scenes, Zomato, and Zepto official Streamable HTTP MCPs plus pluggable Blinkit, Amazon India, and Flipkart adapter slots into `mercat_status`, `mercat_search`, `mercat_compare`, `mercat_catalog`, `mercat_orders`, `mercat_cart`, `mercat_dinein`, `mercat_checkout`, and `mercat_firewall`.
- **Token compression & cross-platform comparison:** Strips image arrays, analytics blobs, and redundant promo JSON into compact tabular output (`89%+` token reduction) with parallel landed-cost, unit-price (`Rs/kg`, `Rs/L`, `Rs/pc`), and ETA comparison.
- **Safe-by-default spend firewall & local OAuth 2.1 PKCE vault:** Stores OAuth tokens encrypted at rest (`AES-256-GCM`, `0600`) in `~/.mercat/vault.json.enc` and gates live checkout and fee-bearing dine-in bookings behind two-phase SHA-256 cart-pinned challenges, single-use CLI/ACP confirmation tokens, INR spend caps, and address allowlists.
- **Zero-dependency Go binary & 18 AI hosts:** Pure-Go (`CGO_ENABLED=0`) static binaries for macOS, Linux, and Windows with parallel auto-configuration (`mercat connect --agent auto`), Homebrew/Scoop packaging, MCP resources/prompts, and local ACP endpoints (`/acp/challenges`, `/acp/decide`, `/events`).
