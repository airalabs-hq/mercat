<div align="center">
  <br />
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-lockup-light.svg" />
    <img src=".github/assets/header-lockup-light.svg" alt="aira · mercat" width="236" height="60" />
  </picture>
  <h1>mercat</h1>
  <p><strong>Token-optimized, firewall-gated Indian commerce &amp; shopping over MCP.</strong></p>
  <p>One Go binary. Official Swiggy, Zomato, and Zepto MCPs plus pluggable Blinkit, Amazon India, and Flipkart slots.</p>
</div>

<p align="center">
  <a href="https://github.com/airalabs-hq/mercat/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="https://img.shields.io/github/v/release/airalabs-hq/mercat?label=release&style=flat&labelColor=0B0C0F&color=181A1F" /><source media="(prefers-color-scheme: light)" srcset="https://img.shields.io/github/v/release/airalabs-hq/mercat?label=release&style=flat&labelColor=F4F5F7&color=101114" /><img src="https://img.shields.io/github/v/release/airalabs-hq/mercat?label=release&style=flat&labelColor=F4F5F7&color=101114" alt="Latest release" /></picture></a>
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://img.shields.io/badge/macOS%20·%20Linux%20·%20Windows-Pure%20Go-181A1F?style=flat&labelColor=0B0C0F" /><source media="(prefers-color-scheme: light)" srcset="https://img.shields.io/badge/macOS%20·%20Linux%20·%20Windows-Pure%20Go-101114?style=flat&labelColor=F4F5F7" /><img src="https://img.shields.io/badge/macOS%20·%20Linux%20·%20Windows-Pure%20Go-101114?style=flat&labelColor=F4F5F7" alt="macOS, Linux, Windows, Pure Go" /></picture>
  <a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="https://img.shields.io/badge/license-MIT-181A1F?style=flat&labelColor=0B0C0F" /><source media="(prefers-color-scheme: light)" srcset="https://img.shields.io/badge/license-MIT-101114?style=flat&labelColor=F4F5F7" /><img src="https://img.shields.io/badge/license-MIT-101114?style=flat&labelColor=F4F5F7" alt="MIT License" /></picture></a>
  <a href="https://github.com/airalabs-hq/mercat/stargazers"><picture><source media="(prefers-color-scheme: dark)" srcset="https://img.shields.io/github/stars/airalabs-hq/mercat?label=stars&style=flat&logo=github&logoColor=F7F8FA&labelColor=0B0C0F&color=181A1F" /><source media="(prefers-color-scheme: light)" srcset="https://img.shields.io/github/stars/airalabs-hq/mercat?label=stars&style=flat&logo=github&logoColor=101114&labelColor=F4F5F7&color=101114" /><img src="https://img.shields.io/github/stars/airalabs-hq/mercat?label=stars&style=flat&logo=github&logoColor=101114&labelColor=F4F5F7&color=101114" alt="GitHub Stars" /></picture></a>
</p>

<p align="center">
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="#tools">Tools</a> &nbsp;·&nbsp;
  <a href="#agents">Agents</a> &nbsp;·&nbsp;
  <a href="#token-benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#how-it-works">Architecture</a> &nbsp;·&nbsp;
  <a href="#spend-firewall">Firewall</a> &nbsp;·&nbsp;
  <a href="#cli">CLI</a>
</p>

<br />

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/walkthrough-dark.gif" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/walkthrough-light.gif" />
    <img src=".github/assets/walkthrough-light.gif" alt="mercat walkthrough" width="100%" />
  </picture>
</div>

<br />

`mercat` consolidates India's official commerce MCP endpoints (`Swiggy Food`, `Swiggy Instamart`, `Swiggy Dineout`, `Swiggy Scenes`, `Zomato`, `Zepto`) plus pluggable `Blinkit`, `Amazon India`, and `Flipkart` adapter slots into 9 compact tools covering food delivery, quick-commerce groceries, retail shopping, and dine-in behind a default-safe spend firewall.

No Node, Python, Docker, or scraping. OAuth 2.1 PKCE tokens stay encrypted (`AES-256-GCM`, `0600`) inside `~/.mercat/`.

## Install

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icons/install-label-agent-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/icons/install-label-agent-light.svg" />
    <img src=".github/assets/icons/install-label-agent-light.svg" alt="Ask your AI agent" width="151" height="24" />
  </picture>
</p>

```text
Install and connect https://github.com/airalabs-hq/mercat
```

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icons/install-label-unix-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/icons/install-label-unix-light.svg" />
    <img src=".github/assets/icons/install-label-unix-light.svg" alt="macOS &amp; Linux" width="179" height="24" />
  </picture>
</p>

```bash
curl -fsSL https://raw.githubusercontent.com/airalabs-hq/mercat/main/install.sh | sh
~/.local/bin/mercat connect --agent auto
```

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icons/install-label-windows-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/icons/install-label-windows-light.svg" />
    <img src=".github/assets/icons/install-label-windows-light.svg" alt="Windows" width="115" height="24" />
  </picture>
</p>

```powershell
irm https://raw.githubusercontent.com/airalabs-hq/mercat/main/install.ps1 | iex
mercat connect --agent auto
```

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icons/install-label-oauth-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/icons/install-label-oauth-light.svg" />
    <img src=".github/assets/icons/install-label-oauth-light.svg" alt="Connect via OAuth" width="182" height="24" />
  </picture>
</p>

```bash
mercat connect swiggy    # Authorizes Food, Instamart, Dineout & Scenes over PKCE
mercat connect zomato    # Authorizes Zomato Food & Dining
mercat connect zepto     # Authorizes Zepto Quick Commerce
```

Or connect directly inside your AI agent chat via `mercat_status(connect="swiggy")` (returns a clickable official OAuth 2.1 PKCE link; add `--force` on CLI or `force=true` in MCP to re-authenticate). Add `--mode read_only` during agent setup to expose only the 5 read and compare tools.

<details>
<summary>Homebrew, Scoop, Amazon/Flipkart/Blinkit adapters &amp; automated agent setup (<code>llms.txt</code> / <code>SKILL.md</code>)</summary>

<br />

**Homebrew (macOS & Linux)**

```bash
brew install https://github.com/airalabs-hq/mercat/releases/latest/download/mercat.rb
mercat connect --agent auto
```

**Scoop (Windows)**

```powershell
scoop install https://github.com/airalabs-hq/mercat/releases/latest/download/mercat.json
mercat connect --agent auto
```

**Pluggable Shopping &amp; Quick-Commerce Adapters (`Blinkit`, `Amazon India`, `Flipkart`)**

`Blinkit`, `Amazon India`, and `Flipkart` use clean `Provider` Go interface slots defaulting to `not_configured` (no HTML scraping or anti-bot bypasses). Wire compliant local or partner MCP bridges via `MERCAT_BLINKIT_ENDPOINT`, `MERCAT_AMAZON_ENDPOINT`, `MERCAT_FLIPKART_ENDPOINT` (with optional `*_TOKEN`) or `~/.mercat/adapters.json`:

```json
{
  "blinkit":  { "endpoint": "http://127.0.0.1:19010/mcp", "enabled": true },
  "amazon":   { "endpoint": "http://127.0.0.1:19011/mcp", "enabled": true },
  "flipkart": { "endpoint": "http://127.0.0.1:19012/mcp", "enabled": true }
}
```

Machine-readable setup guides live in [`llms.txt`](llms.txt) and [`SKILL.md`](SKILL.md).

</details>

## Tools

9 consolidated tools (`4,698 B` live wire schema). Pass `--mode read_only` to expose only the 5 read and compare tools.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/tools-grid-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/tools-grid-light.svg" />
    <img src=".github/assets/tools-grid-light.svg" alt="9 mercat MCP tools split into 5 Read and Compare tools and 4 Cart, Dine-in, and Firewall tools" width="100%" />
  </picture>
</div>

<br />

| MCP Primitive | Available |
| :--- | :--- |
| **Resources** | `mercat://status` · `mercat://providers` · `mercat://firewall` · `mercat://carts` |
| **Prompts** | `order_best_price` · `grocery_basket_compare` · `shop_best_deal` · `book_dinner_table` |

<details>
<summary>Upstream OAuth 2.1 capabilities &amp; intentional scope boundaries</summary>

<br />

| Provider | Endpoint | Discovery Verified (`mercat probe`) |
| :--- | :--- | :--- |
| **Swiggy Food** | `https://mcp.swiggy.com/food` | RFC 9728 + RFC 8414 (`/auth`), PKCE `S256`, Dynamic Client Registration |
| **Swiggy Instamart** | `https://mcp.swiggy.com/im` | RFC 9728 + RFC 8414 (`/auth`), PKCE `S256`, Dynamic Client Registration |
| **Swiggy Dineout** | `https://mcp.swiggy.com/dineout` | RFC 9728 + RFC 8414 (`/auth`), PKCE `S256`, Dynamic Client Registration |
| **Swiggy Scenes** | `https://mcp.swiggy.com/scenes` | RFC 9728 + RFC 8414 (`/auth`), PKCE `S256`, Dynamic Client Registration |
| **Zomato** | `https://mcp-server.zomato.com/mcp` | RFC 9728 + RFC 8414, PKCE `S256`, Dynamic Client Registration |
| **Zepto** | `https://mcp.zepto.co.in/mcp` | RFC 9728 + RFC 8414 (`auth.zepto.co.in`), PKCE `S256`, Dynamic Client Registration |
| **Blinkit** | Pluggable `Provider` slot (`grocery`) | Defaults to `not_configured` (`MERCAT_BLINKIT_ENDPOINT` / `adapters.json`) |
| **Amazon India** | Pluggable `Provider` slot (`shopping`, `grocery`) | Defaults to `not_configured` (`MERCAT_AMAZON_ENDPOINT` / `adapters.json`) |
| **Flipkart** | Pluggable `Provider` slot (`shopping`, `grocery`) | Defaults to `not_configured` (`MERCAT_FLIPKART_ENDPOINT` / `adapters.json`) |

- **No brittle HTML scraping or anti-bot bypasses.** Unauthenticated requests never forge cookies or solve challenges.
- **No silent checkout or unverified fee bookings.** `mercat_checkout(action="place")` binds a SHA-256 cart digest (items, total, `address_id`, and authoritative live cart address) to a single-use human confirmation token and fails closed on empty/unverified totals or addresses; `mercat_dinein(action="book")` binds venue/slot/time/party-size/fee exposure and fails closed whenever slot fee terms are non-zero or unverified.
- **Localhost only.** Binds strictly to `127.0.0.1` loopback (`18743` default, persisted in `config.json` on port fallback) with cross-origin protection across `/mcp`, `/acp/*`, `/oauth/start`, and `/events`.

</details>

## Agents

<p align="center">Currently available to</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/agents-strip-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/agents-strip-light.svg" />
    <img src=".github/assets/agents-strip-light.svg" alt="18 supported AI agents: Claude Code, Antigravity, Cursor, Claude Desktop, Codex, Gemini CLI, VS Code, OpenClaw, Windsurf, OpenCode, Zed, Cline, Kiro, Trae, Roo Code, Amp, Goose, LM Studio" width="620" height="124" />
  </picture>
</p>

<p align="center">
  <b><code>mercat connect --agent auto</code></b><br />
  detects and configures all 18 supported hosts in parallel without touching your other MCP servers.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/agents-note-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/agents-note-light.svg" />
    <img src=".github/assets/agents-note-light.svg" alt="Using another MCP client? Run mercat connect --no-write --json to print a ready-to-paste config snippet." width="100%" />
  </picture>
</p>

## Token Benchmarks

Measured on Apple M4 (`CGO_ENABLED=0`, live `mercat` HTTP wire JSON and compact formatter via `mercat benchmark` + `go test -bench=BenchmarkServerHotPaths` against modeled 6-MCP upstream fixtures).

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/benchmarks-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/benchmarks-light.svg" />
    <img src=".github/assets/benchmarks-light.svg" alt="mercat benchmarks: 89.4% token reduction, 92.6% schema reduction, sub-millisecond local MCP latency" width="100%" />
  </picture>
</div>

## How It Works

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/architecture-light.svg" />
    <img src=".github/assets/architecture-light.svg" alt="mercat local MCP architecture" width="100%" />
  </picture>
</div>

<br />

One background `mercat serve` process holds OAuth 2.1 PKCE sessions in `~/.mercat/vault.json.enc` (`AES-256-GCM`, `0600`), dynamically caches upstream tool schemas in `schema_cache.json`, strips image/analytics bloat, runs cross-platform landed-cost and unit-price (`Rs/kg`, `Rs/L`, `Rs/pc`) comparisons concurrently, and serves `/mcp`, `/events`, and `/acp/challenges` on `127.0.0.1:18743`.

## Spend Firewall

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/privacy-grid-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/privacy-grid-light.svg" />
    <img src=".github/assets/privacy-grid-light.svg" alt="mercat spend firewall guarantees: safe by default, single-use tokens, spend and address caps, CLI/ACP-only unlock, 0600 AES-GCM vault, and prompt isolation" width="100%" />
  </picture>
</div>

## CLI

**Setup & OAuth**

```bash
mercat connect --agent auto         # Start local daemon and wire installed AI agents
mercat connect swiggy               # Loopback OAuth 2.1 PKCE for all 4 Swiggy MCPs
mercat connect swiggy --force       # Force fresh OAuth re-authentication
mercat connect zomato               # Loopback OAuth 2.1 PKCE for Zomato
mercat connect zepto                # Loopback OAuth 2.1 PKCE for Zepto
mercat disconnect swiggy            # Clear all Swiggy tokens across verticals
mercat probe                        # Verify RFC 9728/8414 discovery endpoints
mercat status                       # Check daemon, provider links, and firewall state
```

**Comparison & benchmarks**

```bash
mercat compare "chicken biryani" --vertical food --area Indiranagar
mercat compare "amul taaza 1L" --vertical grocery --sort unit_price
mercat compare "sony wh-1000xm5" --vertical shopping
mercat benchmark                    # Measure live schema and payload token savings
```

**Spend firewall (CLI & ACP-only approvals)**

```bash
mercat firewall status              # Show checkout mode, caps, and pending challenges
mercat firewall cap 800             # Set max INR spend cap per order
mercat firewall allow-address Home  # Enforce live delivery address allowlist tag
mercat firewall approve ch_8a91f2 --max 340  # Mint cart-pinned single-use token
mercat firewall reject ch_8a91f2    # Explicitly reject a pending challenge
mercat firewall revoke mconf_...    # Revoke an unused confirmation token
mercat firewall lock                # Emergency pause on all live checkouts
mercat firewall audit               # Inspect ~/.mercat/audit.jsonl decisions
```

**Daemon & profiles**

```bash
mercat connect --profile work --agent auto  # Add an isolated account profile
mercat profiles                             # List configured profiles
mercat stop                                 # Stop background daemon
```

## Build from Source

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icons/build-label-go-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/icons/build-label-go-light.svg" />
    <img src=".github/assets/icons/build-label-go-light.svg" alt="Pure Go, zero CGO" width="167" height="24" />
  </picture>
</p>

```bash
git clone https://github.com/airalabs-hq/mercat.git && cd mercat
CGO_ENABLED=0 go build -o ~/.local/bin/mercat ./cmd/mercat
CGO_ENABLED=0 go test ./...
```

Requires Go 1.25+ (see [`go.mod`](go.mod)), with no CGO or external system libraries.

<br />

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/footer-divider-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/footer-divider-light.svg" />
    <img src=".github/assets/footer-divider-light.svg" alt="" width="112" height="8" />
  </picture>
</div>

<br />

<p align="center">
  Built with <a href="https://github.com/modelcontextprotocol/go-sdk">go-sdk</a> and pure Go stdlib crypto.
</p>

<br />

<p align="center">
  <a href="https://airaai.in">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/footer-pill-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/footer-pill-light.svg" />
      <img src=".github/assets/footer-pill-light.svg" alt="aira" width="106" height="40" />
    </picture>
  </a>
</p>
