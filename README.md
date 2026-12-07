# OFAC Sanctions & RDAP Domain Compliance Enricher

Automate **KYC, KYB, AML sanctions screening, and domain compliance due diligence** in one API call.

Screens **entity/person names and crypto wallet addresses** directly against the live **US Treasury OFAC SDN list** (`sdn.csv`) with exact + fuzzy token matching and confidence scores, AND enriches **domain names** via the live **IANA RDAP DNS bootstrap** (`dns.json`) for registrar, registration/expiration dates, domain age, EPP lock status, and compliance risk flags.

Built for **fintech compliance teams, B2B onboarding pipelines, AI agents (MCP), and n8n workflows**. **Zero paid API keys required.**

---

## Why Use This Actor?

- **Live US Treasury OFAC SDN Screening**: Downloads and indexes the official `sdn.csv` directly from `treasury.gov` on every run — always up to date, zero stale caches.
- **Exact + Fuzzy Name Matching**: Fast token-indexed fuzzy matching with configurable `fuzzyThreshold` and `confidence` scores (`0.0–1.0`) + `risk_level` (`CRITICAL`, `HIGH`, `MEDIUM`, `CLEAR`).
- **Sanctioned Crypto Wallet Screening**: Extracts and indexes every `Digital Currency Address` (ETH, BTC/XBT, USDT, TRX, XMR, etc.) embedded in OFAC SDN remarks.
- **Live IANA RDAP Domain Enrichment**: Resolves authoritative registry RDAP endpoints via `data.iana.org/rdap/dns.json` to extract registrar, IANA registrar ID, creation/expiry dates, `domain_age_days`, EPP statuses, DNSSEC, and compliance flags (`NEWLY_REGISTERED_DOMAIN`, `NO_TRANSFER_LOCK`, `EXPIRING_SOON`, `SUSPENDED_OR_HOLD`).

---

## Pay-Per-Event (PPE) Pricing

| Event | Description | Price (USD) |
|---|---|---|
| `actor-start` | Charged once per compliance run | `$0.005` |
| `compliance-check` | Charged per entity, crypto wallet, or domain checked | `$0.005` |

---

## Input Example (Copy-Paste JSON)

```json
{
  "entities": [
    "BANCO NACIONAL DE CUBA",
    "Acme Software Labs Inc"
  ],
  "wallets": [
    "0x8589427373D6D84E98730D7795D8f6f8731FDA16"
  ],
  "domains": [
    "github.com",
    "example.com"
  ],
  "fuzzyThreshold": 0.82,
  "maxMatchesPerEntity": 5
}
```

### Output Examples

**OFAC Entity Match:**
```json
{
  "check_type": "OFAC_ENTITY",
  "input": "BANCO NACIONAL DE CUBA",
  "matched": true,
  "risk_level": "CRITICAL",
  "highest_confidence": 1.0,
  "match_count": 1,
  "matches": [
    {
      "ent_num": "306",
      "sdn_name": "BANCO NACIONAL DE CUBA",
      "sdn_type": "entity",
      "program": "CUBA",
      "match_type": "EXACT",
      "confidence": 1.0,
      "remarks": "a.k.a. 'BNC'."
    }
  ],
  "checked_at": "2026-12-07T05:42:00+00:00"
}
```

**RDAP Domain Enrichment:**
```json
{
  "check_type": "RDAP_DOMAIN",
  "input": "github.com",
  "domain": "github.com",
  "tld": "com",
  "rdap_server": "https://rdap.verisign.com/com/v1",
  "registrar": "MarkMonitor Inc.",
  "iana_registrar_id": "292",
  "created_at": "2007-10-09T18:20:50Z",
  "expires_at": "2028-10-09T18:20:50Z",
  "last_changed_at": "2026-09-07T09:22:52Z",
  "domain_age_days": 6998,
  "days_until_expiry": 672,
  "status": [
    "client delete prohibited",
    "client transfer prohibited",
    "client update prohibited"
  ],
  "nameservers": ["dns1.p08.nsone.net"],
  "dnssec_signed": false,
  "compliance_flags": [],
  "risk_level": "LOW",
  "checked_at": "2026-12-07T05:42:00+00:00"
}
```

---

## Use with Apify MCP (Claude Desktop / Cursor)

Add the Apify MCP server to `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "apify": {
      "command": "npx",
      "args": [
        "-y",
        "@apify/actors-mcp-server",
        "--actors",
        "hpower2/ofac-rdap-compliance"
      ],
      "env": {
        "APIFY_TOKEN": "<YOUR_APIFY_TOKEN>"
      }
    }
  }
}
```

Then prompt Claude or Cursor:
> *"Screen 'Acme Global Trading Ltd' against OFAC SDN and enrich `acmeglobal.com` via RDAP; flag any compliance risks."*

---

## Use with n8n

Use the **HTTP Request** node (or the official **Apify** n8n node) inside your KYB/onboarding workflow:

- **Method:** `POST`
- **URL:** `https://api.apify.com/v2/acts/hpower2~ofac-rdap-compliance/run-sync-get-dataset-items?token={{$env.APIFY_TOKEN}}`
- **Body (JSON):**
```json
{
  "entities": ["{{$json.company_name}}"],
  "wallets": ["{{$json.payout_wallet}}"],
  "domains": ["{{$json.company_domain}}"]
}
```
Branch on `risk_level === "CRITICAL" || risk_level === "HIGH"` to route cases to manual compliance review.

---

## Run Locally (Standalone — Zero Dependencies)

```bash
python3 -u -m src --input-json '{"entities": ["BANCO NACIONAL DE CUBA"], "domains": ["github.com"]}'
```

Run tests:

```bash
pytest -v
```
