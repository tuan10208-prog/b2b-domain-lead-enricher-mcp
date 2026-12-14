<p align="center">
  <img src="https://raw.githubusercontent.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/main/assets/icon.png" alt="Website Contact, Email & Tech Stack Scraper (B2B MCP) icon" width="96" height="96" />
</p>

# Website Contact, Email & Tech Stack Scraper (B2B MCP) (`aurelia-labs/b2b-domain-lead-enricher-mcp`)

Enrich B2B company domains via **100% pure-HTTP Python** (`256MB` RAM, zero browser or proxy overhead) combining an **SSRF-pinned Link-Guided crawler** with **DNS-over-HTTPS (DoH) authority verification** (`MX`, `SPF`, `DMARC`, and SaaS TXT signals) - available both as a **100% free MIT local stdio MCP server / CLI** and an optional **Apify Pay-Per-Event & Multi-Tenant Standby `/mcp`** Actor.

---

## Key Capabilities & Dual-Plane Architecture

- **Plane 1 - SSRF-Pinned Pure-HTTP Crawler (`src/security.py`, `src/http_client.py`):**
  - Normalizes IDN hostnames to Punycode ASCII before RFC 1035 validation, upgrades bare domains and `http://` URLs to `https://`, and automatically falls back to `https://www.<domain>` via pinned DNS when apex DNS/connection fails.
  - Pins every TCP/TLS socket (`certifi` SNI) exclusively to globally routable public IPs, blocking loopback (`127.0.0.0/8`), RFC 1918 private ranges, cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and IPv6 mapped/6to4/Teredo addresses on initial connections and up to `3` validated redirects.
  - Enforces 3-label tenant isolation across `SHARED_PUBLIC_SUFFIXES` (`github.io`, `vercel.app`, `netlify.app`, `pages.dev`, `webflow.io`, `herokuapp.com`, `onrender.com`, `myshopify.com`, `substack.com`) so `acme.vercel.app` can never redirect into `evil.vercel.app`, and blocks redirects from 2-label public suffixes down into tenant subdomains.
  - Caps streaming decompression at `4 MB` per response, enforces a `0.25s` polite per-host delay, parallelizes across distinct domains with `ThreadPoolExecutor(max_workers=4)`, caps each domain at `5` HTTP requests and a `10.0s` hard deadline, respects `robots.txt` on secondary paths, and honors [`data/domain_optout_list.txt`](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/blob/main/data/domain_optout_list.txt) (`status: "opted_out"`, `$0.00`).
- **Plane 2 - DoH Authority Verifier (`src/doh_client.py`):**
  - Connects solely over HTTPS to the hard allowlist `{"dns.google", "cloudflare-dns.com"}` (`2.5s` timeout per query with automatic fallback).
  - Queries `MX` (type 15), `TXT` (type 16, unquoting multi-part strings), and `_dmarc.<tenant_domain>` (`TXT`) to classify `emailProvider` (`google_workspace`, `microsoft_365`, `protonmail`, `fastmail`, `zoho`, `aws_ses`, `cloudflare_email`, `custom_mx`, `none`), `spfRecord`, `dmarcPolicy` (`none`, `quarantine`, `reject`, `missing`), and non-secret `dnsTxtTechSignals` (`slack-domain-verification`, `stripe-verification`, `atlassian-domain-verification`, `hubspot-developer-verification`, and more).
- **Link-Guided Contact, Email, Tech Stack & Buying Signal Extraction (`src/extractor.py`, `src/tech_fingerprints.py`):**
  - Scans `<a href>` on the homepage to detect external ATS boards (`Greenhouse`, `Lever`, `Ashby`, `Workday`, `Workable`, `SmartRecruiters`) without ever crawling external hosts, selects up to `3` same-tenant internal subpaths matching `contact|about|impressum|legal|privacy|security|careers|jobs`, and probes RFC 9116 `/.well-known/security.txt` plus `/llms.txt`.
  - Decodes Cloudflare Email Protection (`data-cfemail` XOR and `/cdn-cgi/l/email-protection#...`), unescapes HTML entities (`&#64;`), parses `application/ld+json` (`Organization` / `ContactPoint`), extracts normalized phones and canonical social profiles (`linkedin`, `github`, `x`, `youtube`), and identifies **150+ tech stack fingerprints** across HTTP headers, cookies, `<meta name="generator">`, script/link assets, and DNS MX/TXT records.
  - Emits cross-ecosystem `buyingSignals` (`isHiring`, `detectedAtsBoardUrl`, `atsProvider`, `isShopifyStore`, `hasLlmsTxt`, `hasSecurityTxt`, `hasSpf`, `hasDmarc`).

---

## Anti-Noise Filtering & GDPR Art. 6/14 Safeguards

1. **Hard Placeholder & Asset Denylist:** Drops RFC 2606 / placeholder domains (`example.com/org/net`, `acme.com`, `resend.dev`, `test.com`, `yourdomain.com`, `domain.com`, `company.com`, `email.com`, `sentry.io`, `wixpress.com`), retina/asset false positives (`@2x.`, `@3x.`, `.png`, `.webp`, `.svg`, `.js`, `.css`), and junk local-parts (`you`, `user`, `name`, `yourname`, `noreply`, `no-reply`, `donotreply`).
2. **Domain-Affinity Check:** Free-body regex email matches are accepted only when matching the target tenant domain; third-party email domains are accepted only when explicitly declared in `mailto:`, `application/ld+json`, or `/.well-known/security.txt`.
3. **Role-Token Classifier & Default Redaction (`includePersonalEmails: false`):** Splits `local_part` on `[-._]+` (`1..3` tokens) and classifies an address into `roleEmails` only when every token is in `ALLOWED_ROLE_VOCAB` and at least one token is in `ROLE_HEAD_NOUNS` (keeping `security-reports@posthog.com`, `customer-support@`, and `investor-relations@` while keeping `sales.john@company.com` out of `roleEmails`). By default, `personalEmails` is returned empty with `redactedPersonalEmailCount` reported; setting `includePersonalEmails: true` outputs only verbatim publicly published addresses found on crawled pages and never guesses or permutes employee emails.

---

## Pay-Per-Event (PPE) Pricing - Optional Apify Cloud Hosting

> **Free MIT Local Edition vs. Optional Cloud:** Local **stdio MCP** (`uvx` or `python -m src.mcp_server`) and the **local CLI** (`python -m src.main`) are **100% free and open-source under the [MIT License](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/blob/main/LICENSE)** with zero credits required. Hosted **Apify Store** execution ([`apify.com/aurelia-labs/b2b-domain-lead-enricher-mcp`](https://apify.com/aurelia-labs/b2b-domain-lead-enricher-mcp)) bills per event as declared in [`.actor/pay_per_event.json`](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/blob/main/.actor/pay_per_event.json):

| Event | Tier | Price (USD) | Role | When Billed |
|---|---|---:|---|---|
| `apify-actor-start` | All tiers | `$0.00005` | Platform startup (batch) | Managed automatically by Apify on batch Actor startup (never manually charged in code). |
| `domain_enriched` | `FREE` | `$0.003` | **Primary Event** | Per domain successfully enriched (`status == "enriched"`) from `>= 1` valid HTML page or RFC 9116 `security.txt`. |
| `domain_enriched` | `BRONZE` | `$0.0025` | **Primary Event** | Automatic 16.7% volume/tier discount for Apify Bronze subscribers. |
| `domain_enriched` | `SILVER` | `$0.002` | **Primary Event** | Automatic 33.3% volume/tier discount for Apify Silver subscribers. |
| `domain_enriched` | `GOLD` | `$0.0015` | **Primary Event** | Automatic 50.0% volume/tier discount for Apify Gold+ subscribers. |

> **Zero-Charge Fairness:** When Plane 1 is blocked by WAF (`HTTP 403/429/timeout`) and Plane 2 DoH succeeds, the Actor returns `dnsSignals` with `status: "partial_dns_only"` and `charged: false` (`$0.00`). Likewise, `ssrf_blocked`, `opted_out`, `invalid_domain`, `dns_not_found`, and `charge_limit_reached` incur `$0.00`. In mixed batches and Standby MCP calls, `Charge-Before-Deliver` settles only `enriched` domains and redacts paid fields for any domain exceeding `ACTOR_MAX_TOTAL_CHARGE_USD`.

---

## Quick Start: Local Free MCP (`stdio`), Local CLI & Remote Standby `/mcp`

### 1. Local JSON-RPC 2.0 `stdio` MCP (`uvx`, `.mcpb`, or `python`) - Free (MIT)

Run directly from GitHub in one command with `uvx` (zero manual cloning):

```bash
uvx --from git+https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp b2b-domain-lead-enricher-mcp
```

Or install the deterministic desktop bundle (`b2b-domain-lead-enricher-mcp.mcpb`) from [GitHub Releases v1.1.0](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/releases/download/v1.1.0/b2b-domain-lead-enricher-mcp.mcpb), or configure `uvx` in your MCP client JSON:

```json
{
  "mcpServers": {
    "b2b-domain-lead-enricher": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp.git",
        "b2b-domain-lead-enricher-mcp"
      ]
    }
  }
}
```

Or run directly from a local checkout:

```json
{
  "mcpServers": {
    "b2b-domain-lead-enricher": {
      "command": "python",
      "args": ["-m", "src.mcp_server"]
    }
  }
}
```

### 2. Free 0-Credit Local CLI (`python -m src.main`)

```bash
# Default GDPR-safe mode (roleEmails + redactedPersonalEmailCount + DNS + techStack + buyingSignals)
python -m src.main linear.app posthog.com fly.io

# Opt-in to verbatim publicly published personal emails found on crawled pages
python -m src.main linear.app --include-personal-emails

# Run local HTTP MCP server on port 4321
python -m src.main --standby --port 4321
```

### 3. Remote Streamable HTTP MCP (Apify Multi-Tenant Standby `/mcp`) - Optional Cloud

Exposes **1 tool** (`enrich_b2b_domains`, `1..5` domains per call, `45s` budget):

```json
{
  "mcpServers": {
    "apify-b2b-domain-lead-enricher": {
      "url": "https://mcp.apify.com?tools=aurelia-labs/b2b-domain-lead-enricher-mcp"
    }
  }
}
```

---

## Ready-to-Import n8n Automation Template

Enrich inbound lead domains into CRM-ready records in 60 seconds with [`n8n_workflows/b2b_domain_lead_enrichment_crm.json`](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/blob/main/n8n_workflows/b2b_domain_lead_enrichment_crm.json):

1. Open [Website Contact, Email & Tech Stack Scraper (B2B MCP) on Apify Store](https://apify.com/aurelia-labs/b2b-domain-lead-enricher-mcp) and copy your API token (**Apify includes `$5/mo` in free platform credits** - over 1,600 enriched B2B domains/month at `$0.003`/domain on the Free tier, with `$0.00` charged on WAF-blocked DNS-only fallbacks).
2. In **n8n**, click **Workflows -> Import from File** and upload [`b2b_domain_lead_enrichment_crm.json`](https://github.com/tuan10208-prog/b2b-domain-lead-enricher-mcp/blob/main/n8n_workflows/b2b_domain_lead_enrichment_crm.json).
3. Set `APIFY_API_TOKEN` and `HUBSPOT_WEBHOOK_URL` (or enable the optional Google Sheets node with `GOOGLE_SHEET_ID`), then trigger manually or via `POST` webhook with `{"domains": ["linear.app", "posthog.com"]}` to route verified role emails, DMARC/MX provider, 150+ tech stack tags, and ATS hiring signals straight into HubSpot or Google Sheets.

---

## Open Benchmark

Measured locally on `v1.1.0` (`python -m src.mcp_server` + `enrich_domains(..., max_workers=4)` over pure-HTTP + DoH with zero headless browser or proxy overhead, `includePersonalEmails=false`):

- **Stdio MCP cold start (`initialize` + `tools/list`):** `0.202s`
- **3-domain concurrent smoke wall time (`linear.app`, `posthog.com`, `fly.io`):** `3.18s`
- **Peak OS working-set RAM (`PeakWorkingSetSize`):** `46.97 MB` (within `256 MB` Apify Standby container limit)
- **Built-in fingerprint catalog size:** `151` rules

| Domain | Status | Elapsed (s) | Pages Crawled | Role Emails | Email Provider | DMARC Policy | Tech Stack Count | `llms.txt` / `security.txt` |
|---|---|---:|---:|---:|---|---|---:|---|
| `linear.app` | `enriched` | `3.179` | `4` | `2` | `google_workspace` | `reject` | `15` | `true` / `true` |
| `posthog.com` | `enriched` | `1.915` | `4` | `1` | `google_workspace` | `quarantine` | `12` | `true` / `true` |
| `fly.io` | `enriched` | `2.721` | `4` | `2` | `google_workspace` | `quarantine` | `3` | `true` / `true` |
