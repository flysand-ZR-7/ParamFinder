# ParamFinder v3.0 (12-Platform Deep Paginated Archive, JS Spider, `-all` & Zero-Duplicate Edition)

Upgraded from [MouathA/ParamFinder](https://github.com/MouathA/ParamFinder) by **flysand-ZR-7 (DeZsec)** — zero external dependencies, pre-compiled Linux/macOS/Windows executable `ParamFinder.jar` (Java 8+).

## Quick Install (Linux / macOS / Windows)

```bash
git clone https://github.com/flysand-ZR-7/ParamFinder.git
cd ParamFinder
java -jar ParamFinder.jar -d example.com -all -o output.txt
```

---

## 12 Integrated Parallel Platforms (Deep Paginated — 100x+ Higher Yield!)

| # | Source Flag | Platform | Pagination / Depth | What It Extracts |
|---|---|---|---|---|
| 1 | `commoncrawl` | **Common Crawl Multi-Index CDX** | **Latest 6 indexes IN PARALLEL** x up to **10 pages/index** (`matchType=domain`) | Tens of thousands of historical URLs across apex + all subdomains |
| 2 | `wayback` | **Internet Archive Wayback CDX** | **`showResumeKey=true`** paginated (`50,000`/page, unlimited) | Full Wayback history with 45s+ streaming read timeout |
| 3 | `otx` | **AlienVault OTX** | **Unlimited pagination** across both `domain` & `hostname` | Complete OTX passive URL archive |
| 4 | `arquivo` | **Arquivo.pt Web Archive CDX** | **`matchType=domain`** (`50,000` URLs) | Independent European web archive (works even if Wayback is down) |
| 5 | `urlscan` | **URLScan.io** | **`search_after` cursor pagination** (up to 15 pages) | Scanned live page & task URLs |
| 6 | `jsspider` | **Live HTML + JavaScript Bundle Spider** | Crawls live HTML + parses up to **35 `.js` bundles** in parallel | Extracts brand-new SPA routes, `/api/v1/...`, `/graphql`, `.json`, `.js`, & query endpoints directly from live JS |
| 7 | `sitemaps` | **Live `robots.txt` + `sitemap.xml` Harvester** | Recursive up to 20 nested XML sitemaps | `Disallow:`/`Allow:` paths + all XML `<loc>` URLs |
| 8 | `hackertarget` | **HackerTarget** | `pagelinks` + `hostsearch` | Live crawled links + passive subdomains |
| 9 | `crtsh` | **crt.sh** | Certificate Transparency (`q=.domain` + fallback) | Subdomain endpoints from CT logs |
| 10 | `certspotter` | **SSLMate CertSpotter** | Live CT issuances | Subdomain endpoints |
| 11 | `subdomaincenter` | **Subdomain.center** | Passive subdomain API | Subdomain endpoints |
| 12 | `virustotal` | **VirusTotal Domain Report** | Optional (`-vt-key` / `$VT_API_KEY`) | `detected_urls`, `undetected_urls`, and subdomains |

---

## Strict Zero-Duplicate Guarantee
Every URL across all 12 platforms is normalized (`http`/`https` & hostname lowercased, default `:80`/`:443` stripped, root `//` collapsed, path & query case preserved) into a thread-safe `LinkedHashSet` — guaranteeing **0 exact duplicates** in your final `output.txt`.

---

## Usage & Maximum Yield Examples

### 1. Standard Deep Scan — EVERY URL & Extension (`-all`, Zero Duplicates)
```bash
java -jar ParamFinder.jar -d target.com -all -o output.txt
```

### 2. Maximum Yield "Nuclear" Mode (10 CommonCrawl Indexes, ALL Pages, Unlimited OTX/Wayback)
```bash
java -jar ParamFinder.jar -d target.com -all -cc-indexes 10 -cc-pages 0 -max-pages 0 -o mega_output.txt
```

### 3. ALL Parameterized URLs Across Every Extension (Even `.js?v=...`, `.json?id=...`, `.pdf?...`)
```bash
java -jar ParamFinder.jar -d target.com -all -p -o all_params.txt
```

### 4. Extract ONLY Specific Juicy Extensions (`.js`, `.json`, `.pdf`, `.txt`, `.xml`, `.env`)
```bash
java -jar ParamFinder.jar -d target.com -ext .js,.json,.pdf,.txt,.xml,.env -o juicy.txt
```

### 5. Pipe Directly into `curlprobe` / `httpx`
```bash
java -jar ParamFinder.jar -d target.com -all -silent | curlprobe -mc 200,301,302,404 -title
```

---

## All CLI Options
| Flag | Description |
|---|---|
| `-d, --domain <domain>` | Target domain (includes subdomains by default) |
| `-l, --list <file>` | Bulk file of target domains (one per line) |
| `-o, --output <file>` | Output file path (omit to stream to stdout) |
| `-all, --all` | Disable blacklist — include EVERY URL & file extension |
| `-p, --params` | Extract parameterized URLs (`?key=val`) only |
| `-ext <list>` | Return ONLY URLs ending with these extensions |
| `-include <list>` | Keep default blacklist EXCEPT allow these extensions |
| `-exclude <list>` | Custom blacklist instead of default |
| `-sources <list>` | Comma-separated sources or `all` (default: all 12) |
| `-cc-indexes <n>` | Number of latest CommonCrawl indexes to scan in parallel (default: `6`) |
| `-cc-pages <n>` | Max pages per CommonCrawl index (default: `10`, `0` = all pages) |
| `-max-js <n>` | Max JS bundles to parse in `jsspider` (default: `35`) |
| `-max-pages <n>` | Max pagination pages for OTX/Wayback/URLScan (default: `0` = unlimited) |
| `-vt-key <key>` | Optional VirusTotal API key (or `$VT_API_KEY`) |
| `-urlscan-key <key>` | Optional URLScan.io API key (or `$URLSCAN_API_KEY`) |
| `-otx-key <key>` | Optional AlienVault OTX API key (or `$OTX_API_KEY`) |
| `-no-subs` | Exact host only (exclude subdomains) |
| `-timeout <sec>` | HTTP read timeout in seconds (default: `30`) |
| `-silent` | Suppress banner and logs |
| `-no-color` | Disable ANSI colors |
