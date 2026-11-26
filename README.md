# ParamFinder v2.5 (11-Platform Parallel Archive, `-all` & Strict Deduplication Edition)

Upgraded from [MouathA/ParamFinder](https://github.com/MouathA/ParamFinder) by **flysand-ZR-7 (DeZsec)** — zero external dependencies, pre-compiled Linux/macOS/Windows executable `ParamFinder.jar` (Java 8+).

## Quick Install (Linux / macOS / Windows)

```bash
git clone https://github.com/flysand-ZR-7/ParamFinder.git
cd ParamFinder
java -jar ParamFinder.jar -d example.com -all -o output.txt
```

---

## 11 Integrated Passive URL & Endpoint Platforms (Run in Parallel)

| # | Source Flag | Platform | API Key | What It Extracts |
|---|---|---|---|---|
| 1 | `wayback` | **Internet Archive Wayback Machine CDX** | Free / Keyless | Historical URLs, parameters, JS/JSON/PDF/API paths (`matchType=domain`) |
| 2 | `otx` | **AlienVault OTX** | Free / Keyless *(optional `-otx-key`)* | Paginated passive URL list across domain & subdomains |
| 3 | `urlscan` | **URLScan.io** | Free / Keyless *(optional `-urlscan-key`)* | Scanned live page & task URLs |
| 4 | `commoncrawl` | **Common Crawl (Multi-Index)** | Free / Keyless | Crawled URLs across the **latest 3 Common Crawl indexes** (`-cc-indexes`) |
| 5 | `arquivo` | **Arquivo.pt Web Archive CDX** | Free / Keyless | Independent European web archive historical URLs (great backup when Wayback is down!) |
| 6 | `hackertarget` | **HackerTarget** | Free / Keyless | Live crawled page links (`pagelinks`) + passive subdomains (`hostsearch`) |
| 7 | `sitemaps` | **Live `robots.txt` + `sitemap.xml` Harvester** | Free / Keyless | `Disallow:`/`Allow:` paths + recursive XML `<loc>` endpoints |
| 8 | `crtsh` | **crt.sh** | Free / Keyless | Certificate Transparency subdomain endpoints |
| 9 | `certspotter` | **SSLMate CertSpotter** | Free / Keyless | Real-time Certificate Transparency subdomain endpoints |
| 10 | `subdomaincenter` | **Subdomain.center** | Free / Keyless | Passive subdomain intelligence endpoints |
| 11 | `virustotal` | **VirusTotal Domain Report** | Optional (`-vt-key` / `VT_API_KEY`) | `detected_urls`, `undetected_urls`, and subdomains |

## Zero Exact Duplicates (Strict Canonical Deduplication)
Every URL collected across all 11 platforms is normalized before entering a thread-safe `LinkedHashSet`:
- Lowercases scheme (`HTTP://` -> `http://`) and hostname (`EXAMPLE.COM` -> `example.com`) while preserving case-sensitive paths and query parameters.
- Strips redundant default ports (`:80` on `http://` and `:443` on `https://`) that archives like Wayback & CommonCrawl frequently emit as false duplicates.
- Normalizes bare domain roots (`https://sub.example.com` == `https://sub.example.com/`).
- Guarantees **0 exact duplicates** in your final `output.txt` file!

---

## Usage

```bash
java -jar ParamFinder.jar -d <domain> [options]
```

### Key Options
| Flag | Description |
|---|---|
| `-d, --domain <domain>` | Target domain to scan (includes subdomains by default) |
| `-l, --list <file>` | File containing list of target domains (one per line) |
| `-o, --output <file>` | Save strictly deduplicated URLs to file (omit to print to stdout) |
| `-all, --all` | **Return EVERY type of URL & endpoint** (disables blacklist completely) |
| `-p, --params` | Extract URLs with query parameters (`?key=val`) only (combinable with `-all`) |
| `-ext, --only-ext <list>` | Return ONLY URLs ending with these extensions (e.g. `-ext .js,.json,.pdf,.txt`) |
| `-include <list>` | Keep default blacklist EXCEPT un-blacklist these extensions |
| `-exclude <list>` | Use custom extension blacklist instead of default |
| `-sources <list>` | Comma-separated sources or `all` (default: all 11) |
| `-cc-indexes <n>` | Number of latest CommonCrawl indexes to query (default: `3`) |
| `-vt-key <key>` | Optional VirusTotal API key (or set `VT_API_KEY` env var) |
| `-urlscan-key <key>` | Optional URLScan.io API key (or set `URLSCAN_API_KEY` env var) |
| `-otx-key <key>` | Optional AlienVault OTX API key (or set `OTX_API_KEY` env var) |
| `-no-subs` | Only collect URLs for the exact host (exclude subdomains) |
| `-timeout <sec>` | HTTP connect/read timeout in seconds (default: `25`) |
| `-max-pages <n>` | Max pagination pages for OTX (default: `20`, `0` = unlimited) |
| `-silent` | Suppress banner and logs (clean URLs only) |
| `-no-color` | Disable ANSI terminal colors |

---

## Examples

### 1. Get EVERY Type of Endpoint Across All 11 Platforms (Zero Duplicates!)
```bash
java -jar ParamFinder.jar -d example.com -all -o output.txt
```

### 2. Get ALL Parameterized URLs Across ALL Extensions (Even `.js?v=...`, `.json?id=...`, `.pdf?...`)
```bash
java -jar ParamFinder.jar -d example.com -all -p -o all_params.txt
```

### 3. Extract ONLY Specific Juicy Extensions (`.js`, `.json`, `.pdf`, `.txt`, `.xml`)
```bash
java -jar ParamFinder.jar -d example.com -ext .js,.json,.pdf,.txt,.xml -o juicy_endpoints.txt
```

### 4. Include VirusTotal Alongside All 10 Keyless Sources
```bash
java -jar ParamFinder.jar -d example.com -all -vt-key YOUR_VT_KEY -o output.txt
```

### 5. Pipe Directly into `curlprobe` to Check Live Status Codes (`200`, `301`, `302`, `404`)
```bash
java -jar ParamFinder.jar -d example.com -all -silent | curlprobe -mc 200,301,302,404 -title
```

---

## Rebuilding on Linux (Optional — Pre-Compiled `ParamFinder.jar` Included)
```bash
chmod +x build.sh
./build.sh
```
