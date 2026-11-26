package org.Mouath;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {

    private static final String VERSION = "3.0.0";
    private static final String USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 ParamFinder/" + VERSION;

    private static final List<String> ALL_DEFAULT_SOURCES = Collections.unmodifiableList(Arrays.asList(
            "wayback",
            "otx",
            "urlscan",
            "commoncrawl",
            "arquivo",
            "jsspider",
            "sitemaps",
            "hackertarget",
            "crtsh",
            "certspotter",
            "subdomaincenter",
            "virustotal"
    ));

    private static final Set<String> DEFAULT_BLACKLIST = Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
            ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".svg", ".json",
            ".css", ".js", ".webp", ".woff", ".woff2", ".eot", ".ttf",
            ".otf", ".mp4", ".txt"
    )));

    private static final Pattern PARAM_URL_PATTERN = Pattern.compile("(https?://\\S+\\?\\S+)");
    private static final Pattern JSON_URL_PATTERN = Pattern.compile("\"url\"\\s*:\\s*\"(https?://(?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern ANY_HTTP_URL_PATTERN = Pattern.compile("\"(https?://(?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern CDX_API_PATTERN = Pattern.compile("\"cdx-api\"\\s*:\\s*\"(https?://[^\"]+)\"");
    private static final Pattern CC_PAGES_PATTERN = Pattern.compile("\"pages\"\\s*:\\s*(\\d+)");
    private static final Pattern HAS_NEXT_TRUE_PATTERN = Pattern.compile("\"has_next\"\\s*:\\s*true");
    private static final Pattern HAS_MORE_TRUE_PATTERN = Pattern.compile("\"has_more\"\\s*:\\s*true");
    private static final Pattern URLSCAN_SORT_PATTERN = Pattern.compile("\"sort\"\\s*:\\s*\\[\\s*(\\d+)\\s*,\\s*\"([^\"]+)\"\\s*\\]");
    private static final Pattern XML_LOC_PATTERN = Pattern.compile("<loc>\\s*(https?://[^<\\s]+)\\s*</loc>", Pattern.CASE_INSENSITIVE);
    private static final Pattern CRTSH_NAME_PATTERN = Pattern.compile("\"name_value\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern CERTSPOTTER_DNS_PATTERN = Pattern.compile("\"dns_names\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL);
    private static final Pattern QUOTED_STRING_PATTERN = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");

    // HTML + JS LinkFinder patterns for live jsspider source
    private static final Pattern HTML_ATTR_URL_PATTERN = Pattern.compile(
            "(?i)(?:href|src|action|data-url|data-src|content)\\s*=\\s*[\"']([^\"'<>\\s]+)[\"']");
    private static final Pattern JS_FULL_URL_PATTERN = Pattern.compile(
            "(https?://[a-zA-Z0-9._\\-:/?&#=%+~@!,;]+)");
    private static final Pattern JS_REL_ENDPOINT_PATTERN = Pattern.compile(
            "[\"'`](/[a-zA-Z0-9_\\-./]+(?:\\?[a-zA-Z0-9_\\-=&%+.]+)?)[\\s\"'`]");

    private static class Config {
        String domain = null;
        String domainListFile = null;
        String outputFile = null;
        boolean includeAll = false;
        boolean extractParamsOnly = false;
        boolean noSubs = false;
        boolean silent = false;
        boolean noColor = false;
        int timeoutSec = 30;
        int maxPages = 0;       // 0 = unlimited for OTX & Wayback resumeKey
        int ccIndexes = 6;      // Latest 6 CommonCrawl indexes queried in parallel
        int ccMaxPages = 10;    // Up to 10 pages per CC index (0 = unlimited)
        int maxJsFiles = 35;    // Max JS bundles to fetch in jsspider
        String vtApiKey = System.getenv("VT_API_KEY");
        String urlscanApiKey = System.getenv("URLSCAN_API_KEY");
        String otxApiKey = System.getenv("OTX_API_KEY");
        Set<String> onlyExtensions = new LinkedHashSet<String>();
        Set<String> includeExtensions = new LinkedHashSet<String>();
        Set<String> excludeExtensions = new LinkedHashSet<String>();
        List<String> sources = new ArrayList<String>(ALL_DEFAULT_SOURCES);
    }

    public static void main(String[] args) {
        Config cfg;
        try {
            cfg = parseArgs(args);
        } catch (IllegalArgumentException e) {
            printBanner(false);
            System.err.println(ConsoleColors.RED_BOLD + "[-] Error: " + e.getMessage() + ConsoleColors.RESET);
            System.err.println("Run 'java -jar ParamFinder.jar -h' for usage instructions.");
            System.exit(1);
            return;
        }

        if (cfg == null) {
            System.exit(0);
            return;
        }

        if (!cfg.silent) {
            printBanner(cfg.noColor);
        }

        List<String> domains = new ArrayList<String>();
        if (cfg.domain != null && !cfg.domain.trim().isEmpty()) {
            domains.add(normalizeDomain(cfg.domain));
        }
        if (cfg.domainListFile != null && !cfg.domainListFile.trim().isEmpty()) {
            try {
                domains.addAll(loadDomainsFromFile(cfg.domainListFile));
            } catch (IOException e) {
                err(cfg, "[!] Failed to read domain list file: " + e.getMessage());
                System.exit(1);
                return;
            }
        }

        if (domains.isEmpty()) {
            err(cfg, "[-] Please provide a target domain (-d example.com) or domain list (-l domains.txt).");
            System.err.println("Run 'java -jar ParamFinder.jar -h' for usage instructions.");
            System.exit(1);
            return;
        }

        Set<String> effectiveBlacklist = buildEffectiveBlacklist(cfg);
        if (!cfg.silent) {
            String modeDesc;
            if (!cfg.onlyExtensions.isEmpty()) {
                modeDesc = "ONLY extensions " + cfg.onlyExtensions;
            } else if (cfg.includeAll) {
                modeDesc = "ALL URLs & Extensions (Blacklist DISABLED)";
            } else if (!cfg.excludeExtensions.isEmpty()) {
                modeDesc = "Custom Exclude List " + effectiveBlacklist;
            } else if (!cfg.includeExtensions.isEmpty()) {
                modeDesc = "Default Blacklist minus " + cfg.includeExtensions;
            } else {
                modeDesc = "Default ParamFinder Blacklist (17 static extensions skipped; pass -all for every URL)";
            }
            info(cfg, "[+] Targets: " + domains.size() + " | Mode: " + modeDesc + (cfg.extractParamsOnly ? " [Params Only]" : ""));
            info(cfg, "[+] Sources (" + cfg.sources.size() + "): " + String.join(", ", cfg.sources)
                    + " | CC-Indexes: " + cfg.ccIndexes + " | Subdomains: " + (!cfg.noSubs) + " | Dedup: STRICT");
        }

        // LinkedHashSet preserves insertion order and guarantees ZERO exact duplicates
        Set<String> collected = new LinkedHashSet<String>();
        for (String targetDomain : domains) {
            if (!cfg.silent) {
                info(cfg, "[*] Deep-scanning: " + targetDomain + (cfg.noSubs ? " (host only)" : " (domain + subdomains)"));
            }
            collectForDomain(targetDomain, cfg, effectiveBlacklist, collected);
        }

        try {
            if (cfg.outputFile != null && !cfg.outputFile.trim().isEmpty()) {
                writeOutputFile(cfg.outputFile, collected);
                if (!cfg.silent) {
                    info(cfg, "[*] Saved " + collected.size() + " unique deduplicated URL(s) to " + cfg.outputFile);
                }
            } else {
                BufferedWriter stdout = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8));
                for (String u : collected) {
                    stdout.write(u);
                    stdout.newLine();
                }
                stdout.flush();
                if (!cfg.silent) {
                    System.err.println(color(cfg, ConsoleColors.GREEN_BOLD) + "[*] Total unique deduplicated URL(s) found: " + collected.size() + color(cfg, ConsoleColors.RESET));
                }
            }
        } catch (IOException e) {
            err(cfg, "[!] Output write error: " + e.getMessage());
            System.exit(1);
            return;
        }

        if (!cfg.silent && cfg.outputFile != null) {
            info(cfg, "[*] Task completed successfully.");
        }
    }

    private static Config parseArgs(String[] args) {
        if (args == null || args.length == 0) {
            printUsage();
            return null;
        }

        Config cfg = new Config();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printUsage();
                return null;
            } else if ("-v".equals(arg) || "--version".equals(arg)) {
                System.out.println("ParamFinder v" + VERSION + " (12-Platform Deep Paginated & JS-Spider Edition)");
                return null;
            } else if ("-d".equals(arg) || "--domain".equals(arg)) {
                cfg.domain = requireNext(args, ++i, arg);
            } else if ("-l".equals(arg) || "--list".equals(arg)) {
                cfg.domainListFile = requireNext(args, ++i, arg);
            } else if ("-o".equals(arg) || "--output".equals(arg)) {
                cfg.outputFile = requireNext(args, ++i, arg);
            } else if ("-all".equals(arg) || "--all".equals(arg) || "-a".equals(arg)) {
                cfg.includeAll = true;
            } else if ("-p".equals(arg) || "--params".equals(arg)) {
                cfg.extractParamsOnly = true;
            } else if ("-ext".equals(arg) || "--ext".equals(arg) || "--only-ext".equals(arg) || "-only-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.onlyExtensions);
            } else if ("-include".equals(arg) || "--include".equals(arg) || "-include-ext".equals(arg) || "--include-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.includeExtensions);
            } else if ("-exclude".equals(arg) || "--exclude".equals(arg) || "-exclude-ext".equals(arg) || "--exclude-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.excludeExtensions);
            } else if ("-sources".equals(arg) || "--sources".equals(arg) || "-s".equals(arg)) {
                String val = requireNext(args, ++i, arg).toLowerCase(Locale.ROOT);
                cfg.sources.clear();
                if ("all".equals(val)) {
                    cfg.sources.addAll(ALL_DEFAULT_SOURCES);
                } else {
                    for (String part : val.split(",")) {
                        String trimmed = part.trim();
                        if (!trimmed.isEmpty()) {
                            cfg.sources.add(trimmed);
                        }
                    }
                }
            } else if ("-cc-indexes".equals(arg) || "--cc-indexes".equals(arg)) {
                cfg.ccIndexes = parsePositiveInt(requireNext(args, ++i, arg), arg);
            } else if ("-cc-pages".equals(arg) || "--cc-pages".equals(arg)) {
                cfg.ccMaxPages = parseNonNegativeInt(requireNext(args, ++i, arg), arg);
            } else if ("-max-js".equals(arg) || "--max-js".equals(arg)) {
                cfg.maxJsFiles = parseNonNegativeInt(requireNext(args, ++i, arg), arg);
            } else if ("-vt-key".equals(arg) || "--vt-key".equals(arg)) {
                cfg.vtApiKey = requireNext(args, ++i, arg).trim();
            } else if ("-urlscan-key".equals(arg) || "--urlscan-key".equals(arg)) {
                cfg.urlscanApiKey = requireNext(args, ++i, arg).trim();
            } else if ("-otx-key".equals(arg) || "--otx-key".equals(arg)) {
                cfg.otxApiKey = requireNext(args, ++i, arg).trim();
            } else if ("-no-subs".equals(arg) || "--no-subs".equals(arg)) {
                cfg.noSubs = true;
            } else if ("-timeout".equals(arg) || "--timeout".equals(arg)) {
                cfg.timeoutSec = parsePositiveInt(requireNext(args, ++i, arg), arg);
            } else if ("-max-pages".equals(arg) || "--max-pages".equals(arg)) {
                cfg.maxPages = parseNonNegativeInt(requireNext(args, ++i, arg), arg);
            } else if ("-silent".equals(arg) || "--silent".equals(arg)) {
                cfg.silent = true;
            } else if ("-no-color".equals(arg) || "--no-color".equals(arg)) {
                cfg.noColor = true;
            } else {
                throw new IllegalArgumentException("Unrecognized option: " + arg);
            }
        }

        if (cfg.sources.isEmpty()) {
            cfg.sources.addAll(ALL_DEFAULT_SOURCES);
        }
        return cfg;
    }

    private static String requireNext(String[] args, int idx, String flag) {
        if (idx >= args.length || args[idx] == null) {
            throw new IllegalArgumentException("Missing value for option: " + flag);
        }
        return args[idx];
    }

    private static int parsePositiveInt(String val, String flag) {
        try {
            int parsed = Integer.parseInt(val.trim());
            if (parsed <= 0) {
                throw new IllegalArgumentException(flag + " must be > 0");
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + val);
        }
    }

    private static int parseNonNegativeInt(String val, String flag) {
        try {
            int parsed = Integer.parseInt(val.trim());
            if (parsed < 0) {
                throw new IllegalArgumentException(flag + " must be >= 0");
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + val);
        }
    }

    private static void parseExtList(String csv, Set<String> target) {
        for (String raw : csv.split(",")) {
            String ext = raw.trim().toLowerCase(Locale.ROOT);
            if (ext.isEmpty()) {
                continue;
            }
            if (!ext.startsWith(".")) {
                ext = "." + ext;
            }
            target.add(ext);
        }
    }

    private static Set<String> buildEffectiveBlacklist(Config cfg) {
        if (cfg.includeAll || !cfg.onlyExtensions.isEmpty()) {
            return Collections.emptySet();
        }
        if (!cfg.excludeExtensions.isEmpty()) {
            Set<String> custom = new LinkedHashSet<String>(cfg.excludeExtensions);
            custom.removeAll(cfg.includeExtensions);
            return custom;
        }
        Set<String> bl = new LinkedHashSet<String>(DEFAULT_BLACKLIST);
        bl.removeAll(cfg.includeExtensions);
        return bl;
    }

    private static void collectForDomain(final String domain, final Config cfg, final Set<String> blacklist, final Set<String> collected) {
        final Set<String> syncCollected = Collections.synchronizedSet(collected);
        int poolSize = Math.max(1, Math.min(cfg.sources.size(), 14));
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);
        final CountDownLatch latch = new CountDownLatch(cfg.sources.size());

        for (final String source : cfg.sources) {
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    Set<String> localSet = new LinkedHashSet<String>();
                    try {
                        if ("wayback".equals(source)) {
                            fetchWayback(domain, cfg, blacklist, localSet);
                        } else if ("otx".equals(source)) {
                            fetchOTX(domain, cfg, blacklist, localSet);
                        } else if ("urlscan".equals(source)) {
                            fetchURLScan(domain, cfg, blacklist, localSet);
                        } else if ("commoncrawl".equals(source) || "cc".equals(source)) {
                            fetchCommonCrawl(domain, cfg, blacklist, localSet);
                        } else if ("arquivo".equals(source) || "arquivopt".equals(source)) {
                            fetchArquivoPt(domain, cfg, blacklist, localSet);
                        } else if ("jsspider".equals(source) || "spider".equals(source) || "js".equals(source)) {
                            fetchLiveJSSpider(domain, cfg, blacklist, localSet);
                        } else if ("hackertarget".equals(source)) {
                            fetchHackerTarget(domain, cfg, blacklist, localSet);
                        } else if ("sitemaps".equals(source) || "robots".equals(source)) {
                            fetchRobotsAndSitemaps(domain, cfg, blacklist, localSet);
                        } else if ("crtsh".equals(source)) {
                            fetchCrtSh(domain, cfg, blacklist, localSet);
                        } else if ("certspotter".equals(source)) {
                            fetchCertSpotter(domain, cfg, blacklist, localSet);
                        } else if ("subdomaincenter".equals(source)) {
                            fetchSubdomainCenter(domain, cfg, blacklist, localSet);
                        } else if ("virustotal".equals(source) || "vt".equals(source)) {
                            if (cfg.vtApiKey == null || cfg.vtApiKey.isEmpty()) {
                                return;
                            }
                            fetchVirusTotal(domain, cfg, blacklist, localSet);
                        } else {
                            if (!cfg.silent) {
                                synchronized (System.err) {
                                    warn(cfg, "  [!] Unknown source skipped: " + source);
                                }
                            }
                            return;
                        }

                        int newlyAdded = 0;
                        int skippedDups = 0;
                        synchronized (syncCollected) {
                            for (String u : localSet) {
                                if (syncCollected.add(u)) {
                                    newlyAdded++;
                                } else {
                                    skippedDups++;
                                }
                            }
                        }
                        if (!cfg.silent) {
                            synchronized (System.out) {
                                info(cfg, "  [+] [" + source + "] fetched " + localSet.size()
                                        + " URL(s) (+" + newlyAdded + " unique, " + skippedDups + " dup(s) removed)");
                            }
                        }
                    } catch (Exception e) {
                        if (!cfg.silent) {
                            synchronized (System.err) {
                                warn(cfg, "  [!] [" + source + "] unavailable/skipped: " + e.getMessage());
                            }
                        }
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }

        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            executor.shutdownNow();
        }
    }

    // =========================================================================
    // SOURCE 1: Wayback Machine CDX with showResumeKey Paginated Streaming
    // =========================================================================
    private static void fetchWayback(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String matchType = cfg.noSubs ? "host" : "domain";
        String baseEndpoint = "https://web.archive.org/cdx/search/cdx?url="
                + URLEncoder.encode(domain, "UTF-8")
                + "&matchType=" + matchType
                + "&output=txt&collapse=urlkey&fl=original&limit=50000&showResumeKey=true";

        int wbTimeout = Math.max(cfg.timeoutSec, 45);
        String resumeKey = null;
        int page = 0;

        while (cfg.maxPages == 0 || page < cfg.maxPages) {
            page++;
            String endpoint = resumeKey == null
                    ? baseEndpoint
                    : baseEndpoint + "&resumeKey=" + URLEncoder.encode(resumeKey, "UTF-8");

            HttpURLConnection conn = openConnectionWithRetry(endpoint, wbTimeout, 1, null);
            String nextResumeKey = null;
            int rowsThisPage = 0;
            try {
                int status = conn.getResponseCode();
                String contentType = conn.getContentType();
                if (status != 200) {
                    if (page == 1) {
                        throw new IOException("HTTP " + status);
                    }
                    break;
                }
                if (contentType != null && contentType.toLowerCase(Locale.ROOT).contains("text/html")) {
                    if (page == 1) {
                        throw new IOException("Wayback Machine returned HTML (temporarily offline)");
                    }
                    break;
                }

                try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    boolean expectResumeKey = false;
                    while ((line = reader.readLine()) != null) {
                        String trimmed = line.trim();
                        if (trimmed.isEmpty()) {
                            expectResumeKey = true;
                            continue;
                        }
                        if (expectResumeKey && !trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
                            nextResumeKey = trimmed;
                            break;
                        }
                        expectResumeKey = false;
                        processCandidateURL(trimmed, domain, cfg, blacklist, collected);
                        rowsThisPage++;
                    }
                }
            } finally {
                conn.disconnect();
            }

            if (nextResumeKey == null || nextResumeKey.isEmpty() || nextResumeKey.equals(resumeKey) || rowsThisPage == 0) {
                break;
            }
            resumeKey = nextResumeKey;
        }
    }

    // =========================================================================
    // SOURCE 2: AlienVault OTX (Unlimited Pagination + Domain & Hostname)
    // =========================================================================
    private static void fetchOTX(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        Map<String, String> headers = null;
        if (cfg.otxApiKey != null && !cfg.otxApiKey.isEmpty()) {
            headers = new HashMap<String, String>();
            headers.put("X-OTX-API-KEY", cfg.otxApiKey);
        }
        String[] indicatorTypes = cfg.noSubs ? new String[]{"hostname"} : new String[]{"domain", "hostname"};
        for (String indType : indicatorTypes) {
            int page = 1;
            int maxP = cfg.maxPages == 0 ? 100 : cfg.maxPages;
            while (page <= maxP) {
                String endpoint = "https://otx.alienvault.com/api/v1/indicators/" + indType + "/"
                        + URLEncoder.encode(domain, "UTF-8")
                        + "/url_list?limit=500&page=" + page;
                String body;
                try {
                    body = httpGetString(endpoint, cfg.timeoutSec, headers);
                } catch (IOException e) {
                    if (page == 1 && "domain".equals(indType)) {
                        throw e;
                    }
                    break;
                }
                if (body == null || body.isEmpty()) {
                    break;
                }

                int matchedOnPage = 0;
                Matcher m = JSON_URL_PATTERN.matcher(body);
                while (m.find()) {
                    String candidate = unescapeJsonString(m.group(1));
                    processCandidateURL(candidate, domain, cfg, blacklist, collected);
                    matchedOnPage++;
                }

                if (matchedOnPage == 0 || !HAS_NEXT_TRUE_PATTERN.matcher(body).find()) {
                    break;
                }
                page++;
            }
        }
    }

    // =========================================================================
    // SOURCE 3: URLScan.io Paginated Search API (search_after pagination)
    // =========================================================================
    private static void fetchURLScan(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        Map<String, String> headers = null;
        if (cfg.urlscanApiKey != null && !cfg.urlscanApiKey.isEmpty()) {
            headers = new HashMap<String, String>();
            headers.put("API-Key", cfg.urlscanApiKey);
        }
        String query = (cfg.noSubs ? "page.domain:" : "domain:") + domain;
        String baseEndpoint = "https://urlscan.io/api/v1/search/?q="
                + URLEncoder.encode(query, "UTF-8")
                + "&size=100";

        String searchAfter = null;
        int maxPages = cfg.maxPages == 0 ? 15 : Math.min(cfg.maxPages, 30);

        for (int p = 0; p < maxPages; p++) {
            String endpoint = searchAfter == null
                    ? baseEndpoint
                    : baseEndpoint + "&search_after=" + URLEncoder.encode(searchAfter, "UTF-8");

            String body;
            try {
                body = httpGetString(endpoint, cfg.timeoutSec, headers);
            } catch (IOException e) {
                if (p == 0) {
                    throw e;
                }
                break;
            }
            if (body == null || body.isEmpty()) {
                break;
            }

            Matcher m = JSON_URL_PATTERN.matcher(body);
            while (m.find()) {
                String candidate = unescapeJsonString(m.group(1));
                processCandidateURL(candidate, domain, cfg, blacklist, collected);
            }

            if (!HAS_MORE_TRUE_PATTERN.matcher(body).find()) {
                break;
            }

            // Find the last "sort": [timestamp, "uuid"] to paginate via search_after
            String lastSort = null;
            Matcher sortMatcher = URLSCAN_SORT_PATTERN.matcher(body);
            while (sortMatcher.find()) {
                lastSort = sortMatcher.group(1) + "," + sortMatcher.group(2);
            }
            if (lastSort == null || lastSort.equals(searchAfter)) {
                break;
            }
            searchAfter = lastSort;
        }
    }

    // =========================================================================
    // SOURCE 4: Common Crawl Multi-Index + Multi-Page Parallel CDX Engine
    // Uses matchType=domain (300x more URLs than *.domain/*!) across latest N indexes
    // =========================================================================
    private static void fetchCommonCrawl(final String domain, final Config cfg, final Set<String> blacklist, final Set<String> collected) throws IOException {
        String collInfo = httpGetString("https://index.commoncrawl.org/collinfo.json", Math.min(cfg.timeoutSec, 15), null);
        if (collInfo == null || collInfo.isEmpty()) {
            throw new IOException("Empty collinfo.json");
        }
        List<String> cdxApis = new ArrayList<String>();
        Matcher apiMatcher = CDX_API_PATTERN.matcher(collInfo);
        while (apiMatcher.find() && cdxApis.size() < cfg.ccIndexes) {
            cdxApis.add(apiMatcher.group(1));
        }
        if (cdxApis.isEmpty()) {
            throw new IOException("Could not resolve CommonCrawl CDX APIs");
        }

        final String matchType = cfg.noSubs ? "host" : "domain";
        final String encodedDomain = URLEncoder.encode(domain, "UTF-8");
        final Set<String> syncLocal = Collections.synchronizedSet(collected);

        ExecutorService ccPool = Executors.newFixedThreadPool(Math.min(cdxApis.size(), 6));
        final CountDownLatch ccLatch = new CountDownLatch(cdxApis.size());

        for (final String cdxApi : cdxApis) {
            ccPool.submit(new Runnable() {
                @Override
                public void run() {
                    try {
                        int totalPages = 1;
                        try {
                            String numPagesUrl = cdxApi + "?url=" + encodedDomain + "&matchType=" + matchType + "&output=json&showNumPages=true";
                            String numBody = httpGetString(numPagesUrl, Math.min(cfg.timeoutSec, 15), null);
                            if (numBody != null) {
                                Matcher pm = CC_PAGES_PATTERN.matcher(numBody);
                                if (pm.find()) {
                                    totalPages = Integer.parseInt(pm.group(1));
                                }
                            }
                        } catch (Exception ignored) {
                        }

                        int pagesToFetch = cfg.ccMaxPages == 0 ? totalPages : Math.min(totalPages, cfg.ccMaxPages);
                        for (int page = 0; page < pagesToFetch; page++) {
                            String endpoint = cdxApi + "?url=" + encodedDomain
                                    + "&matchType=" + matchType
                                    + "&output=json&fl=url&page=" + page;
                            try {
                                HttpURLConnection conn = openConnectionWithRetry(endpoint, cfg.timeoutSec, 1, null);
                                try {
                                    if (conn.getResponseCode() != 200) {
                                        break;
                                    }
                                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                                        String line;
                                        while ((line = reader.readLine()) != null) {
                                            Matcher m = JSON_URL_PATTERN.matcher(line);
                                            if (m.find()) {
                                                String candidate = unescapeJsonString(m.group(1));
                                                processCandidateURL(candidate, domain, cfg, blacklist, syncLocal);
                                            }
                                        }
                                    }
                                } finally {
                                    conn.disconnect();
                                }
                            } catch (IOException ignored) {
                                break;
                            }
                        }
                    } finally {
                        ccLatch.countDown();
                    }
                }
            });
        }

        try {
            ccLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            ccPool.shutdownNow();
        }
    }

    // =========================================================================
    // SOURCE 5: Arquivo.pt Web Archive CDX (matchType=domain, 50k limit)
    // =========================================================================
    private static void fetchArquivoPt(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String matchType = cfg.noSubs ? "host" : "domain";
        String endpoint = "https://arquivo.pt/wayback/cdx?url="
                + URLEncoder.encode(domain, "UTF-8")
                + "&matchType=" + matchType
                + "&output=json&fields=url&collapse=urlkey&limit=50000";

        HttpURLConnection conn = openConnectionWithRetry(endpoint, cfg.timeoutSec, 1, null);
        try {
            int status = conn.getResponseCode();
            if (status != 200) {
                throw new IOException("HTTP " + status);
            }
            String ct = conn.getContentType();
            if (ct != null && ct.toLowerCase(Locale.ROOT).contains("text/html")) {
                throw new IOException("Arquivo.pt returned HTML");
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Matcher m = JSON_URL_PATTERN.matcher(line);
                    if (m.find()) {
                        String candidate = unescapeJsonString(m.group(1));
                        processCandidateURL(candidate, domain, cfg, blacklist, collected);
                    }
                }
            }
        } finally {
            conn.disconnect();
        }
    }

    // =========================================================================
    // SOURCE 6: Live HTML + JavaScript Bundle Endpoint Spider (LinkFinder-style)
    // Discovers live endpoints, SPA routes, API calls, and JS/JSON/CSS assets
    // =========================================================================
    private static void fetchLiveJSSpider(final String domain, final Config cfg, final Set<String> blacklist, final Set<String> collected) {
        String[] seedPages = new String[]{"https://" + domain + "/", "https://www." + domain + "/"};
        final Set<String> jsFiles = Collections.synchronizedSet(new LinkedHashSet<String>());
        final Set<String> syncLocal = Collections.synchronizedSet(collected);

        for (String seedUrl : seedPages) {
            try {
                String html = httpGetString(seedUrl, Math.min(cfg.timeoutSec, 12), null);
                if (html == null || html.isEmpty()) {
                    continue;
                }
                extractLinksFromDocument(html, seedUrl, domain, cfg, blacklist, syncLocal, jsFiles);
            } catch (IOException ignored) {
            }
        }

        if (jsFiles.isEmpty() || cfg.maxJsFiles <= 0) {
            return;
        }

        List<String> jsToFetch = new ArrayList<String>();
        synchronized (jsFiles) {
            for (String js : jsFiles) {
                if (jsToFetch.size() >= cfg.maxJsFiles) {
                    break;
                }
                jsToFetch.add(js);
            }
        }

        ExecutorService jsPool = Executors.newFixedThreadPool(Math.min(jsToFetch.size(), 8));
        final CountDownLatch jsLatch = new CountDownLatch(jsToFetch.size());
        final AtomicInteger jsFetched = new AtomicInteger(0);

        for (final String jsUrl : jsToFetch) {
            jsPool.submit(new Runnable() {
                @Override
                public void run() {
                    try {
                        String jsBody = httpGetString(jsUrl, Math.min(cfg.timeoutSec, 12), null);
                        if (jsBody != null && !jsBody.isEmpty()) {
                            jsFetched.incrementAndGet();
                            extractLinksFromJS(jsBody, jsUrl, domain, cfg, blacklist, syncLocal);
                        }
                    } catch (IOException ignored) {
                    } finally {
                        jsLatch.countDown();
                    }
                }
            });
        }

        try {
            jsLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            jsPool.shutdownNow();
        }
    }

    private static void extractLinksFromDocument(String html, String baseUrl, String domain, Config cfg, Set<String> blacklist, Set<String> collected, Set<String> jsFiles) {
        Matcher attrMatcher = HTML_ATTR_URL_PATTERN.matcher(html);
        while (attrMatcher.find()) {
            String rawRef = attrMatcher.group(1).trim().replace("&amp;", "&");
            String resolved = resolveRelativeURL(baseUrl, rawRef);
            if (resolved != null) {
                processCandidateURL(resolved, domain, cfg, blacklist, collected);
                if (extractPathLower(resolved).endsWith(".js") && hostMatchesTarget(resolved, domain, cfg.noSubs)) {
                    jsFiles.add(resolved);
                }
            }
        }
        Matcher fullMatcher = JS_FULL_URL_PATTERN.matcher(html);
        while (fullMatcher.find()) {
            String found = trimTrailingPunct(fullMatcher.group(1));
            processCandidateURL(found, domain, cfg, blacklist, collected);
            if (extractPathLower(found).endsWith(".js") && hostMatchesTarget(found, domain, cfg.noSubs)) {
                jsFiles.add(found);
            }
        }
    }

    private static void extractLinksFromJS(String jsBody, String jsUrl, String domain, Config cfg, Set<String> blacklist, Set<String> collected) {
        // 1. Absolute URLs inside JS bundle
        Matcher fullMatcher = JS_FULL_URL_PATTERN.matcher(jsBody);
        while (fullMatcher.find()) {
            String found = trimTrailingPunct(fullMatcher.group(1));
            processCandidateURL(found, domain, cfg, blacklist, collected);
        }

        // 2. Relative API / asset paths inside JS bundle (e.g. "/api/v1/users", "/graphql", "/assets/config.json")
        String origin = "https://" + domain;
        String jsHost = extractHost(jsUrl);
        if (jsHost != null && hostMatchesTarget(jsUrl, domain, cfg.noSubs)) {
            origin = "https://" + jsHost;
        }
        Matcher relMatcher = JS_REL_ENDPOINT_PATTERN.matcher(jsBody);
        while (relMatcher.find()) {
            String rel = relMatcher.group(1);
            if (rel.length() < 3 || rel.startsWith("//") || rel.contains("..")) {
                continue;
            }
            // Filter out common JS regex/comment/date false positives
            if (rel.equals("/g") || rel.equals("/i") || rel.equals("/m") || rel.equals("/gi") || rel.equals("/ig")) {
                continue;
            }
            boolean looksInteresting = rel.contains("/api/") || rel.contains("/v1/") || rel.contains("/v2/")
                    || rel.contains("/v3/") || rel.contains("/graphql") || rel.contains("/auth")
                    || rel.contains("/admin") || rel.contains("/oauth") || rel.contains("?")
                    || rel.contains(".");
            if (looksInteresting) {
                processCandidateURL(origin + rel, domain, cfg, blacklist, collected);
            }
        }
    }

    private static String resolveRelativeURL(String baseUrl, String ref) {
        if (ref == null || ref.isEmpty() || ref.startsWith("javascript:") || ref.startsWith("mailto:")
                || ref.startsWith("tel:") || ref.startsWith("data:") || ref.startsWith("#")) {
            return null;
        }
        try {
            URI base = new URI(baseUrl);
            URI resolved = base.resolve(ref);
            return resolved.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String trimTrailingPunct(String u) {
        while (u.length() > 8) {
            char last = u.charAt(u.length() - 1);
            if (last == ')' || last == ']' || last == '}' || last == ',' || last == ';' || last == '.' || last == '\'' || last == '"') {
                u = u.substring(0, u.length() - 1);
            } else {
                break;
            }
        }
        return u;
    }

    // =========================================================================
    // SOURCE 7: HackerTarget (PageLinks + HostSearch)
    // =========================================================================
    private static void fetchHackerTarget(String domain, Config cfg, Set<String> blacklist, Set<String> collected) {
        try {
            String linksUrl = "https://api.hackertarget.com/pagelinks/?q=" + URLEncoder.encode("https://" + domain, "UTF-8");
            String body = httpGetString(linksUrl, Math.min(cfg.timeoutSec, 15), null);
            if (body != null && !body.toLowerCase(Locale.ROOT).contains("api count exceeded")) {
                for (String line : body.split("\\r?\\n")) {
                    processCandidateURL(line.trim(), domain, cfg, blacklist, collected);
                }
            }
        } catch (IOException ignored) {
        }

        if (!cfg.noSubs) {
            try {
                String hostUrl = "https://api.hackertarget.com/hostsearch/?q=" + URLEncoder.encode(domain, "UTF-8");
                String body = httpGetString(hostUrl, Math.min(cfg.timeoutSec, 15), null);
                if (body != null && !body.toLowerCase(Locale.ROOT).contains("api count exceeded")) {
                    for (String line : body.split("\\r?\\n")) {
                        int comma = line.indexOf(',');
                        if (comma > 0) {
                            String host = line.substring(0, comma).trim();
                            if (isValidHostname(host)) {
                                processCandidateURL("https://" + host + "/", domain, cfg, blacklist, collected);
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
            }
        }
    }

    // =========================================================================
    // SOURCE 8: Live robots.txt & sitemap.xml Recursive Endpoint Harvester
    // =========================================================================
    private static void fetchRobotsAndSitemaps(String domain, Config cfg, Set<String> blacklist, Set<String> collected) {
        Set<String> sitemapUrls = new LinkedHashSet<String>();
        sitemapUrls.add("https://" + domain + "/sitemap.xml");
        sitemapUrls.add("https://" + domain + "/sitemap_index.xml");
        sitemapUrls.add("https://www." + domain + "/sitemap.xml");

        for (String robotsHost : new String[]{domain, "www." + domain}) {
            try {
                String robotsBody = httpGetString("https://" + robotsHost + "/robots.txt", Math.min(cfg.timeoutSec, 10), null);
                if (robotsBody != null && !robotsBody.toLowerCase(Locale.ROOT).contains("<html")) {
                    for (String rawLine : robotsBody.split("\\r?\\n")) {
                        String line = rawLine.trim();
                        int hash = line.indexOf('#');
                        if (hash >= 0) {
                            line = line.substring(0, hash).trim();
                        }
                        String low = line.toLowerCase(Locale.ROOT);
                        if (low.startsWith("disallow:") || low.startsWith("allow:")) {
                            String path = line.substring(line.indexOf(':') + 1).trim();
                            if (path.startsWith("/") && !path.contains("*")) {
                                processCandidateURL("https://" + robotsHost + path, domain, cfg, blacklist, collected);
                            }
                        } else if (low.startsWith("sitemap:")) {
                            String sm = line.substring(line.indexOf(':') + 1).trim();
                            if (sm.startsWith("http://") || sm.startsWith("https://")) {
                                sitemapUrls.add(sm);
                                processCandidateURL(sm, domain, cfg, blacklist, collected);
                            }
                        }
                    }
                    break;
                }
            } catch (IOException ignored) {
            }
        }

        Set<String> visitedSitemaps = new LinkedHashSet<String>();
        List<String> queue = new ArrayList<String>(sitemapUrls);
        int fetchedCount = 0;
        while (!queue.isEmpty() && fetchedCount < 20) {
            String smUrl = queue.remove(0);
            if (!visitedSitemaps.add(smUrl)) {
                continue;
            }
            fetchedCount++;
            try {
                String xml = httpGetString(smUrl, Math.min(cfg.timeoutSec, 12), null);
                if (xml == null || xml.isEmpty()) {
                    continue;
                }
                Matcher locMatcher = XML_LOC_PATTERN.matcher(xml);
                while (locMatcher.find()) {
                    String loc = locMatcher.group(1).trim();
                    processCandidateURL(loc, domain, cfg, blacklist, collected);
                    if (loc.toLowerCase(Locale.ROOT).endsWith(".xml") && !visitedSitemaps.contains(loc) && queue.size() < 25) {
                        queue.add(loc);
                    }
                }
            } catch (IOException ignored) {
            }
        }
    }

    // =========================================================================
    // SOURCE 9: crt.sh Certificate Transparency Logs
    // =========================================================================
    private static void fetchCrtSh(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        if (cfg.noSubs) {
            return;
        }
        String[] endpoints = new String[]{
                "https://crt.sh/?q=." + URLEncoder.encode(domain, "UTF-8") + "&output=json",
                "https://crt.sh/?q=" + URLEncoder.encode(domain, "UTF-8") + "&output=json"
        };
        String body = null;
        IOException lastErr = null;
        for (String ep : endpoints) {
            try {
                body = httpGetString(ep, Math.min(cfg.timeoutSec, 15), null);
                if (body != null && body.startsWith("[")) {
                    break;
                }
            } catch (IOException e) {
                lastErr = e;
            }
        }
        if (body == null || body.isEmpty()) {
            if (lastErr != null) {
                throw lastErr;
            }
            return;
        }
        Matcher m = CRTSH_NAME_PATTERN.matcher(body);
        while (m.find()) {
            String rawNames = unescapeJsonString(m.group(1));
            for (String entry : rawNames.split("\\r?\\n")) {
                String host = cleanWildcardHost(entry);
                if (isValidHostname(host)) {
                    processCandidateURL("https://" + host + "/", domain, cfg, blacklist, collected);
                }
            }
        }
    }

    // =========================================================================
    // SOURCE 10: SSLMate CertSpotter Certificate Transparency API
    // =========================================================================
    private static void fetchCertSpotter(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        if (cfg.noSubs) {
            return;
        }
        String endpoint = "https://api.certspotter.com/v1/issuances?domain="
                + URLEncoder.encode(domain, "UTF-8")
                + "&include_subdomains=true&expand=dns_names";
        String body = httpGetString(endpoint, Math.min(cfg.timeoutSec, 15), null);
        if (body == null || body.isEmpty()) {
            return;
        }
        Matcher arrMatcher = CERTSPOTTER_DNS_PATTERN.matcher(body);
        while (arrMatcher.find()) {
            Matcher strMatcher = QUOTED_STRING_PATTERN.matcher(arrMatcher.group(1));
            while (strMatcher.find()) {
                String host = cleanWildcardHost(unescapeJsonString(strMatcher.group(1)));
                if (isValidHostname(host)) {
                    processCandidateURL("https://" + host + "/", domain, cfg, blacklist, collected);
                }
            }
        }
    }

    // =========================================================================
    // SOURCE 11: Subdomain.center Passive Subdomain API
    // =========================================================================
    private static void fetchSubdomainCenter(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        if (cfg.noSubs) {
            return;
        }
        String endpoint = "https://api.subdomain.center/?domain=" + URLEncoder.encode(domain, "UTF-8");
        String body = httpGetString(endpoint, Math.min(cfg.timeoutSec, 15), null);
        if (body == null || body.isEmpty()) {
            return;
        }
        Matcher m = QUOTED_STRING_PATTERN.matcher(body);
        while (m.find()) {
            String host = cleanWildcardHost(unescapeJsonString(m.group(1)));
            if (isValidHostname(host)) {
                processCandidateURL("https://" + host + "/", domain, cfg, blacklist, collected);
            }
        }
    }

    // =========================================================================
    // SOURCE 12: VirusTotal Domain Report (Optional -vt-key or $VT_API_KEY)
    // =========================================================================
    private static void fetchVirusTotal(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String endpoint = "https://www.virustotal.com/vtapi/v2/domain/report?apikey="
                + URLEncoder.encode(cfg.vtApiKey, "UTF-8")
                + "&domain=" + URLEncoder.encode(domain, "UTF-8");
        String body = httpGetString(endpoint, cfg.timeoutSec, null);
        if (body == null || body.isEmpty()) {
            return;
        }
        Matcher m = ANY_HTTP_URL_PATTERN.matcher(body);
        while (m.find()) {
            String candidate = unescapeJsonString(m.group(1));
            processCandidateURL(candidate, domain, cfg, blacklist, collected);
        }
    }

    // =========================================================================
    // HTTP Client & Retry Helper
    // =========================================================================
    private static HttpURLConnection openConnectionWithRetry(String urlStr, int timeoutSec, int retries, Map<String, String> extraHeaders) throws IOException {
        IOException lastEx = null;
        for (int attempt = 0; attempt <= retries; attempt++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(urlStr);
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(true);
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(Math.min(timeoutSec, 20) * 1000);
                conn.setReadTimeout(timeoutSec * 1000);
                conn.setRequestProperty("User-Agent", USER_AGENT);
                conn.setRequestProperty("Accept", "application/json, text/plain, text/html, */*");
                if (extraHeaders != null) {
                    for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                        conn.setRequestProperty(entry.getKey(), entry.getValue());
                    }
                }

                int code = conn.getResponseCode();
                String ct = conn.getContentType();
                if (code == 503 && ct != null && ct.toLowerCase(Locale.ROOT).contains("text/html")) {
                    conn.disconnect();
                    throw new IOException("HTTP 503 (service temporarily offline)");
                }
                if (code == 429 || code == 503 || code == 502 || code == 504) {
                    conn.disconnect();
                    lastEx = new IOException("HTTP " + code);
                    if (attempt < retries) {
                        try {
                            Thread.sleep(900L * (attempt + 1));
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                        continue;
                    }
                    throw lastEx;
                }
                return conn;
            } catch (IOException e) {
                if (conn != null) {
                    conn.disconnect();
                }
                if (e.getMessage() != null && e.getMessage().contains("temporarily offline")) {
                    throw e;
                }
                lastEx = e;
                if (attempt < retries) {
                    try {
                        Thread.sleep(700L * (attempt + 1));
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
        throw lastEx != null ? lastEx : new IOException("Connection failed");
    }

    private static String httpGetString(String urlStr, int timeoutSec, Map<String, String> extraHeaders) throws IOException {
        HttpURLConnection conn = openConnectionWithRetry(urlStr, timeoutSec, 1, extraHeaders);
        try {
            int status = conn.getResponseCode();
            if (status != 200) {
                throw new IOException("HTTP " + status);
            }
            InputStream is = conn.getInputStream();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                char[] buf = new char[8192];
                int n;
                int totalRead = 0;
                int maxBytes = 15 * 1024 * 1024; // 15MB safety cap per HTTP response
                while ((n = reader.read(buf)) != -1) {
                    sb.append(buf, 0, n);
                    totalRead += n;
                    if (totalRead >= maxBytes) {
                        break;
                    }
                }
            }
            return sb.toString();
        } finally {
            conn.disconnect();
        }
    }

    // =========================================================================
    // URL Validation, Canonical Normalization & Strict Deduplication
    // =========================================================================
    private static void processCandidateURL(String rawUrl, String targetDomain, Config cfg, Set<String> blacklist, Set<String> collected) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return;
        }
        String canonical = canonicalizeURL(rawUrl.trim());
        if (canonical == null) {
            return;
        }
        if (!hostMatchesTarget(canonical, targetDomain, cfg.noSubs)) {
            return;
        }
        if (!passesExtensionFilter(canonical, cfg, blacklist)) {
            return;
        }

        if (cfg.extractParamsOnly) {
            Matcher matcher = PARAM_URL_PATTERN.matcher(canonical);
            while (matcher.find()) {
                collected.add(matcher.group());
            }
        } else {
            collected.add(canonical);
        }
    }

    private static String canonicalizeURL(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        if (raw.contains("<") || raw.contains(">") || raw.contains(" ") || raw.contains("\t") || raw.contains("\n") || raw.contains("\r")) {
            return null;
        }
        int schemeIdx = raw.indexOf("://");
        if (schemeIdx <= 0) {
            return null;
        }
        String scheme = raw.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return null;
        }

        int authStart = schemeIdx + 3;
        int pathStart = raw.length();
        for (int i = authStart; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                pathStart = i;
                break;
            }
        }

        String authority = raw.substring(authStart, pathStart);
        String remainder = raw.substring(pathStart);

        String userInfoPrefix = "";
        int atIdx = authority.lastIndexOf('@');
        if (atIdx >= 0) {
            userInfoPrefix = authority.substring(0, atIdx + 1);
            authority = authority.substring(atIdx + 1);
        }
        if (authority.isEmpty()) {
            return null;
        }

        String hostPart = authority;
        String portPart = "";
        int colonIdx = authority.lastIndexOf(':');
        if (colonIdx > 0 && authority.indexOf(']') < colonIdx) {
            hostPart = authority.substring(0, colonIdx);
            portPart = authority.substring(colonIdx + 1);
        }
        hostPart = hostPart.toLowerCase(Locale.ROOT);
        while (hostPart.endsWith(".")) {
            hostPart = hostPart.substring(0, hostPart.length() - 1);
        }
        if (hostPart.isEmpty()) {
            return null;
        }

        if (("http".equals(scheme) && "80".equals(portPart)) || ("https".equals(scheme) && "443".equals(portPart))) {
            portPart = "";
        }

        if (remainder.isEmpty()) {
            remainder = "/";
        } else if (remainder.startsWith("?")) {
            remainder = "/" + remainder;
        } else if ("//".equals(remainder)) {
            remainder = "/";
        }
        if (remainder.endsWith("?") || remainder.endsWith("#")) {
            remainder = remainder.substring(0, remainder.length() - 1);
        }

        StringBuilder sb = new StringBuilder(raw.length());
        sb.append(scheme).append("://").append(userInfoPrefix).append(hostPart);
        if (!portPart.isEmpty()) {
            sb.append(':').append(portPart);
        }
        sb.append(remainder);
        return sb.toString();
    }

    private static boolean hostMatchesTarget(String rawUrl, String targetDomain, boolean noSubs) {
        String host = extractHost(rawUrl);
        if (host == null || host.isEmpty()) {
            return false;
        }
        String h = host.toLowerCase(Locale.ROOT);
        String d = targetDomain.toLowerCase(Locale.ROOT);
        if (noSubs) {
            return h.equals(d) || h.equals("www." + d);
        }
        return h.equals(d) || h.endsWith("." + d);
    }

    private static String extractHost(String rawUrl) {
        try {
            URI uri = new URI(rawUrl);
            if (uri.getHost() != null) {
                return uri.getHost();
            }
        } catch (Exception ignored) {
        }
        int schemeIdx = rawUrl.indexOf("://");
        if (schemeIdx < 0) {
            return null;
        }
        int start = schemeIdx + 3;
        int end = rawUrl.length();
        for (int i = start; i < rawUrl.length(); i++) {
            char c = rawUrl.charAt(i);
            if (c == '/' || c == '?' || c == '#' || c == ':') {
                end = i;
                break;
            }
        }
        String host = rawUrl.substring(start, end);
        int at = host.lastIndexOf('@');
        if (at >= 0) {
            host = host.substring(at + 1);
        }
        return host;
    }

    private static String cleanWildcardHost(String raw) {
        if (raw == null) {
            return "";
        }
        String h = raw.trim().toLowerCase(Locale.ROOT);
        while (h.startsWith("*.")) {
            h = h.substring(2);
        }
        while (h.startsWith(".")) {
            h = h.substring(1);
        }
        return h;
    }

    private static boolean isValidHostname(String host) {
        if (host == null || host.isEmpty() || host.length() > 253 || !host.contains(".")) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static String extractPathLower(String rawUrl) {
        int schemeIdx = rawUrl.indexOf("://");
        int pathStart = schemeIdx >= 0 ? rawUrl.indexOf('/', schemeIdx + 3) : rawUrl.indexOf('/');
        if (pathStart < 0) {
            return "";
        }
        int end = rawUrl.length();
        int q = rawUrl.indexOf('?', pathStart);
        if (q >= 0 && q < end) {
            end = q;
        }
        int h = rawUrl.indexOf('#', pathStart);
        if (h >= 0 && h < end) {
            end = h;
        }
        return rawUrl.substring(pathStart, end).toLowerCase(Locale.ROOT);
    }

    private static boolean passesExtensionFilter(String rawUrl, Config cfg, Set<String> blacklist) {
        if (cfg.includeAll && cfg.onlyExtensions.isEmpty()) {
            return true;
        }
        String pathLower = extractPathLower(rawUrl);

        if (!cfg.onlyExtensions.isEmpty()) {
            for (String ext : cfg.onlyExtensions) {
                if (pathLower.endsWith(ext)) {
                    return true;
                }
            }
            return false;
        }

        for (String ext : blacklist) {
            if (pathLower.endsWith(ext)) {
                return false;
            }
        }
        return true;
    }

    private static String unescapeJsonString(String s) {
        if (s == null || s.indexOf('\\') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case '/': out.append('/'); break;
                    case '\\': out.append('\\'); break;
                    case '"': out.append('"'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u':
                        if (i + 4 < s.length()) {
                            try {
                                int codePoint = Integer.parseInt(s.substring(i + 1, i + 5), 16);
                                out.append((char) codePoint);
                                i += 4;
                            } catch (NumberFormatException ignored) {
                                out.append("\\u");
                            }
                        } else {
                            out.append("\\u");
                        }
                        break;
                    default:
                        out.append(next);
                        break;
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String normalizeDomain(String raw) {
        String d = raw.trim().toLowerCase(Locale.ROOT);
        if (d.startsWith("http://")) {
            d = d.substring(7);
        } else if (d.startsWith("https://")) {
            d = d.substring(8);
        }
        int slash = d.indexOf('/');
        if (slash >= 0) {
            d = d.substring(0, slash);
        }
        if (d.startsWith("*.")) {
            d = d.substring(2);
        }
        return d;
    }

    private static List<String> loadDomainsFromFile(String filePath) throws IOException {
        List<String> list = new ArrayList<String>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(new FileInputStream(filePath), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    list.add(normalizeDomain(trimmed));
                }
            }
        }
        return list;
    }

    private static void writeOutputFile(String outputFilePath, Set<String> urls) throws IOException {
        File outFile = new File(outputFilePath);
        File parent = outFile.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            for (String u : urls) {
                writer.write(u);
                writer.newLine();
            }
        }
    }

    private static void printBanner(boolean noColor) {
        String c = noColor ? "" : ConsoleColors.GREEN_BOLD;
        String r = noColor ? "" : ConsoleColors.RESET;
        System.out.println(c + "\n  ____                                       _____   _               _\n"
                + " |  _ \\    __ _   _ __    __ _   _ __ ___   |  ___| (_)  _ __     __| |   ___   _ __\n"
                + " | |_) |  / _` | | '__|  / _` | | '_ ` _ \\  | |_    | | | '_ \\   / _` |  / _ \\ | '__|\n"
                + " |  __/  | (_| | | |    | (_| | | | | | | | |  _|   | | | | | | | (_| | |  __/ | |\n"
                + " |_|      \\__,_| |_|     \\__,_| |_| |_| |_| |_|     |_| |_| |_|  \\__,_|  \\___| |_|\n"
                + "                                                      v" + VERSION + " (12-Platform Deep Paginated + JS Spider)\n"
                + "\t\t\t\t\t\tOriginal: MouathA | Upgraded: flysand-ZR-7 (DeZsec)" + r + "\n");
    }

    private static void printUsage() {
        printBanner(false);
        System.out.println("Usage:");
        System.out.println("  java -jar ParamFinder.jar -d <domain> [options]\n");
        System.out.println("Target & Output:");
        System.out.println("  -d, --domain <domain>       Target domain to scan (includes subdomains by default)");
        System.out.println("  -l, --list <file>           File containing list of target domains (one per line)");
        System.out.println("  -o, --output <file>         Save strictly deduplicated URLs to file (omit to stream to stdout)");
        System.out.println("  -no-subs                    Only collect URLs for the exact domain (exclude subdomains)\n");
        System.out.println("URL & Extension Filtering:");
        System.out.println("  -all, --all                 DISABLE blacklist — return EVERY URL & endpoint (.js, .json, .pdf, .txt, images, fonts, APIs)");
        System.out.println("  -p, --params                Extract URLs with query parameters (?key=val) only (combinable with -all)");
        System.out.println("  -ext, --only-ext <list>     Return ONLY URLs ending with these extensions (e.g. -ext .js,.json,.pdf,.txt,.env)");
        System.out.println("  -include <list>             Keep default blacklist EXCEPT allow these extensions (e.g. -include .js,.json,.pdf)");
        System.out.println("  -exclude <list>             Use a custom extension blacklist instead of default (e.g. -exclude .png,.jpg,.css)\n");
        System.out.println("12 Parallel Platforms & Deep Pagination:");
        System.out.println("  -sources <list>             Comma-separated sources or 'all' (default: all 12):");
        System.out.println("                              wayback, otx, urlscan, commoncrawl, arquivo, jsspider, sitemaps,");
        System.out.println("                              hackertarget, crtsh, certspotter, subdomaincenter, virustotal");
        System.out.println("  -cc-indexes <n>             Latest CommonCrawl indexes to scan in parallel (default: 6)");
        System.out.println("  -cc-pages <n>               Max pages per CommonCrawl index (default: 10, 0 = ALL pages)");
        System.out.println("  -max-js <n>                 Max live JS bundles to parse in jsspider (default: 35)");
        System.out.println("  -max-pages <n>              Max pages for OTX/Wayback/URLScan (default: 0 = unlimited)");
        System.out.println("  -vt-key <key>               VirusTotal API key (or set VT_API_KEY env var)");
        System.out.println("  -urlscan-key <key>          Optional URLScan.io API key (or set URLSCAN_API_KEY env var)");
        System.out.println("  -otx-key <key>              Optional AlienVault OTX API key (or set OTX_API_KEY env var)");
        System.out.println("  -timeout <sec>              HTTP read timeout in seconds (default: 30)");
        System.out.println("  -silent                     Suppress banner and progress logs");
        System.out.println("  -no-color                   Disable ANSI color output");
        System.out.println("  -h, --help                  Show this help menu\n");
        System.out.println("Examples:");
        System.out.println("  # Deep-collect EVERY URL & endpoint across all 12 platforms with ZERO duplicates:");
        System.out.println("  java -jar ParamFinder.jar -d example.com -all -o output.txt\n");
        System.out.println("  # Maximum yield mode (10 CommonCrawl indexes, ALL pages, unlimited OTX/Wayback):");
        System.out.println("  java -jar ParamFinder.jar -d example.com -all -cc-indexes 10 -cc-pages 0 -o mega_output.txt");
    }

    private static String color(Config cfg, String code) {
        return cfg.noColor ? "" : code;
    }

    private static void info(Config cfg, String msg) {
        System.out.println(color(cfg, ConsoleColors.GREEN_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static void warn(Config cfg, String msg) {
        System.err.println(color(cfg, ConsoleColors.YELLOW_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static void err(Config cfg, String msg) {
        System.err.println(color(cfg, ConsoleColors.RED_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static class ConsoleColors {
        public static final String RESET = "\u001B[0m";
        public static final String RED_BOLD = "\u001B[1;31m";
        public static final String GREEN_BOLD = "\u001B[1;32m";
        public static final String YELLOW_BOLD = "\u001B[1;33m";
    }
}
