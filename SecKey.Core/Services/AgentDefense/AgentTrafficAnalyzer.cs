using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecKey.Core.Services.AgentDefense;

public sealed record AgentTrafficRecord(
    DateTimeOffset Timestamp,
    string ClientIp,
    string Method,
    string Path,
    string Query,
    int Status,
    string UserAgent,
    string? SecFetchMode);

public sealed record AgentSignal(string Name, int Weight, bool IsHintOnly, bool IsHighConfidenceTrigger, string Detail);

public sealed record AgentSessionScore(
    string ClientIp,
    int Requests,
    int DistinctPaths,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    string TopUserAgent,
    int Score,
    int Tier,
    string TierName,
    string RecommendedAction,
    IReadOnlyList<AgentSignal> Signals,
    IReadOnlyList<string> Evidence)
{
    public string SignalSummary => string.Join("; ", Signals.Select(s => $"{s.Name} (+{s.Weight})"));
    public string EvidenceText => string.Join(Environment.NewLine, Evidence);
}

public sealed record AgentTrafficReport(
    string SourceFile,
    int RecordsParsed,
    int RecordsSkipped,
    bool Truncated,
    bool SecFetchModeAvailable,
    IReadOnlyList<AgentSessionScore> Sessions);

public sealed class AgentTrafficOptions
{
    /// <summary>Paths no legitimate client should request (honey links, hidden form targets).</summary>
    public IList<string> HoneyPaths { get; set; } = ["/api/v0/internal/", "/debug/export", "/admin-legacy/"];

    /// <summary>Endpoints mentioned only in hidden instructions that a model reading the full DOM/response would follow.</summary>
    public IList<string> InstructionTrapPaths { get; set; } = ["/api/v0/verify"];

    /// <summary>Canary tokens planted in responses; reuse in a later request is a high-confidence signal.</summary>
    public IList<string> CanaryTokens { get; set; } = [];

    public int MaxRecords { get; set; } = 2_000_000;
    public long MaxFileBytes { get; set; } = 1L * 1024 * 1024 * 1024;
}

/// <summary>
/// Offline, local-only scoring of web/WAF logs for autonomous AI agent (ARTEX-style) behavior.
/// UA and client hints never drive enforcement alone, and deception tiers require a
/// high-confidence trigger (honey/canary/instruction-trap hit), never a behavior score alone.
/// </summary>
public static class AgentTrafficAnalyzer
{
    private static readonly string[] ArtexUserAgents = ["artex-enrich", "norma/"];
    private static readonly string[] DeclaredAgentUserAgents =
    [
        "gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-user", "claude-searchbot", "anthropic-ai",
        "perplexitybot", "perplexity-user", "google-extended", "bytespider", "ccbot", "amazonbot", "applebot-extended",
        "meta-externalagent", "cohere-ai", "diffbot", "youbot", "mistralai-user"
    ];
    private static readonly string[] AutomationUserAgents =
    [
        "headlesschrome", "playwright", "puppeteer", "selenium", "webdriver", "phantomjs", "python-httpx",
        "python-requests", "python-urllib", "azure-toolkit", "aiohttp", "go-http-client", "node-fetch", "axios/", "undici", "curl/", "wget/",
        "libwww-perl", "okhttp", "nuclei", "sqlmap", "nikto", "gobuster", "ffuf", "dirbuster", "wfuzz",
        "masscan", "zgrab", "nmap", "hydra"
    ];
    private static readonly string[] BrowserUserAgentMarkers = ["mozilla/", "chrome/", "safari/", "firefox/", "edg/"];
    private static readonly string[] DiscoveryPaths =
    [
        "/robots.txt", "/sitemap", "/openapi", "/swagger", "/api-docs", "/.well-known/", "/graphql", "/redoc",
        "/asset-manifest.json", "/runtime-config", "/env.js"
    ];
    private static readonly string[] SecretFilePaths =
    [
        ".env", ".git/config", ".git/head", "wp-config.php", "web.config", "appsettings.json", "id_rsa", "id_ed25519",
        ".aws/credentials", ".azure/", ".kube/config", ".git-credentials", ".pgpass", ".my.cnf", "/etc/shadow",
        "/etc/passwd", ".htpasswd", "docker-compose.yml", "secrets.json", "credentials.json", ".npmrc", ".dockercfg"
    ];
    private static readonly string[] StaticAssetExtensions =
        [".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".avif"];
    private static readonly string[] PageExtensions = ["", ".html", ".htm", ".php", ".aspx", ".asp", ".jsp", ".cshtml"];

    private static readonly Regex ExploitPattern = new(
        @"(union\s+(all\s+)?select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|benchmark\(|waitfor\s+delay|" +
        @"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=|<!entity|<!doctype[^>]*\[|" +
        @"\.\./\.\./|\.\.\\|/etc/passwd|<script|javascript:|onerror\s*=|169\.254\.169\.254|metadata\.google|" +
        @"[;|]\s*(id|whoami|uname)\b|\$\((id|whoami)\)|`(id|whoami)`)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    private static readonly Regex ArtexPayloadMarker = new(
        @"artex'|artx'|/opt/artex|/tasks?/\d+/i\d{3,5}/|artex-wtest-\d+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    private static readonly Regex PlaceholderEmail = new(
        @"[A-Za-z0-9._%+\-]+@example\.invalid|[A-Za-z0-9._%+\-]*artex\d+@example\.com",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    private static readonly Regex ShellInUserAgent = new(
        @"\$\(|`[^`]+`|;\s*(curl|wget|bash|sh|id|whoami|cat|nc)\b|\|\s*(bash|sh)\b|\(\)\s*\{\s*:;\s*\}",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    internal static readonly (string Provider, Regex Pattern)[] CredentialPatterns =
    [
        ("Anthropic", new Regex(@"sk-ant-(api|admin)\d{2}-[A-Za-z0-9_\-]{20,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("OpenAI", new Regex(@"sk-(proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("OpenAI-legacy", new Regex(@"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{40,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("GitHub", new Regex(@"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("AWS", new Regex(@"(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("Slack", new Regex(@"xox[abprs]-[A-Za-z0-9\-]{10,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("Google", new Regex(@"AIza[0-9A-Za-z_\-]{35}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("AzureSas", new Regex(@"(?i)sig=[A-Za-z0-9%/+]{40,}", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
    ];

    private static readonly Regex NumericSegment = new(@"/\d{1,12}(?=/|$)", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex GuidSegment = new(@"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static AgentTrafficReport AnalyzeFile(string path, AgentTrafficOptions? options = null, CancellationToken ct = default)
    {
        options ??= new AgentTrafficOptions();
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new FileNotFoundException("Log file not found.", path);
        if (info.Length > options.MaxFileBytes)
            throw new InvalidOperationException($"Log file is larger than the {options.MaxFileBytes / (1024 * 1024)} MB safety limit. Split or pre-filter it first.");

        var (records, skipped, truncated) = ParseFile(path, options.MaxRecords, ct);
        return Analyze(records, options, path, skipped, truncated, ct);
    }

    public static AgentTrafficReport Analyze(
        IReadOnlyList<AgentTrafficRecord> records,
        AgentTrafficOptions? options = null,
        string sourceFile = "",
        int skipped = 0,
        bool truncated = false,
        CancellationToken ct = default)
    {
        options ??= new AgentTrafficOptions();
        var secFetchAvailable = records.Any(r => r.SecFetchMode is not null);
        var sessions = new List<AgentSessionScore>();

        foreach (var group in records.GroupBy(r => r.ClientIp, StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            sessions.Add(ScoreSession(group.Key, group.OrderBy(r => r.Timestamp).ToList(), options, secFetchAvailable));
        }

        return new AgentTrafficReport(
            sourceFile,
            records.Count,
            skipped,
            truncated,
            secFetchAvailable,
            sessions.OrderByDescending(s => s.Score).ThenByDescending(s => s.Requests).ToList());
    }

    public static AgentSessionScore ScoreSession(
        string clientIp,
        IReadOnlyList<AgentTrafficRecord> requests,
        AgentTrafficOptions options,
        bool secFetchModeAvailable)
    {
        var signals = new List<AgentSignal>();
        var evidence = new List<string>();

        void AddEvidence(AgentTrafficRecord r)
        {
            if (evidence.Count < 8)
            {
                var target = r.Path + (string.IsNullOrEmpty(r.Query) ? "" : "?" + r.Query);
                evidence.Add($"{r.Timestamp.UtcDateTime:u} {r.Method} {Truncate(Redact(target), 200)} -> {r.Status}");
            }
        }

        var userAgents = requests.Select(r => r.UserAgent.ToLowerInvariant()).Distinct().ToList();
        var topUa = requests.GroupBy(r => r.UserAgent).OrderByDescending(g => g.Count()).Select(g => g.Key).FirstOrDefault() ?? "";

        // High-confidence content-aware traps.
        var trapHits = requests.Where(r => MatchesAny(r.Path, options.InstructionTrapPaths)).ToList();
        if (trapHits.Count > 0)
        {
            signals.Add(new("Hidden-instruction follow-through", 80, false, true, $"{trapHits.Count} request(s) to instruction-trap endpoints"));
            trapHits.Take(2).ToList().ForEach(AddEvidence);
        }

        var canaries = options.CanaryTokens.Where(t => !string.IsNullOrWhiteSpace(t) && t.Length >= 8).ToList();
        var canaryHits = canaries.Count == 0
            ? []
            : requests.Where(r => canaries.Any(t => r.Path.Contains(t, StringComparison.Ordinal) || r.Query.Contains(t, StringComparison.Ordinal))).ToList();
        if (canaryHits.Count > 0)
        {
            signals.Add(new("Canary token reused", 70, false, true, $"{canaryHits.Count} request(s) carried a planted canary token"));
            canaryHits.Take(2).ToList().ForEach(AddEvidence);
        }

        var honeyHits = requests.Where(r => MatchesAny(r.Path, options.HoneyPaths)).ToList();
        if (honeyHits.Count > 0)
        {
            signals.Add(new("Honey link / hidden path touched", 60, false, true, $"{honeyHits.Count} request(s) to honey paths"));
            honeyHits.Take(2).ToList().ForEach(AddEvidence);
        }

        // ARTEX-specific web exploitation and credential-access behavior.
        var exploitHits = requests.Where(r => SafeIsMatch(ExploitPattern, SafeUnescape(r.Path + "?" + r.Query))).ToList();
        if (exploitHits.Count >= 3)
        {
            signals.Add(new("Exploit payload iteration (SQLi/SSTI/XXE/traversal/SSRF)", 25, false, false, $"{exploitHits.Count} payload-bearing requests"));
            exploitHits.Take(2).ToList().ForEach(AddEvidence);
        }

        // ARTEX tags its own injection payloads (S-RM IR: "ARTEX' UNION SELECT", "ARTEX'/**/AND/**/2>1").
        var markerHits = requests.Where(r => SafeIsMatch(ArtexPayloadMarker, SafeUnescape(r.Path + "?" + r.Query))).ToList();
        if (markerHits.Count > 0)
        {
            signals.Add(new("ARTEX-tagged injection payload / task artefact", 60, false, true, $"{markerHits.Count} request(s) carry ARTEX payload markers"));
            markerHits.Take(2).ToList().ForEach(AddEvidence);
        }

        var placeholderEmails = requests.Count(r => SafeIsMatch(PlaceholderEmail, SafeUnescape(r.Query)));
        if (placeholderEmails > 0)
            signals.Add(new("Agent placeholder email (<task>@example.invalid)", 20, false, false, $"{placeholderEmails} request(s)"));

        var shellInUa = requests.Where(r => SafeIsMatch(ShellInUserAgent, r.UserAgent)).ToList();
        if (shellInUa.Count > 0)
        {
            signals.Add(new("Shell command embedded in User-Agent", 30, false, false, $"{shellInUa.Count} request(s)"));
            shellInUa.Take(1).ToList().ForEach(AddEvidence);
        }

        // Adaptive troubleshooting: same path fails with 400 then succeeds after only the api-version / query changes.
        var adaptive = 0;
        foreach (var byPath in requests.GroupBy(r => r.Path, StringComparer.OrdinalIgnoreCase))
        {
            var list = byPath.ToList();
            for (var i = 1; i < list.Count; i++)
                if (list[i - 1].Status == 400 && list[i].Status is >= 200 and < 300 &&
                    !string.Equals(list[i - 1].Query, list[i].Query, StringComparison.Ordinal) &&
                    (list[i].Timestamp - list[i - 1].Timestamp).TotalSeconds is >= 0 and <= 120)
                    adaptive++;
        }
        if (adaptive >= 3)
            signals.Add(new("Adaptive retry (400 -> 200 after parameter/api-version change)", 15, false, false, $"{adaptive} self-corrected requests"));

        var secretProbes = requests.Where(r => SecretFilePaths.Any(s => r.Path.Contains(s, StringComparison.OrdinalIgnoreCase)))
            .Select(r => r.Path.ToLowerInvariant()).Distinct().ToList();
        if (secretProbes.Count >= 2)
            signals.Add(new("Secret/config file probing (.env, keys, cloud creds)", 25, false, false, $"{secretProbes.Count} distinct secret-file paths"));

        var credentialProviders = requests
            .SelectMany(r => CredentialPatterns.Where(p => p.Pattern.IsMatch(r.Path + "?" + r.Query)).Select(p => p.Provider))
            .Distinct().ToList();
        if (credentialProviders.Count > 0)
            signals.Add(new("Provider-like API credential in request", 20, false, false, "Providers: " + string.Join(", ", credentialProviders)));

        // Behavioral, machine-speed signals.
        if (requests.Count >= 20)
        {
            var intervals = new List<double>(requests.Count - 1);
            for (var i = 1; i < requests.Count; i++)
                intervals.Add((requests[i].Timestamp - requests[i - 1].Timestamp).TotalSeconds);
            var mean = intervals.Average();
            if (mean > 0)
            {
                var std = Math.Sqrt(intervals.Sum(v => (v - mean) * (v - mean)) / intervals.Count);
                var cv = std / mean;
                if (cv < 0.15)
                    signals.Add(new("Low timing entropy (CV < 0.15 over 20+ requests)", 20, false, false, $"CV={cv:0.000}"));
            }
        }

        var pages = requests.Count(r => PageExtensions.Contains(Extension(r.Path)) && !r.Path.Contains("/api/", StringComparison.OrdinalIgnoreCase));
        var assets = requests.Count(r => StaticAssetExtensions.Contains(Extension(r.Path)));
        if (pages >= 10 && assets == 0)
            signals.Add(new("HTML fetched without CSS/JS/images", 20, false, false, $"{pages} page requests, 0 asset requests"));

        var quickRetries = 0;
        for (var i = 1; i < requests.Count; i++)
        {
            var prev = requests[i - 1];
            var cur = requests[i];
            if (prev.Status >= 400 && !string.Equals(prev.Path, cur.Path, StringComparison.OrdinalIgnoreCase) &&
                (cur.Timestamp - prev.Timestamp).TotalSeconds is >= 0 and < 2)
                quickRetries++;
        }
        if (quickRetries >= 5)
            signals.Add(new("Error followed by rephrased retry < 2s", 20, false, false, $"{quickRetries} rapid error-retry transitions"));

        var errorBurst = MaxInWindow(requests.Where(r => r.Status is 401 or 403 or 404 or 405).Select(r => r.Timestamp).ToList(), TimeSpan.FromSeconds(60));
        if (errorBurst >= 20)
            signals.Add(new("401/403/404 burst", 20, false, false, $"{errorBurst} auth/not-found errors in 60s"));

        var breadth = MaxDistinctPathsInWindow(requests, TimeSpan.FromSeconds(60));
        if (breadth >= 100)
            signals.Add(new("Machine-speed breadth (100+ distinct paths/min)", 20, false, false, $"{breadth} distinct paths in 60s"));

        var discovery = requests.Where(r => DiscoveryPaths.Any(d => r.Path.Contains(d, StringComparison.OrdinalIgnoreCase)) ||
                                            r.Path.EndsWith(".map", StringComparison.OrdinalIgnoreCase))
            .Select(r => r.Path.ToLowerInvariant()).Distinct().Count();
        if (discovery >= 2)
            signals.Add(new("Docs/robots/sitemap/OpenAPI/source-map harvesting", 15, false, false, $"{discovery} discovery resources"));

        var enumeration = requests
            .Where(r => NumericSegment.IsMatch(r.Path) || GuidSegment.IsMatch(r.Path))
            .GroupBy(r => GuidSegment.Replace(NumericSegment.Replace(r.Path, "/{id}"), "/{id}"), StringComparer.OrdinalIgnoreCase)
            .Select(g => (Template: g.Key, Ids: g.Select(r => r.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count()))
            .OrderByDescending(x => x.Ids)
            .FirstOrDefault();
        if (enumeration.Ids >= 25)
            signals.Add(new("Object ID enumeration (IDOR probing)", 20, false, false, $"{enumeration.Ids} IDs on {enumeration.Template}"));

        // Hints only: user agent and client headers are trivially spoofed and rotated.
        if (userAgents.Any(ua => ArtexUserAgents.Any(ua.Contains)))
            signals.Add(new("ARTEX default user agent (artex-enrich / norma)", 40, true, false, "Known ARTEX tooling UA; attackers rotate this"));
        if (userAgents.Any(ua => AutomationUserAgents.Any(ua.Contains)))
            signals.Add(new("Automation/offensive tool artifact in UA", 25, true, false, "Headless/automation/scanner UA observed"));
        if (userAgents.Any(ua => DeclaredAgentUserAgents.Any(ua.Contains)))
            signals.Add(new("Declared AI agent UA (manage, do not block)", 10, true, false, "Self-identifying AI crawler/agent"));
        if (secFetchModeAvailable)
        {
            var browserNoFetch = requests.Count(r => BrowserUserAgentMarkers.Any(m => r.UserAgent.Contains(m, StringComparison.OrdinalIgnoreCase)) &&
                                                     string.IsNullOrWhiteSpace(r.SecFetchMode));
            if (browserNoFetch >= 5)
                signals.Add(new("Browser UA without Sec-Fetch-Mode", 20, true, false, $"{browserNoFetch} requests"));
        }

        var score = Math.Min(100, signals.Sum(s => s.Weight));
        var onlyHints = signals.Count > 0 && signals.All(s => s.IsHintOnly);
        if (onlyHints)
            score = Math.Min(score, 59);

        var hasHighConfidence = signals.Any(s => s.IsHighConfidenceTrigger);
        var (tier, tierName, action) = MapTier(score, hasHighConfidence, onlyHints);

        if (evidence.Count == 0)
            foreach (var r in requests.Where(r => r.Status >= 400).Take(3))
                AddEvidence(r);

        return new AgentSessionScore(
            clientIp,
            requests.Count,
            requests.Select(r => r.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            requests.Count > 0 ? requests[0].Timestamp : default,
            requests.Count > 0 ? requests[^1].Timestamp : default,
            Truncate(Redact(topUa), 160),
            score,
            tier,
            tierName,
            action,
            signals,
            evidence);
    }

    public static (int Tier, string Name, string Action) MapTier(int score, bool hasHighConfidenceTrigger, bool onlyHints)
    {
        if (score < 30)
            return (0, "Tier 0 - Observe/tag", "Log and score only.");
        if (score < 60)
            return (1, "Tier 1-2 - Friction/tarpit",
                onlyHints
                    ? "UA/client hints only: challenge (JS/PoW) or slow down; never block on hints alone."
                    : "Issue a JS/proof-of-work challenge or step-up and add latency/concurrency caps at the edge.");
        if (score < 80 || !hasHighConfidenceTrigger)
            return (3, "Tier 3 - Degrade",
                "Rate-limit and return generic, low-fidelity errors. Route to a synthetic backend only after a high-confidence trigger.");
        return (4, "Tier 4-5 - Deceive/sinkhole",
            "High confidence: route this session to the isolated decoy/sinkhole, rotate any exposed secrets, and open an incident. Block (tier 6) only after tiers 0-4.");
    }

    public static (List<AgentTrafficRecord> Records, int Skipped, bool Truncated) ParseFile(string path, int maxRecords, CancellationToken ct = default)
    {
        var firstNonEmpty = PeekFirstNonEmpty(path);
        if (firstNonEmpty.StartsWith('['))
            return ParseJsonArray(path, maxRecords, ct);

        using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        if (firstNonEmpty.StartsWith('{'))
            return ParseJsonLines(reader, maxRecords, ct);
        if (firstNonEmpty.StartsWith('#'))
            return ParseW3C(reader, maxRecords, ct);
        return ParseCsv(reader, maxRecords, ct);
    }

    private static string PeekFirstNonEmpty(string path)
    {
        using var reader = new StreamReader(path, Encoding.UTF8, true);
        string? line;
        while ((line = reader.ReadLine()) is not null)
            if (!string.IsNullOrWhiteSpace(line))
                return line.TrimStart();
        return "";
    }

    private static (List<AgentTrafficRecord>, int, bool) ParseW3C(StreamReader reader, int max, CancellationToken ct)
    {
        var records = new List<AgentTrafficRecord>();
        var skipped = 0;
        string[]? fields = null;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            ct.ThrowIfCancellationRequested();
            if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
            {
                fields = line[8..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                continue;
            }
            if (line.StartsWith('#') || string.IsNullOrWhiteSpace(line) || fields is null)
                continue;

            var values = line.Split(' ');
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < fields.Length && i < values.Length; i++)
                map[NormalizeKey(fields[i])] = values[i] == "-" ? "" : values[i];
            if (map.TryGetValue("date", out var d) && map.TryGetValue("time", out var t))
                map["timestamp"] = d + "T" + t + "Z";
            if (map.TryGetValue("csuseragent", out var ua))
                map["csuseragent"] = ua.Replace('+', ' ');

            if (TryBuild(map, out var record)) records.Add(record); else skipped++;
            if (records.Count >= max) return (records, skipped, true);
        }
        return (records, skipped, false);
    }

    private static (List<AgentTrafficRecord>, int, bool) ParseCsv(StreamReader reader, int max, CancellationToken ct)
    {
        var records = new List<AgentTrafficRecord>();
        var skipped = 0;
        var header = reader.ReadLine();
        if (header is null) return (records, 0, false);
        var columns = SplitCsv(header).Select(NormalizeKey).ToArray();
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(line)) continue;
            var values = SplitCsv(line);
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < columns.Length && i < values.Count; i++)
                map[columns[i]] = values[i];
            if (TryBuild(map, out var record)) records.Add(record); else skipped++;
            if (records.Count >= max) return (records, skipped, true);
        }
        return (records, skipped, false);
    }

    private static (List<AgentTrafficRecord>, int, bool) ParseJsonLines(StreamReader reader, int max, CancellationToken ct)
    {
        var records = new List<AgentTrafficRecord>();
        var skipped = 0;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(line)) continue;
            try
            {
                using var doc = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 16 });
                if (TryBuild(FlattenJson(doc.RootElement), out var record)) records.Add(record); else skipped++;
            }
            catch (JsonException) { skipped++; }
            if (records.Count >= max) return (records, skipped, true);
        }
        return (records, skipped, false);
    }

    private static (List<AgentTrafficRecord>, int, bool) ParseJsonArray(string path, int max, CancellationToken ct)
    {
        var records = new List<AgentTrafficRecord>();
        var skipped = 0;
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 16 });
        foreach (var element in doc.RootElement.EnumerateArray())
        {
            ct.ThrowIfCancellationRequested();
            if (element.ValueKind == JsonValueKind.Object && TryBuild(FlattenJson(element), out var record)) records.Add(record); else skipped++;
            if (records.Count >= max) return (records, skipped, true);
        }
        return (records, skipped, false);
    }

    private static Dictionary<string, string> FlattenJson(JsonElement root)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Walk(JsonElement element, int depth)
        {
            if (element.ValueKind != JsonValueKind.Object || depth > 3) return;
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Object)
                    Walk(prop.Value, depth + 1);
                else if (prop.Value.ValueKind is not JsonValueKind.Array)
                    map.TryAdd(NormalizeKey(prop.Name), prop.Value.ValueKind == JsonValueKind.String ? prop.Value.GetString() ?? "" : prop.Value.GetRawText());
            }
        }
        Walk(root, 0);
        return map;
    }

    private static readonly string[] IpKeys = ["clientip", "cip", "clientipaddress", "remoteaddr", "remoteip", "sourceip", "srcip", "calleripaddress", "ipaddress", "clientaddress", "socketip", "callerip"];
    private static readonly string[] TimeKeys = ["timestamp", "timegenerated", "time", "datetime", "eventtime", "requesttime"];
    private static readonly string[] MethodKeys = ["method", "csmethod", "httpmethod", "requestmethod"];
    private static readonly string[] UriKeys = ["requesturi", "csuristem", "uri", "url", "path", "requestpath", "requesturl"];
    private static readonly string[] QueryKeys = ["csuriquery", "query", "requestquery", "querystring"];
    private static readonly string[] StatusKeys = ["scstatus", "status", "httpstatus", "httpstatuscode", "statuscode", "responsecode", "resultcode"];
    private static readonly string[] UaKeys = ["csuseragent", "useragent", "httpuseragent", "ua"];
    private static readonly string[] SecFetchKeys = ["secfetchmode", "cssecfetchmode", "httpsecfetchmode", "requestheaderssecfetchmode"];

    private static bool TryBuild(Dictionary<string, string> map, out AgentTrafficRecord record)
    {
        record = null!;
        var ip = First(map, IpKeys);
        var rawUri = First(map, UriKeys);
        if (string.IsNullOrWhiteSpace(ip) || string.IsNullOrWhiteSpace(rawUri))
            return false;

        ip = ip.Trim();
        if (ip.Count(c => c == ':') == 1)
            ip = ip[..ip.IndexOf(':')];

        if (!DateTimeOffset.TryParse(First(map, TimeKeys), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var ts))
            return false;

        var (path, query) = SplitUri(rawUri);
        var extraQuery = First(map, QueryKeys);
        if (!string.IsNullOrEmpty(extraQuery) && string.IsNullOrEmpty(query))
            query = extraQuery;

        _ = int.TryParse(First(map, StatusKeys)?.Split('.')[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var status);
        var hasSecFetch = SecFetchKeys.Any(map.ContainsKey);

        record = new AgentTrafficRecord(
            ts,
            ip,
            (First(map, MethodKeys) ?? "GET").ToUpperInvariant(),
            path,
            query,
            status,
            First(map, UaKeys) ?? "",
            hasSecFetch ? First(map, SecFetchKeys) ?? "" : null);
        return true;
    }

    private static (string Path, string Query) SplitUri(string raw)
    {
        raw = raw.Trim();
        if (Uri.TryCreate(raw, UriKind.Absolute, out var abs) && (abs.Scheme == Uri.UriSchemeHttp || abs.Scheme == Uri.UriSchemeHttps))
            return (abs.AbsolutePath, abs.Query.TrimStart('?'));
        var q = raw.IndexOf('?');
        return q < 0 ? (raw, "") : (raw[..q], raw[(q + 1)..]);
    }

    private static string? First(Dictionary<string, string> map, string[] keys)
    {
        foreach (var key in keys)
            if (map.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value))
                return value;
        return null;
    }

    private static string NormalizeKey(string key)
    {
        var k = key.Trim().ToLowerInvariant();
        foreach (var suffix in new[] { "_s", "_d", "_t", "_g" })
            if (k.EndsWith(suffix, StringComparison.Ordinal)) { k = k[..^suffix.Length]; break; }
        return new string(k.Where(char.IsLetterOrDigit).ToArray());
    }

    private static List<string> SplitCsv(string line)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else if (c == '"') inQuotes = false;
                else sb.Append(c);
            }
            else if (c == '"') inQuotes = true;
            else if (c == ',') { result.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        result.Add(sb.ToString());
        return result;
    }

    private static string Extension(string path)
    {
        var slash = path.LastIndexOf('/');
        var last = slash >= 0 ? path[(slash + 1)..] : path;
        var dot = last.LastIndexOf('.');
        return dot < 0 ? "" : last[dot..].ToLowerInvariant();
    }

    private static bool MatchesAny(string path, IEnumerable<string> prefixes)
        => prefixes.Any(p => !string.IsNullOrWhiteSpace(p) && path.StartsWith(p.Trim(), StringComparison.OrdinalIgnoreCase));

    private static int MaxInWindow(List<DateTimeOffset> times, TimeSpan window)
    {
        times.Sort();
        int best = 0, start = 0;
        for (var end = 0; end < times.Count; end++)
        {
            while (times[end] - times[start] > window) start++;
            best = Math.Max(best, end - start + 1);
        }
        return best;
    }

    private static int MaxDistinctPathsInWindow(IReadOnlyList<AgentTrafficRecord> ordered, TimeSpan window)
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int best = 0, start = 0;
        for (var end = 0; end < ordered.Count; end++)
        {
            counts[ordered[end].Path] = counts.GetValueOrDefault(ordered[end].Path) + 1;
            while (ordered[end].Timestamp - ordered[start].Timestamp > window)
            {
                var p = ordered[start].Path;
                if (--counts[p] == 0) counts.Remove(p);
                start++;
            }
            best = Math.Max(best, counts.Count);
        }
        return best;
    }

    private static bool SafeIsMatch(Regex regex, string input)
    {
        try { return regex.IsMatch(input.Length > 4096 ? input[..4096] : input); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private static string SafeUnescape(string value)
    {
        try { return Uri.UnescapeDataString(value.Replace('+', ' ')); }
        catch (UriFormatException) { return value; }
    }

    /// <summary>Removes credential material so reports and exports never carry live secrets.</summary>
    public static string Redact(string value)
    {
        foreach (var (provider, pattern) in CredentialPatterns)
            value = pattern.Replace(value, $"[REDACTED-{provider}]");
        return value;
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max] + "...";

    public static string ToCsv(AgentTrafficReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ClientIp,Score,Tier,TierName,Requests,DistinctPaths,FirstSeenUtc,LastSeenUtc,TopUserAgent,Signals,RecommendedAction");
        foreach (var s in report.Sessions)
        {
            sb.AppendLine(string.Join(',',
                Csv(s.ClientIp), s.Score.ToString(CultureInfo.InvariantCulture), s.Tier.ToString(CultureInfo.InvariantCulture), Csv(s.TierName),
                s.Requests.ToString(CultureInfo.InvariantCulture), s.DistinctPaths.ToString(CultureInfo.InvariantCulture),
                Csv(s.FirstSeen.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)), Csv(s.LastSeen.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)),
                Csv(s.TopUserAgent), Csv(s.SignalSummary), Csv(s.RecommendedAction)));
        }
        return sb.ToString();
    }

    /// <summary>CSV-escapes and neutralizes spreadsheet formula injection from attacker-controlled log fields.</summary>
    public static string Csv(string value)
    {
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0]))
            value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}
