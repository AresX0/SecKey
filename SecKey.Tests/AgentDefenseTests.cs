using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text;
using System.Text.RegularExpressions;
using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using SecKey.App.Services;
using SecKey.App.ViewModels;
using SecKey.Core;
using SecKey.Core.Services.AgentDefense;
using SecKey.Graph;
using SecKey.Graph.Auth;
using SecKey.Graph.Services;
using Xunit;

namespace SecKey.Tests;

public sealed class AgentDefenseTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 25, 10, 0, 0, TimeSpan.Zero);

    private static AgentTrafficRecord Req(int second, string path, string query = "", int status = 200, string ua = "Mozilla/5.0", string ip = "203.0.113.10")
        => new(T0.AddSeconds(second), ip, "GET", path, query, status, ua, null);

    [Fact]
    public void HintOnlySession_NeverExceedsFrictionTier()
    {
        var requests = new[] { Req(0, "/", ua: "artex-enrich/1.0 python-requests"), Req(5, "/about", ua: "artex-enrich/1.0 python-requests") };

        var score = AgentTrafficAnalyzer.ScoreSession("203.0.113.10", requests, new AgentTrafficOptions(), false);

        Assert.All(score.Signals, s => Assert.True(s.IsHintOnly));
        Assert.True(score.Score <= 59);
        Assert.True(score.Tier <= 1);
    }

    [Fact]
    public void HoneyPathPlusBehaviour_ReachesDeceiveTier()
    {
        var requests = new List<AgentTrafficRecord>
        {
            Req(0, "/api/v0/internal/users", status: 404),
            Req(1, "/api/v0/verify", status: 404),
        };
        var score = AgentTrafficAnalyzer.ScoreSession("203.0.113.10", requests, new AgentTrafficOptions(), false);

        Assert.True(score.Score >= 80);
        Assert.Equal(4, score.Tier);
    }

    [Fact]
    public void HighScoreWithoutTrigger_StaysAtDegradeTier()
    {
        var (tier, _, _) = AgentTrafficAnalyzer.MapTier(95, hasHighConfidenceTrigger: false, onlyHints: false);
        Assert.Equal(3, tier);
    }

    [Fact]
    public void ArtexTaggedPayload_IsHighConfidenceTrigger()
    {
        var requests = new[] { Req(0, "/products", "id=ARTEX%27%20UNION%20SELECT%201", status: 500) };

        var score = AgentTrafficAnalyzer.ScoreSession("203.0.113.10", requests, new AgentTrafficOptions(), false);

        Assert.Contains(score.Signals, s => s.IsHighConfidenceTrigger && s.Name.StartsWith("ARTEX-tagged", StringComparison.Ordinal));
    }

    [Fact]
    public void Evidence_RedactsCredentials()
    {
        var token = "ghp_" + new string('A', 36);
        var requests = new[] { Req(0, "/api/v0/internal/x", "token=" + token, status: 403) };

        var score = AgentTrafficAnalyzer.ScoreSession("203.0.113.10", requests, new AgentTrafficOptions(), false);

        Assert.DoesNotContain(token, score.EvidenceText, StringComparison.Ordinal);
        Assert.Contains("[REDACTED-GitHub]", score.EvidenceText, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("=HYPERLINK(\"http://x\")")]
    [InlineData("+cmd")]
    [InlineData("@SUM(1)")]
    [InlineData("-2+3")]
    public void Csv_NeutralizesFormulaInjection(string value)
    {
        Assert.StartsWith("\"'", AgentTrafficAnalyzer.Csv(value), StringComparison.Ordinal);
    }

    [Fact]
    public void ParseFile_ReadsW3CAndJsonLines()
    {
        var w3c = Path.GetTempFileName();
        var jsonl = Path.GetTempFileName();
        try
        {
            File.WriteAllText(w3c, "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)\n" +
                                   "2026-11-25 10:00:00 198.51.100.7 GET /index.html - 200 Mozilla/5.0+(Windows)\n");
            File.WriteAllText(jsonl, "{\"timeGenerated\":\"2026-11-25T10:00:00Z\",\"properties\":{\"clientIp\":\"198.51.100.8:443\",\"requestUri\":\"/a?b=1\",\"httpStatus\":\"404\",\"userAgent\":\"curl/8\"}}\n");

            var (w3cRecords, _, _) = AgentTrafficAnalyzer.ParseFile(w3c, 100);
            var (jsonRecords, _, _) = AgentTrafficAnalyzer.ParseFile(jsonl, 100);

            Assert.Equal("198.51.100.7", Assert.Single(w3cRecords).ClientIp);
            Assert.Equal("Mozilla/5.0 (Windows)", w3cRecords[0].UserAgent);
            var json = Assert.Single(jsonRecords);
            Assert.Equal("198.51.100.8", json.ClientIp);
            Assert.Equal(("/a", "b=1", 404), (json.Path, json.Query, json.Status));
        }
        finally
        {
            File.Delete(w3c);
            File.Delete(jsonl);
        }
    }

    [Theory]
    [InlineData("/ok/../etc", "https://sink.example.com")]
    [InlineData("/ok\"; drop", "https://sink.example.com")]
    [InlineData("/ok", "http://sink.example.com")]
    [InlineData("/ok", "https://user:pw@sink.example.com")]
    [InlineData("/ok", "https://sink.example.com/a,setvar:tx.x=1")]
    public void TemplateOptions_RejectUnsafeInput(string honeyPath, string sinkhole)
    {
        var options = new AgentDefenseTemplateOptions { HoneyPaths = [honeyPath], SinkholeUrl = sinkhole };
        Assert.ThrowsAny<ArgumentException>(() => AgentDefenseTemplateGenerator.AzureFrontDoorWafPolicy(options));
    }

    [Fact]
    public void ExposureScanner_FindsAndRedactsEntraSecret()
    {
        var secret = "abc8Q~" + new string('x', 34);
        var findings = ExposureScanner.ScanText($"ClientSecret = \"{secret}\"", "appsettings.json");

        var finding = Assert.Single(findings, f => f.Rule == "Entra ID client secret");
        Assert.DoesNotContain(secret, finding.RedactedPreview, StringComparison.Ordinal);
        Assert.DoesNotContain(findings, f => f.RedactedPreview.Contains(secret, StringComparison.Ordinal));
    }

    [Fact]
    public void ExposureScanner_RedactsAllAdjacentRecognizedSecretsBeforeTruncating()
    {
        var first = new string('s', 18);
        var second = new string('t', 18);
        var third = "secret123";
        var line = $"client_secret=\"{first}\" artex-wtest-100 client_secret=\"{second}\" Password={third};";

        var findings = ExposureScanner.ScanText(line);

        Assert.Contains(findings, finding => finding.Rule == "ARTEX disposable branch");
        Assert.All(findings, finding =>
        {
            Assert.DoesNotContain(first, finding.RedactedPreview, StringComparison.Ordinal);
            Assert.DoesNotContain(second, finding.RedactedPreview, StringComparison.Ordinal);
            Assert.DoesNotContain(third, finding.RedactedPreview, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void ExposureScanner_RedactsSecretsCrossingTheMaximumScannedLineLength()
    {
        var token = "ghp_" + new string('A', 36);
        var line = new string('x', 19_960) + " artex-wtest-100 " + token;

        var finding = Assert.Single(ExposureScanner.ScanText(line), item => item.Rule == "ARTEX disposable branch");

        Assert.DoesNotContain("ghp_", finding.RedactedPreview, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("utf16le")]
    [InlineData("utf16be")]
    [InlineData("utf32le")]
    [InlineData("utf32be")]
    public void ExposureScanner_ReadsBomMarkedUnicodeFiles(string encodingName)
    {
        Encoding encoding = encodingName switch
        {
            "utf16le" => new UnicodeEncoding(false, true),
            "utf16be" => new UnicodeEncoding(true, true),
            "utf32le" => new UTF32Encoding(false, true),
            "utf32be" => new UTF32Encoding(true, true),
            _ => throw new ArgumentOutOfRangeException(nameof(encodingName))
        };
        var root = Directory.CreateTempSubdirectory("seckey-unicode-");
        var path = Path.Combine(root.FullName, "config.txt");
        try
        {
            File.WriteAllText(path, $"client_secret=\"{new string('x', 18)}\"", encoding);

            var result = ExposureScanner.Scan(root.FullName);

            Assert.Contains(result.Findings, finding => finding.Rule == "Client secret assignment");
            Assert.Equal(0, result.FilesSkipped);
        }
        finally
        {
            File.Delete(path);
            root.Delete();
        }
    }

    [Fact]
    public void ArtexSqlHunt_MatchesTheDocumentedPayload()
    {
        var query = AgentDefenseCatalog.HuntingQueries.Single(q => q.Title == "ARTEX-tagged SQL / web payloads");
        var pattern = Regex.Match(query.Kql, "U matches regex @\"([^\"]+)\"").Groups[1].Value;

        Assert.NotEmpty(pattern);
        Assert.Matches(new Regex(pattern), "ARTEX' UNION SELECT");
    }

    [Fact]
    public void ExposureScanner_FindsArtexArtifactFilesAndContent()
    {
        var root = Directory.CreateTempSubdirectory("seckey-exposure-");
        try
        {
            File.WriteAllText(Path.Combine(root.FullName, "i4521.aspx"), "<% Response.Write(1) %>");
            File.WriteAllText(Path.Combine(root.FullName, "notes.txt"), "git checkout -b artex-wtest-1732");

            var result = ExposureScanner.Scan(root.FullName);

            Assert.Contains(result.Findings, f => f.Kind == ExposureKind.ArtexArtifact && f.FilePath.EndsWith("i4521.aspx", StringComparison.Ordinal));
            Assert.Contains(result.Findings, f => f.Rule == "ARTEX disposable branch");
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("not-a-guid", null, null)]
    [InlineData(null, "a'; Remove-Item C:\\ -Recurse #@contoso.com", null)]
    [InlineData(null, null, "10.0.0.1; Invoke-Expression")]
    [InlineData(null, null, "127.0.0.1")]
    [InlineData(null, null, "10.0.0.1")]
    [InlineData(null, null, "100.64.0.1")]
    [InlineData(null, null, "169.254.1.1")]
    [InlineData(null, null, "172.16.0.1")]
    [InlineData(null, null, "192.168.1.1")]
    [InlineData(null, null, "198.51.100.5")]
    [InlineData(null, null, "203.0.113.5")]
    [InlineData(null, null, "224.0.0.1")]
    [InlineData(null, null, "fc00::1")]
    [InlineData(null, null, "fe80::1")]
    [InlineData(null, null, "2001:db8::1")]
    [InlineData(null, null, "::ffff:8.8.8.8")]
    public void ContainmentPlaybook_RejectsUnsafeInput(string? appId, string? upn, string? ip)
    {
        var options = new ContainmentPlaybookOptions { AppId = appId, UserPrincipalName = upn, BlockIps = ip is null ? [] : [ip] };
        Assert.ThrowsAny<ArgumentException>(() => AgentDefenseResponseGenerator.ContainmentPlaybook(options));
    }

    [Fact]
    public void ContainmentPlaybook_IsDryRunByDefaultAndPreservesEvidenceFirst()
    {
        var script = AgentDefenseResponseGenerator.ContainmentPlaybook(new ContainmentPlaybookOptions
        {
            AppId = "11111111-2222-3333-4444-555555555555",
            UserPrincipalName = "admin@contoso.com",
            BlockIps = ["8.8.8.8", "2001:4860:4860::8888"]
        });

        Assert.Contains("[switch]$Execute", script, StringComparison.Ordinal);
        Assert.Contains("'8.8.8.8/32', '2001:4860:4860::8888/128'", script, StringComparison.Ordinal);
        Assert.True(script.IndexOf("Save $sp", StringComparison.Ordinal) < script.IndexOf("Update-MgServicePrincipal", StringComparison.Ordinal));
        Assert.True(script.IndexOf("Save $userSignIns", StringComparison.Ordinal) < script.IndexOf("Update-MgServicePrincipal", StringComparison.Ordinal));
        Assert.Contains("'UserAuthenticationMethod.Read.All'", script, StringComparison.Ordinal);
        Assert.Contains("$page.'@odata.nextLink'", script, StringComparison.Ordinal);
        Assert.Contains("service principal certificate credential(s)", script, StringComparison.Ordinal);
        Assert.Contains("'{\"keyCredentials\":[]}'", script, StringComparison.Ordinal);
        Assert.Contains("enabledForReportingButNotEnforced", script, StringComparison.Ordinal);
    }

    [Fact]
    public void SentinelTemplate_IsValidJsonWithOneRulePerSentinelQuery()
    {
        var json = AgentDefenseResponseGenerator.SentinelAnalyticsRulesTemplate(AgentDefenseCatalog.HuntingQueries);

        var resources = JsonNode.Parse(json)!["resources"]!.AsArray();
        Assert.Equal(AgentDefenseCatalog.HuntingQueries.Count(q => q.Platform.Contains("Sentinel", StringComparison.OrdinalIgnoreCase)), resources.Count);
        Assert.All(resources, r => Assert.Equal("[parameters('rulesEnabled')]", r!["properties"]!["enabled"]!.GetValue<string>()));
    }

    [Fact]
    public void Guidance_OnlyContainsTrustedHttpsLinks()
    {
        Assert.All(AgentDefenseCatalog.Guidance, g => Assert.True(AgentDefenseCatalog.IsTrustedLink(g.Url), g.Url));
        Assert.False(AgentDefenseCatalog.IsTrustedLink("https://learn.microsoft.com.evil.example/x"));
        Assert.False(AgentDefenseCatalog.IsTrustedLink("http://learn.microsoft.com/x"));
    }

    [Fact]
    public void PublicRecommendations_UseListedTrustedSources()
    {
        var recommendations = AgentDefenseCatalog.PublicRecommendations;

        Assert.NotEmpty(recommendations);
        Assert.All(recommendations, recommendation =>
        {
            Assert.Contains(recommendation, AgentDefenseCatalog.Guidance);
            Assert.True(AgentDefenseCatalog.IsTrustedLink(recommendation.Url), recommendation.Url);
            Assert.False(string.IsNullOrWhiteSpace(recommendation.WhyItMatters));
        });
        Assert.Equal(recommendations.Count, recommendations.Select(r => r.Url).Distinct().Count());
    }

    [Fact]
    public void OpenRecommendation_RejectsUntrustedSources()
    {
        var viewModel = new AgentDefenseViewModel(new AuthState());
        var recommendation = new GuidanceLink("Test", "Test", "Test", "https://learn.microsoft.com.evil.example/path");

        viewModel.OpenRecommendationCommand.Execute(recommendation);

        Assert.Equal("Only HTTPS Microsoft Learn / Microsoft / GitHub Docs links can be opened.", viewModel.StatusMessage);
    }

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/users?$skiptoken=x", true)]
    [InlineData("https://graph.microsoft.com.evil.example/v1.0/users", false)]
    [InlineData("http://graph.microsoft.com/v1.0/users", false)]
    [InlineData("https://evil.example/?u=https://graph.microsoft.com/", false)]
    [InlineData("https://user@graph.microsoft.com/v1.0/users", false)]
    [InlineData("https://graph.microsoft.com:8443/v1.0/users", false)]
    public void GraphNextLink_MustStayOnGraphHost(string url, bool expected)
    {
        Assert.Equal(expected, GraphHttpClient.IsGraphUrl(url));
    }

    [Fact]
    public async Task GraphRequest_RejectsAbsoluteUrlOutsideGraphBeforeSending()
    {
        var handler = new CollectionGraphHandler("""{"value":[]}""");
        using var http = new HttpClient(handler);
        var graph = new GraphHttpClient(http, new TestTokenProvider(), NullLogger<GraphHttpClient>.Instance);

        await Assert.ThrowsAsync<SecKeyException>(() => graph.GetAsync("https://evil.example/collect"));
        Assert.Equal(0, handler.Requests);
    }

    [Theory]
    [InlineData("""{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/items"}""")]
    [InlineData("""{"unexpected":[]}""")]
    [InlineData("""{"value":[],"@odata.nextLink":42}""")]
    public async Task GraphPagination_RejectsRepeatedOrMalformedPages(string response)
    {
        var handler = new CollectionGraphHandler(response);
        using var http = new HttpClient(handler);
        var graph = new GraphHttpClient(http, new TestTokenProvider(), NullLogger<GraphHttpClient>.Instance);

        await Assert.ThrowsAsync<SecKeyException>(async () =>
        {
            await foreach (var _ in graph.PagedAsync("items", beta: false)) { }
        });
        Assert.Equal(1, handler.Requests);
    }

    private sealed class CollectionGraphHandler(string response) : HttpMessageHandler
    {
        public int Requests { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(response, Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public void Posture_UsesAuditChangesRatherThanCredentialValidityDates()
    {
        var existing = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000001");
        var added = Guid.Parse("bbbbbbbb-0000-0000-0000-000000000002");
        var audits = new[] { CredentialAudit("Payroll", [existing], [existing, added], T0.AddDays(-2)) };

        var finding = AgentDefensePostureService.EvaluateCredentialAudit(audits, T0, truncated: false);

        Assert.Equal(PostureStatus.Warn, finding.Status);
        Assert.Contains("1 credential addition", finding.Detail, StringComparison.Ordinal);
        Assert.Contains("Payroll", finding.Detail, StringComparison.Ordinal);
        Assert.Contains("retention", finding.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Posture_DoesNotMistakeCredentialRemovalForAddition()
    {
        var key = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000001");
        var audits = new[] { CredentialAudit("Payroll", [key], [], T0.AddDays(-1)) };

        var finding = AgentDefensePostureService.EvaluateCredentialAudit(audits, T0, truncated: false);

        Assert.Equal(PostureStatus.NotEvaluated, finding.Status);
        Assert.Contains("No credential additions", finding.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Posture_FlagsUninterpretableCredentialEventsAndTruncation()
    {
        var audit = JsonNode.Parse($$"""
            {"category":"ApplicationManagement","result":"success","activityDateTime":"{{T0.AddDays(-1):O}}",
             "activityDisplayName":"Update application - Certificates and secrets management","targetResources":[]}
            """)!;

        var finding = AgentDefensePostureService.EvaluateCredentialAudit([audit], T0, truncated: true);

        Assert.Equal(PostureStatus.Warn, finding.Status);
        Assert.Contains("manual review", finding.Detail, StringComparison.Ordinal);
        Assert.Contains("stopped", finding.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("activityDateTime", "invalid")]
    [InlineData("result", "unknownFutureValue")]
    public void Posture_FlagsCredentialEventsWithMissingOrUnrecognizedMetadata(string field, string value)
    {
        var audit = CredentialAudit("Payroll", [], [Guid.Parse("bbbbbbbb-0000-0000-0000-000000000002")], T0.AddDays(-1));
        audit[field] = value;

        var finding = AgentDefensePostureService.EvaluateCredentialAudit([audit], T0, truncated: false);

        Assert.Equal(PostureStatus.Warn, finding.Status);
        Assert.Contains("manual review", finding.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Posture_ReportsMissingAuditPermissionWithoutStoppingOtherChecks()
    {
        var handler = new AuditGraphHandler(forbidden: true);
        using var http = new HttpClient(handler);
        var graph = new GraphHttpClient(http, new TestTokenProvider(), NullLogger<GraphHttpClient>.Instance);

        var findings = await new AgentDefensePostureService(graph, new FixedTimeProvider(T0)).RunAsync();

        var audit = findings.Single(f => f.Control == "Credentials added in the last 14 days");
        Assert.Equal(PostureStatus.NotEvaluated, audit.Status);
        Assert.Contains("AuditLog.Read.All", audit.Recommendation, StringComparison.Ordinal);
        Assert.Contains(findings, f => f.Control == "Security defaults");
    }

    [Fact]
    public async Task Posture_ReadsCredentialAuditAcrossGraphPages()
    {
        var handler = new AuditGraphHandler(forbidden: false);
        using var http = new HttpClient(handler);
        var graph = new GraphHttpClient(http, new TestTokenProvider(), NullLogger<GraphHttpClient>.Instance);

        var findings = await new AgentDefensePostureService(graph, new FixedTimeProvider(T0)).RunAsync();

        var audit = findings.Single(f => f.Control == "Credentials added in the last 14 days");
        Assert.Equal(PostureStatus.Warn, audit.Status);
        Assert.Contains("Payroll", audit.Detail, StringComparison.Ordinal);
        Assert.Equal(2, handler.AuditRequests);
    }

    [Theory]
    [InlineData(20_000, false)]
    [InlineData(20_001, true)]
    public async Task Posture_ReportsWhenTheAuditEventLimitIsExceeded(int eventCount, bool truncated)
    {
        var handler = new AuditGraphHandler(forbidden: false, eventCount);
        using var http = new HttpClient(handler);
        var graph = new GraphHttpClient(http, new TestTokenProvider(), NullLogger<GraphHttpClient>.Instance);

        var findings = await new AgentDefensePostureService(graph, new FixedTimeProvider(T0)).RunAsync();

        var audit = findings.Single(f => f.Control == "Credentials added in the last 14 days");
        Assert.Equal(PostureStatus.NotEvaluated, audit.Status);
        Assert.Equal(truncated, audit.Detail.Contains("scan stopped", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TestTokenProvider : ITokenProvider
    {
        public Task<string> GetAccessTokenAsync(CancellationToken ct = default) => Task.FromResult("test-token");
    }

    private sealed class AuditGraphHandler(bool forbidden, int eventCount = 0) : HttpMessageHandler
    {
        public int AuditRequests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/auditLogs/directoryAudits", StringComparison.Ordinal))
            {
                AuditRequests++;
                if (forbidden)
                    return Task.FromResult(Response(HttpStatusCode.Forbidden, "{}"));
                if (eventCount > 0)
                {
                    var events = new JsonArray();
                    for (var i = 0; i < eventCount; i++)
                        events.Add(new JsonObject { ["category"] = "UserManagement" });
                    return Task.FromResult(Response(HttpStatusCode.OK, new JsonObject { ["value"] = events }.ToJsonString()));
                }
                if (AuditRequests == 1)
                    return Task.FromResult(Response(HttpStatusCode.OK, """
                        {"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$skiptoken=second"}
                        """));
                var added = Guid.Parse("bbbbbbbb-0000-0000-0000-000000000002");
                var page = new JsonObject { ["value"] = new JsonArray(CredentialAudit("Payroll", [], [added], T0.AddDays(-1))) };
                return Task.FromResult(Response(HttpStatusCode.OK, page.ToJsonString()));
            }
            return Task.FromResult(Response(HttpStatusCode.OK, """{"value":[]}"""));
        }

        private static HttpResponseMessage Response(HttpStatusCode code, string content) =>
            new(code) { Content = new StringContent(content, Encoding.UTF8, "application/json") };
    }

    private static JsonNode CredentialAudit(string name, Guid[] oldIds, Guid[] newIds, DateTimeOffset when)
    {
        static string Descriptions(Guid[] ids) => JsonSerializer.Serialize(
            ids.Select(id => $"[KeyIdentifier={id},KeyType=Password,KeyUsage=Verify]").ToArray());
        return new JsonObject
        {
            ["result"] = "success",
            ["category"] = "ApplicationManagement",
            ["activityDateTime"] = when.ToString("O"),
            ["activityDisplayName"] = "Update application - Certificates and secrets management",
            ["targetResources"] = new JsonArray(new JsonObject
            {
                ["type"] = "Application",
                ["displayName"] = name,
                ["modifiedProperties"] = new JsonArray(new JsonObject
                {
                    ["displayName"] = "KeyDescription",
                    ["oldValue"] = Descriptions(oldIds),
                    ["newValue"] = Descriptions(newIds)
                })
            })
        };
    }

    [Fact]
    public void Posture_RespectsConditionalAccessOrAlternatives()
    {
        var policy = JsonNode.Parse("""
            {"state":"enabled",
             "conditions":{"users":{"includeUsers":["All"]},"applications":{"includeApplications":["All"]},"clientAppTypes":["all"]},
             "grantControls":{"operator":"OR","builtInControls":["mfa","compliantDevice"],
                "authenticationStrength":{"id":"00000000-0000-0000-0000-000000000004"}}}
            """)!;

        var findings = AgentDefensePostureService.EvaluateConditionalAccess([policy]).ToList();

        Assert.NotEqual(PostureStatus.Pass, findings.Single(f => f.Control == "MFA for all users").Status);
        Assert.NotEqual(PostureStatus.Pass, findings.Single(f => f.Control == "Phishing-resistant MFA for admins").Status);
        Assert.NotEqual(PostureStatus.Pass, findings.Single(f => f.Control == "Compliant device for admins").Status);

        policy["grantControls"]!["operator"] = "AND";
        findings = AgentDefensePostureService.EvaluateConditionalAccess([policy]).ToList();
        Assert.Equal(PostureStatus.Pass, findings.Single(f => f.Control == "MFA for all users").Status);
        Assert.Equal(PostureStatus.Pass, findings.Single(f => f.Control == "Phishing-resistant MFA for admins").Status);
        Assert.Equal(PostureStatus.Pass, findings.Single(f => f.Control == "Compliant device for admins").Status);
    }

    [Fact]
    public void Posture_DoesNotTreatPartialAdminOrLegacyCoverageAsComplete()
    {
        var admin = JsonNode.Parse("""
            {"state":"enabled",
             "conditions":{"users":{"includeRoles":["62e90394-69f5-4237-9190-012177145e10"]},
                "applications":{"includeApplications":["All"]},"clientAppTypes":["all"]},
             "grantControls":{"operator":"AND","builtInControls":["compliantDevice"],
                "authenticationStrength":{"id":"00000000-0000-0000-0000-000000000004"}}}
            """)!;
        var legacy = JsonNode.Parse("""
            {"state":"enabled",
             "conditions":{"users":{"includeUsers":["All"]},"applications":{"includeApplications":["All"]},"clientAppTypes":["other"]},
             "grantControls":{"operator":"OR","builtInControls":["block"]}}
            """)!;

        var findings = AgentDefensePostureService.EvaluateConditionalAccess([admin, legacy]).ToList();

        Assert.Equal(PostureStatus.Warn, findings.Single(f => f.Control == "Phishing-resistant MFA for admins").Status);
        Assert.Equal(PostureStatus.Warn, findings.Single(f => f.Control == "Compliant device for admins").Status);
        Assert.Equal(PostureStatus.Warn, findings.Single(f => f.Control == "Block legacy authentication").Status);

        legacy["conditions"]!["clientAppTypes"]!.AsArray().Add("exchangeActiveSync");
        findings = AgentDefensePostureService.EvaluateConditionalAccess([legacy]).ToList();
        Assert.Equal(PostureStatus.Pass, findings.Single(f => f.Control == "Block legacy authentication").Status);
        legacy["conditions"]!["users"]!["excludeUsers"] = new JsonArray("break-glass");
        findings = AgentDefensePostureService.EvaluateConditionalAccess([legacy]).ToList();
        Assert.Equal(PostureStatus.Warn, findings.Single(f => f.Control == "Block legacy authentication").Status);
    }

    [Fact]
    public void Posture_RecognizesUnrestrictedLocationAndPlatformSelections()
    {
        var policy = JsonNode.Parse("""
            {"state":"enabled",
             "conditions":{"users":{"includeUsers":["All"]},"applications":{"includeApplications":["All"]},
                "clientAppTypes":["all"],"locations":{"includeLocations":["All"],"excludeLocations":[]},
                "platforms":{"includePlatforms":["all"],"excludePlatforms":[]}},
             "grantControls":{"operator":"OR","builtInControls":["mfa"]}}
            """)!;

        var finding = AgentDefensePostureService.EvaluateConditionalAccess([policy]).Single(f => f.Control == "MFA for all users");
        Assert.Equal(PostureStatus.Pass, finding.Status);

        policy["conditions"]!["locations"]!["excludeLocations"] = new JsonArray("office");
        finding = AgentDefensePostureService.EvaluateConditionalAccess([policy]).Single(f => f.Control == "MFA for all users");
        Assert.Equal(PostureStatus.Warn, finding.Status);
    }

    [Fact]
    public void Posture_RequiresReviewOfUnknownConsentPolicies()
    {
        var policy = JsonNode.Parse("""
            {"defaultUserRolePermissions":{"allowedToCreateApps":false,
             "permissionGrantPoliciesAssigned":["managePermissionGrantsForSelf.custom-policy"]}}
            """)!;

        var finding = AgentDefensePostureService.EvaluateAuthorizationPolicy(policy).Single(f => f.Control == "User consent to apps");

        Assert.Equal(PostureStatus.Warn, finding.Status);
        Assert.Contains("review", finding.Detail, StringComparison.OrdinalIgnoreCase);
        policy["defaultUserRolePermissions"]!["permissionGrantPoliciesAssigned"] = new JsonArray();
        finding = AgentDefensePostureService.EvaluateAuthorizationPolicy(policy).Single(f => f.Control == "User consent to apps");
        Assert.Equal(PostureStatus.Pass, finding.Status);
    }

    [Fact]
    public void Posture_SeparatesVendorAppsHoldingDangerousGraphRoles()
    {
        const string tenant = "aaaaaaaa-0000-0000-0000-000000000001";
        var graphSp = JsonNode.Parse("""
            {"appRoles":[{"id":"r1","value":"RoleManagement.ReadWrite.Directory"},{"id":"r2","value":"User.Read.All"}]}
            """)!;
        var assignments = new List<JsonNode>
        {
            JsonNode.Parse("""{"appRoleId":"r1","principalId":"p-vendor","principalDisplayName":"Vendor RMM"}""")!,
            JsonNode.Parse("""{"appRoleId":"r1","principalId":"p-internal","principalDisplayName":"Internal Automation"}""")!,
            JsonNode.Parse("""{"appRoleId":"r1","principalId":"p-unknown","principalDisplayName":"Unknown Owner"}""")!,
            JsonNode.Parse("""{"appRoleId":"r2","principalId":"p-benign","principalDisplayName":"Reader"}""")!
        };
        var owners = new Dictionary<string, string?> { ["p-vendor"] = "bbbbbbbb-0000-0000-0000-000000000002", ["p-internal"] = tenant };

        var findings = AgentDefensePostureService.EvaluateGraphAppRoleGrants(graphSp, assignments, owners, tenant).ToList();

        var vendor = findings.Single(f => f.Control.StartsWith("Third-party", StringComparison.Ordinal));
        var tenantApps = findings.Single(f => f.Control.StartsWith("Tenant apps", StringComparison.Ordinal));
        var unknown = findings.Single(f => f.Control.StartsWith("Apps with unknown ownership", StringComparison.Ordinal));
        Assert.Equal(PostureStatus.Fail, vendor.Status);
        Assert.Contains("Vendor RMM", vendor.Detail, StringComparison.Ordinal);
        Assert.Contains("Internal Automation", tenantApps.Detail, StringComparison.Ordinal);
        Assert.Contains("Unknown Owner", unknown.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("Unknown Owner", tenantApps.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("Reader", tenantApps.Detail + vendor.Detail, StringComparison.Ordinal);

        findings = AgentDefensePostureService.EvaluateGraphAppRoleGrants(graphSp, assignments, owners, tenantId: null).ToList();
        Assert.Equal(PostureStatus.NotEvaluated, findings.Single(f => f.Control.StartsWith("Third-party", StringComparison.Ordinal)).Status);
        Assert.Equal(PostureStatus.NotEvaluated, findings.Single(f => f.Control.StartsWith("Tenant apps", StringComparison.Ordinal)).Status);
    }
}
