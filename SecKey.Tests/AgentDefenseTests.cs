using System.Text.Json;
using System.Text.Json.Nodes;
using SecKey.Core.Services.AgentDefense;
using SecKey.Graph;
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
            BlockIps = ["203.0.113.5", "2001:db8::1"]
        });

        Assert.Contains("[switch]$Execute", script, StringComparison.Ordinal);
        Assert.Contains("'203.0.113.5/32', '2001:db8::1/128'", script, StringComparison.Ordinal);
        Assert.True(script.IndexOf("Save $sp", StringComparison.Ordinal) < script.IndexOf("Update-MgServicePrincipal", StringComparison.Ordinal));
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

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/users?$skiptoken=x", true)]
    [InlineData("https://graph.microsoft.com.evil.example/v1.0/users", false)]
    [InlineData("http://graph.microsoft.com/v1.0/users", false)]
    [InlineData("https://evil.example/?u=https://graph.microsoft.com/", false)]
    public void GraphNextLink_MustStayOnGraphHost(string url, bool expected)
    {
        Assert.Equal(expected, GraphHttpClient.IsGraphUrl(url));
    }

    [Fact]
    public void Posture_FlagsRecentlyAddedCredentials()
    {
        var now = T0;
        var apps = new List<JsonNode>
        {
            JsonNode.Parse($$"""{"displayName":"Payroll","passwordCredentials":[],"keyCredentials":[{"startDateTime":"{{now.AddDays(-2):O}}","endDateTime":"{{now.AddDays(300):O}}"}]}""")!,
            JsonNode.Parse($$"""{"displayName":"Old","passwordCredentials":[{"startDateTime":"{{now.AddDays(-90):O}}","endDateTime":"{{now.AddDays(30):O}}"}]}""")!
        };

        var finding = AgentDefensePostureService.EvaluateApplicationCredentials(apps, now).Single(f => f.Control.StartsWith("Credentials added", StringComparison.Ordinal));

        Assert.Equal(PostureStatus.Warn, finding.Status);
        Assert.Contains("Payroll", finding.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("Old", finding.Detail, StringComparison.Ordinal);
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
            JsonNode.Parse("""{"appRoleId":"r2","principalId":"p-benign","principalDisplayName":"Reader"}""")!
        };
        var owners = new Dictionary<string, string?> { ["p-vendor"] = "bbbbbbbb-0000-0000-0000-000000000002", ["p-internal"] = tenant };

        var findings = AgentDefensePostureService.EvaluateGraphAppRoleGrants(graphSp, assignments, owners, tenant).ToList();

        var vendor = findings.Single(f => f.Control.StartsWith("Third-party", StringComparison.Ordinal));
        var tenantApps = findings.Single(f => f.Control.StartsWith("Tenant apps", StringComparison.Ordinal));
        Assert.Equal(PostureStatus.Fail, vendor.Status);
        Assert.Contains("Vendor RMM", vendor.Detail, StringComparison.Ordinal);
        Assert.Contains("Internal Automation", tenantApps.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("Reader", tenantApps.Detail + vendor.Detail, StringComparison.Ordinal);
    }
}
