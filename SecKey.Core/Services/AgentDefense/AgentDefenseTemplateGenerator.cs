using System.Security;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace SecKey.Core.Services.AgentDefense;

public sealed class AgentDefenseTemplateOptions
{
    public IList<string> HoneyPaths { get; set; } = ["/api/v0/internal/", "/debug/export", "/admin-legacy/"];
    public string ApiPathPrefix { get; set; } = "/api/";
    public int RateLimitPerMinute { get; set; } = 100;
    /// <summary>Optional HTTPS sinkhole/decoy URL used by Front Door redirect and ModSecurity.</summary>
    public string? SinkholeUrl { get; set; }
    public string SyntheticBackendUrl { get; set; } = "https://decoy-backend.invalid";
    public int AgentScoreThreshold { get; set; } = 70;
}

/// <summary>
/// Generates edge/gateway rules that implement the "identify, degrade, learn" escalation ladder.
/// Output is a starting point: deploy in detection/log mode first, tune false positives, then enforce.
/// </summary>
public static partial class AgentDefenseTemplateGenerator
{
    public static readonly string[] ArtexUserAgents = ["artex-enrich", "norma/"];
    public static readonly string[] DeclaredAiAgentUserAgents =
        ["gptbot", "chatgpt-user", "claudebot", "claude-user", "perplexitybot", "perplexity-user", "ccbot", "bytespider", "meta-externalagent"];
    public static readonly string[] AutomationUserAgents =
        ["headlesschrome", "playwright", "puppeteer", "python-httpx", "python-requests", "go-http-client", "sqlmap", "nuclei", "nikto", "gobuster", "ffuf"];

    [GeneratedRegex(@"^/[A-Za-z0-9/_\-.~]{0,200}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafePathRegex();

    public static void Validate(AgentDefenseTemplateOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.HoneyPaths.Count is 0 or > 20)
            throw new ArgumentException("Provide between 1 and 20 honey paths.");
        foreach (var path in options.HoneyPaths.Append(options.ApiPathPrefix))
            if (string.IsNullOrWhiteSpace(path) || !SafePathRegex().IsMatch(path) || path.Contains("..", StringComparison.Ordinal))
                throw new ArgumentException($"Unsafe path '{path}'. Paths must start with '/' and use only letters, digits, '/', '_', '-', '.', '~'.");
        if (options.RateLimitPerMinute is < 10 or > 100_000)
            throw new ArgumentException("Rate limit must be between 10 and 100000 requests per minute.");
        if (options.AgentScoreThreshold is < 1 or > 100)
            throw new ArgumentException("Agent score threshold must be between 1 and 100.");
        if (!string.IsNullOrWhiteSpace(options.SinkholeUrl))
            RequireHttpsUrl(options.SinkholeUrl, "Sinkhole URL");
        RequireHttpsUrl(options.SyntheticBackendUrl, "Synthetic backend URL");
    }

    private static void RequireHttpsUrl(string value, string name)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(uri.UserInfo) || value.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'' or '<' or '>' or '\\' or ','))
            throw new ArgumentException($"{name} must be an absolute https:// URL without credentials, quotes, commas or whitespace.");
    }

    public static string AzureFrontDoorWafPolicy(AgentDefenseTemplateOptions options)
    {
        Validate(options);
        var rules = new JsonArray
        {
            AfdRule("ArtexAgentUserAgent", 10, "MatchRule", UaCondition(ArtexUserAgents), string.IsNullOrWhiteSpace(options.SinkholeUrl) ? "Log" : "Redirect"),
            AfdRule("HoneyPathRedirect", 20, "MatchRule",
                new JsonArray(new JsonObject
                {
                    ["matchVariable"] = "RequestUri", ["operator"] = "Contains", ["negateCondition"] = false,
                    ["matchValue"] = ToArray(options.HoneyPaths), ["transforms"] = new JsonArray("Lowercase", "UrlDecode")
                }),
                string.IsNullOrWhiteSpace(options.SinkholeUrl) ? "Block" : "Redirect"),
            AfdRule("DeclaredAiAgentLog", 30, "MatchRule", UaCondition(DeclaredAiAgentUserAgents), "Log"),
            AfdRule("AutomationToolChallenge", 40, "MatchRule", UaCondition(AutomationUserAgents), "JSChallenge"),
            AfdRule("BrowserWithoutSecFetchMode", 50, "MatchRule", new JsonArray(
                new JsonObject
                {
                    ["matchVariable"] = "RequestHeader", ["selector"] = "User-Agent", ["operator"] = "Contains",
                    ["negateCondition"] = false, ["matchValue"] = new JsonArray("mozilla/"), ["transforms"] = new JsonArray("Lowercase")
                },
                new JsonObject
                {
                    ["matchVariable"] = "RequestHeader", ["selector"] = "Sec-Fetch-Mode", ["operator"] = "Any",
                    ["negateCondition"] = true, ["matchValue"] = new JsonArray()
                }), "JSChallenge"),
        };

        var rate = AfdRule("ApiRateLimitPerClient", 60, "RateLimitRule", new JsonArray(new JsonObject
        {
            ["matchVariable"] = "RequestUri", ["operator"] = "BeginsWith", ["negateCondition"] = false,
            ["matchValue"] = new JsonArray(options.ApiPathPrefix), ["transforms"] = new JsonArray("Lowercase")
        }), "Block");
        rate["rateLimitDurationInMinutes"] = 1;
        rate["rateLimitThreshold"] = options.RateLimitPerMinute;
        rate["groupBy"] = new JsonArray(new JsonObject { ["variableName"] = "SocketAddr" });
        rules.Add(rate);

        var policySettings = new JsonObject
        {
            ["enabledState"] = "Enabled",
            ["mode"] = "Detection",
            ["customBlockResponseStatusCode"] = 403,
            ["customBlockResponseBody"] = Convert.ToBase64String("Request blocked."u8.ToArray()),
            ["javascriptChallengeExpirationInMinutes"] = 30
        };
        if (!string.IsNullOrWhiteSpace(options.SinkholeUrl))
            policySettings["redirectUrl"] = options.SinkholeUrl;

        var root = new JsonObject
        {
            ["$comment"] = "SecKey AI agent defense - Azure Front Door Premium WAF policy. Starts in Detection mode; tune, then switch to Prevention.",
            ["type"] = "Microsoft.Network/FrontDoorWebApplicationFirewallPolicies",
            ["sku"] = new JsonObject { ["name"] = "Premium_AzureFrontDoor" },
            ["properties"] = new JsonObject
            {
                ["policySettings"] = policySettings,
                ["customRules"] = new JsonObject { ["rules"] = rules },
                ["managedRules"] = new JsonObject
                {
                    ["managedRuleSets"] = new JsonArray(
                        new JsonObject { ["ruleSetType"] = "Microsoft_DefaultRuleSet", ["ruleSetVersion"] = "2.1", ["ruleSetAction"] = "Block" },
                        new JsonObject { ["ruleSetType"] = "Microsoft_BotManagerRuleSet", ["ruleSetVersion"] = "1.1" })
                }
            }
        };
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public static string ApplicationGatewayWafPolicy(AgentDefenseTemplateOptions options)
    {
        Validate(options);
        static JsonObject UaMatch(IEnumerable<string> values) => new()
        {
            ["matchVariables"] = new JsonArray(new JsonObject { ["variableName"] = "RequestHeaders", ["selector"] = "User-Agent" }),
            ["operator"] = "Contains", ["negationConditon"] = false,
            ["matchValues"] = ToArray(values), ["transforms"] = new JsonArray("Lowercase")
        };
        static JsonObject Rule(string name, int priority, string action, params JsonObject[] conditions) => new()
        {
            ["name"] = name, ["priority"] = priority, ["ruleType"] = "MatchRule", ["state"] = "Enabled",
            ["action"] = action, ["matchConditions"] = new JsonArray(conditions.Cast<JsonNode>().ToArray())
        };

        var rules = new JsonArray
        {
            Rule("ArtexAgentUserAgent", 10, "Log", UaMatch(ArtexUserAgents)),
            Rule("HoneyPathBlock", 20, "Block", new JsonObject
            {
                ["matchVariables"] = new JsonArray(new JsonObject { ["variableName"] = "RequestUri" }),
                ["operator"] = "Contains", ["negationConditon"] = false,
                ["matchValues"] = ToArray(options.HoneyPaths), ["transforms"] = new JsonArray("Lowercase", "UrlDecode")
            }),
            Rule("DeclaredAiAgentLog", 30, "Log", UaMatch(DeclaredAiAgentUserAgents)),
            Rule("AutomationToolChallenge", 40, "JSChallenge", UaMatch(AutomationUserAgents)),
            new JsonObject
            {
                ["name"] = "ApiRateLimitPerClient", ["priority"] = 50, ["ruleType"] = "RateLimitRule", ["state"] = "Enabled",
                ["rateLimitDuration"] = "OneMin", ["rateLimitThreshold"] = options.RateLimitPerMinute,
                ["groupByUserSession"] = new JsonArray(new JsonObject
                {
                    ["groupByVariables"] = new JsonArray(new JsonObject { ["variableName"] = "ClientAddr" })
                }),
                ["action"] = "Block",
                ["matchConditions"] = new JsonArray(new JsonObject
                {
                    ["matchVariables"] = new JsonArray(new JsonObject { ["variableName"] = "RequestUri" }),
                    ["operator"] = "BeginsWith", ["negationConditon"] = false,
                    ["matchValues"] = new JsonArray(options.ApiPathPrefix), ["transforms"] = new JsonArray("Lowercase")
                })
            }
        };

        var root = new JsonObject
        {
            ["$comment"] = "SecKey AI agent defense - Application Gateway WAF v2 policy. 'negationConditon' is the documented ARM property spelling.",
            ["type"] = "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies",
            ["properties"] = new JsonObject
            {
                ["policySettings"] = new JsonObject
                {
                    ["state"] = "Enabled", ["mode"] = "Detection", ["requestBodyCheck"] = true,
                    ["jsChallengeCookieExpirationInMins"] = 30
                },
                ["customRules"] = rules,
                ["managedRules"] = new JsonObject
                {
                    ["managedRuleSets"] = new JsonArray(
                        new JsonObject { ["ruleSetType"] = "Microsoft_DefaultRuleSet", ["ruleSetVersion"] = "2.1" },
                        new JsonObject { ["ruleSetType"] = "Microsoft_BotManagerRuleSet", ["ruleSetVersion"] = "1.1" })
                }
            }
        };
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public static string ApiManagementPolicy(AgentDefenseTemplateOptions options)
    {
        Validate(options);
        var backend = SecurityElement.Escape(options.SyntheticBackendUrl);
        return $$"""
<!-- SecKey AI agent defense - Azure API Management policy (API or product scope).
     Pair with an upstream agent-scoring service that sets X-Agent-Score; strip that header from clients at the edge. -->
<policies>
  <inbound>
    <base />
    <rate-limit-by-key calls="{{options.RateLimitPerMinute}}" renewal-period="60" counter-key="@(context.Request.IpAddress)" />
    <validate-content unspecified-content-type-action="prevent" max-size="102400" size-exceeded-action="prevent" errors-variable-name="requestBodyValidation">
      <content type="application/json" validate-as="json" action="prevent" allow-additional-properties="false" />
    </validate-content>
    <choose>
      <when condition="@{ int score; return int.TryParse(context.Request.Headers.GetValueOrDefault(&quot;X-Agent-Score&quot;, &quot;0&quot;), out score) &amp;&amp; score &gt;= {{options.AgentScoreThreshold}}; }">
        <set-backend-service base-url="{{backend}}" />
      </when>
    </choose>
  </inbound>
  <backend>
    <base />
  </backend>
  <outbound>
    <base />
    <set-header name="X-Powered-By" exists-action="delete" />
    <set-header name="Server" exists-action="delete" />
  </outbound>
  <on-error>
    <return-response>
      <set-status code="500" reason="Error" />
      <set-header name="Content-Type" exists-action="override"><value>application/json</value></set-header>
      <set-body>{"error":"request_failed"}</set-body>
    </return-response>
  </on-error>
</policies>
""";
    }

    public static string ModSecurityRules(AgentDefenseTemplateOptions options)
    {
        Validate(options);
        var honey = string.Join(' ', options.HoneyPaths);
        var redirect = string.IsNullOrWhiteSpace(options.SinkholeUrl)
            ? "deny,status:403"
            : $"redirect:{options.SinkholeUrl}";
        return $$"""
# SecKey AI agent defense - ModSecurity / OWASP CRS companion rules (non-Azure edge).
# Adds to a per-IP agent score and escalates only at threshold with a high-confidence trigger.
# Run with SecRuleEngine DetectionOnly first.
SecAction "id:1009000,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}"
SecRule REQUEST_HEADERS:User-Agent "@pm {{string.Join(' ', ArtexUserAgents)}}" "id:1009001,phase:1,pass,log,t:lowercase,msg:'ARTEX agent user agent (hint)',setvar:ip.agent_score=+40,expirevar:ip.agent_score=3600"
SecRule REQUEST_HEADERS:User-Agent "@pm {{string.Join(' ', AutomationUserAgents)}}" "id:1009002,phase:1,pass,log,t:lowercase,msg:'Automation tool user agent (hint)',setvar:ip.agent_score=+25,expirevar:ip.agent_score=3600"
SecRule REQUEST_HEADERS:User-Agent "@pm {{string.Join(' ', DeclaredAiAgentUserAgents)}}" "id:1009003,phase:1,pass,log,t:lowercase,msg:'Declared AI agent (manage)'"
SecRule REQUEST_URI "@pm {{honey}}" "id:1009004,phase:1,pass,log,t:lowercase,t:urlDecodeUni,msg:'Honey path touched',setvar:ip.agent_score=+60,setvar:ip.agent_trigger=1,expirevar:ip.agent_score=3600,expirevar:ip.agent_trigger=3600"
SecRule RESPONSE_STATUS "@rx ^(401|403|404)$" "id:1009005,phase:3,pass,nolog,setvar:ip.agent_errors=+1,expirevar:ip.agent_errors=60"
SecRule IP:AGENT_ERRORS "@ge 20" "id:1009006,phase:1,pass,log,msg:'401/403/404 burst',setvar:ip.agent_score=+20,setvar:ip.agent_errors=0"
SecRule IP:AGENT_SCORE "@ge {{options.AgentScoreThreshold}}" "id:1009010,phase:1,chain,log,msg:'Agent score threshold reached with high-confidence trigger',{{redirect}}"
    SecRule IP:AGENT_TRIGGER "@eq 1"
""";
    }

    private static JsonObject AfdRule(string name, int priority, string ruleType, JsonArray conditions, string action) => new()
    {
        ["name"] = name,
        ["priority"] = priority,
        ["enabledState"] = "Enabled",
        ["ruleType"] = ruleType,
        ["matchConditions"] = conditions,
        ["action"] = action
    };

    private static JsonArray UaCondition(IEnumerable<string> values) => new(new JsonObject
    {
        ["matchVariable"] = "RequestHeader",
        ["selector"] = "User-Agent",
        ["operator"] = "Contains",
        ["negateCondition"] = false,
        ["matchValue"] = ToArray(values),
        ["transforms"] = new JsonArray("Lowercase")
    });

    private static JsonArray ToArray(IEnumerable<string> values)
        => new(values.Select(v => (JsonNode)JsonValue.Create(v.ToLowerInvariant())!).ToArray());
}
