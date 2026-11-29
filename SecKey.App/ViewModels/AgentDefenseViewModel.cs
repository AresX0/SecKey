using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using SecKey.App.Services;
using SecKey.Core.Services.AgentDefense;
using SecKey.Graph;
using SecKey.Graph.Services;

namespace SecKey.App.ViewModels;

public sealed record IocRow(string Indicator, string Type, string Context);

/// <summary>
/// AI Agent Defense (ARTEX): offline traffic scoring, exposed-secret scanning, defensive template generation,
/// hunting/IOCs, containment playbooks, Entra/Intune posture checks and Microsoft guidance. Defensive-only.
/// </summary>
public sealed partial class AgentDefenseViewModel : ObservableObject
{
    private readonly AuthState _auth;
    private CancellationTokenSource? _cts;
    private AgentTrafficReport? _trafficReport;
    private ExposureScanResult? _exposureResult;

    public AgentDefenseViewModel(AuthState auth)
    {
        _auth = auth;
        foreach (var q in AgentDefenseCatalog.HuntingQueries) HuntingQueries.Add(q);
        foreach (var i in AgentDefenseCatalog.HistoricalIocs) Iocs.Add(new IocRow(i.Indicator, i.Type, i.Context));
        foreach (var g in AgentDefenseCatalog.Guidance) Guidance.Add(g);
        SelectedQuery = HuntingQueries.FirstOrDefault();
    }

    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _statusMessage = "Defensive tooling only. All analysis runs locally; Graph checks are read-only.";

    // ---------- Traffic analyzer ----------
    [ObservableProperty] private string _trafficLogPath = "";
    [ObservableProperty] private string _trafficHoneyPaths = "/api/v0/internal/\n/debug/export\n/admin-legacy/";
    [ObservableProperty] private string _trafficTrapPaths = "/api/v0/verify";
    [ObservableProperty] private string _trafficCanaryTokens = "";
    [ObservableProperty] private string _trafficSummary = "";
    [ObservableProperty] private AgentSessionScore? _selectedSession;
    public ObservableCollection<AgentSessionScore> Sessions { get; } = [];

    // ---------- Exposure scanner ----------
    [ObservableProperty] private string _exposureRoot = "";
    [ObservableProperty] private bool _includeArtexArtifacts = true;
    [ObservableProperty] private string _exposureSummary = "";
    public ObservableCollection<ExposureFinding> ExposureFindings { get; } = [];

    // ---------- Templates ----------
    public string[] TemplateKinds { get; } =
    [
        "Azure Front Door WAF policy (ARM JSON)",
        "Application Gateway WAF policy (ARM JSON)",
        "API Management policy (XML)",
        "ModSecurity / OWASP CRS rules",
        "Microsoft Sentinel analytics rules (ARM JSON)"
    ];
    [ObservableProperty] private string _selectedTemplateKind = "Azure Front Door WAF policy (ARM JSON)";
    [ObservableProperty] private string _templateHoneyPaths = "/api/v0/internal/\n/debug/export\n/admin-legacy/";
    [ObservableProperty] private string _templateApiPrefix = "/api/";
    [ObservableProperty] private int _templateRateLimit = 100;
    [ObservableProperty] private int _templateScoreThreshold = 70;
    [ObservableProperty] private string _templateSinkholeUrl = "";
    [ObservableProperty] private string _templateSyntheticBackendUrl = "https://decoy-backend.invalid";
    [ObservableProperty] private string _templateOutput = "";

    // ---------- Hunting ----------
    public ObservableCollection<HuntingQuery> HuntingQueries { get; } = [];
    public ObservableCollection<IocRow> Iocs { get; } = [];
    [ObservableProperty] private HuntingQuery? _selectedQuery;

    // ---------- Containment ----------
    [ObservableProperty] private string _containmentAppId = "";
    [ObservableProperty] private string _containmentUpn = "";
    [ObservableProperty] private string _containmentIps = "";
    [ObservableProperty] private int _containmentLookbackDays = 30;
    [ObservableProperty] private string _containmentOutput = "";
    public IReadOnlyList<string> ContainmentPrinciples => AgentDefenseCatalog.ContainmentPrinciples;

    // ---------- Posture ----------
    public ObservableCollection<PostureFinding> PostureFindings { get; } = [];
    [ObservableProperty] private PostureFinding? _selectedFinding;
    [ObservableProperty] private string _postureSummary = "Sign in on the Login page, then run the read-only posture check.";

    // ---------- Guidance ----------
    public ObservableCollection<GuidanceLink> Guidance { get; } = [];
    [ObservableProperty] private GuidanceLink? _selectedGuidance;
    public IReadOnlyList<EscalationTier> EscalationLadder => AgentDefenseCatalog.EscalationLadder;
    public IReadOnlyList<string> Guardrails => AgentDefenseCatalog.Guardrails;
    public IReadOnlyList<string> ArtexBehaviours => AgentDefenseCatalog.ArtexBehaviours;

    private static List<string> Lines(string text) =>
        text.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    [RelayCommand]
    private void Cancel() => _cts?.Cancel();

    // ---------- Traffic analyzer commands ----------
    [RelayCommand]
    private void BrowseTrafficLog()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select web/WAF/API log (W3C/IIS, combined, CSV, JSON lines)",
            Filter = "Log files|*.log;*.txt;*.csv;*.json;*.jsonl|All files|*.*"
        };
        if (dlg.ShowDialog() == true) TrafficLogPath = dlg.FileName;
    }

    [RelayCommand]
    private async Task AnalyzeTrafficAsync()
    {
        if (!File.Exists(TrafficLogPath)) { StatusMessage = "Choose a log file first."; return; }
        var options = new AgentTrafficOptions
        {
            HoneyPaths = Lines(TrafficHoneyPaths),
            InstructionTrapPaths = Lines(TrafficTrapPaths),
            CanaryTokens = Lines(TrafficCanaryTokens)
        };
        var path = TrafficLogPath;
        await RunAsync("Analyzing traffic", async ct =>
        {
            var report = await Task.Run(() => AgentTrafficAnalyzer.AnalyzeFile(path, options, ct), ct);
            _trafficReport = report;
            Sessions.Clear();
            foreach (var s in report.Sessions) Sessions.Add(s);
            SelectedSession = Sessions.FirstOrDefault();
            var high = report.Sessions.Count(s => s.Tier >= 4);
            TrafficSummary = $"{report.RecordsParsed:N0} records parsed, {report.RecordsSkipped:N0} skipped{(report.Truncated ? " (truncated)" : "")}. " +
                             $"{report.Sessions.Count} client(s) scored; {high} at tier 4+." +
                             (report.SecFetchModeAvailable ? "" : " Sec-Fetch-Mode not logged - headless-browser signal unavailable.");
            return TrafficSummary;
        });
    }

    [RelayCommand]
    private void ExportTraffic()
    {
        if (_trafficReport is null) { StatusMessage = "Run an analysis first."; return; }
        SaveText(AgentTrafficAnalyzer.ToCsv(_trafficReport), "agent-traffic-report.csv", "CSV|*.csv");
    }

    // ---------- Exposure scanner commands ----------
    [RelayCommand]
    private void BrowseExposureRoot()
    {
        var dlg = new OpenFolderDialog { Title = "Select repository, share or build folder to scan" };
        if (dlg.ShowDialog() == true) ExposureRoot = dlg.FolderName;
    }

    [RelayCommand]
    private async Task ScanExposureAsync()
    {
        if (!Directory.Exists(ExposureRoot)) { StatusMessage = "Choose a folder first."; return; }
        var root = ExposureRoot;
        var options = new ExposureScanOptions { IncludeArtexArtifacts = IncludeArtexArtifacts };
        await RunAsync("Scanning for exposed secrets and ARTEX artefacts", async ct =>
        {
            var progress = new Progress<string>(m => StatusMessage = m);
            var result = await Task.Run(() => ExposureScanner.Scan(root, options, progress, ct), ct);
            _exposureResult = result;
            ExposureFindings.Clear();
            foreach (var f in result.Findings) ExposureFindings.Add(f);
            var secrets = result.Findings.Count(f => f.Kind == ExposureKind.Secret);
            ExposureSummary = $"{result.FilesScanned:N0} file(s) scanned, {result.FilesSkipped:N0} skipped{(result.Truncated ? " (limit reached)" : "")}. " +
                              $"{secrets} secret finding(s), {result.Findings.Count - secrets} ARTEX artefact finding(s). Values are redacted.";
            return ExposureSummary;
        });
    }

    [RelayCommand]
    private void ExportExposure()
    {
        if (_exposureResult is null) { StatusMessage = "Run a scan first."; return; }
        SaveText(ExposureScanner.ToCsv(_exposureResult), "exposure-scan.csv", "CSV|*.csv");
    }

    // ---------- Template commands ----------
    [RelayCommand]
    private void GenerateTemplate()
    {
        try
        {
            var options = new AgentDefenseTemplateOptions
            {
                HoneyPaths = Lines(TemplateHoneyPaths),
                ApiPathPrefix = TemplateApiPrefix.Trim(),
                RateLimitPerMinute = TemplateRateLimit,
                AgentScoreThreshold = TemplateScoreThreshold,
                SinkholeUrl = string.IsNullOrWhiteSpace(TemplateSinkholeUrl) ? null : TemplateSinkholeUrl.Trim(),
                SyntheticBackendUrl = TemplateSyntheticBackendUrl.Trim()
            };
            TemplateOutput = Array.IndexOf(TemplateKinds, SelectedTemplateKind) switch
            {
                0 => AgentDefenseTemplateGenerator.AzureFrontDoorWafPolicy(options),
                1 => AgentDefenseTemplateGenerator.ApplicationGatewayWafPolicy(options),
                2 => AgentDefenseTemplateGenerator.ApiManagementPolicy(options),
                3 => AgentDefenseTemplateGenerator.ModSecurityRules(options),
                _ => AgentDefenseResponseGenerator.SentinelAnalyticsRulesTemplate(AgentDefenseCatalog.HuntingQueries)
            };
            StatusMessage = "Template generated. Policies start in Detection/log mode - review before enforcing.";
        }
        catch (ArgumentException ex) { StatusMessage = "Invalid input: " + ex.Message; }
    }

    [RelayCommand]
    private void CopyTemplate() => CopyText(TemplateOutput);

    [RelayCommand]
    private void SaveTemplate()
    {
        var ext = Array.IndexOf(TemplateKinds, SelectedTemplateKind) switch { 2 => "xml", 3 => "conf", _ => "json" };
        SaveText(TemplateOutput, "seckey-agent-defense." + ext, $"{ext.ToUpperInvariant()}|*.{ext}|All files|*.*");
    }

    // ---------- Hunting commands ----------
    [RelayCommand]
    private void CopyQuery() => CopyText(SelectedQuery?.Kql.Trim() ?? "");

    [RelayCommand]
    private void ExportIocs()
    {
        var sb = new StringBuilder("Indicator,Type,Context\r\n");
        foreach (var i in Iocs) sb.Append(AgentTrafficAnalyzer.Csv(i.Indicator)).Append(',').Append(AgentTrafficAnalyzer.Csv(i.Type)).Append(',').Append(AgentTrafficAnalyzer.Csv(i.Context)).Append("\r\n");
        SaveText(sb.ToString(), "artex-historical-iocs.csv", "CSV|*.csv");
    }

    // ---------- Containment commands ----------
    [RelayCommand]
    private void GeneratePlaybook()
    {
        try
        {
            ContainmentOutput = AgentDefenseResponseGenerator.ContainmentPlaybook(new ContainmentPlaybookOptions
            {
                AppId = ContainmentAppId,
                UserPrincipalName = ContainmentUpn,
                BlockIps = Lines(ContainmentIps),
                EvidenceLookbackDays = ContainmentLookbackDays
            });
            StatusMessage = "Playbook generated (dry run by default). Have a second admin review it before running with -Execute.";
        }
        catch (ArgumentException ex) { StatusMessage = "Invalid input: " + ex.Message; }
    }

    [RelayCommand]
    private void CopyPlaybook() => CopyText(ContainmentOutput);

    [RelayCommand]
    private void SavePlaybook() => SaveText(ContainmentOutput, "seckey-agent-containment.ps1", "PowerShell script|*.ps1");

    // ---------- Posture commands ----------
    [RelayCommand]
    private async Task RunPostureAsync()
    {
        if (_auth.TokenProvider is null) { StatusMessage = "Not signed in. Visit the Login page first."; return; }
        await RunAsync("Running read-only identity & privileged access posture check", async ct =>
        {
            using var http = new HttpClient();
            var graph = new GraphHttpClient(http, _auth.TokenProvider, NullLogger<GraphHttpClient>.Instance);
            var service = new AgentDefensePostureService(graph);
            var progress = new Progress<string>(m => StatusMessage = m);
            var findings = await service.RunAsync(progress, ct);
            PostureFindings.Clear();
            foreach (var f in findings.OrderBy(f => f.Status switch
                     { PostureStatus.Fail => 0, PostureStatus.Warn => 1, PostureStatus.NotEvaluated => 2, PostureStatus.Manual => 3, _ => 4 }))
                PostureFindings.Add(f);
            PostureSummary = $"{findings.Count(f => f.Status == PostureStatus.Fail)} fail, {findings.Count(f => f.Status == PostureStatus.Warn)} warn, " +
                             $"{findings.Count(f => f.Status == PostureStatus.Pass)} pass, {findings.Count(f => f.Status == PostureStatus.NotEvaluated)} not evaluated, " +
                             $"{findings.Count(f => f.Status == PostureStatus.Manual)} manual.";
            return PostureSummary;
        });
    }

    [RelayCommand]
    private void ExportPosture()
    {
        if (PostureFindings.Count == 0) { StatusMessage = "Run the posture check first."; return; }
        var sb = new StringBuilder("Area,Control,Status,Detail,Recommendation,Documentation\r\n");
        foreach (var f in PostureFindings)
            sb.AppendJoin(',', new[] { f.Area, f.Control, f.Status.ToString(), f.Detail, f.Recommendation, f.DocUrl }.Select(AgentTrafficAnalyzer.Csv)).Append("\r\n");
        SaveText(sb.ToString(), "agent-defense-posture.csv", "CSV|*.csv");
    }

    [RelayCommand]
    private void OpenFindingDoc() => OpenLink(SelectedFinding?.DocUrl);

    // ---------- Guidance ----------
    [RelayCommand]
    private void OpenGuidance() => OpenLink(SelectedGuidance?.Url);

    private void OpenLink(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !AgentDefenseCatalog.IsTrustedLink(url))
        {
            StatusMessage = "Only HTTPS Microsoft Learn / Microsoft / GitHub Docs links can be opened.";
            return;
        }
        Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
    }

    // ---------- Helpers ----------
    private void CopyText(string text)
    {
        if (string.IsNullOrEmpty(text)) { StatusMessage = "Nothing to copy."; return; }
        Clipboard.SetText(text);
        StatusMessage = "Copied to clipboard.";
    }

    private void SaveText(string text, string defaultName, string filter)
    {
        if (string.IsNullOrEmpty(text)) { StatusMessage = "Nothing to save - generate output first."; return; }
        var dlg = new SaveFileDialog { FileName = defaultName, Filter = filter, OverwritePrompt = true };
        if (dlg.ShowDialog() != true) return;
        try
        {
            File.WriteAllText(dlg.FileName, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            StatusMessage = "Saved " + dlg.FileName;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusMessage = "Save failed: " + ex.Message;
        }
    }

    private async Task RunAsync(string description, Func<CancellationToken, Task<string>> operation)
    {
        if (IsBusy) return;
        IsBusy = true;
        _cts = new CancellationTokenSource();
        StatusMessage = description + "...";
        try { StatusMessage = await operation(_cts.Token); }
        catch (OperationCanceledException) { StatusMessage = description + " cancelled."; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                       or HttpRequestException or SecKey.Core.SecKeyException)
        {
            StatusMessage = $"{description} failed: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            _cts.Dispose();
            _cts = null;
        }
    }
}
