using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using SecKey.App.Services;

namespace SecKey.App.ViewModels;

public sealed class SecureBrowserViewModel : BindableBase
{
    private readonly SecureBrowserService _service;
    private bool _isBusy;
    private bool _showPassword;
    private string _transport = "snowflake";
    private string _vpnConfigurationPath = string.Empty;
    private string _viewerUrl = "Not running";
    private string _viewerUsername = string.Empty;
    private string _viewerPassword = string.Empty;
    private string _displayedPassword = string.Empty;
    private string _bookmarkTitle = string.Empty;
    private string _bookmarkUrl = string.Empty;
    private string _statusMessage = "Ready. Prepare the secure-browser images, then start a Tor-only session.";
    private string _diagnostics = string.Empty;
    private SecureBrowserBookmark? _selectedBookmark;

    public SecureBrowserViewModel(SecureBrowserService service)
    {
        _service = service;
        PrepareImagesCommand = new AsyncRelayCommand(PrepareImagesAsync, () => !IsBusy);
        RunDiagnosticsCommand = new AsyncRelayCommand(RunDiagnosticsAsync, () => !IsBusy);
        StartBrowserCommand = new AsyncRelayCommand(StartBrowserAsync, () => !IsBusy && !_service.HasSession);
        StopBrowserCommand = new AsyncRelayCommand(StopBrowserAsync, () => !IsBusy && _service.HasSession);
        WipeBrowserCommand = new AsyncRelayCommand(WipeBrowserAsync, () => !IsBusy && _service.HasSession);
        OpenViewerCommand = new RelayCommand(_ => OpenViewer(), _ => !IsBusy && !string.IsNullOrWhiteSpace(_service.BrowserUrl));
        CopyPasswordCommand = new RelayCommand(_ => CopyPassword(), _ => !string.IsNullOrWhiteSpace(ViewerPassword));
        OpenTelegramWebCommand = new AsyncRelayCommand(OpenTelegramWebAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(_service.BrowserUrl));
        SelectVpnCommand = new RelayCommand(_ => SelectVpn());
        ClearVpnCommand = new RelayCommand(_ => VpnConfigurationPath = string.Empty, _ => !string.IsNullOrWhiteSpace(VpnConfigurationPath));
        RefreshBookmarksCommand = new AsyncRelayCommand(RefreshBookmarksAsync, () => !IsBusy);
        AddBookmarkCommand = new AsyncRelayCommand(AddBookmarkAsync, () => !IsBusy);
        VisitBookmarkCommand = new AsyncRelayCommand(VisitBookmarkAsync, () => !IsBusy && SelectedBookmark is not null && _service.HasSession);
        RemoveBookmarkCommand = new AsyncRelayCommand(RemoveBookmarkAsync, () => !IsBusy && SelectedBookmark is not null);
        OpenDataDirectoryCommand = new RelayCommand(_ => OpenDataDirectory());
        OpenMicrosoftGuidanceCommand = new RelayCommand(_ => OpenUrl("https://learn.microsoft.com/windows/wsl/intune"));
        OpenArtexGuidanceCommand = new RelayCommand(_ => OpenUrl(
            "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/"));

        _ = InitializeAsync();
    }

    public ObservableCollection<SecureBrowserBookmark> Bookmarks { get; } = [];

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
                RaiseCanExecuteChanged();
        }
    }

    public bool ShowPassword
    {
        get => _showPassword;
        set
        {
            if (SetProperty(ref _showPassword, value))
                DisplayedPassword = value ? ViewerPassword : MaskPassword();
        }
    }

    public string Transport
    {
        get => _transport;
        set => SetProperty(ref _transport, value);
    }

    public string VpnConfigurationPath
    {
        get => _vpnConfigurationPath;
        set
        {
            if (SetProperty(ref _vpnConfigurationPath, value))
                ((RelayCommand)ClearVpnCommand).RaiseCanExecuteChanged();
        }
    }

    public string ViewerUrl { get => _viewerUrl; private set => SetProperty(ref _viewerUrl, value); }
    public string ViewerUsername { get => _viewerUsername; private set => SetProperty(ref _viewerUsername, value); }
    public string ViewerPassword
    {
        get => _viewerPassword;
        private set
        {
            if (SetProperty(ref _viewerPassword, value))
            {
                DisplayedPassword = ShowPassword ? value : MaskPassword();
                ((RelayCommand)CopyPasswordCommand).RaiseCanExecuteChanged();
            }
        }
    }

    public string DisplayedPassword { get => _displayedPassword; private set => SetProperty(ref _displayedPassword, value); }
    public string BookmarkTitle { get => _bookmarkTitle; set => SetProperty(ref _bookmarkTitle, value); }
    public string BookmarkUrl { get => _bookmarkUrl; set => SetProperty(ref _bookmarkUrl, value); }
    public string StatusMessage { get => _statusMessage; private set => SetProperty(ref _statusMessage, value); }
    public string Diagnostics { get => _diagnostics; private set => SetProperty(ref _diagnostics, value); }

    public SecureBrowserBookmark? SelectedBookmark
    {
        get => _selectedBookmark;
        set
        {
            if (SetProperty(ref _selectedBookmark, value))
            {
                ((AsyncRelayCommand)VisitBookmarkCommand).RaiseCanExecuteChanged();
                ((AsyncRelayCommand)RemoveBookmarkCommand).RaiseCanExecuteChanged();
            }
        }
    }

    public System.Windows.Input.ICommand PrepareImagesCommand { get; }
    public System.Windows.Input.ICommand RunDiagnosticsCommand { get; }
    public System.Windows.Input.ICommand StartBrowserCommand { get; }
    public System.Windows.Input.ICommand StopBrowserCommand { get; }
    public System.Windows.Input.ICommand WipeBrowserCommand { get; }
    public System.Windows.Input.ICommand OpenViewerCommand { get; }
    public System.Windows.Input.ICommand CopyPasswordCommand { get; }
    public System.Windows.Input.ICommand OpenTelegramWebCommand { get; }
    public System.Windows.Input.ICommand SelectVpnCommand { get; }
    public System.Windows.Input.ICommand ClearVpnCommand { get; }
    public System.Windows.Input.ICommand RefreshBookmarksCommand { get; }
    public System.Windows.Input.ICommand AddBookmarkCommand { get; }
    public System.Windows.Input.ICommand VisitBookmarkCommand { get; }
    public System.Windows.Input.ICommand RemoveBookmarkCommand { get; }
    public System.Windows.Input.ICommand OpenDataDirectoryCommand { get; }
    public System.Windows.Input.ICommand OpenMicrosoftGuidanceCommand { get; }
    public System.Windows.Input.ICommand OpenArtexGuidanceCommand { get; }

    private async Task InitializeAsync()
    {
        await RefreshBookmarksAsync();
        await RunDiagnosticsAsync();
        await RunOperationAsync("Checking browser status", _service.RefreshStatusAsync);
    }

    private async Task PrepareImagesAsync()
    {
        if (!Confirm(
                "Prepare secure browser",
                "Download and build the Chromium, Tor and firewall images? This requires clear Internet setup access and can take several minutes."))
        {
            return;
        }

        await RunOperationAsync("Preparing secure-browser images", _service.PrepareAsync);
    }

    private async Task StartBrowserAsync()
    {
        if (!Confirm(
                "Start secure browser",
                "Start a Tor-only disposable Chromium session? Research browsing will be blocked if Tor cannot bootstrap; no direct Internet fallback is enabled."))
        {
            return;
        }

        await RunOperationAsync<SecureBrowserSession>(
            "Starting Tor browser",
            ct => _service.StartAsync(Transport, VpnConfigurationPath, ct),
            session =>
            {
                ViewerUrl = session.Url;
                ViewerUsername = session.Username;
                ViewerPassword = session.Password;
                StatusMessage = "Tor browser started. Open the local viewer and enter the session credentials shown below.";
            });
    }

    private async Task StopBrowserAsync()
    {
        if (!Confirm("Stop secure browser", "Stop the browser session and remove its disposable profile and downloads?"))
            return;

        await RunOperationAsync("Stopping secure browser", _service.StopAsync, result =>
        {
            ClearSession();
            StatusMessage = result;
        });
    }

    private async Task WipeBrowserAsync()
    {
        if (!Confirm(
                "Wipe secure browser",
                "Stop the session and permanently delete its disposable profile and downloads? Bookmarks will be retained."))
        {
            return;
        }

        await RunOperationAsync("Wiping secure browser", _service.WipeAsync, result =>
        {
            ClearSession();
            StatusMessage = result;
        });
    }

    private async Task RunDiagnosticsAsync()
    {
        await RunOperationAsync(
            "Running secure-browser diagnostics",
            _service.GetDiagnosticsAsync,
            diagnostics => Diagnostics = diagnostics);
    }

    private async Task RefreshBookmarksAsync()
    {
        await RunOperationAsync(
            "Refreshing bookmarks",
            ct =>
            {
                var bookmarks = _service.ListBookmarks();
                return Task.FromResult<IReadOnlyList<SecureBrowserBookmark>>(bookmarks);
            },
            bookmarks =>
            {
                Bookmarks.Clear();
                foreach (var bookmark in bookmarks)
                    Bookmarks.Add(bookmark);
            });
    }

    private async Task AddBookmarkAsync()
    {
        await RunOperationAsync(
            "Saving bookmark",
            _ =>
            {
                _service.AddBookmark(BookmarkTitle, BookmarkUrl);
                return Task.FromResult("Bookmark saved locally. SecKey did not fetch or preview the URL.");
            },
            result =>
            {
                BookmarkTitle = string.Empty;
                BookmarkUrl = string.Empty;
                StatusMessage = result;
            });
        await RefreshBookmarksAsync();
    }

    private async Task VisitBookmarkAsync()
    {
        if (SelectedBookmark is null)
            return;
        var bookmarkId = SelectedBookmark.Id;
        await RunOperationAsync(
            "Opening bookmark inside Tor browser",
            async ct =>
            {
                await _service.OpenBookmarkAsync(bookmarkId, ct);
                return "Bookmark opened only inside the running Tor browser.";
            });
    }

    private async Task RemoveBookmarkAsync()
    {
        if (SelectedBookmark is null
            || !Confirm("Delete bookmark", "Permanently delete the selected bookmark?"))
        {
            return;
        }

        var bookmarkId = SelectedBookmark.Id;
        await RunOperationAsync(
            "Deleting bookmark",
            _ =>
            {
                _service.RemoveBookmark(bookmarkId);
                return Task.FromResult("Bookmark deleted.");
            });
        await RefreshBookmarksAsync();
    }

    private async Task OpenTelegramWebAsync()
        => await RunOperationAsync(
            "Opening Telegram Web inside Tor browser",
            async ct =>
            {
                await _service.OpenTelegramWebAsync(ct);
                return "Telegram Web opened inside the Tor browser. Sign in only through the local viewer.";
            });

    private void OpenViewer()
    {
        try
        {
            _service.OpenBrowser();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void CopyPassword()
    {
        if (string.IsNullOrWhiteSpace(ViewerPassword))
            return;
        Clipboard.SetText(ViewerPassword);
        StatusMessage = "Session password copied to the clipboard.";
    }

    private void SelectVpn()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select provider-issued WireGuard configuration",
            Filter = "WireGuard configuration (*.conf)|*.conf|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                SecureBrowserService.ValidateVpnConfiguration(dialog.FileName);
                VpnConfigurationPath = dialog.FileName;
            }
            catch (Exception ex)
            {
                ShowError(ex);
            }
        }
    }

    private void OpenDataDirectory()
    {
        Directory.CreateDirectory(_service.DataDirectory);
        Process.Start(new ProcessStartInfo
        {
            FileName = _service.DataDirectory,
            UseShellExecute = true
        });
    }

    private static void OpenUrl(string url)
        => Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });

    private async Task RunOperationAsync(
        string description,
        Func<CancellationToken, Task<string>> operation,
        Action<string>? completed = null)
    {
        await RunOperationAsync<string>(description, operation, completed);
    }

    private async Task RunOperationAsync<T>(
        string description,
        Func<CancellationToken, Task<T>> operation,
        Action<T>? completed = null)
    {
        IsBusy = true;
        StatusMessage = description + "…";
        try
        {
            var result = await operation(CancellationToken.None);
            completed?.Invoke(result);
            if (result is string message)
                StatusMessage = message;
        }
        catch (OperationCanceledException) when (_service.IsShuttingDown)
        {
            StatusMessage = "Secure browser is shutting down.";
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ShowError(Exception ex)
    {
        StatusMessage = "Operation failed: " + ex.Message;
        MessageBox.Show(
            ex.Message,
            "SecKey secure browser",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
    }

    private void ClearSession()
    {
        ViewerUrl = "Not running";
        ViewerUsername = string.Empty;
        ViewerPassword = string.Empty;
        ShowPassword = false;
    }

    private string MaskPassword()
        => string.IsNullOrEmpty(ViewerPassword) ? string.Empty : new string('\u2022', 12);

    private static bool Confirm(string title, string message)
        => MessageBox.Show(
            message,
            title,
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning) == MessageBoxResult.Yes;

    private void RaiseCanExecuteChanged()
    {
        ((AsyncRelayCommand)PrepareImagesCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)RunDiagnosticsCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)StartBrowserCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)StopBrowserCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)WipeBrowserCommand).RaiseCanExecuteChanged();
        ((RelayCommand)OpenViewerCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)OpenTelegramWebCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)RefreshBookmarksCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)AddBookmarkCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)VisitBookmarkCommand).RaiseCanExecuteChanged();
        ((AsyncRelayCommand)RemoveBookmarkCommand).RaiseCanExecuteChanged();
    }
}
