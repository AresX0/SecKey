using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SecKey.App.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace SecKey.App.ViewModels;

public sealed partial class SshKeyManagerViewModel : ObservableObject
{
    private readonly string _sshDir;

    [ObservableProperty] private string statusMessage = "Ready";
    [ObservableProperty] private string keyName = "id_ed25519";
    [ObservableProperty] private string publicKey = string.Empty;
    [ObservableProperty] private string privateKeyPath = string.Empty;
    [ObservableProperty] private string passphrase = string.Empty;
    [ObservableProperty] private string? selectedKey;
    public ObservableCollection<string> ExistingKeys { get; } = new();

    public SshKeyManagerViewModel()
    {
        _sshDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
        Directory.CreateDirectory(_sshDir);
        RefreshKeys();
    }

    [RelayCommand]
    private void RefreshKeys()
    {
        ExistingKeys.Clear();
        foreach (var key in Directory.GetFiles(_sshDir, "*.pub").Select(Path.GetFileName).OrderBy(x => x))
            ExistingKeys.Add(key ?? string.Empty);
        StatusMessage = $"Found {ExistingKeys.Count} public keys.";
    }

    [RelayCommand]
    private void GenerateKey()
    {
        var keyGenerationSucceeded = false;
        try
        {
            if (!SshKeyNameValidator.IsValid(KeyName))
            {
                StatusMessage = "Key name must be 1-64 letters, digits, dots, underscores, or hyphens, and cannot end in a dot.";
                return;
            }

            var keyPath = Path.Combine(_sshDir, KeyName);
            if (File.Exists(keyPath) || File.Exists(keyPath + ".pub"))
            {
                StatusMessage = "A key with that name already exists.";
                return;
            }

            var sshKeygenPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32",
                "OpenSSH",
                "ssh-keygen.exe");
            if (!File.Exists(sshKeygenPath))
            {
                StatusMessage = "Windows OpenSSH ssh-keygen was not found. Install the OpenSSH Client optional feature.";
                return;
            }

            var promptScript = Path.Combine(AppContext.BaseDirectory, "Services", "SshKeyPassphrasePrompt.cmd");
            if (!File.Exists(promptScript))
                promptScript = Path.Combine(AppContext.BaseDirectory, "SshKeyPassphrasePrompt.cmd");
            var promptPowerShell = Path.ChangeExtension(promptScript, ".ps1");
            if (!File.Exists(promptScript) || !File.Exists(promptPowerShell))
                throw new FileNotFoundException("The secure SSH passphrase prompt helper is missing.");

            var pipeName = "SecKeySshPassphrase-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var providePassphrase = ProvidePassphraseAsync(pipeName, Passphrase, 2, timeout.Token);

            try
            {
                var psi = CreateSshKeygenStartInfo(sshKeygenPath, promptScript, pipeName);
                psi.ArgumentList.Add("-t");
                psi.ArgumentList.Add("ed25519");
                psi.ArgumentList.Add("-f");
                psi.ArgumentList.Add(keyPath);
                psi.ArgumentList.Add("-C");
                psi.ArgumentList.Add($"SecKey@{Environment.MachineName}");

                using var p = Process.Start(psi)
                    ?? throw new InvalidOperationException("Failed to start ssh-keygen.");
                p.WaitForExit();
                providePassphrase.GetAwaiter().GetResult();
                if (p.ExitCode != 0)
                    throw new InvalidOperationException(p.StandardError.ReadToEnd());
                keyGenerationSucceeded = true;
            }
            finally
            {
                StopPassphraseProvider(providePassphrase, timeout);
            }

            if (!string.IsNullOrEmpty(Passphrase))
            {
                var verifyPipeName = "SecKeySshPassphrase-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                using var verifyTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var provideVerificationPassphrase = ProvidePassphraseAsync(verifyPipeName, Passphrase, 1, verifyTimeout.Token);
                try
                {
                    var verifyInfo = CreateSshKeygenStartInfo(sshKeygenPath, promptScript, verifyPipeName);
                    verifyInfo.ArgumentList.Add("-y");
                    verifyInfo.ArgumentList.Add("-f");
                    verifyInfo.ArgumentList.Add(keyPath);
                    using var verifyProcess = Process.Start(verifyInfo)
                        ?? throw new InvalidOperationException("Failed to verify the generated SSH key.");
                    var verifiedPublicKey = verifyProcess.StandardOutput.ReadToEnd().Trim();
                    verifyProcess.WaitForExit();
                    provideVerificationPassphrase.GetAwaiter().GetResult();
                    var publicKeyPath = keyPath + ".pub";
                    if (verifyProcess.ExitCode != 0 ||
                        !string.Equals(verifiedPublicKey, File.ReadAllText(publicKeyPath).Trim(), StringComparison.Ordinal))
                        throw new InvalidOperationException("The generated SSH key did not validate with the supplied passphrase.");
                }
                finally
                {
                    StopPassphraseProvider(provideVerificationPassphrase, verifyTimeout);
                }
            }

            PrivateKeyPath = keyPath;
            var pubPath = keyPath + ".pub";
            PublicKey = File.Exists(pubPath) ? File.ReadAllText(pubPath) : string.Empty;
            RefreshKeys();
            StatusMessage = "SSH key created.";
        }
        catch (Exception ex)
        {
            var cleanupFailure = string.Empty;
            if (keyGenerationSucceeded && SshKeyNameValidator.IsValid(KeyName))
            {
                var keyPath = Path.Combine(_sshDir, KeyName);
                try
                {
                    File.Delete(keyPath);
                    File.Delete(keyPath + ".pub");
                }
                catch (IOException cleanupException)
                {
                    cleanupFailure = $" Failed to remove the incomplete key: {cleanupException.Message}";
                }
                catch (UnauthorizedAccessException cleanupException)
                {
                    cleanupFailure = $" Failed to remove the incomplete key: {cleanupException.Message}";
                }
            }
            StatusMessage = $"Generate failed: {ex.Message}{cleanupFailure}";
        }
    }

    private static ProcessStartInfo CreateSshKeygenStartInfo(string sshKeygenPath, string promptScript, string pipeName)
    {
        var psi = new ProcessStartInfo
        {
            FileName = sshKeygenPath,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true
        };
        psi.Environment["SSH_ASKPASS"] = promptScript;
        psi.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        psi.Environment["DISPLAY"] = "SecKey";
        psi.Environment["SECKEY_SSH_ASKPASS_PIPE"] = pipeName;
        return psi;
    }

    private static async Task ProvidePassphraseAsync(
        string pipeName,
        string passphrase,
        int promptCount,
        CancellationToken cancellationToken)
    {
        for (var prompt = 0; prompt < promptCount; prompt++)
        {
            await using var pipe = new NamedPipeServerStream(
                pipeName,
                PipeDirection.Out,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(cancellationToken);
            await using (var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true))
            {
                await writer.WriteLineAsync(passphrase.AsMemory(), cancellationToken);
                await writer.FlushAsync(cancellationToken);
            }
        }
    }

    private static void StopPassphraseProvider(Task provider, CancellationTokenSource timeout)
    {
        timeout.Cancel();
        try
        {
            provider.GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
        }
    }

    [RelayCommand]
    private void LoadSelectedKey(string? publicFileName)
    {
        if (string.IsNullOrWhiteSpace(publicFileName)) return;
        var pubPath = Path.Combine(_sshDir, publicFileName);
        if (!File.Exists(pubPath)) return;
        PublicKey = File.ReadAllText(pubPath);
        PrivateKeyPath = Path.Combine(_sshDir, Path.GetFileNameWithoutExtension(publicFileName));
        StatusMessage = "Loaded selected key.";
    }

    [RelayCommand]
    private void CopyPublicKey()
    {
        if (!string.IsNullOrWhiteSpace(PublicKey))
            System.Windows.Clipboard.SetText(PublicKey);
        StatusMessage = "Public key copied.";
    }
}
