using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;

namespace SecKey.Core.Services;

[SupportedOSPlatform("windows")]
public static class ElevatedPasswordResetHelper
{
    private const string HelperArgument = "--seckey-reset-local-password";

    public static bool Reset(string username, string newPassword)
    {
        var pipeName = $"SecKeyPasswordReset-{Guid.NewGuid():N}";
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            WindowsIdentity.GetCurrent().User!,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        using var pipe = NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.Out,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.None,
            0,
            0,
            pipeSecurity);

        var executablePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Could not resolve the running SecKey executable.");
        var startInfo = new System.Diagnostics.ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = true,
            Verb = "runas"
        };
        startInfo.ArgumentList.Add(HelperArgument);
        startInfo.ArgumentList.Add(pipeName);
        startInfo.ArgumentList.Add(username);

        using var process = System.Diagnostics.Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start the elevated password-reset helper.");
        pipe.WaitForConnection();

        var passwordBytes = Encoding.UTF8.GetBytes(newPassword);
        try
        {
            using var writer = new BinaryWriter(pipe, Encoding.UTF8, leaveOpen: true);
            writer.Write(passwordBytes.Length);
            writer.Write(passwordBytes);
            writer.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }

        process.WaitForExit();
        return process.ExitCode == 0;
    }

    public static bool TryHandleHelperCommand(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length != 3 || !string.Equals(args[0], HelperArgument, StringComparison.Ordinal))
            return false;

        try
        {
            using var pipe = new NamedPipeClientStream(".", args[1], PipeDirection.In);
            pipe.Connect(30_000);
            using var reader = new BinaryReader(pipe, Encoding.UTF8, leaveOpen: true);
            var length = reader.ReadInt32();
            if (length is < 1 or > 4096)
                throw new InvalidDataException("The password payload length is invalid.");

            var passwordBytes = reader.ReadBytes(length);
            if (passwordBytes.Length != length)
                throw new EndOfStreamException("The password payload was incomplete.");
            try
            {
                var password = Encoding.UTF8.GetString(passwordBytes);
                exitCode = SetLocalPassword(args[2], password);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
        catch
        {
            exitCode = 1;
        }

        return true;
    }

    private static int SetLocalPassword(string username, string password)
    {
        var userInfo = new UserInfo1003 { Password = password };
        return NetUserSetInfo(null, username, 1003, ref userInfo, out _);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo1003
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Password;
    }

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int NetUserSetInfo(
        string? serverName,
        string username,
        int level,
        ref UserInfo1003 userInfo,
        out int parameterError);
}
