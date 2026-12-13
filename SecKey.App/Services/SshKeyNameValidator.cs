using System.Text.RegularExpressions;

namespace SecKey.App.Services;

public static class SshKeyNameValidator
{
    private static readonly string[] ReservedDeviceNames =
    [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ];

    public static bool IsValid(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) ||
            name.Length > 64 ||
            !Regex.IsMatch(name, @"\A[A-Za-z0-9][A-Za-z0-9._-]*\z", RegexOptions.CultureInvariant) ||
            name.Contains("..", StringComparison.Ordinal) ||
            name.EndsWith(".", StringComparison.Ordinal))
            return false;

        var deviceName = name.Split('.')[0];
        return !ReservedDeviceNames.Contains(deviceName, StringComparer.OrdinalIgnoreCase);
    }
}
