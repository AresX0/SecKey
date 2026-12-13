using System.Security.Cryptography;
using System.Text;

namespace SecKey.App.Services;

public static class VaultPasswordVerifier
{
    private const int Iterations = 600_000;
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int VerifierSize = 32;
    private const string CurrentPrefix = "pbkdf2-sha256-v2";
    private const string PreviousPrefix = "pbkdf2-sha256";
    private static readonly byte[] VerifierLabel = Encoding.UTF8.GetBytes("SecKey vault key verifier v2");

    public static string Create(string password)
    {
        var storedValue = Create(password, out var key);
        CryptographicOperations.ZeroMemory(key);
        return storedValue;
    }

    public static string Create(string password, out byte[] key)
    {
        ArgumentNullException.ThrowIfNull(password);
        key = [];
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var derived = Rfc2898DeriveBytes.Pbkdf2(
            passwordBytes,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            KeySize * 2);

        try
        {
            key = derived.AsSpan(0, KeySize).ToArray();
            var verifierKey = derived.AsSpan(KeySize, KeySize);
            var verifier = HMACSHA256.HashData(verifierKey, VerifierLabel);
            try
            {
                return $"{CurrentPrefix}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(verifier)}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifier);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    public static bool Verify(string storedValue, string password, out string? upgradedValue)
    {
        var valid = TryVerifyAndDeriveKey(storedValue, password, out var key, out upgradedValue);
        if (key is not null)
            CryptographicOperations.ZeroMemory(key);
        return valid;
    }

    public static bool TryVerifyAndDeriveKey(
        string storedValue,
        string password,
        out byte[]? key,
        out string? upgradedValue)
    {
        ArgumentNullException.ThrowIfNull(storedValue);
        ArgumentNullException.ThrowIfNull(password);
        key = null;
        upgradedValue = null;

        if (storedValue.StartsWith(CurrentPrefix + "$", StringComparison.Ordinal))
            return TryVerifyCurrent(storedValue, password, out key);

        if (storedValue.StartsWith(PreviousPrefix + "$", StringComparison.Ordinal))
        {
            if (!VerifyPreviousPbkdf2(storedValue, password))
                return false;
        }
        else if (!VerifyLegacySha256(storedValue, password))
        {
            return false;
        }

        upgradedValue = Create(password, out key);
        return true;
    }

    private static bool TryVerifyCurrent(string storedValue, string password, out byte[]? key)
    {
        key = null;
        if (!TryParsePbkdf2(storedValue, CurrentPrefix, VerifierSize, out var iterations, out var salt, out var expected))
            return false;

        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var derived = Rfc2898DeriveBytes.Pbkdf2(
            passwordBytes,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            KeySize * 2);
        try
        {
            var actual = HMACSHA256.HashData(derived.AsSpan(KeySize, KeySize), VerifierLabel);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                    return false;

                key = derived.AsSpan(0, KeySize).ToArray();
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actual);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static bool VerifyPreviousPbkdf2(string storedValue, string password)
    {
        if (!TryParsePbkdf2(storedValue, PreviousPrefix, KeySize, out var iterations, out var salt, out var expected))
            return false;

        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var actual = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, HashAlgorithmName.SHA256, KeySize);
        try
        {
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    private static bool TryParsePbkdf2(
        string storedValue,
        string prefix,
        int expectedSize,
        out int iterations,
        out byte[] salt,
        out byte[] expected)
    {
        iterations = 0;
        salt = [];
        expected = [];
        var parts = storedValue.Split('$');
        if (parts.Length != 4 ||
            !string.Equals(parts[0], prefix, StringComparison.Ordinal) ||
            !int.TryParse(parts[1], out iterations) ||
            iterations is < 100_000 or > 2_000_000)
            return false;

        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
            return salt.Length == SaltSize && expected.Length == expectedSize;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool VerifyLegacySha256(string storedValue, string password)
    {
        if (storedValue.Length != 64)
            return false;

        try
        {
            var expected = Convert.FromHexString(storedValue);
            var passwordBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                var actual = SHA256.HashData(passwordBytes);
                return CryptographicOperations.FixedTimeEquals(actual, expected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
