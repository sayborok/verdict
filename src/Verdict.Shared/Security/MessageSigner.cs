using System.Security.Cryptography;
using System.Text;

namespace Verdict.Shared.Security;

/// <summary>
/// Provides constant-time HMAC-SHA256 message signing and challenge-response attestation
/// for IPC and client-server heartbeats.
/// </summary>
public sealed class MessageSigner
{
    private readonly byte[] _secretKey;

    public MessageSigner(string sharedSecret)
    {
        if (string.IsNullOrWhiteSpace(sharedSecret))
        {
            throw new ArgumentException("Shared secret cannot be empty.", nameof(sharedSecret));
        }

        _secretKey = Encoding.UTF8.GetBytes(sharedSecret);
    }

    public string Sign(string payload)
    {
        var mac = HMACSHA256.HashData(_secretKey, Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    public bool Verify(string payload, string? providedSignature)
    {
        if (string.IsNullOrWhiteSpace(providedSignature))
        {
            return false;
        }

        var expected = Sign(payload);
        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        var providedBytes = Encoding.UTF8.GetBytes(providedSignature.Trim().ToLowerInvariant());

        return expectedBytes.Length == providedBytes.Length &&
               CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
    }

    public string SignHeartbeatChallenge(
        Guid sessionId,
        string challengeNonce,
        bool isKernelActive,
        uint protectedPid)
    {
        var canonical = $"{sessionId:N}:{challengeNonce}:{(isKernelActive ? 1 : 0)}:{protectedPid}";
        return Sign(canonical);
    }

    public bool VerifyHeartbeatChallenge(
        Guid sessionId,
        string challengeNonce,
        bool isKernelActive,
        uint protectedPid,
        string? signature)
    {
        var canonical = $"{sessionId:N}:{challengeNonce}:{(isKernelActive ? 1 : 0)}:{protectedPid}";
        return Verify(canonical, signature);
    }

    public static string GenerateNonce(int byteLength = 24)
    {
        var buffer = RandomNumberGenerator.GetBytes(byteLength);
        return Convert.ToHexString(buffer).ToLowerInvariant();
    }
}
