using System.Security.Cryptography;
using System.Text;
using Verdict.Shared.Models;

namespace Verdict.Shared.Security;

/// <summary>
/// Privacy-preserving, deterministic hardware fingerprint hasher.
/// Uses HMAC-SHA256 with a deployment-specific salt so raw serial numbers are never exposed.
/// </summary>
public sealed class HwidHasher
{
    private readonly byte[] _saltKey;

    public static readonly IReadOnlyDictionary<HardwareComponentType, int> DefaultWeights =
        new Dictionary<HardwareComponentType, int>
        {
            [HardwareComponentType.TpmEndorsementKey] = 35,
            [HardwareComponentType.SmbiosSystemUuid] = 20,
            [HardwareComponentType.MotherboardSerial] = 15,
            [HardwareComponentType.SystemDiskSerial] = 15,
            [HardwareComponentType.GpuPciIdentifier] = 10,
            [HardwareComponentType.PermanentMacAddress] = 5,
            [HardwareComponentType.OsMachineGuid] = 5
        };

    public HwidHasher(string deploymentSalt)
    {
        if (string.IsNullOrWhiteSpace(deploymentSalt))
        {
            throw new ArgumentException("Deployment salt cannot be empty.", nameof(deploymentSalt));
        }

        _saltKey = Encoding.UTF8.GetBytes(deploymentSalt);
    }

    public string HashComponent(HardwareComponentType type, string rawValue)
    {
        var normalized = NormalizeRawValue(rawValue);
        var payload = $"{(int)type}:{normalized}";
        var hash = HMACSHA256.HashData(_saltKey, Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public HardwareProfile BuildProfile(
        IEnumerable<(HardwareComponentType Type, string RawValue, bool FromKernel)> rawComponents)
    {
        var components = new List<HardwareComponent>();
        var seenTypes = new HashSet<HardwareComponentType>();

        foreach (var (type, rawValue, fromKernel) in rawComponents)
        {
            if (IsPlaceholderSerial(rawValue) || !seenTypes.Add(type))
            {
                continue;
            }

            var weight = DefaultWeights.GetValueOrDefault(type, 5);
            var hashed = HashComponent(type, rawValue);
            components.Add(new HardwareComponent(type, hashed, fromKernel, weight));
        }

        var ordered = components.OrderBy(c => c.Type).ToList();
        var compositeInput = string.Join("|", ordered.Select(c => $"{(int)c.Type}={c.HashedValue}"));
        var compositeHash = Convert.ToHexString(
            HMACSHA256.HashData(_saltKey, Encoding.UTF8.GetBytes(compositeInput))).ToLowerInvariant();

        var isKernelAttested = ordered.Any(c => c.CollectedFromKernel);

        return new HardwareProfile(
            CompositeHwid: compositeHash,
            Components: ordered,
            CollectedAtUtc: DateTimeOffset.UtcNow,
            IsKernelAttested: isKernelAttested);
    }

    public static string NormalizeRawValue(string value)
    {
        return value.Trim().ToUpperInvariant().Replace(" ", string.Empty);
    }

    /// <summary>
    /// Filters out generic OEM placeholder strings that would cause false-positive HWID collisions.
    /// </summary>
    public static bool IsPlaceholderSerial(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var normalized = NormalizeRawValue(value);
        if (normalized.Length < 4)
        {
            return true;
        }

        return normalized is
            "TOBEFILLEDBYO.E.M." or
            "TOBEFILLEDBYOEM" or
            "DEFAULTSTRING" or
            "NONE" or
            "UNKNOWN" or
            "SYSTEMSERIALNUMBER" or
            "00000000" or
            "0000000000000000" or
            "FFFFFFFFFFFFFFFF" or
            "00000000-0000-0000-0000-000000000000" or
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" or
            "123456789";
    }
}
