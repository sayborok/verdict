using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Verdict.Agent.Bridge;
using Verdict.Shared.Models;
using Verdict.Shared.Security;
using Microsoft.Win32;

namespace Verdict.Agent.Hardware;

/// <summary>
/// Collects multi-factor hardware identifiers from Ring 0 (when available) and native Windows APIs
/// (raw SMBIOS firmware table, Registry cryptography MachineGuid, physical NIC MAC, BIOS identifiers),
/// returning a privacy-safe HMAC-hashed HardwareProfile.
/// </summary>
public sealed partial class WindowsHwidCollector
{
    private const uint FirmwareTableProviderRsmb = 0x52534D42; // 'RSMB'

    private readonly HwidHasher _hasher;
    private readonly IKernelBridge _kernelBridge;

    public WindowsHwidCollector(HwidHasher hasher, IKernelBridge kernelBridge)
    {
        _hasher = hasher;
        _kernelBridge = kernelBridge;
    }

    public HardwareProfile Collect()
    {
        var raw = new List<(HardwareComponentType Type, string RawValue, bool FromKernel)>();

        // 1. Prefer Ring 0 hardware readings whenever the kernel driver is active
        if (_kernelBridge.IsKernelModeConnected)
        {
            foreach (var (type, value) in _kernelBridge.QueryKernelHardwareIds())
            {
                raw.Add((type, value, true));
            }
        }

        // 2. Native SMBIOS firmware table (direct Win32 API, avoids WMI spoofing)
        var smbiosFingerprint = TryReadSmbiosFirmwareFingerprint();
        if (!string.IsNullOrWhiteSpace(smbiosFingerprint))
        {
            raw.Add((HardwareComponentType.SmbiosSystemUuid, smbiosFingerprint, false));
        }

        // 3. Motherboard / BIOS Registry info
        var boardInfo = TryReadBiosBoardIdentifier();
        if (!string.IsNullOrWhiteSpace(boardInfo))
        {
            raw.Add((HardwareComponentType.MotherboardSerial, boardInfo, false));
        }

        // 4. Primary physical network interface MAC
        var mac = TryReadPhysicalMacAddress();
        if (!string.IsNullOrWhiteSpace(mac))
        {
            raw.Add((HardwareComponentType.PermanentMacAddress, mac, false));
        }

        // 5. OS MachineGuid (low weight fallback signal)
        var machineGuid = TryReadRegistryString(
            RegistryHive.LocalMachine,
            @"SOFTWARE\Microsoft\Cryptography",
            "MachineGuid");
        if (!string.IsNullOrWhiteSpace(machineGuid))
        {
            raw.Add((HardwareComponentType.OsMachineGuid, machineGuid, false));
        }

        // 6. GPU / Display adapter hardware identifier from registry
        var gpuId = TryReadGpuIdentifier();
        if (!string.IsNullOrWhiteSpace(gpuId))
        {
            raw.Add((HardwareComponentType.GpuPciIdentifier, gpuId, false));
        }

        return _hasher.BuildProfile(raw);
    }

    private static string? TryReadSmbiosFirmwareFingerprint()
    {
        try
        {
            var requiredSize = GetSystemFirmwareTable(FirmwareTableProviderRsmb, 0, nint.Zero, 0);
            if (requiredSize == 0 || requiredSize > 1024 * 1024)
            {
                return null;
            }

            var buffer = new byte[requiredSize];
            var handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            try
            {
                var written = GetSystemFirmwareTable(FirmwareTableProviderRsmb, 0, handle.AddrOfPinnedObject(), requiredSize);
                if (written == 0)
                {
                    return null;
                }
            }
            finally
            {
                handle.Free();
            }

            // Hash the raw SMBIOS table bytes into a stable hardware fingerprint
            var digest = SHA256.HashData(buffer);
            return Convert.ToHexString(digest);
        }
        catch
        {
            return null;
        }
    }

    private static string? TryReadBiosBoardIdentifier()
    {
        var manufacturer = TryReadRegistryString(RegistryHive.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardManufacturer");
        var product = TryReadRegistryString(RegistryHive.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct");
        var biosVendor = TryReadRegistryString(RegistryHive.LocalMachine, @"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor");

        var combined = $"{manufacturer}|{product}|{biosVendor}".Trim('|');
        return string.IsNullOrWhiteSpace(combined) ? null : combined;
    }

    private static string? TryReadGpuIdentifier()
    {
        return TryReadRegistryString(
            RegistryHive.LocalMachine,
            @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
            "MatchingDeviceId");
    }

    private static string? TryReadPhysicalMacAddress()
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n =>
                    n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 &&
                    !n.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase) &&
                    !n.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) &&
                    !n.Description.Contains("VMware", StringComparison.OrdinalIgnoreCase))
                .OrderBy(n => n.Id, StringComparer.Ordinal)
                .FirstOrDefault();

            var bytes = nic?.GetPhysicalAddress().GetAddressBytes();
            return bytes is { Length: >= 6 } ? Convert.ToHexString(bytes) : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryReadRegistryString(RegistryHive hive, string subKey, string valueName)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKey);
            return key?.GetValue(valueName)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint GetSystemFirmwareTable(
        uint firmwareTableProviderSignature,
        uint firmwareTableId,
        nint pFirmwareTableBuffer,
        uint bufferSize);
}
