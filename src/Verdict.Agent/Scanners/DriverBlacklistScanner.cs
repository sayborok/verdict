using System.Runtime.InteropServices;
using System.Text;
using Verdict.Shared.Models;

namespace Verdict.Agent.Scanners;

/// <summary>
/// Checks loaded Windows kernel drivers against a configurable BYOVD (Bring Your Own Vulnerable Driver)
/// blocklist and queries system security posture (Kernel Debugger / Code Integrity Test Signing).
/// </summary>
public sealed partial class DriverBlacklistScanner : ISecurityScanner
{
    private const int SystemKernelDebuggerInformation = 0x23;
    private const int SystemCodeIntegrityInformation = 0x67;
    private const uint CodeIntegrityOptionTestsign = 0x00000002;

    private readonly HashSet<string> _blacklistedDrivers;
    private readonly bool _flagTestSigning;

    public string Name => nameof(DriverBlacklistScanner);

    public DriverBlacklistScanner(IEnumerable<string>? customBlacklist = null, bool flagTestSigning = false)
    {
        _flagTestSigning = flagTestSigning;
        _blacklistedDrivers = new HashSet<string>(
            customBlacklist ?? DefaultVulnerableDrivers,
            StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Well-known vulnerable/abused signed drivers frequently used for Ring 0 cheat mapping (LOLDrivers).
    /// </summary>
    public static readonly string[] DefaultVulnerableDrivers =
    [
        "iqvw64e.sys",
        "dbutil_2_3.sys",
        "rtcore64.sys",
        "capcom.sys",
        "gdrv.sys",
        "eneio64.sys",
        "asrdrv106.sys",
        "procexp152.sys",
        "dbk64.sys",
        "kprocesshacker.sys"
    ];

    public IReadOnlyList<ViolationReport> Scan(ScanContext context)
    {
        var violations = new List<ViolationReport>();

        var loadedDrivers = EnumerateLoadedKernelDrivers();
        foreach (var violation in EvaluateDriverNames(loadedDrivers, context))
        {
            violations.Add(violation);
        }

        if (IsKernelDebuggerAttached())
        {
            violations.Add(new ViolationReport(
                ReportId: Guid.NewGuid(),
                SessionId: context.SessionId,
                PlayerId: context.PlayerId,
                Type: ViolationType.KernelDebuggerActive,
                Severity: ViolationSeverity.High,
                SourceModule: Name,
                Summary: "Active Windows kernel debugger detected via NtQuerySystemInformation.",
                Metadata: null,
                DetectedAtUtc: DateTimeOffset.UtcNow));
        }

        if (_flagTestSigning && IsTestSigningEnabled())
        {
            violations.Add(new ViolationReport(
                ReportId: Guid.NewGuid(),
                SessionId: context.SessionId,
                PlayerId: context.PlayerId,
                Type: ViolationType.TestSigningEnabled,
                Severity: ViolationSeverity.Medium,
                SourceModule: Name,
                Summary: "Windows Test Signing (CODEINTEGRITY_OPTION_TESTSIGN) is enabled.",
                Metadata: null,
                DetectedAtUtc: DateTimeOffset.UtcNow));
        }

        return violations;
    }

    public IReadOnlyList<ViolationReport> EvaluateDriverNames(
        IEnumerable<string> driverNames,
        ScanContext context)
    {
        var matches = new List<ViolationReport>();
        foreach (var driver in driverNames)
        {
            if (_blacklistedDrivers.Contains(driver))
            {
                matches.Add(new ViolationReport(
                    ReportId: Guid.NewGuid(),
                    SessionId: context.SessionId,
                    PlayerId: context.PlayerId,
                    Type: ViolationType.VulnerableDriverDetected,
                    Severity: ViolationSeverity.High,
                    SourceModule: Name,
                    Summary: $"Blacklisted / BYOVD kernel driver loaded: {driver}",
                    Metadata: new Dictionary<string, string> { ["DriverName"] = driver },
                    DetectedAtUtc: DateTimeOffset.UtcNow));
            }
        }

        return matches;
    }

    public static IReadOnlyList<string> EnumerateLoadedKernelDrivers()
    {
        var results = new List<string>();
        var addresses = new nint[1024];

        if (!EnumDeviceDrivers(addresses, (uint)(addresses.Length * nint.Size), out var needed))
        {
            return results;
        }

        var count = Math.Min(addresses.Length, (int)(needed / (uint)nint.Size));
        var nameBuffer = new char[260];

        for (var i = 0; i < count; i++)
        {
            var len = GetDeviceDriverBaseNameW(addresses[i], nameBuffer, (uint)nameBuffer.Length);
            if (len > 0)
            {
                results.Add(new string(nameBuffer, 0, (int)len));
            }
        }

        return results;
    }

    public static bool IsKernelDebuggerAttached()
    {
        var info = new KernelDebuggerInfo();
        var status = NtQuerySystemInformation(
            SystemKernelDebuggerInformation,
            ref info,
            (uint)Marshal.SizeOf<KernelDebuggerInfo>(),
            out _);

        return status == 0 && (info.DebuggerEnabled != 0 && info.DebuggerNotPresent == 0);
    }

    public static bool IsTestSigningEnabled()
    {
        var info = new CodeIntegrityInfo { Length = (uint)Marshal.SizeOf<CodeIntegrityInfo>() };
        var status = NtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            ref info,
            info.Length,
            out _);

        return status == 0 && (info.CodeIntegrityOptions & CodeIntegrityOptionTestsign) != 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KernelDebuggerInfo
    {
        public byte DebuggerEnabled;
        public byte DebuggerNotPresent;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CodeIntegrityInfo
    {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    [LibraryImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnumDeviceDrivers(
        [Out] nint[] lpImageBase,
        uint cb,
        out uint lpcbNeeded);

    [LibraryImport("psapi.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetDeviceDriverBaseNameW(
        nint imageBase,
        [Out] char[] lpBaseName,
        uint nSize);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        ref KernelDebuggerInfo systemInformation,
        uint systemInformationLength,
        out uint returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        ref CodeIntegrityInfo systemInformation,
        uint systemInformationLength,
        out uint returnLength);
}
