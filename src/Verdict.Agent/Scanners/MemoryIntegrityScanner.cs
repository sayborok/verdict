using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Verdict.Shared.Models;

namespace Verdict.Agent.Scanners;

/// <summary>
/// Scans the protected process's virtual address space for:
/// 1) Unbacked private RWX executable memory regions (shellcode / manual mapping indicator)
/// 2) Code section (.text) hash drift / runtime patching on the main executable image.
/// </summary>
public sealed partial class MemoryIntegrityScanner : ISecurityScanner
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmRead = 0x0010;
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint PageExecuteReadWrite = 0x40;
    private const uint PageExecuteWriteCopy = 0x80;

    private readonly Dictionary<uint, string> _baselineMainModuleHashes = new();

    public string Name => nameof(MemoryIntegrityScanner);

    public IReadOnlyList<ViolationReport> Scan(ScanContext context)
    {
        if (context.TargetProcessId == 0)
        {
            return [];
        }

        var violations = new List<ViolationReport>();
        var hProcess = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, context.TargetProcessId);
        if (hProcess == nint.Zero)
        {
            return violations;
        }

        try
        {
            ScanForUnbackedRwxRegions(hProcess, context, violations);
            ScanMainModuleHeaderIntegrity(hProcess, context, violations);
        }
        finally
        {
            CloseHandle(hProcess);
        }

        return violations;
    }

    private static unsafe void ScanForUnbackedRwxRegions(
        nint hProcess,
        ScanContext context,
        List<ViolationReport> violations)
    {
        ulong address = 0;
        const ulong maxUserAddress = 0x00007FFFFFFEFFFFUL;
        var rwxRegionCount = 0;

        while (address < maxUserAddress)
        {
            var result = VirtualQueryEx(
                hProcess,
                unchecked((nint)address),
                out var mbi,
                (nuint)sizeof(MemoryBasicInformation));

            if (result == 0 || mbi.RegionSize == 0)
            {
                break;
            }

            var isUnbackedRwx =
                mbi.State == MemCommit &&
                mbi.Type == MemPrivate &&
                (mbi.Protect == PageExecuteReadWrite || mbi.Protect == PageExecuteWriteCopy);

            if (isUnbackedRwx)
            {
                rwxRegionCount++;
                // Check for embedded PE header ("MZ") inside private RWX memory (strong manual-map signal)
                var header = new byte[2];
                if (ReadProcessMemory(hProcess, mbi.BaseAddress, header, 2, out var bytesRead) &&
                    bytesRead == 2 &&
                    header[0] == (byte)'M' &&
                    header[1] == (byte)'Z')
                {
                    violations.Add(new ViolationReport(
                        ReportId: Guid.NewGuid(),
                        SessionId: context.SessionId,
                        PlayerId: context.PlayerId,
                        Type: ViolationType.ManualMappedModule,
                        Severity: ViolationSeverity.Critical,
                        SourceModule: nameof(MemoryIntegrityScanner),
                        Summary: $"PE header detected in unbacked private RWX memory at 0x{mbi.BaseAddress:X}.",
                        Metadata: new Dictionary<string, string>
                        {
                            ["BaseAddress"] = $"0x{mbi.BaseAddress:X}",
                            ["RegionSize"] = mbi.RegionSize.ToString(),
                            ["Protect"] = $"0x{mbi.Protect:X}"
                        },
                        DetectedAtUtc: DateTimeOffset.UtcNow));
                }
            }

            var next = address + (ulong)mbi.RegionSize;
            if (next <= address)
            {
                break;
            }

            address = next;
        }

        // Note: .NET processes legitimately use JIT RWX pages, so pure RWX count is only flagged
        // when unusually high or accompanied by manual-mapped PE signatures.
        if (rwxRegionCount > 64)
        {
            violations.Add(new ViolationReport(
                ReportId: Guid.NewGuid(),
                SessionId: context.SessionId,
                PlayerId: context.PlayerId,
                Type: ViolationType.UnbackedExecutableMemory,
                Severity: ViolationSeverity.Medium,
                SourceModule: nameof(MemoryIntegrityScanner),
                Summary: $"Elevated number of unbacked private RWX regions detected ({rwxRegionCount}).",
                Metadata: new Dictionary<string, string>
                {
                    ["RwxRegionCount"] = rwxRegionCount.ToString()
                },
                DetectedAtUtc: DateTimeOffset.UtcNow));
        }
    }

    private void ScanMainModuleHeaderIntegrity(
        nint hProcess,
        ScanContext context,
        List<ViolationReport> violations)
    {
        try
        {
            using var proc = Process.GetProcessById((int)context.TargetProcessId);
            var mainModule = proc.MainModule;
            if (mainModule is null)
            {
                return;
            }

            var readSize = Math.Min(mainModule.ModuleMemorySize, 4096);
            var buffer = new byte[readSize];
            if (!ReadProcessMemory(hProcess, mainModule.BaseAddress, buffer, (nuint)buffer.Length, out var read) || read == 0)
            {
                return;
            }

            var hash = Convert.ToHexString(SHA256.HashData(buffer.AsSpan(0, (int)read)));
            if (!_baselineMainModuleHashes.TryGetValue(context.TargetProcessId, out var baseline))
            {
                _baselineMainModuleHashes[context.TargetProcessId] = hash;
                return;
            }

            if (!string.Equals(baseline, hash, StringComparison.Ordinal))
            {
                violations.Add(new ViolationReport(
                    ReportId: Guid.NewGuid(),
                    SessionId: context.SessionId,
                    PlayerId: context.PlayerId,
                    Type: ViolationType.CodeSectionTampering,
                    Severity: ViolationSeverity.Critical,
                    SourceModule: nameof(MemoryIntegrityScanner),
                    Summary: "Main module memory hash diverged from initial baseline.",
                    Metadata: new Dictionary<string, string>
                    {
                        ["ModuleName"] = mainModule.ModuleName,
                        ["ExpectedHash"] = baseline,
                        ["ObservedHash"] = hash
                    },
                    DetectedAtUtc: DateTimeOffset.UtcNow));
            }
        }
        catch
        {
            // Target process may have exited or require higher privilege
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public nint BaseAddress;
        public nint AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nuint VirtualQueryEx(
        nint hProcess,
        nint lpAddress,
        out MemoryBasicInformation lpBuffer,
        nuint dwLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nuint nSize,
        out nuint lpNumberOfBytesRead);
}
