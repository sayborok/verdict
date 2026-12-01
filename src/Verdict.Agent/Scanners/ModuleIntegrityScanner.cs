using System.Diagnostics;
using System.Runtime.InteropServices;
using Verdict.Shared.Models;

namespace Verdict.Agent.Scanners;

/// <summary>
/// Inspects modules loaded inside the target game process and verifies Authenticode signatures
/// using Windows WinVerifyTrust. Flags unsigned third-party DLLs injected from outside trusted paths.
/// </summary>
public sealed class ModuleIntegrityScanner : ISecurityScanner
{
    private static readonly Guid WintrustActionGenericVerifyV2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private readonly string[] _trustedDirectoryPrefixes;

    public string Name => nameof(ModuleIntegrityScanner);

    public ModuleIntegrityScanner(IEnumerable<string>? trustedDirectories = null)
    {
        var defaults = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };

        if (trustedDirectories is not null)
        {
            defaults.AddRange(trustedDirectories);
        }

        _trustedDirectoryPrefixes = defaults
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public IReadOnlyList<ViolationReport> Scan(ScanContext context)
    {
        var violations = new List<ViolationReport>();
        if (context.TargetProcessId == 0)
        {
            return violations;
        }

        try
        {
            using var proc = Process.GetProcessById((int)context.TargetProcessId);
            var gameDir = Path.GetDirectoryName(proc.MainModule?.FileName);

            foreach (ProcessModule module in proc.Modules)
            {
                var path = module.FileName;
                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                // Skip modules located inside the game's own directory or trusted system directories
                if (!string.IsNullOrWhiteSpace(gameDir) &&
                    path.StartsWith(gameDir, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (_trustedDirectoryPrefixes.Any(prefix =>
                        path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (!HasValidAuthenticodeSignature(path))
                {
                    violations.Add(new ViolationReport(
                        ReportId: Guid.NewGuid(),
                        SessionId: context.SessionId,
                        PlayerId: context.PlayerId,
                        Type: ViolationType.UnsignedModuleInjected,
                        Severity: ViolationSeverity.High,
                        SourceModule: Name,
                        Summary: $"Unsigned external module loaded into protected process: {module.ModuleName}",
                        Metadata: new Dictionary<string, string>
                        {
                            ["ModuleName"] = module.ModuleName,
                            ["FilePath"] = path
                        },
                        DetectedAtUtc: DateTimeOffset.UtcNow));
                }
            }
        }
        catch
        {
            // Ignore transient process-exit or access-denied errors
        }

        return violations;
    }

    public static bool HasValidAuthenticodeSignature(string filePath)
    {
        if (!File.Exists(filePath))
        {
            return false;
        }

        var fileInfo = new WintrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WintrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero
        };

        var fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WintrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = new WintrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WintrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (fast offline verify)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = fileInfoPtr,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000 // WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            var action = WintrustActionGenericVerifyV2;
            var result = WinVerifyTrust(nint.Zero, ref action, ref data);
            return result == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(fileInfoPtr);
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WintrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WintrustData pWVTData);
}
