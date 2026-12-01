using System.Diagnostics;
using System.Runtime.InteropServices;
using Verdict.Shared.Models;

namespace Verdict.Agent.Scanners;

/// <summary>
/// Detects suspicious transparent, topmost, click-through overlay windows commonly used
/// by external ESP / Wallhack cheats.
/// </summary>
public sealed partial class OverlayScanner : ISecurityScanner
{
    private const int GwlExStyle = -20;
    private const long WsExTopMost = 0x00000008L;
    private const long WsExTransparent = 0x00000020L;
    private const long WsExLayered = 0x00080000L;

    private static readonly HashSet<string> KnownBenignOverlayProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer",
        "dwm",
        "SearchHost",
        "ShellExperienceHost",
        "Discord",
        "NVIDIA Share",
        "GameBar",
        "steamwebhelper",
        "RTSS"
    };

    public string Name => nameof(OverlayScanner);

    public IReadOnlyList<ViolationReport> Scan(ScanContext context)
    {
        var violations = new List<ViolationReport>();

        EnumWindows((hwnd, _) =>
        {
            if (!IsWindowVisible(hwnd))
            {
                return true;
            }

            var exStyle = GetWindowLongPtrW(hwnd, GwlExStyle).ToInt64();
            var isSuspiciousOverlay =
                (exStyle & WsExTopMost) != 0 &&
                (exStyle & WsExLayered) != 0 &&
                (exStyle & WsExTransparent) != 0;

            if (!isSuspiciousOverlay)
            {
                return true;
            }

            GetWindowThreadProcessId(hwnd, out var ownerPid);
            if (ownerPid == 0 || ownerPid == context.TargetProcessId)
            {
                return true;
            }

            var processName = TryGetProcessName(ownerPid);
            if (KnownBenignOverlayProcesses.Contains(processName))
            {
                return true;
            }

            if (GetWindowRect(hwnd, out var rect))
            {
                var width = rect.Right - rect.Left;
                var height = rect.Bottom - rect.Top;

                // Ignore tiny tooltips / notification popups
                if (width >= 600 && height >= 400)
                {
                    violations.Add(new ViolationReport(
                        ReportId: Guid.NewGuid(),
                        SessionId: context.SessionId,
                        PlayerId: context.PlayerId,
                        Type: ViolationType.SuspiciousOverlayWindow,
                        Severity: ViolationSeverity.Low,
                        SourceModule: Name,
                        Summary: $"Large topmost click-through overlay detected from '{processName}' (PID {ownerPid}).",
                        Metadata: new Dictionary<string, string>
                        {
                            ["OwnerPid"] = ownerPid.ToString(),
                            ["ProcessName"] = processName,
                            ["Dimensions"] = $"{width}x{height}"
                        },
                        DetectedAtUtc: DateTimeOffset.UtcNow));
                }
            }

            return true;
        }, nint.Zero);

        return violations;
    }

    private static string TryGetProcessName(uint pid)
    {
        try
        {
            using var proc = Process.GetProcessById((int)pid);
            return proc.ProcessName;
        }
        catch
        {
            return "unknown";
        }
    }

    private delegate bool EnumWindowsProc(nint hwnd, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hWnd);

    [LibraryImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint hWnd, out Rect lpRect);
}
