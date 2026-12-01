using System.Collections.Concurrent;
using Verdict.Shared.Models;

namespace Verdict.Agent.Bridge;

/// <summary>
/// User-Mode fallback bridge used when the Ring 0 driver is not loaded
/// (e.g., open-source local development without WDK/test-signing or indie games opting for User-Mode only).
/// </summary>
public sealed class UserModeFallbackBridge : IKernelBridge
{
    private readonly ConcurrentQueue<DriverEvent> _syntheticEvents = new();
    private uint _protectedPid;

    public bool IsKernelModeConnected => false;

    public bool TryConnect() => false;

    public bool SetProtectedProcess(uint processId)
    {
        _protectedPid = processId;
        return true;
    }

    public bool ClearProtectedProcess()
    {
        _protectedPid = 0;
        return true;
    }

    public DriverProtectionStatus GetStatus() => new(
        IsKernelModeActive: false,
        IsHandleProtectionEnabled: false,
        ProtectedProcessId: _protectedPid,
        DriverVersion: "user-mode-fallback-1.0.0",
        TotalBlockedHandleAttempts: 0,
        ReportedAtUtc: DateTimeOffset.UtcNow);

    public IReadOnlyList<DriverEvent> PollEvents()
    {
        var events = new List<DriverEvent>();
        while (_syntheticEvents.TryDequeue(out var evt))
        {
            events.Add(evt);
        }

        return events;
    }

    public IReadOnlyList<(HardwareComponentType Type, string RawValue)> QueryKernelHardwareIds() => [];

    public void Dispose()
    {
    }
}
