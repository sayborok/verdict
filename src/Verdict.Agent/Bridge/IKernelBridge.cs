using Verdict.Shared.Models;

namespace Verdict.Agent.Bridge;

/// <summary>
/// Abstraction over the Ring 0 kernel driver.
/// Allows seamless switching between RealKernelBridge (IOCTL to .sys)
/// and UserModeFallbackBridge (for local dev / non-kernel deployments).
/// </summary>
public interface IKernelBridge : IDisposable
{
    bool IsKernelModeConnected { get; }
    bool TryConnect();
    bool SetProtectedProcess(uint processId);
    bool ClearProtectedProcess();
    DriverProtectionStatus GetStatus();
    IReadOnlyList<DriverEvent> PollEvents();
    IReadOnlyList<(HardwareComponentType Type, string RawValue)> QueryKernelHardwareIds();
}
