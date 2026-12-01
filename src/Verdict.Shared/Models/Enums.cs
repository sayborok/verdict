namespace Verdict.Shared.Models;

/// <summary>
/// Categories of anti-cheat detections across Ring 0 (Kernel) and Ring 3 (User-Mode).
/// </summary>
public enum ViolationType
{
    Unknown = 0,
    UnauthorizedHandleAccess = 1,
    UnbackedExecutableMemory = 2,
    ManualMappedModule = 3,
    CodeSectionTampering = 4,
    UnsignedModuleInjected = 5,
    RemoteThreadInjection = 6,
    VulnerableDriverDetected = 7,
    KernelDebuggerActive = 8,
    TestSigningEnabled = 9,
    SuspiciousOverlayWindow = 10,
    ApiInlineHookDetected = 11,
    HeartbeatTampered = 12,
    HwidSpoofAnomaly = 13,
    BanEvasionDetected = 14
}

public enum ViolationSeverity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum BanPolicyAction
{
    LogOnly = 0,
    KickSession = 1,
    QueueBanWave = 2,
    InstantBan = 3
}

public enum BanStatus
{
    Active = 0,
    PendingWave = 1,
    Revoked = 2,
    Expired = 3
}

public enum HardwareComponentType
{
    TpmEndorsementKey = 1,
    SmbiosSystemUuid = 2,
    MotherboardSerial = 3,
    SystemDiskSerial = 4,
    GpuPciIdentifier = 5,
    PermanentMacAddress = 6,
    OsMachineGuid = 7
}

public enum DriverEventType : uint
{
    None = 0,
    HandleStripped = 1,
    RemoteThreadDetected = 2,
    SuspiciousImageLoaded = 3,
    UnbackedMemoryDetected = 4,
    DriverHeartbeat = 5
}
