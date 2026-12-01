namespace Verdict.Shared.Models;

public sealed record SessionStartRequest(
    string PlayerId,
    string GameVersion,
    HardwareProfile HardwareProfile,
    DriverProtectionStatus ProtectionStatus,
    string ClientNonce);

public sealed record SessionStartResponse(
    bool Allowed,
    Guid? SessionId,
    string? SessionToken,
    string? DenialReason,
    Guid? ActiveBanId,
    int HeartbeatIntervalSeconds,
    string? InitialChallengeNonce);

public sealed record HeartbeatChallenge(
    Guid SessionId,
    string ChallengeNonce,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record HeartbeatRequest(
    Guid SessionId,
    string ChallengeNonce,
    string ChallengeSignature,
    DriverProtectionStatus ProtectionStatus,
    int ActiveScannerCount,
    DateTimeOffset ClientTimestampUtc);

public sealed record HeartbeatResponse(
    bool Valid,
    bool ShouldTerminate,
    string? Reason,
    HeartbeatChallenge? NextChallenge);

public sealed record ViolationSubmissionResponse(
    bool Accepted,
    BanPolicyAction ActionTaken,
    Guid? BanId,
    string Message);

public sealed record CreateBanRequest(
    string PlayerId,
    string Reason,
    ViolationType ViolationType,
    HardwareProfile? HardwareProfile,
    bool QueueForBanWave = false,
    DateTimeOffset? ExpiresAtUtc = null);

public sealed record BanRecordDto(
    Guid BanId,
    string PlayerId,
    string CompositeHwid,
    string Reason,
    ViolationType ViolationType,
    BanStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ExpiresAtUtc,
    DateTimeOffset? ExecutedAtUtc,
    bool IsBanEvasionDerived,
    Guid? ParentBanId);

public sealed record IpcRequest(
    string Command,
    string PayloadJson,
    string Signature,
    DateTimeOffset TimestampUtc);

public sealed record IpcResponse(
    bool Success,
    string PayloadJson,
    string? Error);
