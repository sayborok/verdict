using Verdict.Shared.Models;

namespace Verdict.Server.Models;

public sealed class BanEntity
{
    public Guid BanId { get; init; } = Guid.NewGuid();
    public required string PlayerId { get; init; }
    public required string CompositeHwid { get; init; }
    public List<HardwareComponent> HardwareComponents { get; init; } = [];
    public required string Reason { get; init; }
    public ViolationType ViolationType { get; init; }
    public BanStatus Status { get; set; } = BanStatus.Active;
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExpiresAtUtc { get; set; }
    public DateTimeOffset? ExecutedAtUtc { get; set; }
    public DateTimeOffset? RevokedAtUtc { get; set; }
    public string? RevocationReason { get; set; }
    public bool IsBanEvasionDerived { get; init; }
    public Guid? ParentBanId { get; init; }

    public bool IsEffectiveNow(DateTimeOffset now)
    {
        if (Status != BanStatus.Active)
        {
            return false;
        }

        return ExpiresAtUtc is null || ExpiresAtUtc > now;
    }

    public BanRecordDto ToDto() => new(
        BanId,
        PlayerId,
        CompositeHwid,
        Reason,
        ViolationType,
        Status,
        CreatedAtUtc,
        ExpiresAtUtc,
        ExecutedAtUtc,
        IsBanEvasionDerived,
        ParentBanId);
}

public sealed class ActiveSession
{
    public Guid SessionId { get; init; } = Guid.NewGuid();
    public required string PlayerId { get; init; }
    public required string SessionToken { get; init; }
    public required HardwareProfile HardwareProfile { get; init; }
    public required DriverProtectionStatus LastProtectionStatus { get; set; }
    public required HeartbeatChallenge CurrentChallenge { get; set; }
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastHeartbeatUtc { get; set; } = DateTimeOffset.UtcNow;
    public bool IsTerminated { get; set; }
    public string? TerminationReason { get; set; }
}

public sealed class ServerSecurityOptions
{
    public string SharedAttestationSecret { get; set; } = "CHANGE_ME_IN_PRODUCTION_32_BYTE_SECRET_KEY!";
    public int HwidMatchThreshold { get; set; } = 60;
    public int HeartbeatIntervalSeconds { get; set; } = 15;
    public int HeartbeatGraceSeconds { get; set; } = 30;
    public bool RequireKernelMode { get; set; } = false;
    public string BanStorePath { get; set; } = "data/bans.json";
}
