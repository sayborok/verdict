using Verdict.Server.Models;
using Verdict.Server.Storage;
using Verdict.Shared.Models;

namespace Verdict.Server.Services;

public sealed class BanService
{
    private readonly IBanRepository _repository;
    private readonly HwidMatchingEngine _matchingEngine;

    public BanService(IBanRepository repository, HwidMatchingEngine matchingEngine)
    {
        _repository = repository;
        _matchingEngine = matchingEngine;
    }

    public async Task<IReadOnlyList<BanRecordDto>> ListBansAsync(CancellationToken ct = default)
    {
        var all = await _repository.GetAllAsync(ct);
        return all.OrderByDescending(b => b.CreatedAtUtc).Select(b => b.ToDto()).ToList();
    }

    public async Task<BanEntity?> CheckAccessAsync(
        string playerId,
        HardwareProfile hardwareProfile,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var allBans = await _repository.GetAllAsync(ct);

        // 1. Direct account ban check
        var accountBan = allBans.FirstOrDefault(b =>
            b.IsEffectiveNow(now) &&
            string.Equals(b.PlayerId, playerId, StringComparison.OrdinalIgnoreCase));

        if (accountBan is not null)
        {
            return accountBan;
        }

        // 2. HWID fuzzy match check (Ban Evasion detection)
        var hwidMatch = _matchingEngine.Evaluate(hardwareProfile, allBans, now);
        if (!hwidMatch.IsMatch || hwidMatch.MatchedBanId is null)
        {
            return null;
        }

        // Automatically link & ban the new account attempting HWID ban evasion
        var evasionBan = new BanEntity
        {
            PlayerId = playerId,
            CompositeHwid = hardwareProfile.CompositeHwid,
            HardwareComponents = hardwareProfile.Components.ToList(),
            Reason = $"HWID Ban Evasion detected (Score {hwidMatch.MatchedScore}/{hwidMatch.Threshold}, matched ban {hwidMatch.MatchedBanId:N}).",
            ViolationType = ViolationType.BanEvasionDetected,
            Status = BanStatus.Active,
            ExecutedAtUtc = now,
            IsBanEvasionDerived = true,
            ParentBanId = hwidMatch.MatchedBanId
        };

        await _repository.UpsertAsync(evasionBan, ct);
        return evasionBan;
    }

    public async Task<BanEntity> CreateBanAsync(CreateBanRequest request, CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var entity = new BanEntity
        {
            PlayerId = request.PlayerId,
            CompositeHwid = request.HardwareProfile?.CompositeHwid ?? string.Empty,
            HardwareComponents = request.HardwareProfile?.Components.ToList() ?? [],
            Reason = request.Reason,
            ViolationType = request.ViolationType,
            Status = request.QueueForBanWave ? BanStatus.PendingWave : BanStatus.Active,
            ExpiresAtUtc = request.ExpiresAtUtc,
            ExecutedAtUtc = request.QueueForBanWave ? null : now
        };

        await _repository.UpsertAsync(entity, ct);
        return entity;
    }

    public async Task<int> ExecuteBanWaveAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var all = await _repository.GetAllAsync(ct);
        var executed = 0;

        foreach (var ban in all.Where(b => b.Status == BanStatus.PendingWave))
        {
            ban.Status = BanStatus.Active;
            ban.ExecutedAtUtc = now;
            await _repository.UpsertAsync(ban, ct);
            executed++;
        }

        return executed;
    }

    public async Task<bool> RevokeBanAsync(Guid banId, string reason, CancellationToken ct = default)
    {
        var existing = await _repository.GetByIdAsync(banId, ct);
        if (existing is null)
        {
            return false;
        }

        existing.Status = BanStatus.Revoked;
        existing.RevokedAtUtc = DateTimeOffset.UtcNow;
        existing.RevocationReason = reason;
        await _repository.UpsertAsync(existing, ct);
        return true;
    }

    public async Task<HardwareMatchResult> EvaluateHwidAsync(
        HardwareProfile profile,
        CancellationToken ct = default)
    {
        var all = await _repository.GetAllAsync(ct);
        return _matchingEngine.Evaluate(profile, all);
    }

    public static BanPolicyAction DeterminePolicy(ViolationReport report) => report.Type switch
    {
        ViolationType.CodeSectionTampering => BanPolicyAction.InstantBan,
        ViolationType.ManualMappedModule => BanPolicyAction.QueueBanWave,
        ViolationType.UnbackedExecutableMemory => BanPolicyAction.QueueBanWave,
        ViolationType.RemoteThreadInjection => BanPolicyAction.QueueBanWave,
        ViolationType.VulnerableDriverDetected => BanPolicyAction.KickSession,
        ViolationType.KernelDebuggerActive => BanPolicyAction.KickSession,
        ViolationType.UnauthorizedHandleAccess => BanPolicyAction.LogOnly,
        ViolationType.SuspiciousOverlayWindow => BanPolicyAction.LogOnly,
        ViolationType.HeartbeatTampered => BanPolicyAction.KickSession,
        _ when report.Severity == ViolationSeverity.Critical => BanPolicyAction.QueueBanWave,
        _ when report.Severity == ViolationSeverity.High => BanPolicyAction.KickSession,
        _ => BanPolicyAction.LogOnly
    };
}
