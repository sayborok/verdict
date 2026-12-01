using System.Collections.Concurrent;
using Verdict.Server.Models;
using Verdict.Shared.Models;
using Verdict.Shared.Security;

namespace Verdict.Server.Services;

public sealed class SessionHeartbeatService
{
    private readonly ConcurrentDictionary<Guid, ActiveSession> _sessions = new();
    private readonly ConcurrentQueue<ViolationReport> _violationLog = new();
    private readonly BanService _banService;
    private readonly MessageSigner _signer;
    private readonly ServerSecurityOptions _options;

    public SessionHeartbeatService(
        BanService banService,
        MessageSigner signer,
        ServerSecurityOptions options)
    {
        _banService = banService;
        _signer = signer;
        _options = options;
    }

    public async Task<SessionStartResponse> StartSessionAsync(
        SessionStartRequest request,
        CancellationToken ct = default)
    {
        if (_options.RequireKernelMode && !request.ProtectionStatus.IsKernelModeActive)
        {
            return new SessionStartResponse(
                Allowed: false,
                SessionId: null,
                SessionToken: null,
                DenialReason: "Kernel protection driver is required by server policy.",
                ActiveBanId: null,
                HeartbeatIntervalSeconds: _options.HeartbeatIntervalSeconds,
                InitialChallengeNonce: null);
        }

        var activeBan = await _banService.CheckAccessAsync(request.PlayerId, request.HardwareProfile, ct);
        if (activeBan is not null)
        {
            return new SessionStartResponse(
                Allowed: false,
                SessionId: null,
                SessionToken: null,
                DenialReason: activeBan.Reason,
                ActiveBanId: activeBan.BanId,
                HeartbeatIntervalSeconds: _options.HeartbeatIntervalSeconds,
                InitialChallengeNonce: null);
        }

        var sessionId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var nonce = MessageSigner.GenerateNonce();
        var challenge = new HeartbeatChallenge(
            SessionId: sessionId,
            ChallengeNonce: nonce,
            IssuedAtUtc: now,
            ExpiresAtUtc: now.AddSeconds(_options.HeartbeatIntervalSeconds + _options.HeartbeatGraceSeconds));

        var session = new ActiveSession
        {
            SessionId = sessionId,
            PlayerId = request.PlayerId,
            SessionToken = MessageSigner.GenerateNonce(32),
            HardwareProfile = request.HardwareProfile,
            LastProtectionStatus = request.ProtectionStatus,
            CurrentChallenge = challenge
        };

        _sessions[sessionId] = session;

        return new SessionStartResponse(
            Allowed: true,
            SessionId: sessionId,
            SessionToken: session.SessionToken,
            DenialReason: null,
            ActiveBanId: null,
            HeartbeatIntervalSeconds: _options.HeartbeatIntervalSeconds,
            InitialChallengeNonce: nonce);
    }

    public HeartbeatResponse ProcessHeartbeat(HeartbeatRequest request)
    {
        if (!_sessions.TryGetValue(request.SessionId, out var session))
        {
            return new HeartbeatResponse(false, true, "Unknown or expired session.", null);
        }

        if (session.IsTerminated)
        {
            return new HeartbeatResponse(false, true, session.TerminationReason ?? "Session terminated.", null);
        }

        var now = DateTimeOffset.UtcNow;
        if (now > session.CurrentChallenge.ExpiresAtUtc)
        {
            TerminateSession(session, "Heartbeat challenge expired.");
            return new HeartbeatResponse(false, true, "Heartbeat challenge expired.", null);
        }

        if (!string.Equals(session.CurrentChallenge.ChallengeNonce, request.ChallengeNonce, StringComparison.Ordinal))
        {
            TerminateSession(session, "Heartbeat nonce mismatch.");
            return new HeartbeatResponse(false, true, "Heartbeat nonce mismatch.", null);
        }

        var validSignature = _signer.VerifyHeartbeatChallenge(
            request.SessionId,
            request.ChallengeNonce,
            request.ProtectionStatus.IsKernelModeActive,
            request.ProtectionStatus.ProtectedProcessId,
            request.ChallengeSignature);

        if (!validSignature)
        {
            TerminateSession(session, "Invalid heartbeat attestation signature.");
            return new HeartbeatResponse(false, true, "Invalid heartbeat attestation signature.", null);
        }

        if (_options.RequireKernelMode && !request.ProtectionStatus.IsKernelModeActive)
        {
            TerminateSession(session, "Kernel protection became inactive during session.");
            return new HeartbeatResponse(false, true, "Kernel protection became inactive.", null);
        }

        session.LastHeartbeatUtc = now;
        session.LastProtectionStatus = request.ProtectionStatus;

        var nextChallenge = new HeartbeatChallenge(
            SessionId: session.SessionId,
            ChallengeNonce: MessageSigner.GenerateNonce(),
            IssuedAtUtc: now,
            ExpiresAtUtc: now.AddSeconds(_options.HeartbeatIntervalSeconds + _options.HeartbeatGraceSeconds));

        session.CurrentChallenge = nextChallenge;

        return new HeartbeatResponse(true, false, null, nextChallenge);
    }

    public async Task<ViolationSubmissionResponse> SubmitViolationAsync(
        ViolationReport report,
        CancellationToken ct = default)
    {
        _violationLog.Enqueue(report);
        _sessions.TryGetValue(report.SessionId, out var session);

        var action = BanService.DeterminePolicy(report);
        Guid? banId = null;

        switch (action)
        {
            case BanPolicyAction.InstantBan:
            case BanPolicyAction.QueueBanWave:
                var created = await _banService.CreateBanAsync(new CreateBanRequest(
                    PlayerId: report.PlayerId,
                    Reason: $"{report.Type}: {report.Summary}",
                    ViolationType: report.Type,
                    HardwareProfile: session?.HardwareProfile,
                    QueueForBanWave: action == BanPolicyAction.QueueBanWave), ct);
                banId = created.BanId;

                if (action == BanPolicyAction.InstantBan && session is not null)
                {
                    TerminateSession(session, $"Instant ban triggered: {report.Type}");
                }
                break;

            case BanPolicyAction.KickSession:
                if (session is not null)
                {
                    TerminateSession(session, $"Session kicked due to {report.Type}");
                }
                break;
        }

        return new ViolationSubmissionResponse(
            Accepted: true,
            ActionTaken: action,
            BanId: banId,
            Message: $"Violation recorded. Policy action: {action}.");
    }

    public IReadOnlyList<ViolationReport> GetRecentViolations(int maxCount = 100)
        => _violationLog.Reverse().Take(maxCount).ToList();

    private static void TerminateSession(ActiveSession session, string reason)
    {
        session.IsTerminated = true;
        session.TerminationReason = reason;
    }
}
