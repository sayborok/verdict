using Verdict.Server.Models;
using Verdict.Shared.Models;

namespace Verdict.Server.Services;

/// <summary>
/// Evaluates a hardware profile against active HWID bans using weighted fuzzy matching.
/// Resists partial spoofing (e.g., swapping a single disk or spoofing MAC) while avoiding false positives
/// when legitimate users upgrade a single component.
/// </summary>
public sealed class HwidMatchingEngine
{
    private readonly int _matchThreshold;

    public HwidMatchingEngine(int matchThreshold = 60)
    {
        if (matchThreshold <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(matchThreshold));
        }

        _matchThreshold = matchThreshold;
    }

    public HardwareMatchResult Evaluate(
        HardwareProfile candidate,
        IEnumerable<BanEntity> existingBans,
        DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var candidateMap = candidate.Components.ToDictionary(c => c.Type, c => c);
        var totalPossible = candidate.Components.Sum(c => c.Weight);

        HardwareMatchResult? bestMatch = null;

        foreach (var ban in existingBans)
        {
            if (!ban.IsEffectiveNow(now))
            {
                continue;
            }

            // Fast path: exact composite HWID match
            if (!string.IsNullOrWhiteSpace(candidate.CompositeHwid) &&
                string.Equals(candidate.CompositeHwid, ban.CompositeHwid, StringComparison.OrdinalIgnoreCase))
            {
                return new HardwareMatchResult(
                    IsMatch: true,
                    MatchedScore: Math.Max(totalPossible, _matchThreshold),
                    TotalPossibleScore: totalPossible,
                    Threshold: _matchThreshold,
                    MatchedBanId: ban.BanId,
                    MatchedPlayerId: ban.PlayerId,
                    MatchedComponents: candidate.Components.Select(c => c.Type).ToList());
            }

            // Fuzzy weighted component comparison
            var matchedScore = 0;
            var matchedComponents = new List<HardwareComponentType>();

            foreach (var bannedComponent in ban.HardwareComponents)
            {
                if (candidateMap.TryGetValue(bannedComponent.Type, out var candidateComponent) &&
                    string.Equals(candidateComponent.HashedValue, bannedComponent.HashedValue, StringComparison.OrdinalIgnoreCase))
                {
                    var effectiveWeight = Math.Max(bannedComponent.Weight, candidateComponent.Weight);
                    // Slight bonus when both readings are kernel-attested
                    if (bannedComponent.CollectedFromKernel && candidateComponent.CollectedFromKernel)
                    {
                        effectiveWeight += 5;
                    }

                    matchedScore += effectiveWeight;
                    matchedComponents.Add(bannedComponent.Type);
                }
            }

            if (bestMatch is null || matchedScore > bestMatch.MatchedScore)
            {
                bestMatch = new HardwareMatchResult(
                    IsMatch: matchedScore >= _matchThreshold,
                    MatchedScore: matchedScore,
                    TotalPossibleScore: totalPossible,
                    Threshold: _matchThreshold,
                    MatchedBanId: matchedScore >= _matchThreshold ? ban.BanId : null,
                    MatchedPlayerId: matchedScore >= _matchThreshold ? ban.PlayerId : null,
                    MatchedComponents: matchedComponents);
            }
        }

        return bestMatch ?? new HardwareMatchResult(
            IsMatch: false,
            MatchedScore: 0,
            TotalPossibleScore: totalPossible,
            Threshold: _matchThreshold,
            MatchedBanId: null,
            MatchedPlayerId: null,
            MatchedComponents: []);
    }
}
