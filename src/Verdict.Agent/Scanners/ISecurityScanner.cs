using Verdict.Shared.Models;

namespace Verdict.Agent.Scanners;

public sealed record ScanContext(
    Guid SessionId,
    string PlayerId,
    uint TargetProcessId);

public interface ISecurityScanner
{
    string Name { get; }
    IReadOnlyList<ViolationReport> Scan(ScanContext context);
}
