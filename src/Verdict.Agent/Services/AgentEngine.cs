using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Verdict.Agent.Bridge;
using Verdict.Agent.Hardware;
using Verdict.Agent.Scanners;
using Verdict.Shared.Constants;
using Verdict.Shared.Models;
using Verdict.Shared.Security;

namespace Verdict.Agent.Services;

/// <summary>
/// Core background coordinator for the User-Mode Anti-Cheat Agent.
/// Bridges the Ring 0 driver (or fallback), executes periodic scanners,
/// and serves authenticated IPC commands from the Game Client SDK.
/// </summary>
public sealed class AgentEngine : IDisposable
{
    private readonly IKernelBridge _bridge;
    private readonly WindowsHwidCollector _hwidCollector;
    private readonly IReadOnlyList<ISecurityScanner> _scanners;
    private readonly MessageSigner _ipcSigner;

    private uint _protectedPid;
    private Guid _activeSessionId;
    private string _activePlayerId = "unassigned";

    public AgentEngine(
        IKernelBridge bridge,
        WindowsHwidCollector hwidCollector,
        IReadOnlyList<ISecurityScanner> scanners,
        MessageSigner ipcSigner)
    {
        _bridge = bridge;
        _hwidCollector = hwidCollector;
        _scanners = scanners;
        _ipcSigner = ipcSigner;
    }

    public DriverProtectionStatus GetStatus() => _bridge.GetStatus();

    public HardwareProfile CollectHardwareProfile() => _hwidCollector.Collect();

    public bool StartProtecting(uint processId, Guid sessionId, string playerId)
    {
        _protectedPid = processId;
        _activeSessionId = sessionId;
        _activePlayerId = playerId;
        return _bridge.SetProtectedProcess(processId);
    }

    public void StopProtecting()
    {
        _bridge.ClearProtectedProcess();
        _protectedPid = 0;
        _activeSessionId = Guid.Empty;
    }

    public IReadOnlyList<ViolationReport> RunFullScan()
    {
        var results = new List<ViolationReport>();
        var context = new ScanContext(_activeSessionId, _activePlayerId, _protectedPid);

        // 1. Drain Ring 0 kernel telemetry events
        foreach (var evt in _bridge.PollEvents())
        {
            results.Add(ConvertDriverEvent(evt, context));
        }

        // 2. Run all User-Mode security scanners
        foreach (var scanner in _scanners)
        {
            results.AddRange(scanner.Scan(context));
        }

        return results;
    }

    public async Task RunNamedPipeServerAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await using var server = new NamedPipeServerStream(
                PipeConstants.AgentPipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            try
            {
                await server.WaitForConnectionAsync(ct);
                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                await using var writer = new StreamWriter(server, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };

                var line = await reader.ReadLineAsync(ct);
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var response = HandleIpcRequest(line);
                await writer.WriteLineAsync(JsonSerializer.Serialize(response));
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Agent IPC] Error handling client: {ex.Message}");
            }
        }
    }

    private IpcResponse HandleIpcRequest(string rawJson)
    {
        var req = JsonSerializer.Deserialize<IpcRequest>(rawJson);
        if (req is null)
        {
            return new IpcResponse(false, "{}", "Malformed IPC request.");
        }

        var canonical = $"{req.Command}:{req.PayloadJson}:{req.TimestampUtc.ToUnixTimeSeconds()}";
        if (!_ipcSigner.Verify(canonical, req.Signature))
        {
            return new IpcResponse(false, "{}", "Invalid IPC signature.");
        }

        switch (req.Command)
        {
            case PipeConstants.CmdGetStatus:
                return new IpcResponse(true, JsonSerializer.Serialize(GetStatus()), null);

            case PipeConstants.CmdGetHwid:
                return new IpcResponse(true, JsonSerializer.Serialize(CollectHardwareProfile()), null);

            case PipeConstants.CmdProtectProcess:
                var payload = JsonSerializer.Deserialize<ProtectProcessCommand>(req.PayloadJson);
                if (payload is null)
                {
                    return new IpcResponse(false, "{}", "Invalid protect command payload.");
                }

                var ok = StartProtecting(payload.ProcessId, payload.SessionId, payload.PlayerId);
                return new IpcResponse(ok, JsonSerializer.Serialize(GetStatus()), ok ? null : "Failed to protect process.");

            case PipeConstants.CmdRunScan:
                var findings = RunFullScan();
                return new IpcResponse(true, JsonSerializer.Serialize(findings), null);

            case PipeConstants.CmdStopProtection:
                StopProtecting();
                return new IpcResponse(true, "{}", null);

            default:
                return new IpcResponse(false, "{}", $"Unknown IPC command: {req.Command}");
        }
    }

    private static ViolationReport ConvertDriverEvent(DriverEvent evt, ScanContext ctx)
    {
        var (type, severity) = evt.EventType switch
        {
            DriverEventType.HandleStripped => (ViolationType.UnauthorizedHandleAccess, ViolationSeverity.Medium),
            DriverEventType.RemoteThreadDetected => (ViolationType.RemoteThreadInjection, ViolationSeverity.High),
            DriverEventType.SuspiciousImageLoaded => (ViolationType.UnsignedModuleInjected, ViolationSeverity.High),
            DriverEventType.UnbackedMemoryDetected => (ViolationType.UnbackedExecutableMemory, ViolationSeverity.Critical),
            _ => (ViolationType.Unknown, ViolationSeverity.Info)
        };

        return new ViolationReport(
            ReportId: Guid.NewGuid(),
            SessionId: ctx.SessionId,
            PlayerId: ctx.PlayerId,
            Type: type,
            Severity: severity,
            SourceModule: "KernelDriver",
            Summary: $"[Ring 0] {evt.EventType}: SrcPID={evt.SourceProcessId} -> DstPID={evt.TargetProcessId} ({evt.Details})",
            Metadata: new Dictionary<string, string>
            {
                ["SourcePid"] = evt.SourceProcessId.ToString(),
                ["TargetPid"] = evt.TargetProcessId.ToString(),
                ["DesiredAccess"] = $"0x{evt.DesiredAccess:X}",
                ["StrippedAccess"] = $"0x{evt.StrippedAccess:X}",
                ["MemoryAddress"] = $"0x{evt.MemoryAddress:X}"
            },
            DetectedAtUtc: evt.TimestampUtc);
    }

    public void Dispose()
    {
        _bridge.Dispose();
    }

    public sealed record ProtectProcessCommand(uint ProcessId, Guid SessionId, string PlayerId);
}
