using System.IO.Pipes;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Verdict.Shared.Constants;
using Verdict.Shared.Models;
using Verdict.Shared.Security;

namespace Verdict.ClientSdk;

public sealed record AntiCheatClientOptions(
    Uri ServerBaseUri,
    string SharedAttestationSecret,
    string GameVersion = "1.0.0",
    int IpcTimeoutMs = 3000);

/// <summary>
/// High-level Game SDK for .NET / Unity / Godot (and NativeAOT C-ABI) clients.
/// Talks to the local Verdict.Agent over signed Named Pipe IPC and attests sessions with Verdict.Server.
/// </summary>
public sealed class AntiCheatClient : IDisposable
{
    private readonly AntiCheatClientOptions _options;
    private readonly MessageSigner _signer;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    public Guid? ActiveSessionId { get; private set; }
    public string? ActiveChallengeNonce { get; private set; }
    public int HeartbeatIntervalSeconds { get; private set; } = 15;

    public event Action<ViolationReport>? ViolationDetected;
    public event Action<string>? SessionTerminated;

    public AntiCheatClient(AntiCheatClientOptions options, HttpClient? httpClient = null)
    {
        _options = options;
        _signer = new MessageSigner(options.SharedAttestationSecret);
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? new HttpClient { BaseAddress = options.ServerBaseUri };
    }

    public async Task<DriverProtectionStatus> GetAgentStatusAsync(CancellationToken ct = default)
    {
        var json = await SendIpcCommandAsync(PipeConstants.CmdGetStatus, "{}", ct);
        return JsonSerializer.Deserialize<DriverProtectionStatus>(json)
               ?? throw new InvalidOperationException("Failed to deserialize agent status.");
    }

    public async Task<HardwareProfile> GetHardwareProfileAsync(CancellationToken ct = default)
    {
        var json = await SendIpcCommandAsync(PipeConstants.CmdGetHwid, "{}", ct);
        return JsonSerializer.Deserialize<HardwareProfile>(json)
               ?? throw new InvalidOperationException("Failed to deserialize hardware profile.");
    }

    public async Task<SessionStartResponse> StartProtectedSessionAsync(
        string playerId,
        uint? gameProcessId = null,
        CancellationToken ct = default)
    {
        var pid = gameProcessId ?? (uint)Environment.ProcessId;
        var hwid = await GetHardwareProfileAsync(ct);
        var status = await GetAgentStatusAsync(ct);

        var startReq = new SessionStartRequest(
            PlayerId: playerId,
            GameVersion: _options.GameVersion,
            HardwareProfile: hwid,
            ProtectionStatus: status,
            ClientNonce: MessageSigner.GenerateNonce(16));

        using var httpResponse = await _http.PostAsJsonAsync("/api/v1/sessions/start", startReq, ct);
        var result = await httpResponse.Content.ReadFromJsonAsync<SessionStartResponse>(cancellationToken: ct)
                     ?? throw new InvalidOperationException("Empty session start response from server.");

        if (!result.Allowed || result.SessionId is null)
        {
            SessionTerminated?.Invoke(result.DenialReason ?? "Access denied by anti-cheat server.");
            return result;
        }

        ActiveSessionId = result.SessionId;
        ActiveChallengeNonce = result.InitialChallengeNonce;
        HeartbeatIntervalSeconds = result.HeartbeatIntervalSeconds;

        // Instruct local agent + Ring 0 driver to protect our game PID
        var protectPayload = JsonSerializer.Serialize(new
        {
            ProcessId = pid,
            SessionId = result.SessionId.Value,
            PlayerId = playerId
        });

        await SendIpcCommandAsync(PipeConstants.CmdProtectProcess, protectPayload, ct);
        return result;
    }

    public async Task<HeartbeatResponse> SendHeartbeatAsync(CancellationToken ct = default)
    {
        if (ActiveSessionId is null || string.IsNullOrWhiteSpace(ActiveChallengeNonce))
        {
            throw new InvalidOperationException("No active anti-cheat session. Call StartProtectedSessionAsync first.");
        }

        var status = await GetAgentStatusAsync(ct);
        var signature = _signer.SignHeartbeatChallenge(
            ActiveSessionId.Value,
            ActiveChallengeNonce,
            status.IsKernelModeActive,
            status.ProtectedProcessId);

        var request = new HeartbeatRequest(
            SessionId: ActiveSessionId.Value,
            ChallengeNonce: ActiveChallengeNonce,
            ChallengeSignature: signature,
            ProtectionStatus: status,
            ActiveScannerCount: 4,
            ClientTimestampUtc: DateTimeOffset.UtcNow);

        using var response = await _http.PostAsJsonAsync("/api/v1/sessions/heartbeat", request, ct);
        var payload = await response.Content.ReadFromJsonAsync<HeartbeatResponse>(cancellationToken: ct)
                      ?? new HeartbeatResponse(false, true, "Empty heartbeat response.", null);

        if (payload.Valid && payload.NextChallenge is not null)
        {
            ActiveChallengeNonce = payload.NextChallenge.ChallengeNonce;
        }
        else if (payload.ShouldTerminate)
        {
            SessionTerminated?.Invoke(payload.Reason ?? "Heartbeat rejected.");
        }

        return payload;
    }

    public async Task<IReadOnlyList<ViolationReport>> TriggerScanAndReportAsync(CancellationToken ct = default)
    {
        var json = await SendIpcCommandAsync(PipeConstants.CmdRunScan, "{}", ct);
        var violations = JsonSerializer.Deserialize<List<ViolationReport>>(json) ?? [];

        foreach (var violation in violations)
        {
            ViolationDetected?.Invoke(violation);
            using var resp = await _http.PostAsJsonAsync("/api/v1/telemetry/violations", violation, ct);
            if (resp.IsSuccessStatusCode)
            {
                var action = await resp.Content.ReadFromJsonAsync<ViolationSubmissionResponse>(cancellationToken: ct);
                if (action?.ActionTaken is BanPolicyAction.InstantBan or BanPolicyAction.KickSession)
                {
                    SessionTerminated?.Invoke(action.Message);
                }
            }
        }

        return violations;
    }

    public async Task StopProtectionAsync(CancellationToken ct = default)
    {
        try
        {
            await SendIpcCommandAsync(PipeConstants.CmdStopProtection, "{}", ct);
        }
        finally
        {
            ActiveSessionId = null;
            ActiveChallengeNonce = null;
        }
    }

    private async Task<string> SendIpcCommandAsync(string command, string payloadJson, CancellationToken ct)
    {
        await using var client = new NamedPipeClientStream(
            ".",
            PipeConstants.AgentPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);

        await client.ConnectAsync(_options.IpcTimeoutMs, ct);

        var timestamp = DateTimeOffset.UtcNow;
        var canonical = $"{command}:{payloadJson}:{timestamp.ToUnixTimeSeconds()}";
        var ipcReq = new IpcRequest(command, payloadJson, _signer.Sign(canonical), timestamp);

        await using var writer = new StreamWriter(client, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);

        await writer.WriteLineAsync(JsonSerializer.Serialize(ipcReq));
        var line = await reader.ReadLineAsync(ct)
                   ?? throw new IOException("Agent closed pipe without responding.");

        var ipcResp = JsonSerializer.Deserialize<IpcResponse>(line)
                      ?? throw new InvalidOperationException("Invalid IPC response JSON.");

        if (!ipcResp.Success)
        {
            throw new InvalidOperationException($"Agent IPC error: {ipcResp.Error}");
        }

        return ipcResp.PayloadJson;
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
