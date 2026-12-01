using Verdict.ClientSdk;

Console.WriteLine("==============================================");
Console.WriteLine("  Verdict.DemoGame (Protected Target)");
Console.WriteLine($"  PID: {Environment.ProcessId}");
Console.WriteLine("==============================================");

var playerId = args.Length > 0 ? args[0] : "player_demo_01";
var serverUrl = Environment.GetEnvironmentVariable("VERDICT_SERVER_URL") ?? "http://localhost:5290";
var sharedSecret = Environment.GetEnvironmentVariable("VERDICT_SHARED_SECRET")
                   ?? "DEV_ONLY_REPLACE_WITH_ENV_VAR_SECRET_KEY_2026!";

using var client = new AntiCheatClient(new AntiCheatClientOptions(
    new Uri(serverUrl),
    sharedSecret,
    GameVersion: "1.0.0-demo"));

client.ViolationDetected += v =>
    Console.WriteLine($"[!] VIOLATION DETECTED: [{v.Severity}] {v.Type} - {v.Summary}");

client.SessionTerminated += reason =>
    Console.WriteLine($"[X] SESSION TERMINATED BY SERVER: {reason}");

try
{
    Console.WriteLine($"[*] Connecting to local Agent and Verdict.Server ({serverUrl})...");
    var start = await client.StartProtectedSessionAsync(playerId);

    if (!start.Allowed)
    {
        Console.WriteLine($"[X] Access denied! Reason: {start.DenialReason} (BanId={start.ActiveBanId})");
        return;
    }

    Console.WriteLine($"[+] Protected session started! SessionId={start.SessionId}");
    Console.WriteLine("[+] Entering game loop (heartbeats + periodic scans). Press Ctrl+C to exit.");

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cts.Cancel();
    };

    var tick = 0;
    while (!cts.IsCancellationRequested)
    {
        tick++;
        var hb = await client.SendHeartbeatAsync(cts.Token);
        Console.WriteLine($"[Heartbeat #{tick}] Valid={hb.Valid} ShouldTerminate={hb.ShouldTerminate}");

        if (hb.ShouldTerminate)
        {
            break;
        }

        var findings = await client.TriggerScanAndReportAsync(cts.Token);
        if (findings.Count == 0)
        {
            Console.WriteLine($"[Scan #{tick}] Clean.");
        }

        await Task.Delay(TimeSpan.FromSeconds(Math.Min(start.HeartbeatIntervalSeconds, 5)), cts.Token);
    }

    await client.StopProtectionAsync();
}
catch (OperationCanceledException)
{
    await client.StopProtectionAsync();
}
catch (Exception ex)
{
    Console.WriteLine($"[!] DemoGame error: {ex.Message}");
    Console.WriteLine("    Make sure Verdict.Server and Verdict.Agent are running first.");
}
