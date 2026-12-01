using Verdict.Agent.Bridge;
using Verdict.Agent.Hardware;
using Verdict.Agent.Scanners;
using Verdict.Agent.Services;
using Verdict.Shared.Security;

Console.WriteLine("==============================================");
Console.WriteLine("  Verdict.Agent (.NET 10 Hybrid Agent)");
Console.WriteLine("==============================================");

var deploymentSalt = Environment.GetEnvironmentVariable("VERDICT_HWID_SALT")
                     ?? "DEV_HWID_DEPLOYMENT_SALT_CHANGE_IN_PROD";
var sharedSecret = Environment.GetEnvironmentVariable("VERDICT_SHARED_SECRET")
                   ?? "DEV_ONLY_REPLACE_WITH_ENV_VAR_SECRET_KEY_2026!";

IKernelBridge bridge = new RealKernelBridge();
if (bridge.TryConnect())
{
    Console.WriteLine("[+] Connected to Ring 0 Kernel Driver (\\\\.\\VerdictDrv).");
}
else
{
    bridge.Dispose();
    bridge = new UserModeFallbackBridge();
    Console.WriteLine("[!] Kernel driver not loaded. Running in User-Mode Fallback Mode.");
}

var hasher = new HwidHasher(deploymentSalt);
var collector = new WindowsHwidCollector(hasher, bridge);
var scanners = new ISecurityScanner[]
{
    new DriverBlacklistScanner(flagTestSigning: false),
    new MemoryIntegrityScanner(),
    new ModuleIntegrityScanner(),
    new OverlayScanner()
};

var signer = new MessageSigner(sharedSecret);
using var engine = new AgentEngine(bridge, collector, scanners, signer);

var profile = engine.CollectHardwareProfile();
Console.WriteLine($"[+] Local Composite HWID : {profile.CompositeHwid[..24]}... ({profile.Components.Count} components, KernelAttested={profile.IsKernelAttested})");
Console.WriteLine($"[+] Listening on Named Pipe: \\\\.\\pipe\\Verdict.Agent.Ipc.v1");
Console.WriteLine("[+] Press Ctrl+C to stop the agent.");

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

await engine.RunNamedPipeServerAsync(cts.Token);
Console.WriteLine("[+] Agent stopped gracefully.");
