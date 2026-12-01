using Verdict.Server.Models;
using Verdict.Server.Services;
using Verdict.Server.Storage;
using Verdict.Shared.Models;
using Verdict.Shared.Security;

var builder = WebApplication.CreateBuilder(args);

var securityOptions = builder.Configuration
    .GetSection("Verdict")
    .Get<ServerSecurityOptions>() ?? new ServerSecurityOptions();

builder.Services.AddSingleton(securityOptions);
builder.Services.AddSingleton(new MessageSigner(securityOptions.SharedAttestationSecret));
builder.Services.AddSingleton(new HwidMatchingEngine(securityOptions.HwidMatchThreshold));
builder.Services.AddSingleton<IBanRepository>(_ => new JsonFileBanRepository(securityOptions.BanStorePath));
builder.Services.AddSingleton<BanService>();
builder.Services.AddSingleton<SessionHeartbeatService>();

var app = builder.Build();

app.MapGet("/health", () => Results.Ok(new
{
    Status = "Healthy",
    Service = "Verdict.Server",
    Runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    TimestampUtc = DateTimeOffset.UtcNow
}));

var api = app.MapGroup("/api/v1");

// Session & Heartbeat endpoints
api.MapPost("/sessions/start", async (
    SessionStartRequest request,
    SessionHeartbeatService sessions,
    CancellationToken ct) =>
{
    var response = await sessions.StartSessionAsync(request, ct);
    return response.Allowed ? Results.Ok(response) : Results.Json(response, statusCode: StatusCodes.Status403Forbidden);
});

api.MapPost("/sessions/heartbeat", (
    HeartbeatRequest request,
    SessionHeartbeatService sessions) =>
{
    var response = sessions.ProcessHeartbeat(request);
    return response.Valid ? Results.Ok(response) : Results.Json(response, statusCode: StatusCodes.Status401Unauthorized);
});

// Telemetry & Violation reporting
api.MapPost("/telemetry/violations", async (
    ViolationReport report,
    SessionHeartbeatService sessions,
    CancellationToken ct) =>
{
    var response = await sessions.SubmitViolationAsync(report, ct);
    return Results.Ok(response);
});

api.MapGet("/telemetry/violations", (SessionHeartbeatService sessions) =>
    Results.Ok(sessions.GetRecentViolations()));

// HWID matching & Ban administration
api.MapPost("/hwid/evaluate", async (
    HardwareProfile profile,
    BanService banService,
    CancellationToken ct) =>
{
    var match = await banService.EvaluateHwidAsync(profile, ct);
    return Results.Ok(match);
});

api.MapGet("/admin/bans", async (BanService banService, CancellationToken ct) =>
    Results.Ok(await banService.ListBansAsync(ct)));

api.MapPost("/admin/bans", async (
    CreateBanRequest request,
    BanService banService,
    CancellationToken ct) =>
{
    var ban = await banService.CreateBanAsync(request, ct);
    return Results.Created($"/api/v1/admin/bans/{ban.BanId}", ban.ToDto());
});

api.MapPost("/admin/bans/{banId:guid}/revoke", async (
    Guid banId,
    RevokeBanRequest request,
    BanService banService,
    CancellationToken ct) =>
{
    var revoked = await banService.RevokeBanAsync(banId, request.Reason, ct);
    return revoked ? Results.Ok(new { BanId = banId, Revoked = true }) : Results.NotFound();
});

api.MapPost("/admin/ban-waves/execute", async (BanService banService, CancellationToken ct) =>
{
    var executedCount = await banService.ExecuteBanWaveAsync(ct);
    return Results.Ok(new { ExecutedBans = executedCount, ExecutedAtUtc = DateTimeOffset.UtcNow });
});

app.Run();

public sealed record RevokeBanRequest(string Reason);

// Required for WebApplicationFactory integration testing
public partial class Program;
