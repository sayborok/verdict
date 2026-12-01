using Verdict.Agent.Scanners;
using Verdict.Server.Models;
using Verdict.Server.Services;
using Verdict.Server.Storage;
using Verdict.Shared.Models;
using Verdict.Shared.Security;
using Xunit;

namespace Verdict.UnitTests;

public sealed class HwidAndSecurityTests
{
    private readonly HwidHasher _hasher = new("UNIT_TEST_DEPLOYMENT_SALT_2026");

    private HardwareProfile CreateSampleProfile(
        string tpm = "TPM-EK-99887766",
        string smbios = "550E8400-E29B-41D4-A716-446655440000",
        string board = "MB-ASUS-Z790-12345",
        string disk = "NVME-SAMSUNG-990PRO-5555",
        string gpu = "PCI\\VEN_10DE&DEV_2684",
        string mac = "A4BB6D112233",
        bool fromKernel = true)
    {
        return _hasher.BuildProfile(
        [
            (HardwareComponentType.TpmEndorsementKey, tpm, false),
            (HardwareComponentType.SmbiosSystemUuid, smbios, fromKernel),
            (HardwareComponentType.MotherboardSerial, board, fromKernel),
            (HardwareComponentType.SystemDiskSerial, disk, fromKernel),
            (HardwareComponentType.GpuPciIdentifier, gpu, false),
            (HardwareComponentType.PermanentMacAddress, mac, false)
        ]);
    }

    [Fact]
    public void HwidHasher_FiltersGenericOemPlaceholders()
    {
        var profile = _hasher.BuildProfile(
        [
            (HardwareComponentType.MotherboardSerial, "To Be Filled By O.E.M.", true),
            (HardwareComponentType.SmbiosSystemUuid, "00000000-0000-0000-0000-000000000000", true),
            (HardwareComponentType.SystemDiskSerial, "REAL-NVME-SERIAL-9981", true)
        ]);

        Assert.Single(profile.Components);
        Assert.Equal(HardwareComponentType.SystemDiskSerial, profile.Components[0].Type);
        Assert.DoesNotContain("REAL-NVME-SERIAL-9981", profile.CompositeHwid, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void HwidMatchingEngine_CatchesPartialSpoofBanEvasion()
    {
        var originalProfile = CreateSampleProfile();
        // Cheater spoofs Disk Serial and MAC address, keeping TPM, SMBIOS, Board, GPU unchanged
        var spoofedProfile = CreateSampleProfile(
            disk: "SPOOFED-DISK-999999",
            mac: "DEADBEEF0001");

        var ban = new BanEntity
        {
            PlayerId = "cheater_acc_1",
            CompositeHwid = originalProfile.CompositeHwid,
            HardwareComponents = originalProfile.Components.ToList(),
            Reason = "ManualMappedModule",
            ViolationType = ViolationType.ManualMappedModule,
            Status = BanStatus.Active
        };

        var engine = new HwidMatchingEngine(matchThreshold: 60);
        var match = engine.Evaluate(spoofedProfile, [ban]);

        Assert.True(match.IsMatch);
        Assert.Equal(ban.BanId, match.MatchedBanId);
        Assert.True(match.MatchedScore >= 60);
    }

    [Fact]
    public void HwidMatchingEngine_DoesNotFalsePositiveOnDifferentMachine()
    {
        var bannedMachine = CreateSampleProfile();
        var innocentMachine = CreateSampleProfile(
            tpm: "TPM-EK-DIFFERENT-111",
            smbios: "11111111-2222-3333-4444-555555555555",
            board: "MB-MSI-B650-98765",
            disk: "NVME-WD-BLACK-0001",
            // Even if they own the exact same GPU model PCI ID
            gpu: "PCI\\VEN_10DE&DEV_2684",
            mac: "102030405060");

        var ban = new BanEntity
        {
            PlayerId = "cheater_acc_1",
            CompositeHwid = bannedMachine.CompositeHwid,
            HardwareComponents = bannedMachine.Components.ToList(),
            Reason = "Tampering",
            ViolationType = ViolationType.CodeSectionTampering,
            Status = BanStatus.Active
        };

        var engine = new HwidMatchingEngine(matchThreshold: 60);
        var match = engine.Evaluate(innocentMachine, [ban]);

        Assert.False(match.IsMatch);
        Assert.True(match.MatchedScore < 60);
    }

    [Fact]
    public async Task BanService_BanWaveQueuesThenEnforcesAndDetectsEvasion()
    {
        var repo = new InMemoryBanRepository();
        var banService = new BanService(repo, new HwidMatchingEngine(60));
        var hwid = CreateSampleProfile();

        // Queue ban in pending wave
        var pending = await banService.CreateBanAsync(new CreateBanRequest(
            PlayerId: "wave_target",
            Reason: "UnbackedExecutableMemory",
            ViolationType: ViolationType.UnbackedExecutableMemory,
            HardwareProfile: hwid,
            QueueForBanWave: true));

        Assert.Equal(BanStatus.PendingWave, pending.Status);
        // Should still be allowed until wave executes
        Assert.Null(await banService.CheckAccessAsync("wave_target", hwid));

        // Execute ban wave
        var count = await banService.ExecuteBanWaveAsync();
        Assert.Equal(1, count);

        // Original account is now blocked
        var blocked = await banService.CheckAccessAsync("wave_target", hwid);
        Assert.NotNull(blocked);
        Assert.Equal(pending.BanId, blocked!.BanId);

        // New alt account on same PC triggers automatic HWID Ban Evasion ban
        var altBlocked = await banService.CheckAccessAsync("alt_evader_account", hwid);
        Assert.NotNull(altBlocked);
        Assert.True(altBlocked!.IsBanEvasionDerived);
        Assert.Equal(pending.BanId, altBlocked.ParentBanId);
    }

    [Fact]
    public async Task SessionHeartbeatService_VerifiesChallengeAndRejectsTamperedSignature()
    {
        var repo = new InMemoryBanRepository();
        var banService = new BanService(repo, new HwidMatchingEngine(60));
        var signer = new MessageSigner("TEST_SECRET_KEY_FOR_HEARTBEAT!");
        var options = new ServerSecurityOptions { HeartbeatIntervalSeconds = 15, HeartbeatGraceSeconds = 30 };
        var service = new SessionHeartbeatService(banService, signer, options);

        var status = new DriverProtectionStatus(true, true, 4242, "1.0.0", 0, DateTimeOffset.UtcNow);
        var start = await service.StartSessionAsync(new SessionStartRequest(
            PlayerId: "legit_player",
            GameVersion: "1.0.0",
            HardwareProfile: CreateSampleProfile(),
            ProtectionStatus: status,
            ClientNonce: MessageSigner.GenerateNonce()));

        Assert.True(start.Allowed);
        Assert.NotNull(start.SessionId);
        Assert.NotNull(start.InitialChallengeNonce);

        // Valid signed heartbeat succeeds and rotates challenge nonce
        var validSig = signer.SignHeartbeatChallenge(start.SessionId!.Value, start.InitialChallengeNonce!, true, 4242);
        var hb1 = service.ProcessHeartbeat(new HeartbeatRequest(
            start.SessionId.Value,
            start.InitialChallengeNonce!,
            validSig,
            status,
            4,
            DateTimeOffset.UtcNow));

        Assert.True(hb1.Valid);
        Assert.False(hb1.ShouldTerminate);
        Assert.NotNull(hb1.NextChallenge);
        Assert.NotEqual(start.InitialChallengeNonce, hb1.NextChallenge!.ChallengeNonce);

        // Tampered heartbeat signature terminates the session
        var hb2 = service.ProcessHeartbeat(new HeartbeatRequest(
            start.SessionId.Value,
            hb1.NextChallenge.ChallengeNonce,
            "deadbeef_tampered_signature",
            status,
            4,
            DateTimeOffset.UtcNow));

        Assert.False(hb2.Valid);
        Assert.True(hb2.ShouldTerminate);
    }

    [Fact]
    public void DriverBlacklistScanner_FlagsKnownVulnerableDrivers()
    {
        var scanner = new DriverBlacklistScanner();
        var ctx = new ScanContext(Guid.NewGuid(), "player_1", 1234);

        var findings = scanner.EvaluateDriverNames(
            ["ntoskrnl.exe", "hal.dll", "iqvw64e.sys", "dbutil_2_3.sys"],
            ctx);

        Assert.Equal(2, findings.Count);
        Assert.All(findings, f => Assert.Equal(ViolationType.VulnerableDriverDetected, f.Type));
    }
}
