namespace Verdict.Shared.Constants;

/// <summary>
/// IOCTL control codes synchronized with src/Driver/SharedProtocol.h.
/// </summary>
public static class DriverIoctlCodes
{
    public const string DeviceSymbolicLink = @"\\.\VerdictDrv";

    // FILE_DEVICE_UNKNOWN (0x00000022), METHOD_BUFFERED (0), FILE_ANY_ACCESS (0) / FILE_READ_ACCESS / FILE_WRITE_ACCESS
    private const uint FileDeviceUnknown = 0x00000022;
    private const uint MethodBuffered = 0;
    private const uint FileReadAccess = 1;
    private const uint FileWriteAccess = 2;

    private static uint CtlCode(uint deviceType, uint function, uint method, uint access)
        => (deviceType << 16) | (access << 14) | (function << 2) | method;

    public static readonly uint SetProtectedPid =
        CtlCode(FileDeviceUnknown, 0x801, MethodBuffered, FileReadAccess | FileWriteAccess);

    public static readonly uint ClearProtectedPid =
        CtlCode(FileDeviceUnknown, 0x802, MethodBuffered, FileReadAccess | FileWriteAccess);

    public static readonly uint GetStatus =
        CtlCode(FileDeviceUnknown, 0x803, MethodBuffered, FileReadAccess);

    public static readonly uint PollEvents =
        CtlCode(FileDeviceUnknown, 0x804, MethodBuffered, FileReadAccess);

    public static readonly uint QueryHardwareId =
        CtlCode(FileDeviceUnknown, 0x805, MethodBuffered, FileReadAccess);
}

public static class PipeConstants
{
    public const string AgentPipeName = "Verdict.Agent.Ipc.v1";

    public const string CmdGetStatus = "GET_STATUS";
    public const string CmdGetHwid = "GET_HWID";
    public const string CmdProtectProcess = "PROTECT_PROCESS";
    public const string CmdRunScan = "RUN_SCAN";
    public const string CmdStopProtection = "STOP_PROTECTION";
}
