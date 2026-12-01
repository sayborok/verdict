using System.Runtime.InteropServices;
using System.Text;
using Verdict.Shared.Constants;
using Verdict.Shared.Models;
using Microsoft.Win32.SafeHandles;

namespace Verdict.Agent.Bridge;

/// <summary>
/// Communicates directly with the Verdict Ring 0 driver (\\.\VerdictDrv)
/// via Win32 DeviceIoControl using binary layouts synchronized with src/Driver/SharedProtocol.h.
/// </summary>
public sealed partial class RealKernelBridge : IKernelBridge
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint OpenExisting = 3;
    private const uint FileAttributeNormal = 0x80;

    private SafeFileHandle? _deviceHandle;

    public bool IsKernelModeConnected => _deviceHandle is { IsInvalid: false, IsClosed: false };

    public bool TryConnect()
    {
        if (IsKernelModeConnected)
        {
            return true;
        }

        var handle = CreateFileW(
            DriverIoctlCodes.DeviceSymbolicLink,
            GenericRead | GenericWrite,
            0,
            nint.Zero,
            OpenExisting,
            FileAttributeNormal,
            nint.Zero);

        if (handle.IsInvalid)
        {
            handle.Dispose();
            return false;
        }

        _deviceHandle = handle;
        return true;
    }

    public unsafe bool SetProtectedProcess(uint processId)
    {
        if (!IsKernelModeConnected)
        {
            return false;
        }

        var request = new NativeProtectPidRequest { ProcessId = processId };
        return DeviceIoControl(
            _deviceHandle!,
            DriverIoctlCodes.SetProtectedPid,
            &request,
            (uint)sizeof(NativeProtectPidRequest),
            null,
            0,
            out _,
            nint.Zero);
    }

    public unsafe bool ClearProtectedProcess()
    {
        if (!IsKernelModeConnected)
        {
            return false;
        }

        return DeviceIoControl(
            _deviceHandle!,
            DriverIoctlCodes.ClearProtectedPid,
            null,
            0,
            null,
            0,
            out _,
            nint.Zero);
    }

    public unsafe DriverProtectionStatus GetStatus()
    {
        if (!IsKernelModeConnected)
        {
            return new DriverProtectionStatus(false, false, 0, "disconnected", 0, DateTimeOffset.UtcNow);
        }

        var status = new NativeDriverStatus();
        var ok = DeviceIoControl(
            _deviceHandle!,
            DriverIoctlCodes.GetStatus,
            null,
            0,
            &status,
            (uint)sizeof(NativeDriverStatus),
            out _,
            nint.Zero);

        if (!ok)
        {
            return new DriverProtectionStatus(false, false, 0, "ioctl-error", 0, DateTimeOffset.UtcNow);
        }

        return new DriverProtectionStatus(
            IsKernelModeActive: true,
            IsHandleProtectionEnabled: status.HandleCallbackRegistered != 0,
            ProtectedProcessId: status.ProtectedPid,
            DriverVersion: $"{status.VersionMajor}.{status.VersionMinor}.{status.VersionPatch}",
            TotalBlockedHandleAttempts: status.BlockedHandleAttempts,
            ReportedAtUtc: DateTimeOffset.UtcNow);
    }

    public unsafe IReadOnlyList<DriverEvent> PollEvents()
    {
        if (!IsKernelModeConnected)
        {
            return [];
        }

        const int maxEvents = 32;
        var buffer = new NativeDriverEvent[maxEvents];
        uint bytesReturned;

        fixed (NativeDriverEvent* pBuf = buffer)
        {
            var ok = DeviceIoControl(
                _deviceHandle!,
                DriverIoctlCodes.PollEvents,
                null,
                0,
                pBuf,
                (uint)(sizeof(NativeDriverEvent) * maxEvents),
                out bytesReturned,
                nint.Zero);

            if (!ok || bytesReturned == 0)
            {
                return [];
            }
        }

        var count = (int)(bytesReturned / (uint)sizeof(NativeDriverEvent));
        var results = new List<DriverEvent>(count);

        for (var i = 0; i < count; i++)
        {
            var evt = buffer[i];
            var details = Encoding.ASCII.GetString(MemoryMarshal.CreateReadOnlySpan(ref evt.Details[0], 128)).TrimEnd('\0');
            var timestamp = evt.TimestampFileTime > 0
                ? DateTimeOffset.FromFileTime(evt.TimestampFileTime)
                : DateTimeOffset.UtcNow;

            results.Add(new DriverEvent(
                EventType: (DriverEventType)evt.EventType,
                SourceProcessId: evt.SourcePid,
                TargetProcessId: evt.TargetPid,
                DesiredAccess: evt.DesiredAccess,
                StrippedAccess: evt.StrippedAccess,
                MemoryAddress: evt.MemoryAddress,
                Details: details,
                TimestampUtc: timestamp));
        }

        return results;
    }

    public unsafe IReadOnlyList<(HardwareComponentType Type, string RawValue)> QueryKernelHardwareIds()
    {
        if (!IsKernelModeConnected)
        {
            return [];
        }

        var hwid = new NativeHardwareIdResponse();
        var ok = DeviceIoControl(
            _deviceHandle!,
            DriverIoctlCodes.QueryHardwareId,
            null,
            0,
            &hwid,
            (uint)sizeof(NativeHardwareIdResponse),
            out _,
            nint.Zero);

        if (!ok)
        {
            return [];
        }

        var list = new List<(HardwareComponentType, string)>();
        AddIfPresent(list, HardwareComponentType.SmbiosSystemUuid, hwid.SmbiosUuid, 64);
        AddIfPresent(list, HardwareComponentType.MotherboardSerial, hwid.MotherboardSerial, 64);
        AddIfPresent(list, HardwareComponentType.SystemDiskSerial, hwid.DiskSerial, 64);
        return list;
    }

    private static unsafe void AddIfPresent(
        List<(HardwareComponentType, string)> list,
        HardwareComponentType type,
        byte* buffer,
        int maxLen)
    {
        var value = Encoding.ASCII.GetString(new ReadOnlySpan<byte>(buffer, maxLen)).TrimEnd('\0').Trim();
        if (!string.IsNullOrWhiteSpace(value))
        {
            list.Add((type, value));
        }
    }

    public void Dispose()
    {
        _deviceHandle?.Dispose();
        _deviceHandle = null;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct NativeProtectPidRequest
    {
        public uint ProcessId;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct NativeDriverStatus
    {
        public uint VersionMajor;
        public uint VersionMinor;
        public uint VersionPatch;
        public uint ProtectedPid;
        public byte HandleCallbackRegistered;
        public ulong BlockedHandleAttempts;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private unsafe struct NativeDriverEvent
    {
        public uint EventType;
        public uint SourcePid;
        public uint TargetPid;
        public uint DesiredAccess;
        public uint StrippedAccess;
        public ulong MemoryAddress;
        public long TimestampFileTime;
        public fixed byte Details[128];
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private unsafe struct NativeHardwareIdResponse
    {
        public fixed byte SmbiosUuid[64];
        public fixed byte MotherboardSerial[64];
        public fixed byte DiskSerial[64];
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        void* lpInBuffer,
        uint nInBufferSize,
        void* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);
}
