#pragma once

// Shared binary IOCTL protocol between Ring 0 driver (src/Driver)
// and Ring 3 .NET 10 Agent (src/Verdict.Agent/Bridge/RealKernelBridge.cs).

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

#define AC_VERSION_MAJOR 1
#define AC_VERSION_MINOR 0
#define AC_VERSION_PATCH 0

#define AC_DEVICE_NAME      L"\\Device\\VerdictDrv"
#define AC_SYMBOLIC_LINK    L"\\DosDevices\\VerdictDrv"

// Must stay strictly synchronized with src/Verdict.Shared/Constants/DriverIoctlCodes.cs
#define IOCTL_AC_SET_PROTECTED_PID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_AC_CLEAR_PROTECTED    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_AC_GET_STATUS         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_AC_POLL_EVENTS        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_AC_QUERY_HWID         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_ACCESS)

#define AC_EVENT_NONE               0
#define AC_EVENT_HANDLE_STRIPPED    1
#define AC_EVENT_REMOTE_THREAD      2
#define AC_EVENT_SUSPICIOUS_IMAGE   3
#define AC_EVENT_UNBACKED_MEMORY    4
#define AC_EVENT_HEARTBEAT          5

#pragma pack(push, 1)

typedef struct _AC_PROTECT_PID_REQUEST {
    ULONG ProcessId;
} AC_PROTECT_PID_REQUEST, *PAC_PROTECT_PID_REQUEST;

typedef struct _AC_DRIVER_STATUS {
    ULONG VersionMajor;
    ULONG VersionMinor;
    ULONG VersionPatch;
    ULONG ProtectedPid;
    UCHAR HandleCallbackRegistered;
    ULONGLONG BlockedHandleAttempts;
} AC_DRIVER_STATUS, *PAC_DRIVER_STATUS;

typedef struct _AC_DRIVER_EVENT {
    ULONG EventType;
    ULONG SourcePid;
    ULONG TargetPid;
    ULONG DesiredAccess;
    ULONG StrippedAccess;
    ULONGLONG MemoryAddress;
    LONGLONG TimestampFileTime;
    CHAR Details[128];
} AC_DRIVER_EVENT, *PAC_DRIVER_EVENT;

typedef struct _AC_HWID_RESPONSE {
    CHAR SmbiosUuid[64];
    CHAR MotherboardSerial[64];
    CHAR DiskSerial[64];
} AC_HWID_RESPONSE, *PAC_HWID_RESPONSE;

#pragma pack(pop)
