#pragma once

#include <ntddk.h>
#include <wdmsec.h>
#include <aux_klib.h>
#include <ntstrsafe.h>
#include "SharedProtocol.h"

#define AC_POOL_TAG         'rDcA' // 'AcDr'
#define AC_EVENT_QUEUE_CAP  128

// Standard process/thread access masks we strip from unauthorized callers
#define AC_PROCESS_VM_OPERATION     0x0008
#define AC_PROCESS_VM_READ          0x0010
#define AC_PROCESS_VM_WRITE         0x0020
#define AC_PROCESS_CREATE_THREAD    0x0002
#define AC_THREAD_SUSPEND_RESUME    0x0002
#define AC_THREAD_SET_CONTEXT       0x0010

typedef struct _AC_GLOBAL_STATE {
    PDEVICE_OBJECT DeviceObject;
    PVOID ObCallbackHandle;
    BOOLEAN HandleCallbackRegistered;
    BOOLEAN ProcessCallbackRegistered;
    BOOLEAN ThreadCallbackRegistered;
    BOOLEAN ImageCallbackRegistered;

    volatile LONG ProtectedPid;
    volatile LONG AuthorizedAgentPid;
    volatile LONG64 BlockedHandleAttempts;

    KSPIN_LOCK EventQueueLock;
    AC_DRIVER_EVENT EventQueue[AC_EVENT_QUEUE_CAP];
    ULONG QueueHead;
    ULONG QueueTail;
    ULONG QueueCount;
} AC_GLOBAL_STATE, *PAC_GLOBAL_STATE;

extern AC_GLOBAL_STATE g_AcState;

// Telemetry ring buffer
VOID AcPushEvent(
    _In_ ULONG EventType,
    _In_ ULONG SourcePid,
    _In_ ULONG TargetPid,
    _In_ ULONG DesiredAccess,
    _In_ ULONG StrippedAccess,
    _In_ ULONGLONG MemoryAddress,
    _In_z_ PCSTR Details);

ULONG AcDrainEvents(
    _Out_writes_(MaxEvents) PAC_DRIVER_EVENT OutBuffer,
    _In_ ULONG MaxEvents);

// Process & Handle Protection (ObRegisterCallbacks)
NTSTATUS AcRegisterHandleProtection(VOID);
VOID AcUnregisterHandleProtection(VOID);

// Process / Thread / Image Callbacks
NTSTATUS AcRegisterSystemCallbacks(VOID);
VOID AcUnregisterSystemCallbacks(VOID);

// Ring 0 Hardware Identification (SMBIOS)
NTSTATUS AcQueryHardwareIdentifiers(_Out_ PAC_HWID_RESPONSE Response);
