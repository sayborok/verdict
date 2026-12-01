#include "Driver.h"

AC_GLOBAL_STATE g_AcState = { 0 };

// SDDL restricting device access strictly to SYSTEM and Built-in Administrators.
// Prevents unprivileged user processes from opening \\.\VerdictDrv.
static UNICODE_STRING g_DeviceSddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
// Custom GUID for IoCreateDeviceSecure
static const GUID g_AcDeviceClassGuid =
    { 0x8a4e91c2, 0x3b71, 0x4f0e, { 0x9c, 0x15, 0x62, 0xd4, 0xa8, 0x71, 0xe3, 0x09 } };

VOID AcPushEvent(
    _In_ ULONG EventType,
    _In_ ULONG SourcePid,
    _In_ ULONG TargetPid,
    _In_ ULONG DesiredAccess,
    _In_ ULONG StrippedAccess,
    _In_ ULONGLONG MemoryAddress,
    _In_z_ PCSTR Details)
{
    KIRQL oldIrql;
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    KeAcquireSpinLock(&g_AcState.EventQueueLock, &oldIrql);

    PAC_DRIVER_EVENT slot = &g_AcState.EventQueue[g_AcState.QueueTail];
    RtlZeroMemory(slot, sizeof(AC_DRIVER_EVENT));
    slot->EventType = EventType;
    slot->SourcePid = SourcePid;
    slot->TargetPid = TargetPid;
    slot->DesiredAccess = DesiredAccess;
    slot->StrippedAccess = StrippedAccess;
    slot->MemoryAddress = MemoryAddress;
    slot->TimestampFileTime = now.QuadPart;

    if (Details != NULL) {
        RtlStringCbCopyA(slot->Details, sizeof(slot->Details), Details);
    }

    g_AcState.QueueTail = (g_AcState.QueueTail + 1) % AC_EVENT_QUEUE_CAP;
    if (g_AcState.QueueCount == AC_EVENT_QUEUE_CAP) {
        // Drop oldest event when queue is full
        g_AcState.QueueHead = (g_AcState.QueueHead + 1) % AC_EVENT_QUEUE_CAP;
    } else {
        g_AcState.QueueCount++;
    }

    KeReleaseSpinLock(&g_AcState.EventQueueLock, oldIrql);
}

ULONG AcDrainEvents(
    _Out_writes_(MaxEvents) PAC_DRIVER_EVENT OutBuffer,
    _In_ ULONG MaxEvents)
{
    KIRQL oldIrql;
    ULONG drained = 0;

    KeAcquireSpinLock(&g_AcState.EventQueueLock, &oldIrql);

    while (drained < MaxEvents && g_AcState.QueueCount > 0) {
        RtlCopyMemory(
            &OutBuffer[drained],
            &g_AcState.EventQueue[g_AcState.QueueHead],
            sizeof(AC_DRIVER_EVENT));

        g_AcState.QueueHead = (g_AcState.QueueHead + 1) % AC_EVENT_QUEUE_CAP;
        g_AcState.QueueCount--;
        drained++;
    }

    KeReleaseSpinLock(&g_AcState.EventQueueLock, oldIrql);
    return drained;
}

static NTSTATUS AcDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

    if (stack->MajorFunction == IRP_MJ_CREATE) {
        // Track the authorized elevated agent PID when it opens the control device
        InterlockedExchange(&g_AcState.AuthorizedAgentPid, (LONG)(ULONG_PTR)PsGetCurrentProcessId());
    } else if (stack->MajorFunction == IRP_MJ_CLOSE) {
        ULONG closingPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        InterlockedCompareExchange(&g_AcState.AuthorizedAgentPid, 0, (LONG)closingPid);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS AcDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytesReturned = 0;

    switch (ioctl) {
    case IOCTL_AC_SET_PROTECTED_PID:
        if (buffer != NULL && inLen >= sizeof(AC_PROTECT_PID_REQUEST)) {
            PAC_PROTECT_PID_REQUEST req = (PAC_PROTECT_PID_REQUEST)buffer;
            InterlockedExchange(&g_AcState.ProtectedPid, (LONG)req->ProcessId);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_AC_CLEAR_PROTECTED:
        InterlockedExchange(&g_AcState.ProtectedPid, 0);
        status = STATUS_SUCCESS;
        break;

    case IOCTL_AC_GET_STATUS:
        if (buffer != NULL && outLen >= sizeof(AC_DRIVER_STATUS)) {
            PAC_DRIVER_STATUS outStatus = (PAC_DRIVER_STATUS)buffer;
            RtlZeroMemory(outStatus, sizeof(AC_DRIVER_STATUS));
            outStatus->VersionMajor = AC_VERSION_MAJOR;
            outStatus->VersionMinor = AC_VERSION_MINOR;
            outStatus->VersionPatch = AC_VERSION_PATCH;
            outStatus->ProtectedPid = (ULONG)InterlockedCompareExchange(&g_AcState.ProtectedPid, 0, 0);
            outStatus->HandleCallbackRegistered = g_AcState.HandleCallbackRegistered ? 1 : 0;
            outStatus->BlockedHandleAttempts = (ULONGLONG)InterlockedCompareExchange64(&g_AcState.BlockedHandleAttempts, 0, 0);
            bytesReturned = sizeof(AC_DRIVER_STATUS);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_AC_POLL_EVENTS:
        if (buffer != NULL && outLen >= sizeof(AC_DRIVER_EVENT)) {
            ULONG maxEvents = outLen / sizeof(AC_DRIVER_EVENT);
            ULONG count = AcDrainEvents((PAC_DRIVER_EVENT)buffer, maxEvents);
            bytesReturned = (ULONG_PTR)count * sizeof(AC_DRIVER_EVENT);
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_AC_QUERY_HWID:
        if (buffer != NULL && outLen >= sizeof(AC_HWID_RESPONSE)) {
            status = AcQueryHardwareIdentifiers((PAC_HWID_RESPONSE)buffer);
            if (NT_SUCCESS(status)) {
                bytesReturned = sizeof(AC_HWID_RESPONSE);
            }
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(AC_SYMBOLIC_LINK);

    AcUnregisterSystemCallbacks();
    AcUnregisterHandleProtection();

    IoDeleteSymbolicLink(&symLink);
    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }

    KdPrint(("[VerdictDrv] Unloaded cleanly.\n"));
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    // Enable NX non-paged pool opt-in (HVCI / Memory Integrity best practice)
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    KeInitializeSpinLock(&g_AcState.EventQueueLock);

    NTSTATUS status = AuxKlibInitialize();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    UNICODE_STRING deviceName = RTL_CONSTANT_STRING(AC_DEVICE_NAME);
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(AC_SYMBOLIC_LINK);

    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_DeviceSddl,
        &g_AcDeviceClassGuid,
        &g_AcState.DeviceObject);

    if (!NT_SUCCESS(status)) {
        KdPrint(("[VerdictDrv] IoCreateDeviceSecure failed: 0x%08X\n", status));
        return status;
    }

    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_AcState.DeviceObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = AcDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AcDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AcDispatchDeviceControl;
    DriverObject->DriverUnload = DriverUnload;

    status = AcRegisterHandleProtection();
    if (!NT_SUCCESS(status)) {
        // Non-fatal in dev builds without /INTEGRITYCHECK, still log clearly
        KdPrint(("[VerdictDrv] ObRegisterCallbacks failed: 0x%08X (ensure /INTEGRITYCHECK)\n", status));
    }

    status = AcRegisterSystemCallbacks();
    if (!NT_SUCCESS(status)) {
        KdPrint(("[VerdictDrv] System callback registration partial/failed: 0x%08X\n", status));
    }

    KdPrint(("[VerdictDrv] Initialized successfully (v%u.%u.%u).\n",
        AC_VERSION_MAJOR, AC_VERSION_MINOR, AC_VERSION_PATCH));
    return STATUS_SUCCESS;
}
