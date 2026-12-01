#include "Driver.h"

static VOID AcProcessNotifyCallback(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    // Clear protection automatically when the protected game process exits
    if (CreateInfo == NULL) {
        ULONG exitingPid = (ULONG)(ULONG_PTR)ProcessId;
        InterlockedCompareExchange(&g_AcState.ProtectedPid, 0, (LONG)exitingPid);
    }
}

static VOID AcThreadNotifyCallback(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ThreadId);

    if (!Create) {
        return;
    }

    ULONG protectedPid = (ULONG)InterlockedCompareExchange(&g_AcState.ProtectedPid, 0, 0);
    if (protectedPid == 0) {
        return;
    }

    ULONG targetPid = (ULONG)(ULONG_PTR)ProcessId;
    ULONG creatorPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();

    // Flag remote thread creation targeting the protected process
    if (targetPid == protectedPid && creatorPid != protectedPid && creatorPid > 4) {
        AcPushEvent(
            AC_EVENT_REMOTE_THREAD,
            creatorPid,
            targetPid,
            0,
            0,
            0,
            "Remote thread creation detected targeting protected process");
    }
}

static VOID AcImageLoadNotifyCallback(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo)
{
    ULONG protectedPid = (ULONG)InterlockedCompareExchange(&g_AcState.ProtectedPid, 0, 0);
    if (protectedPid == 0) {
        return;
    }

    ULONG targetPid = (ULONG)(ULONG_PTR)ProcessId;
    if (targetPid != protectedPid || ImageInfo == NULL) {
        return;
    }

    // Report non-system image loads into the protected game process for Agent signature audit
    if (FullImageName != NULL && FullImageName->Buffer != NULL) {
        ANSI_STRING ansiName = { 0 };
        if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&ansiName, FullImageName, TRUE))) {
            // Simple prefix filter to skip standard Windows system paths
            if (ansiName.Length > 0 &&
                strstr(ansiName.Buffer, "\\Windows\\System32\\") == NULL &&
                strstr(ansiName.Buffer, "\\Windows\\SysWOW64\\") == NULL) {
                AcPushEvent(
                    AC_EVENT_SUSPICIOUS_IMAGE,
                    targetPid,
                    targetPid,
                    0,
                    0,
                    (ULONGLONG)(ULONG_PTR)ImageInfo->ImageBase,
                    ansiName.Buffer);
            }
            RtlFreeAnsiString(&ansiName);
        }
    }
}

NTSTATUS AcRegisterSystemCallbacks(VOID)
{
    NTSTATUS status;

    status = PsSetCreateProcessNotifyRoutineEx(AcProcessNotifyCallback, FALSE);
    if (NT_SUCCESS(status)) {
        g_AcState.ProcessCallbackRegistered = TRUE;
    }

    status = PsSetCreateThreadNotifyRoutine(AcThreadNotifyCallback);
    if (NT_SUCCESS(status)) {
        g_AcState.ThreadCallbackRegistered = TRUE;
    }

    status = PsSetLoadImageNotifyRoutine(AcImageLoadNotifyCallback);
    if (NT_SUCCESS(status)) {
        g_AcState.ImageCallbackRegistered = TRUE;
    }

    return STATUS_SUCCESS;
}

VOID AcUnregisterSystemCallbacks(VOID)
{
    if (g_AcState.ImageCallbackRegistered) {
        PsRemoveLoadImageNotifyRoutine(AcImageLoadNotifyCallback);
        g_AcState.ImageCallbackRegistered = FALSE;
    }

    if (g_AcState.ThreadCallbackRegistered) {
        PsRemoveCreateThreadNotifyRoutine(AcThreadNotifyCallback);
        g_AcState.ThreadCallbackRegistered = FALSE;
    }

    if (g_AcState.ProcessCallbackRegistered) {
        PsSetCreateProcessNotifyRoutineEx(AcProcessNotifyCallback, TRUE);
        g_AcState.ProcessCallbackRegistered = FALSE;
    }
}
