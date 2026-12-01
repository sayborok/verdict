#include "Driver.h"

// Registered altitude for open-source anti-cheat testing.
// Commercial releases MUST request an official altitude from Microsoft.
static UNICODE_STRING g_ObAltitude = RTL_CONSTANT_STRING(L"327540");

static OB_PREOP_CALLBACK_STATUS AcPreOperationCallback(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    // Never interfere with kernel-mode handles
    if (OperationInformation->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    ULONG protectedPid = (ULONG)InterlockedCompareExchange(&g_AcState.ProtectedPid, 0, 0);
    if (protectedPid == 0) {
        return OB_PREOP_SUCCESS;
    }

    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG agentPid = (ULONG)InterlockedCompareExchange(&g_AcState.AuthorizedAgentPid, 0, 0);

    // Allow System (PID 4), the game itself, and the authorized Verdict.Agent service
    if (callerPid <= 4 || callerPid == protectedPid || (agentPid != 0 && callerPid == agentPid)) {
        return OB_PREOP_SUCCESS;
    }

    ACCESS_MASK* desiredAccessPtr = NULL;
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        desiredAccessPtr = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        desiredAccessPtr = &OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
    } else {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->ObjectType == *PsProcessType) {
        PEPROCESS targetProcess = (PEPROCESS)OperationInformation->Object;
        ULONG targetPid = (ULONG)(ULONG_PTR)PsGetProcessId(targetProcess);

        if (targetPid == protectedPid) {
            const ACCESS_MASK blockedMask =
                AC_PROCESS_VM_READ |
                AC_PROCESS_VM_WRITE |
                AC_PROCESS_VM_OPERATION |
                AC_PROCESS_CREATE_THREAD;

            ACCESS_MASK original = *desiredAccessPtr;
            ACCESS_MASK stripped = original & blockedMask;
            if (stripped != 0) {
                *desiredAccessPtr &= ~blockedMask;
                InterlockedIncrement64(&g_AcState.BlockedHandleAttempts);

                AcPushEvent(
                    AC_EVENT_HANDLE_STRIPPED,
                    callerPid,
                    targetPid,
                    original,
                    stripped,
                    0,
                    "Process handle memory/injection rights stripped");
            }
        }
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        PETHREAD targetThread = (PETHREAD)OperationInformation->Object;
        ULONG targetPid = (ULONG)(ULONG_PTR)PsGetThreadProcessId(targetThread);

        if (targetPid == protectedPid) {
            const ACCESS_MASK blockedMask =
                AC_THREAD_SUSPEND_RESUME |
                AC_THREAD_SET_CONTEXT;

            ACCESS_MASK original = *desiredAccessPtr;
            ACCESS_MASK stripped = original & blockedMask;
            if (stripped != 0) {
                *desiredAccessPtr &= ~blockedMask;
                InterlockedIncrement64(&g_AcState.BlockedHandleAttempts);

                AcPushEvent(
                    AC_EVENT_HANDLE_STRIPPED,
                    callerPid,
                    targetPid,
                    original,
                    stripped,
                    0,
                    "Thread handle context/suspend rights stripped");
            }
        }
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS AcRegisterHandleProtection(VOID)
{
    OB_OPERATION_REGISTRATION opRegs[2] = { 0 };
    OB_CALLBACK_REGISTRATION cbReg = { 0 };

    opRegs[0].ObjectType = PsProcessType;
    opRegs[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[0].PreOperation = AcPreOperationCallback;

    opRegs[1].ObjectType = PsThreadType;
    opRegs[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[1].PreOperation = AcPreOperationCallback;

    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 2;
    cbReg.Altitude = g_ObAltitude;
    cbReg.RegistrationContext = NULL;
    cbReg.OperationRegistration = opRegs;

    NTSTATUS status = ObRegisterCallbacks(&cbReg, &g_AcState.ObCallbackHandle);
    if (NT_SUCCESS(status)) {
        g_AcState.HandleCallbackRegistered = TRUE;
    }

    return status;
}

VOID AcUnregisterHandleProtection(VOID)
{
    if (g_AcState.HandleCallbackRegistered && g_AcState.ObCallbackHandle != NULL) {
        ObUnRegisterCallbacks(g_AcState.ObCallbackHandle);
        g_AcState.ObCallbackHandle = NULL;
        g_AcState.HandleCallbackRegistered = FALSE;
    }
}
