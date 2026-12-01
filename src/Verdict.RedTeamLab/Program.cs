using System.Diagnostics;
using System.Runtime.InteropServices;

// Defensive verification harness ONLY.
// Strictly restricted to targeting "Verdict.DemoGame" to verify ObRegisterCallbacks handle stripping.
const string AllowedTargetProcessName = "Verdict.DemoGame";
const uint ProcessVmRead = 0x0010;
const uint ProcessVmWrite = 0x0020;
const uint ProcessVmOperation = 0x0008;

Console.WriteLine("=========================================================");
Console.WriteLine("  Verdict.RedTeamLab (Defensive Self-Test Harness)");
Console.WriteLine("=========================================================");

var targets = Process.GetProcessesByName(AllowedTargetProcessName);
if (targets.Length == 0)
{
    Console.WriteLine($"[!] Target '{AllowedTargetProcessName}' is not running.");
    Console.WriteLine("    Start Server -> Agent -> DemoGame first, then run this test harness.");
    return;
}

var target = targets[0];
Console.WriteLine($"[*] Found {AllowedTargetProcessName} (PID={target.Id}). Testing OpenProcess(VM_READ | VM_WRITE | VM_OPERATION)...");

var hProcess = NativeMethods.OpenProcess(ProcessVmRead | ProcessVmWrite | ProcessVmOperation, false, (uint)target.Id);
if (hProcess == nint.Zero)
{
    var err = Marshal.GetLastWin32Error();
    Console.WriteLine($"[+] PASS: OpenProcess denied (Win32 Error {err}).");
    return;
}

try
{
    var probe = new byte[16];
    var baseAddr = target.MainModule?.BaseAddress ?? nint.Zero;
    var readOk = NativeMethods.ReadProcessMemory(hProcess, baseAddr, probe, (nuint)probe.Length, out var bytesRead);

    if (!readOk || bytesRead == 0)
    {
        Console.WriteLine($"[+] PASS: Kernel driver stripped VM_READ access! ReadProcessMemory failed (Win32 Error {Marshal.GetLastWin32Error()}).");
    }
    else
    {
        Console.WriteLine($"[!] INFO: ReadProcessMemory succeeded ({bytesRead} bytes).");
        Console.WriteLine("    Expected in User-Mode Fallback mode; in Kernel Mode this means the driver is not active/protecting this PID.");
    }
}
finally
{
    NativeMethods.CloseHandle(hProcess);
}

internal static partial class NativeMethods
{
    [LibraryImport("kernel32.dll", SetLastError = true)]
    internal static partial nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nuint nSize,
        out nuint lpNumberOfBytesRead);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint hObject);
}
