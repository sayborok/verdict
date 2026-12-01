# Kernel Driver Development & VM Setup

Notes for compiling `src/Driver/VerdictDrv.vcxproj` and testing it safely inside a Windows VM.

## Build Machine Prerequisites

- Visual Studio 2022 or newer with the **Desktop development with C++** workload and **MSVC x64 Spectre-mitigated libraries**
- Windows SDK (10.0.22621+ or 10.0.26100+)
- Windows Driver Kit (WDK) matching your installed Windows SDK version
- .NET 10 SDK

## Building the Driver

Open a Developer PowerShell for Visual Studio and run:

```powershell
msbuild src\Driver\VerdictDrv.vcxproj /p:Configuration=Release /p:Platform=x64
```

`/INTEGRITYCHECK` is already enabled in the `.vcxproj` (required by Windows before `ObRegisterCallbacks` will succeed).

## Loading and Testing in a VM

1. Enable test signing on the VM (`bcdedit /set testsigning on`), reboot, and sign `VerdictDrv.sys` as described in [driver-signing.md](driver-signing.md).
2. Copy `VerdictDrv.sys` into the VM (for example `C:\Verdict\VerdictDrv.sys`).
3. Register and start the kernel service from an elevated shell:
   ```powershell
   sc.exe create VerdictDrv type= kernel start= demand binPath= "C:\Verdict\VerdictDrv.sys"
   sc.exe start VerdictDrv
   ```
4. Turn on Driver Verifier to catch pool leaks, IRQL mistakes, or HVCI violations early:
   ```powershell
   verifier /standard /driver VerdictDrv.sys
   ```
5. Start `Verdict.Server`, run `Verdict.Agent` as Administrator (it should print `Connected to Ring 0 Kernel Driver`), start `Verdict.DemoGame`, and run `Verdict.RedTeamLab` to confirm `ReadProcessMemory` is blocked.
6. Tear down cleanly after testing:
   ```powershell
   sc.exe stop VerdictDrv
   sc.exe delete VerdictDrv
   ```
