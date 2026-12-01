# Verdict

Hybrid open-source anti-cheat for Windows x64 built with **C# (.NET 10)** and a small **WDK kernel driver**.

Windows does not run the .NET runtime in Ring 0, so Verdict splits the work cleanly: a minimal C driver handles `ObRegisterCallbacks`, process/thread/image notifications, and SMBIOS queries, while everything else—user-mode scanners, named-pipe IPC, HWID hashing, heartbeat attestation, and the ban backend—is written in .NET 10.

If the driver isn't loaded (no WDK installed, or running on a normal dev box without test signing), the agent drops into user-mode fallback automatically so you can still build, run, and test the full .NET stack.

## Architecture

```text
Game Process (C# / Unity / Godot / NativeAOT C++)
   │
   ├─► Verdict.ClientSdk ──(Signed Named Pipe)──► Verdict.Agent (.NET 10)
   │                                                   │
   │                                       ┌───────────┴────────────┐
   │                                       ▼                        ▼
   │                            VerdictDrv.sys (Ring 0)      User-Mode Scanners
   │                            - ObRegisterCallbacks        - Unbacked RWX / PE check
   │                            - Remote thread monitor      - Main module hash check
   │                            - Image load monitor         - BYOVD driver blacklist
   │                            - SMBIOS HWID query          - WinVerifyTrust / Overlays
   │                                       │
   └───────────────────────────────────────┴──(HTTP + Rotating Nonce)──► Verdict.Server (.NET 10)
                                                                          - Weighted HWID matcher
                                                                          - Instant & wave bans
                                                                          - Ban evasion linking
```

## What's Included

- **`src/Driver`** (`VerdictDrv.sys`) — WDM kernel driver in C. Strips `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`, `THREAD_SET_CONTEXT`, and `THREAD_SUSPEND_RESUME` on handles opened against the protected game PID. Built with `/INTEGRITYCHECK`, `POOL_NX_OPTIN`, `ExAllocatePool2`, and an SDDL ACL limiting device access to `SYSTEM` and `Administrators`.
- **`src/Verdict.Agent`** — Local agent bridging `\\.\VerdictDrv` over `DeviceIoControl` (with `UserModeFallbackBridge` when no driver is present). Runs memory integrity checks, Authenticode verification (`WinVerifyTrust`), BYOVD driver checks, and overlay window scans.
- **`src/Verdict.ClientSdk`** — Client library for .NET games, plus `[UnmanagedCallersOnly]` C-ABI exports in `NativeExports.cs` if you want to publish a NativeAOT DLL for C++ / Unreal / Godot.
- **`src/Verdict.Server`** — ASP.NET Core (.NET 10) backend. Handles rotating challenge-response heartbeats, HMAC-SHA256 HWID profiles, weighted fuzzy matching to catch partial spoofers, instant bans, and queued ban waves.
- **`src/Verdict.DemoGame`** & **`src/Verdict.RedTeamLab`** — Sample target process and a locked-down local self-test harness (only targets `Verdict.DemoGame`) to verify handle stripping.
- **`tests/Verdict.UnitTests`** — xUnit tests covering HWID placeholder filtering, fuzzy matching, ban evasion, ban waves, heartbeat verification, and driver blacklisting.

## Quick Start

Requires the .NET 10 runtime/SDK on Windows.

```powershell
git clone https://github.com/sayborok/verdict.git
cd verdict

dotnet test Verdict.sln
```

Run the local stack across three terminals:

```powershell
# Terminal 1 - Ban & HWID backend (http://localhost:5290)
dotnet run --project src/Verdict.Server

# Terminal 2 - Local agent (auto-connects to VerdictDrv if loaded, otherwise user-mode fallback)
dotnet run --project src/Verdict.Agent

# Terminal 3 - Protected demo game
dotnet run --project src/Verdict.DemoGame -- player_01
```

Optionally run the self-test harness in a fourth terminal to verify `OpenProcess` / `ReadProcessMemory` behavior against `Verdict.DemoGame`:

```powershell
dotnet run --project src/Verdict.RedTeamLab
```

## Configuration

Set these environment variables before deploying anywhere outside local dev:

| Variable | Used By | Purpose |
| :--- | :--- | :--- |
| `VERDICT_SHARED_SECRET` | Agent, DemoGame, Server | HMAC key for IPC and heartbeat attestation |
| `VERDICT_HWID_SALT` | Agent | Deployment salt for one-way hardware component hashing |
| `VERDICT_SERVER_URL` | DemoGame / SDK | Base URL for `Verdict.Server` (default `http://localhost:5290`) |

Raw hardware serials are hashed locally with `HMAC-SHA256` before leaving the client, and generic OEM placeholders (`To Be Filled By O.E.M.`, `00000000-...`, etc.) are dropped so they don't cause false HWID collisions.

## Kernel Driver & Signing

- Building and testing `VerdictDrv.sys` in a VM: [docs/kernel-dev-setup.md](docs/kernel-dev-setup.md)
- How signing works for open-source/indie deployments (test signing vs. BYOS EV Attestation): [docs/driver-signing.md](docs/driver-signing.md)

## Disclaimer

This repository is strictly for defensive game protection and security research on software you own or have permission to test. See [SECURITY.md](SECURITY.md) for vulnerability reporting and anti-BYOVD rules.

## License

[MIT](LICENSE) — Copyright (c) 2026 [sayborok](https://github.com/sayborok)
