# Driver Signing Guide

64-bit Windows 10 and 11 enforce Driver Signature Enforcement (DSE), so an unsigned `.sys` file won't load on a normal end-user machine. If you're shipping Verdict with a real game, you need to understand how signing works and why this repo does not distribute a pre-signed binary.

## Why Bring Your Own Signing (BYOS)?

Publishing a single pre-signed open-source kernel driver for everyone to reuse is a bad idea for anti-cheat work:

1. **BYOVD exposure.** If anyone finds a bug or abusable primitive in a widely distributed signed driver, malware authors will bundle it to attack security software. Microsoft then adds the driver to the Vulnerable Driver Blocklist and can revoke the signing certificate.
2. **Isolated trust boundary.** When a studio builds and signs its own binary, it can change the device name, SDDL, ObRegisterCallbacks altitude, and agent verification checks to match its own game binary.
3. **Microsoft Partner Center rules.** Attestation Signing for kernel drivers requires a verified organization (company/LLC/foundation) with an EV Code Signing certificate. Individual GitHub developers cannot enroll directly.

## Deployment Modes

| Mode | Who It's For | Signing Needed |
| :--- | :--- | :--- |
| **User-Mode Fallback** | Indie games, prototypes, contributors | None for kernel. Optional user-mode signing (e.g. SignPath) to quiet SmartScreen. |
| **Test Signing (VM only)** | Local driver development and debugging | Free self-signed cert + `bcdedit /set testsigning on` inside an isolated VM. |
| **Production Kernel (BYOS)** | Studios shipping Ring 0 protection to players | Your own EV certificate + Microsoft Partner Center Attestation Signing. |

## Local Test Signing (VM Only)

Do not leave test signing enabled on your daily machine—other games with kernel anti-cheats will refuse to launch. Always test inside Hyper-V or VMware.

1. Enable test signing inside the VM and reboot:
   ```powershell
   bcdedit /set testsigning on
   shutdown /r /t 0
   ```
2. Create and trust a local test certificate:
   ```powershell
   $cert = New-SelfSignedCertificate `
       -Type CodeSigningCert `
       -Subject "CN=Verdict Dev Test" `
       -CertStoreLocation Cert:\CurrentUser\My

   Export-Certificate -Cert $cert -FilePath .\VerdictTest.cer
   Import-Certificate -FilePath .\VerdictTest.cer -CertStoreLocation Cert:\LocalMachine\Root
   Import-Certificate -FilePath .\VerdictTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
   ```
3. Sign the compiled driver:
   ```powershell
   signtool sign /v /s My /n "Verdict Dev Test" /fd SHA256 /t http://timestamp.digicert.com VerdictDrv.sys
   ```

## Production Attestation Signing (Studios)

Before submitting a build to Microsoft Partner Center:

1. Request your own filter/object altitude from Microsoft and update `g_ObAltitude` in `src/Driver/ProcessProtect.c`.
2. Replace `g_AcDeviceClassGuid` in `src/Driver/DriverEntry.c` and customize the device/symlink names in `src/Driver/SharedProtocol.h` and `src/Verdict.Shared/Constants/DriverIoctlCodes.cs`.
3. Rotate `VERDICT_SHARED_SECRET` and `VERDICT_HWID_SALT` via environment variables or your secrets manager.
4. Package `VerdictDrv.sys`, `VerdictDrv.inf`, and the `.pdb` into a `.cab` file, sign the `.cab` with your EV certificate, and submit it under **Hardware → Attestation Signing** in Partner Center.
5. Ship the Microsoft-signed `.sys` and `.cat` files with your game installer.

## Anti-BYOVD Design Rules

`VerdictDrv.sys` intentionally omits any primitive that could turn it into a generic attack tool:

- No arbitrary virtual or physical memory read/write IOCTLs.
- No arbitrary process termination IOCTLs.
- Device access is locked down via `IoCreateDeviceSecure` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`).
- HVCI-compatible allocations (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`, `POOL_NX_OPTIN=1`, `/guard:cf`, `/INTEGRITYCHECK`).
