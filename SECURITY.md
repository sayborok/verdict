# Security Policy

## Scope

Verdict is a defensive anti-cheat and security research project meant for software you own or have explicit authorization to test.

## Kernel Driver Rules

Pull requests touching `src/Driver` will be rejected if they introduce:

- Arbitrary virtual or physical memory read/write IOCTLs
- Arbitrary process termination or handle elevation IOCTLs
- PatchGuard-incompatible hooks (SSDT, IDT, inline kernel patches)
- Executable non-paged pool allocations (must remain HVCI compatible)

## Reporting a Vulnerability

If you find a security issue—especially a privilege escalation, pool corruption, or IOCTL bug in `src/Driver`, or an attestation bypass in `Verdict.Server`—please report it privately via GitHub Security Advisories on `sayborok/verdict` instead of opening a public issue.

Include the affected component, reproduction steps, and any suggested fix if you have one.
