# Responsible Use

JANUS is an open, local-first research tool that ports **unmodified Windows kernel drivers** across
Windows versions by PE-loading them under a shim and exercising them in an emulator. It is dual-use:
the same capability that makes a legacy driver work on a new OS also **emits loadable native kernel
drivers**. Use it accordingly.

## Intended use

- Reviving/porting drivers for hardware **you own or are authorized to support**.
- Security research, driver archaeology, and compatibility engineering on **your own machines and
  VMs**.
- Operating on driver binaries **you have the right to use**.

## Not for

- **BYOVD / driver-based attacks** — using emitted or ported drivers to attack systems you don't
  own or aren't authorized to test.
- Distributing kernel drivers to **other people's machines** to bypass their protections.
- Evading code-signing or driver-blocklist policy on **systems that are not yours**.

## Why there is no hosted "upload a driver" service (by design)

A server that accepts arbitrary driver uploads and returns loadable kernel binaries would be a
malware/BYOVD-as-a-service. JANUS is therefore **local-first / BYO-compute**:

- The LLM key and the Modal token stay **client-side**; no server we run holds secrets.
- Build and boot run on **your own** Modal account.
- There is **no arbitrary-upload SaaS endpoint**.
- The MCP server's build and runtime tools are disabled unless its administrator explicitly sets
  `JANUS_MCP_ALLOW_RUNTIME=1` for an approved candidate and action.

## Signing on modern targets

The shim build emits an **unsigned native PE** (patched to an older OS/subsystem version for the
research targets here, e.g. XP-64). Loading a kernel driver on modern Windows (Vista+ x64, and
especially with HVCI/Memory Integrity) requires a **valid signature** — Microsoft attestation/EV
signing, or test-signing mode on a machine **you control**. JANUS does **not** sign drivers and
ships **no** signing service: signing is the user's responsibility, on the user's own systems, and
is the intended human-in-the-loop checkpoint before any modern-target deployment.

## No warranty

Provided under Apache-2.0, **AS IS, without warranty**. Kernel drivers can crash or corrupt a
system; run untrusted or freshly-ported drivers in a VM/snapshot first. You are responsible for how
you use what this tool produces.
