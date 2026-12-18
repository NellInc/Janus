# Security Policy

## Supported Versions

Security updates apply to the latest `0.x` and upcoming `1.x` release lines of `janus-aot` (`NellInc/janus-aot`) and the public showcase (`NellInc/Janus`, `https://janusrecomp.org`).

## Private Reporting Channel

Please report security vulnerabilities privately rather than opening public GitHub issues for unpatched flaws:

- **Primary channel:** GitHub Security Advisories at `https://github.com/NellInc/janus-aot/security/advisories/new`
- **Email contact:** `security@janusrecomp.org`

Include the affected module/ISA/format, a minimal reproducing input or command, and the observed security impact.

## Coordinated Disclosure SLAs

- **Acknowledgment:** Within 48 hours of receipt.
- **Triage and CVSS 4.0 rating:** Within 5 business days.
- **Coordinated disclosure embargo:** 90 days (extensible by 14 days for downstream coordination; accelerated to 7 days if active exploitation is verified).

## Threat Model Boundaries

### In Scope
- Parser or lifter denial-of-service, unbounded allocation, or memory corruption across all 56 binary format families and 33 CPU ISAs (including `Pi32v2` 2/4/6-byte instruction streams).
- Any `--harden` containment escape across all 10 fault classes (`-11` null-page/spatial bounds/wraparound/W^X/stack guard, `-12` div0/`INT_MIN/-1`, `-13` indirect CFI miss, `-14` loop/rep fuel exhaustion, `-15` disallowed MMIO/privileged syscall/illegal opcode), or any unexpected host import inside zero-import WebAssembly builds.
- DNS rebinding, CSRF, bearer-auth bypass, path traversal, polyglot XSS, or command injection in `converter_app.py`.
- Release supply-chain, attestation, or container worker isolation defects (`Dockerfile.worker`, `seccomp-janus.json`).

### Out of Scope
- Guest application logic bugs confined strictly inside guest linear memory `M[0..L)` with zero host escape.
- Microarchitectural transient-execution side channels (Spectre/Meltdown/BTB), addressed orthogonally by host hardware/compiler mitigations.
- Binaries explicitly built or executed with `--no-harden` or opt-in `--fallback-interp`.
- Target-OS code signing, OEM Secure Boot keys, hardware qualification, or statutory safety certifications (`FDA`, `IEC 62304`, `IEC 61508`, `ISO 26262`, `DO-178C`).

## Container Isolation Note

`packaging/docker/Dockerfile.worker` runs rootless (`UID 65532:65532`) with `--network=none --read-only --cap-drop=ALL --security-opt no-new-privileges:true` and an allowlist-only `seccomp-janus.json` profile blocking `socket`, `connect`, `io_uring_setup`, `ptrace`, `mount`, `bpf`, `userfaultfd`, `keyctl`, `unshare`, and `setns`. Because Linux containers share the host kernel, multi-tenant deployments handling adversarial binaries should run the same worker image under gVisor (`--runtime=runsc`) or Firecracker microVMs.

## Responsible Dual-Use and Digital Preservation Framing

JANUS exists for defensive hardware-driver modernization (retiring unsupported legacy OSes while keeping physical industrial, medical, and laboratory hardware operational), auditable white-box binary verification, and lawful cultural and scientific software preservation without proprietary ROMs or BIOSes. JANUS categorically excludes copyrighted vendor firmware, DRM bypass keys, and malware-evasion or packing features; pull requests targeting offensive obfuscation or unauthorized copyright redistribution are rejected.
