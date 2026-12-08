# Security policy

## Supported surface

Security fixes are applied to the current JANUS source and host tooling in this repository. Historical
experiment artifacts are retained as evidence and are not silently rewritten. A finding in a historical
artifact should identify the active code path, if any, that still consumes it.

## Reporting a vulnerability

Please use GitHub's private security-advisory workflow for the repository rather than opening a public
issue with exploit details. Include:

1. The affected file, command, version, or commit.
2. The required attacker access and trust boundary.
3. A minimal reproduction that does not include third-party credentials or proprietary driver bytes.
4. The impact on host files, guest images, runtime evidence, signing, or deployment.
5. Any safe mitigation already tested.

Do not send live credentials, Windows product keys, vendor binaries, private disk images, or another
person's data. If a report exposes a secret, revoke it before further testing.

## Security properties

The maintained host tooling aims to preserve these properties:

1. Compute-free commands do not launch Modal, QEMU, a VM, signing, deployment, or hardware access.
2. MCP runtime commands fail closed unless `JANUS_MCP_ALLOW_RUNTIME=1` is set by the server operator.
3. Driver and job identifiers cannot escape their intended path namespace.
4. JSON authorities reject duplicate keys.
5. Evidence and job files use complete, atomic publication and do not follow a final-component symlink.
6. Detached requests are hash bound and one driver cannot concurrently overwrite its shared build
   artifact through two JANUS jobs.
7. A harness crash cannot be reported as a driver verdict.
8. Failed and completed attempts are not automatically deleted or retried.
9. Deployment refuses to mutate a disk while a QEMU process is present and never uses a broad process
   kill.
10. Secrets remain in the operator's credential store or provider configuration and are not written to
    evidence receipts.

## Threat model

JANUS processes untrusted driver binaries, INF text, captured logs, and caller-supplied paths. Those
inputs are data, not instructions. The primary risks are:

1. Host path traversal, symlink replacement, or ambiguous serialization.
2. Unintended paid compute or guest execution triggered through an MCP host.
3. A malicious or malformed driver compromising the disposable guest or emulator process.
4. Evidence confusion that promotes a load, shim-authored action, stale buffer, or worker failure into a
   crossing.
5. Concurrent jobs overwriting a shared candidate or mixing two runs.
6. Exposure of credentials, licensed OS media, product keys, or proprietary driver bytes.
7. Unsafe signing or deployment of a research artifact.

The local user and their credential store remain a high-trust boundary. JANUS does not claim to contain
a malicious process already running as that user.

## Safe research requirements

1. Use hardware, images, and drivers you own or are authorized to test.
2. Start with snapshots or immutable base images and a fresh writable overlay.
3. Keep network access absent unless the experiment requires and documents it.
4. Bind every runtime to an exact candidate, target, timeout, and attempt count.
5. Preserve raw failures and inspect them before any fresh attempt.
6. Never weaken signing, Safe_Call, HVCI, DSE, or target security policy outside an explicitly approved
   lab boundary.
7. Never mount a writable image while its QEMU process is alive.
8. Never use broad process-kill commands to manage QEMU or a user's desktop browser.
9. Separate emulator success, real-hardware evidence, human acceptance, rights, and publication approval.

## Dual-use boundary

JANUS emits native kernel code and can host vendor drivers. It is intended for compatibility,
preservation, and authorized security research. It must not be used to create a hosted BYOVD service,
attack systems without permission, evade another party's signing policy, or distribute vendor binaries
without rights. See [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md).

## Validation

The supported host gate is:

```bash
python3 tools/host_gate.py
```

This proves only the host and static surface. Runtime, hardware, signing, human, rights, and publication
claims require their own evidence.

## Host proof integrity

The maintained host proof surface enforces these additional properties:

1. MCP smoke invariants use explicit exceptions and remain active under Python optimization.
2. Package enumeration fails on any symlink or non-regular input. Both builds are materialized from
   one regular-file snapshot, so an omitted link cannot be dereferenced into the wheel.
3. Package, smoke, detached-worker, and host-gate children remove `PYTHONOPTIMIZE`, `PYTHONPATH`,
   and `PYTHONHOME`, and disable the user site.
4. The installed smoke passes the data root through `JANUS_NTMINI` without redirecting imports back
   to the checkout.
5. Host Git and shell checks use trusted absolute executable paths. Controlled internal argument
   vectors are identified explicitly for security lint.
6. Coverage data uses a private temporary directory and is removed before the receipt returns.
7. Modal, snapshot, SSH, and KVM runner backends require fresh
   `JANUS_MCP_ALLOW_RUNTIME=1`. Remote targets, paths, driver names, and time caps are validated
   before a subprocess can start.
8. The exact retained wheel is audited against both PyPI and OSV. Any known vulnerability or skipped
   third-party dependency fails the dependency gate. Advisory cleanliness is only a seal-time claim.
9. The universal sealer preflights unique outputs and holds a repository-scoped nonblocking kernel
   lock across the complete authority sequence. Each receipt or retained artifact appears only after
   its complete bytes are flushed and atomically published without replacement.
10. Host-gate schema 4 names and bounds every subprocess, fixes the relevant environment, hashes
    captured streams and the private coverage database, and binds exact tool declarations plus the
    resolved executable descriptors. Captured command text can contain local paths or diagnostics and
    must receive a separate secret and payload review before any publication.
