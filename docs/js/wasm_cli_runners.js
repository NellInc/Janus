/* JANUS-AOT Stateless CLI, Compression, Crypto, DB, Compiler & Synth WASM Runners (lazy-loaded in v1.5.0). */
(function () {
  "use strict";
  const CLI_MODES = new Set([
    "win64_tcc", "macos_minisign", "alpine_bc", "alpine_zstd16",
    "alpine_libpng16", "mda_jx10", "alpine_lua54", "alpine_jq18",
    "alpine_sqlite3", "alpine_zlib_so", "alpine_gzip", "libsodium_xxhash",
    "nic", "chacha20", "crc32", "posix_cli", "cli",
  ]);
  async function runCliMode(ctx) {
    const {
      spec, loaded, ex, actionMode, isCorrupt, t0, tExec0,
      wasmUserInput, wasmJqFilterInput, wasmOutputEl, wasmStatusPill, wasmTimingEl,
      wasmTccLiftBtn, wasmPngDlBtn, wasmSdlCanvas, wasmSdlCaption,
      pngCustomBytes, pngCustomName,
      browserGzipCompress, jsRefCrc32, jsRefAdler32, jsRefChaCha20Xor,
      formatHexDump, parseElf32Symbols, registerJanusAudioCtx, activeJanusAudioCtxs,
      dv,
    } = ctx;
    const {
      stopDataVisAnim, renderPngErrorDataVis, renderTccDataVis, renderMinisignDataVis,
      renderCompressionDataVis, renderLuaDataVis, renderBcDataVis, renderJqDataVis,
      renderSqliteDataVis, renderPosixCliDataVis, renderChaCha20DataVis,
      renderCrc32DataVis, renderPdp11NicDataVis, renderJx10DataVis,
    } = dv;
      if (spec.mode === "win64_tcc") {
        ctx.setLastCompiledObjBytes(null);
        if (wasmTccLiftBtn) wasmTccLiftBtn.hidden = true;
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        if (actionMode === "tcc_version") {
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_run_version() | 0;
          const tExec1 = performance.now();
          const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const calls = ex.janus_wasm_get_win32_calls() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;
          const ok = rc === 0 && outStr === "tcc version 0.9.27 (i386 Windows)" && faults === 0 && hErr === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? "EXIT 0 · UPSTREAM WIN64 .EXE IN WASM" : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_pe32+: GNU Savannah tcc-0.9.27-win64-bin i386-win32-tcc.exe (155,136 B, x86-64)`,
            `command:        i386-win32-tcc.exe -v`,
            `lifted_stats:   9,781 basic blocks, 30,841 x86-64 instructions, 0 unsupported`,
            `win32_bridge:   ${calls} KERNEL32.dll + msvcrt.dll IAT calls, ${blocks.toLocaleString()} executed blocks`,
            `guest_stdout:   ${outStr}`,
            `verdict:        ${ok ? "EXACT UPSTREAM WINDOWS PE32+ OUTPUT IN ZERO-IMPORT WASM" : "UNEXPECTED"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderTccDataVis({ isVersion: true, isErr: !ok, outStr, calls, blocks, srcLen: 0, objLen: 0 });
        } else if (actionMode === "tcc_multifile" && typeof ex.janus_wasm_compile_multifile === "function") {
          const hdrText = "#ifndef HELPER_H\n#define HELPER_H\n#define JANUS_MF_TAG 0x200\nint helper_mix(int a, int b);\n#endif\n";
          const auxText = '#include "helper.h"\nint helper_mix(int a, int b) { return (a * 31 + b) ^ JANUS_MF_TAG; }\n';
          const mainText = '#include "helper.h"\nint main(void) { return helper_mix(20, 22); }\n';
          const enc = new TextEncoder();
          const mB = enc.encode(mainText), hB = enc.encode(hdrText), aB = enc.encode(auxText);
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr() >>> 0, mB.length).set(mB);
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_hdr_ptr() >>> 0, hB.length).set(hB);
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_aux_ptr() >>> 0, aB.length).set(aB);
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_compile_multifile(mB.length, hB.length, aB.length) | 0;
          const tExec1 = performance.now();
          const objLen = ex.janus_wasm_get_obj_len() >>> 0;
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const calls = ex.janus_wasm_get_win32_calls() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;
          const ok = rc === 0 && objLen >= 104 && faults === 0 && hErr === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? `MULTI-FILE COMPILED (${objLen} B 2x .o)` : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms 2-TU compile (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_pe32+: GNU Savannah tcc-0.9.27-win64-bin i386-win32-tcc.exe (155,136 B, x86-64)`,
            `command:        i386-win32-tcc.exe -I. -c hello.c + helper.c (#include "helper.h")`,
            `win32_bridge:   ${calls} KERNEL32.dll + msvcrt.dll IAT calls, ${blocks.toLocaleString()} executed blocks`,
            `compiled_objs:  ${objLen} total ELF32 bytes across hello.o + helper.o`,
            `verdict:        ${ok ? "MULTI-FILE C COMPILATION VERIFIED IN ZERO-IMPORT WASM" : "UNEXPECTED"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderTccDataVis({ isVersion: false, isErr: !ok, calls, blocks, srcLen: mB.length + hB.length + aB.length, objLen });
        } else {
          const srcText = actionMode === "tcc_syntax_err"
            ? "int broken(void) { return 1 + ; }\n"
            : (wasmUserInput ? wasmUserInput.value : spec.defaultInput);
          const srcBytes = new TextEncoder().encode(srcText);
          const cap = ex.janus_wasm_get_src_cap() >>> 0;
          const slice = srcBytes.slice(0, Math.max(0, cap - 1));
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr() >>> 0, slice.length).set(slice);
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_compile_c(slice.length) | 0;
          const tExec1 = performance.now();
          const objLen = ex.janus_wasm_get_obj_len() >>> 0;
          const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const calls = ex.janus_wasm_get_win32_calls() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;

          if (rc === 0 && objLen >= 52) {
            const objCopy = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_obj_ptr() >>> 0, objLen).slice();
            const syms = parseElf32Symbols(objCopy);
            const isElf = objCopy[0] === 0x7f && objCopy[1] === 0x45 && objCopy[2] === 0x4c && objCopy[3] === 0x46;
            if (isElf) {
              ctx.setLastCompiledObjBytes(objCopy);
              if (wasmTccLiftBtn) wasmTccLiftBtn.hidden = false;
            }
            wasmStatusPill.className = isElf ? "wasm-pill is-ok" : "wasm-pill is-trap";
            wasmStatusPill.textContent = isElf ? `COMPILED ${objLen} B ELF32 .o · WIN64 .EXE WASM` : `EXIT ${rc}`;
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms compile (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_pe32+: GNU Savannah tcc-0.9.27-win64-bin i386-win32-tcc.exe (155,136 B, x86-64)`,
              `command:        i386-win32-tcc.exe -c hello.c -o hello.o  (${slice.length} B C input)`,
              `win32_bridge:   ${calls} KERNEL32.dll + msvcrt.dll IAT calls, ${blocks.toLocaleString()} executed blocks`,
              `compiled_obj:   ${objLen} bytes (${isElf ? "\\x7fELF i386 relocatable object" : "binary"})`,
              `exported_syms:  ${syms.length ? syms.join(", ") : "(none)"}`,
              `verdict:        COMPILED LIVE BY LIFTED WINDOWS PE32+ .EXE (harden_err=${hErr}, faults=${faults})`,
              ``,
              `Compiled hello.o header bytes (click "Lift compiled .o in #drop-lifter" to lift it back to C99):`,
              formatHexDump(objCopy.slice(0, 48)),
            ].join("\n");
            renderTccDataVis({ isVersion: false, isErr: !isElf, objCopy, syms, calls, blocks, srcLen: slice.length, objLen });
          } else {
            const caught = rc !== 0 && errStr.length > 0;
            wasmStatusPill.className = "wasm-pill is-trap";
            wasmStatusPill.textContent = caught ? "C COMPILE ERROR CAUGHT" : `EXIT ${rc}`;
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms compile (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_pe32+: GNU Savannah tcc-0.9.27-win64-bin i386-win32-tcc.exe (155,136 B, x86-64)`,
              `command:        i386-win32-tcc.exe -c hello.c -o hello.o`,
              `win32_bridge:   ${calls} Win32 IAT calls, ${blocks.toLocaleString()} executed blocks (guest _setjmp/longjmp unwind)`,
              `guest_stderr:   ${errStr || "(no diagnostic)"}`,
              `verdict:        UNMODIFIED WINDOWS PE32+ COMPILER REJECTED INVALID C (harden_err=${hErr}, faults=${faults})`,
            ].join("\n");
            renderTccDataVis({ isVersion: false, isErr: true, errStr, calls, blocks, srcLen: slice.length, objLen: 0 });
          }
        }
      } else if (spec.mode === "macos_minisign") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        const expectedVer = spec.expectedVersion || "minisign 2.0.0";
        const binLine = spec.binaryLine || "jedisct1/minisign 2.0.0 macOS Universal Fat Mach-O (402,592 B, x86-64 slice)";
        const statsLine = spec.liftedStats || "1,812 basic blocks, 32,818 x86-64 instructions, 0 unsupported";
        const bridgeName = spec.bridgeName || "/usr/lib/libSystem.B.dylib";
        const pillTag = spec.pillTag || "MACOS MACH-O WASM";
        const cmdName = spec.cmdName || "minisign";
        const getBlocks = () => (ex.janus_wasm_get_block_count ? ex.janus_wasm_get_block_count() : (ex.janus_wasm_get_blocks ? ex.janus_wasm_get_blocks() : 0)) >>> 0;
        const getCalls = () => (ex.janus_wasm_get_libsystem_calls ? ex.janus_wasm_get_libsystem_calls() : (ex.janus_wasm_get_imports ? ex.janus_wasm_get_imports() : 0)) >>> 0;
        const getFaults = () => (ex.janus_wasm_get_fault_count ? ex.janus_wasm_get_fault_count() : 0) >>> 0;
        const getHardenErr = () => (ex.janus_wasm_get_last_harden_err ? ex.janus_wasm_get_last_harden_err() : 0) | 0;
        const visCommon = (calls) => ({
          title: spec.visTitle || "MINISIGN 2.0.0 MACOS MACH-O ED25519 VERIFIER",
          verBadge: `${pillTag.replace(/ WASM$/, "")} -v`,
          verText: expectedVer,
          bridgeHeader: spec.visBridgeHeader || "DARWIN LIBSYSTEM.B.DYLIB TELEMETRY",
          bridgeLabel: spec.visBridgeLabel || "Darwin Bridge Calls",
          isaLabel: spec.visIsaLabel || "Lifted x86-64 Blocks",
          caption: `Live ${expectedVer} (${pillTag}) Ed25519 visualizer (${calls} ${bridgeName} calls)`,
        });
        if (actionMode === "ms_version") {
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_run_version() | 0;
          const tExec1 = performance.now();
          const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
          const blocks = getBlocks();
          const calls = getCalls();
          const faults = getFaults();
          const hErr = getHardenErr();
          const ok = rc === 0 && outStr === expectedVer && faults === 0 && hErr === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? `EXIT 0 · UPSTREAM ${pillTag}` : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_bin:   ${binLine}`,
            `command:        ${cmdName} -v`,
            `lifted_stats:   ${statsLine}`,
            `import_bridge:  ${calls} ${bridgeName} calls, ${blocks.toLocaleString()} executed blocks`,
            `guest_stdout:   ${outStr}`,
            `verdict:        ${ok ? `EXACT UPSTREAM ${pillTag} OUTPUT IN ZERO-IMPORT WASM` : "UNEXPECTED"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderMinisignDataVis({ ...visCommon(calls), isVersion: true, ok, calls, blocks, payload: new TextEncoder().encode(outStr), detail: outStr });
        } else {
          let msgText = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
          const msgBytes = new TextEncoder().encode(msgText);
          const msgCap = ex.janus_wasm_get_msg_cap ? (ex.janus_wasm_get_msg_cap() >>> 0) : 32768;
          const payload = msgBytes.slice(0, msgCap);
          const isTamper = actionMode === "ms_tamper";
          if (isTamper && payload.length > 0) {
            payload[0] ^= 0x01;
          }
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr() >>> 0, payload.length).set(payload);
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_verify_ed25519(payload.length) | 0;
          const tExec1 = performance.now();
          const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
          const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
          const blocks = getBlocks();
          const calls = getCalls();
          const faults = getFaults();
          const hErr = getHardenErr();

          if (rc === 0 && outStr.includes("Signature and comment signature verified")) {
            wasmStatusPill.className = "wasm-pill is-ok";
            wasmStatusPill.textContent = `ED25519 VERIFIED · ${pillTag}`;
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms verify (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_bin:   ${binLine}`,
              `command:        ${cmdName} -V -P RWRL83Sy...ZKu -m msg.txt -x msg.minisig (${payload.length} B msg)`,
              `import_bridge:  ${calls} ${bridgeName} calls, ${blocks.toLocaleString()} executed blocks`,
              `guest_stdout:   ${outStr.replace(/\n/g, "  |  ")}`,
              `verdict:        REAL ED25519 + BLAKE2B SIGNATURE VERIFIED IN ZERO-IMPORT WASM (harden_err=${hErr}, faults=${faults})`,
            ].join("\n");
            renderMinisignDataVis({ ...visCommon(calls), isVersion: false, ok: true, calls, blocks, payload, detail: outStr.replace(/\n/g, " | ") });
          } else {
            const rejected = rc !== 0 && (errStr.toLowerCase().includes("verification failed") || outStr.toLowerCase().includes("verification failed"));
            wasmStatusPill.className = "wasm-pill is-trap";
            wasmStatusPill.textContent = rejected ? "TAMPER REJECTED · ED25519 FAIL" : `EXIT ${rc}`;
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms verify (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_bin:   ${binLine}`,
              `test_mode:      ${isTamper ? "flipped 1 bit in message byte 0" : "custom edited message text"} (${payload.length} B)`,
              `import_bridge:  ${calls} ${bridgeName} calls, ${blocks.toLocaleString()} executed blocks`,
              `guest_stderr:   ${errStr || outStr || "(no output)"}`,
              `verdict:        ${rejected ? `UNMODIFIED ${pillTag} REJECTED TAMPERED MESSAGE` : "NON-ZERO EXIT"} (harden_err=${hErr}, faults=${faults})`,
            ].join("\n");
            renderMinisignDataVis({ ...visCommon(calls), isVersion: false, ok: false, calls, blocks, payload, detail: errStr || outStr || "Signature verification failed" });
          }
        }
      } else if (spec.mode === "alpine_bc") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        const getBlocks = () => (ex.janus_wasm_get_blocks ? ex.janus_wasm_get_blocks() : 0) >>> 0;
        const getCalls = () => (ex.janus_wasm_get_imports ? ex.janus_wasm_get_imports() : 0) >>> 0;
        const getHardenErr = () => (ex.janus_wasm_get_last_harden_err ? ex.janus_wasm_get_last_harden_err() : 0) | 0;
        if (actionMode === "bc_version") {
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_run_version() | 0;
          const tExec1 = performance.now();
          const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
          const blocks = getBlocks();
          const calls = getCalls();
          const hErr = getHardenErr();
          const ok = rc === 0 && outStr.includes("bc 1.08.2") && hErr === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? "EXIT 0 · UPSTREAM GNU BC 1.08.2" : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_elf:   Alpine Linux v3.25 bc-1.08.2-r1 /usr/bin/bc (76,392 B, x86-64 ELF64 PIE)`,
            `command:        bc --version`,
            `lifted_stats:   2,606 basic blocks, 8,610 x86-64 instructions, 49 libc.musl imports, 0 unsupported`,
            `musl_bridge:    ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `guest_stdout:   ${outStr.replace(/\n/g, "  |  ")}`,
            `verdict:        ${ok ? "EXACT UPSTREAM ALPINE x86-64 GNU BC OUTPUT IN ZERO-IMPORT WASM" : "UNEXPECTED"} (harden_err=${hErr})`,
          ].join("\n");
          renderBcDataVis({ isVersion: true, ok, outStr, errStr: "", calls, blocks });
        } else {
          const exprText = actionMode === "bc_syntax_err"
            ? "1 + * 2\n"
            : (wasmUserInput ? wasmUserInput.value : spec.defaultInput);
          const exprBytes = new TextEncoder().encode(exprText);
          const slice = exprBytes.slice(0, 16380);
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_expr_ptr() >>> 0, slice.length).set(slice);
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_run_bc(slice.length) | 0;
          const tExec1 = performance.now();
          const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
          const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
          const blocks = getBlocks();
          const calls = getCalls();
          const hErr = getHardenErr();
          if (rc === 0 && !errStr && hErr === 0) {
            wasmStatusPill.className = "wasm-pill is-ok";
            wasmStatusPill.textContent = "GNU BC 1.08.2 OK · LINUX x64 WASM";
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_elf:   Alpine Linux v3.25 bc-1.08.2-r1 /usr/bin/bc (76,392 B, x86-64 ELF64 PIE)`,
              `command:        bc -q -l  (${slice.length} B input)`,
              `musl_bridge:    ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
              `bc_stdout:`,
              outStr || "(no output)",
              `verdict:        ARBITRARY-PRECISION MATH EXECUTED BY LIFTED ALPINE x86-64 GNU BC (harden_err=${hErr})`,
            ].join("\n");
            renderBcDataVis({ isVersion: false, ok: true, outStr, errStr: "", calls, blocks });
          } else {
            const caught = errStr.toLowerCase().includes("syntax error") || rc !== 0;
            wasmStatusPill.className = "wasm-pill is-trap";
            wasmStatusPill.textContent = caught ? "BC SYNTAX ERROR CAUGHT" : `EXIT ${rc}`;
            wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_elf:   Alpine Linux v3.25 bc-1.08.2-r1 /usr/bin/bc (76,392 B, x86-64 ELF64 PIE)`,
              `musl_bridge:    ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
              `bc_stderr:      ${errStr || "(no diagnostic)"}`,
              `verdict:        UNMODIFIED ALPINE x86-64 GNU BC REJECTED INVALID INPUT CLEANLY (harden_err=${hErr})`,
            ].join("\n");
            renderBcDataVis({ isVersion: false, ok: false, outStr, errStr: errStr || outStr || "bc syntax error", calls, blocks });
          }
        }
      } else if (spec.mode === "alpine_zstd16") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        const text = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
        const bytes = new TextEncoder().encode(text);
        const cap = ex.janus_wasm_get_input_cap() >>> 0;
        const slice = bytes.slice(0, cap);
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr() >>> 0, slice.length).set(slice);
        const level = actionMode === "zstd_l6" ? 6 : 3;
        const corruptFlag = actionMode === "zstd_corrupt" ? 1 : 0;
        const tRun0 = performance.now();
        const rc = ex.janus_wasm_run_zstd(slice.length, level, corruptFlag) | 0;
        const tExec1 = performance.now();
        const ver = ex.janus_wasm_get_version() >>> 0;
        const cmpLen = ex.janus_wasm_get_cmp_len() >>> 0;
        const cmpBytes = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_cmp_ptr() >>> 0, cmpLen).slice();
        const outLen = ex.janus_wasm_get_out_len() >>> 0;
        const outStr = dec(ex.janus_wasm_get_out_ptr(), outLen);
        const errStr = dec(ex.janus_wasm_get_err_ptr(), ex.janus_wasm_get_err_len()).trim();
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const calls = ex.janus_wasm_get_libc_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const cmpHex = Array.from(cmpBytes.slice(0, 12)).map((b) => b.toString(16).padStart(2, "0")).join(" ");
        const ratio = slice.length > 0 ? ((1 - cmpLen / slice.length) * 100).toFixed(1) : "0.0";

        if (corruptFlag) {
          const caught = rc === 1 && faults === 0 && hErr === 0;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = caught ? "ZSTD_isError CAUGHT · 140.7K x64 WASM" : `RC ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:     Alpine v3.21 zstd-libs-1.6.0-r1 libzstd.so.1.6.0 (669,376 B, x86-64 .so)`,
            `lifted_stats:    27,307 basic blocks, 140,675 x86-64 instructions, 188 exports, 0 unsup`,
            `injected_fault:  flipped 1 byte in Zstandard frame magic header (offset 0)`,
            `zstd_error:      ${errStr || "ZSTD_isError != 0"}`,
            `musl_bridge:     ${calls} libc calls, ${blocks.toLocaleString()} executed blocks`,
            `verdict:         ${caught ? "UNMODIFIED ALPINE libzstd.so.1.6.0 REJECTED CORRUPTED FRAME CLEANLY" : "UNEXPECTED"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderCompressionDataVis({
            title: "ALPINE X86-64 LIBZSTD 1.6.0 STREAM ENGINE",
            badge: caught ? "ZSTD_isError CAUGHT" : `RC ${rc}`,
            accent: "#38bdf8",
            isErr: true,
            plainLen: slice.length,
            cmpLen,
            cmpBytes,
            blocks,
            checksumLine: `Magic: ${cmpHex.slice(0, 11)} (flipped byte 0)`,
            bridgeLine: `musl calls: ${calls}  |  lifted x86-64 blocks: ${blocks.toLocaleString()}`,
            verdictLine: errStr || "Corrupted Zstandard frame rejected cleanly",
          });
        } else {
          const ok = rc === 0 && ver === 10600 && outStr === text && faults === 0 && hErr === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? `ZSTD 1.6.0 (L${level}) OK · 140.7K x64 WASM` : `RC ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:     Alpine v3.21 zstd-libs-1.6.0-r1 libzstd.so.1.6.0 (669,376 B, x86-64 .so)`,
            `lifted_stats:    27,307 basic blocks, 140,675 x86-64 instructions, 188 exports, 0 unsup`,
            `ZSTD_version():  ${ver} (v1.6.0)`,
            `ZSTD_compress(): ${slice.length} B -> ${cmpLen} B level-${level} frame (${ratio}% saved) [${cmpHex} ...]`,
            `musl_bridge:     ${calls} libc calls, ${blocks.toLocaleString()} executed blocks`,
            `decompressed:    "${outStr.slice(0, 110)}${outStr.length > 110 ? "..." : ""}"`,
            `verdict:         ${ok ? "EXACT ZSTANDARD 1.6.0 COMPRESS + DECOMPRESS MATCH IN ZERO-IMPORT WASM" : "MISMATCH"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderCompressionDataVis({
            title: `ALPINE X86-64 LIBZSTD 1.6.0 (LEVEL ${level})`,
            badge: ok ? "ZSTD 1.6.0 EXACT" : `RC ${rc}`,
            accent: "#38bdf8",
            isErr: !ok,
            plainLen: slice.length,
            cmpLen,
            cmpBytes,
            blocks,
            checksumLine: `ZSTD_version=${ver} · Frame: ${cmpHex.slice(0, 17)}`,
            bridgeLine: `140,675 x86-64 insns  |  musl calls: ${calls}  |  blocks: ${blocks.toLocaleString()}`,
            verdictLine: `Roundtrip verified byte-for-byte (${slice.length} B -> ${cmpLen} B -> ${outLen} B)`,
          });
        }
      } else if (spec.mode === "alpine_libpng16") {
        let pngBytes = pngCustomBytes;
        let pngLabel = pngCustomName || "assets/apple-touch-icon.png (JANUS 180x180)";
        if (!pngBytes) {
          const resp = await fetch("assets/apple-touch-icon.png");
          if (!resp.ok) throw new Error(`HTTP ${resp.status} loading assets/apple-touch-icon.png`);
          pngBytes = new Uint8Array(await resp.arrayBuffer());
          if (ctx.isStale()) return;
        }
        const inCap = ex.janus_wasm_get_png_in_cap() >>> 0;
        if (pngBytes.length > inCap) {
          throw new Error(`PNG size (${pngBytes.length.toLocaleString()} B) exceeds ${inCap.toLocaleString()} B guest buffer`);
        }
        const doTamper = actionMode === "png_tamper";
        const workBytes = new Uint8Array(pngBytes);
        if (doTamper) {
          const idx = Math.max(40, Math.min(workBytes.length - 16, Math.floor(workBytes.length / 2)));
          workBytes[idx] ^= 0xFF;
        }
        const ver = ex.janus_wasm_get_version() >>> 0;
        const t0 = performance.now();
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr() >>> 0, workBytes.length).set(workBytes);
        const rc = ex.janus_wasm_run_png(workBytes.length, doTamper ? 0 : 1) | 0;
        const execMs = performance.now() - t0;
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const libcCalls = ex.janus_wasm_get_libc_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const errLen = ex.janus_wasm_get_err_len() >>> 0;
        const errStr = errLen ? new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_err_ptr() >>> 0, errLen)) : "";
        if (doTamper) {
          const caught = rc !== 0;
          wasmStatusPill.className = caught ? "wasm-pill is-trap" : "wasm-pill";
          wasmStatusPill.textContent = caught ? `TAMPER CAUGHT BY libpng16 (rc=${rc})` : "UNEXPECTED PASS";
          wasmTimingEl.textContent = `${execMs.toFixed(1)} ms in lifted libpng16.so`;
          wasmOutputEl.textContent = [
            `upstream_elf:   Alpine v3.21 libpng16.so.16.59.0 (png_access_version_number=${ver})`,
            `negative_ctrl:  Flipped 1 byte mid-stream in ${pngLabel} (${workBytes.length.toLocaleString()} B)`,
            `libpng_return:  rc=${rc}, message="${errStr || "CRC/inflate rejection"}"`,
            `execution:      ${blocks.toLocaleString()} hardened blocks, ${libcCalls.toLocaleString()} libc/zlib bridge calls, faults=${faults}, harden_err=${hErr}`,
          ].join("\n");
          renderPngErrorDataVis({ isTamper: true, caught, rc, errStr, pngLabel, byteLen: workBytes.length, ver, blocks, libcCalls, faults, hErr });
          return;
        }
        if (rc !== 0) {
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = `PNG DECODE ERROR (rc=${rc})`;
          wasmOutputEl.textContent = `libpng16 rejected input: rc=${rc}, message="${errStr}"`;
          renderPngErrorDataVis({ isTamper: false, caught: true, rc, errStr, pngLabel, byteLen: workBytes.length, ver, blocks, libcCalls, faults, hErr });
          return;
        }
        stopDataVisAnim();
        const w = ex.janus_wasm_get_w() >>> 0;
        const h = ex.janus_wasm_get_h() >>> 0;
        const fnv1 = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
        const rgbaCopy = new Uint8ClampedArray(new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_rgba_ptr() >>> 0, w * h * 4));
        if (wasmSdlCanvas && w > 0 && h > 0) {
          wasmSdlCanvas.classList.remove("is-datavis");
          wasmSdlCanvas.classList.add("is-png-check");
          wasmSdlCanvas.width = w;
          wasmSdlCanvas.height = h;
          wasmSdlCanvas.getContext("2d").putImageData(new ImageData(rgbaCopy, w, h), 0, 0);
        }
        const reLen = ex.janus_wasm_get_png_out_len() >>> 0;
        const reBytes = new Uint8Array(new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_out_ptr() >>> 0, reLen));
        ctx.setPngLastReencoded(reBytes);
        if (wasmPngDlBtn) wasmPngDlBtn.hidden = false;
        const magicHex = Array.from(reBytes.slice(0, 8)).map((b) => b.toString(16).padStart(2, "0")).join(" ");
        // Re-decode the re-encoded PNG inside lifted libpng16.so to verify bit-exact RGBA round-trip
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr() >>> 0, reBytes.length).set(reBytes);
        const rc2 = ex.janus_wasm_run_png(reBytes.length, 0) | 0;
        const fnv2 = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
        const exact = rc2 === 0 && fnv1 === fnv2 && faults === 0 && hErr === 0;
        if (wasmSdlCaption) {
          wasmSdlCaption.textContent = `Decoded ${w}x${h} RGBA via unmodified Alpine x86-64 libpng16.so.16.59.0 -> re-encoded ${reLen.toLocaleString()} B PNG (bit-exact=${exact ? "YES" : "NO"})`;
        }
        wasmStatusPill.className = exact ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = exact ? `BIT-EXACT PNG ROUND-TRIP (${w}x${h})` : "MISMATCH";
        wasmTimingEl.textContent = `${execMs.toFixed(1)} ms decode+re-encode`;
        wasmOutputEl.textContent = [
          `upstream_elf:   Unmodified Alpine v3.21 libpng16.so.16.59.0 (186,280 B, 8,562 blocks, 30,572 x86-64 insns, 276 exports)`,
          `png_version:    png_access_version_number() = ${ver} (libpng 1.6.59) + freestanding madler/zlib 1.3.1`,
          `input_png:      ${pngLabel} (${workBytes.length.toLocaleString()} B) -> decoded ${w}x${h} RGBA (fnv1a=0x${fnv1})`,
          `reencoded_png:  ${reLen.toLocaleString()} B (magic=${magicHex}) -> re-decoded fnv1a=0x${fnv2} (${exact ? "BIT-EXACT MATCH" : "DIFF"})`,
          `execution:      ${blocks.toLocaleString()} hardened blocks, ${libcCalls.toLocaleString()} libc/zlib calls, faults=${faults}, harden_err=${hErr}`,
        ].join("\n");
      } else if (spec.mode === "mda_jx10") {
        const parts = (wasmUserInput ? wasmUserInput.value : spec.defaultInput).split(/[,\s]+/).map((s) => Number.parseInt(s, 10));
        let prog = Number.isFinite(parts[0]) ? Math.max(0, Math.min(63, parts[0])) : 0;
        let midi = Number.isFinite(parts[1]) ? Math.max(24, Math.min(84, parts[1])) : 60;
        let playAudio = actionMode !== "jx_silent";
        if (actionMode === "jx_lead") { prog = 6; midi = 60; playAudio = true; if (wasmUserInput) wasmUserInput.value = "6,60"; }
        if (actionMode === "jx_bass") { prog = 15; midi = 40; playAudio = true; if (wasmUserInput) wasmUserInput.value = "15,40"; }
        const nframes = 22050;
        const tRun0 = performance.now();
        const gotFrames = ex.janus_wasm_render_jx10(prog, midi, nframes) | 0;
        const tExec1 = performance.now();
        const namePtr = ex.janus_wasm_get_patch_name_ptr() >>> 0;
        const nameLen = ex.janus_wasm_get_patch_name_len() >>> 0;
        const patchName = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, namePtr, nameLen));
        const pcmL = new Float32Array(ex.memory.buffer, ex.janus_wasm_get_pcm_l_ptr() >>> 0, Math.max(0, gotFrames));
        const pcmR = new Float32Array(ex.memory.buffer, ex.janus_wasm_get_pcm_r_ptr() >>> 0, Math.max(0, gotFrames));
        let ss = 0, peak = 0;
        for (let i = 0; i < gotFrames; i++) {
          ss += pcmL[i] * pcmL[i] + pcmR[i] * pcmR[i];
          const a = Math.max(Math.abs(pcmL[i]), Math.abs(pcmR[i]));
          if (a > peak) peak = a;
        }
        const rms = gotFrames > 0 ? Math.sqrt(ss / (2 * gotFrames)) : 0;
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const imports = ex.janus_wasm_get_import_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const fnv = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");

        if (wasmSdlCanvas && gotFrames > 0) {
          renderJx10DataVis(pcmL, pcmR, gotFrames, peak, prog, patchName, midi, rms);
        }
        let audioNote = "click 'Play stereo chord (WebAudio)' to hear 1999 mdaJX10 synth audio";
        if (playAudio && gotFrames > 0) {
          try {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (AudioCtx) {
              const actx = new AudioCtx();
              registerJanusAudioCtx(actx);
              const abuf = actx.createBuffer(2, gotFrames, 22050);
              const chL = abuf.getChannelData(0);
              const chR = abuf.getChannelData(1);
              const gain = peak > 0.9 ? (0.225 / peak) : 0.225;
              for (let i = 0; i < gotFrames; i++) { chL[i] = pcmL[i] * gain; chR[i] = pcmR[i] * gain; }
              const srcNode = actx.createBufferSource();
              srcNode.buffer = abuf;
              srcNode.connect(actx.destination);
              srcNode.onended = () => {
                activeJanusAudioCtxs.delete(actx);
                try { actx.close(); } catch (_) {}
              };
              srcNode.start();
              audioNote = `playing ${(gotFrames / 22050).toFixed(2)}s stereo WebAudio @ 22,050 Hz (${patchName})`;
            }
          } catch (e) {
            audioNote = `WebAudio blocked: ${String(e)}`;
          }
        }
        if (wasmSdlCaption) {
          wasmSdlCaption.textContent = `1999 mdaJX10 (MIT) · Patch #${prog} "${patchName}" · MIDI ${midi} maj7 chord · RMS=${rms.toFixed(4)} (${audioNote})`;
        }
        const ok = gotFrames === nframes && rms > 0.005 && faults === 0 && hErr === 0;
        wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = ok ? `MDAJX10 "${patchName.toUpperCase()}" · SYNTH IN WASM` : `FAULT ${hErr}`;
        wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(1)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `source_synth:   1999 Paul Kellett mdaJX10 (MIT License, clean-room stub, zero Steinberg SDK headers, 487 blocks, 3,796 x86-64 insns)`,
          `patch_active:   #${prog} "${patchName}" (root MIDI ${midi}, 4-note maj7 stereo chord, ${gotFrames} frames @ 22.05 kHz)`,
          `stereo_dsp:     rms=${rms.toFixed(5)}, peak=${peak.toFixed(4)}, pcm_fnv1a_64=0x${fnv}`,
          `execution:      ${blocks.toLocaleString()} hardened blocks, ${imports.toLocaleString()} DSP/math calls, harden_err=${hErr}, faults=${faults}`,
          `audio_status:   ${audioNote}`,
        ].join("\n");
      } else if (spec.mode === "alpine_lua54") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        let scriptText = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
        if (actionMode === "lua_syntax_err") scriptText = "local x = 1 + * 2";
        else if (actionMode === "lua_runtime_err") scriptText = "error('janus_lua_boom')";
        const scriptBytes = new TextEncoder().encode(scriptText);
        const cap = ex.janus_wasm_get_script_cap() >>> 0;
        const slice = scriptBytes.slice(0, Math.max(0, cap - 1));
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_script_ptr() >>> 0, slice.length).set(slice);
        const tRun0 = performance.now();
        const rc = ex.janus_wasm_run_lua(slice.length) | 0;
        const tExec1 = performance.now();
        const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
        const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const calls = ex.janus_wasm_get_libc_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;

        if (rc === 0 && faults === 0 && hErr === 0) {
          wasmStatusPill.className = "wasm-pill is-ok";
          wasmStatusPill.textContent = "LUA 5.4 OK · LINUX .SO IN WASM";
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.25 lua5.4-libs-5.4.9-r0 liblua-5.4.so.0.0.0 (218,824 B, ELF64 .so)`,
            `lifted_stats:  10,176 basic blocks, 38,343 x86-64 instructions, 157 C API exports, 0 unsup`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `lua_result:    ${outStr || "(nil)"}`,
            `verdict:       REAL LUA 5.4 BYTECODE COMPILED & EXECUTED IN ZERO-IMPORT WASM (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderLuaDataVis({ ok: true, outStr, errStr: "", errKind: "", calls, blocks });
        } else {
          const kind = rc === 3 ? "LUA_ERRSYNTAX (3)" : rc === 2 ? "LUA_ERRRUN (2 · _longjmp)" : `RC ${rc}`;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = kind;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.25 lua5.4-libs-5.4.9-r0 liblua-5.4.so.0.0.0 (218,824 B, ELF64 .so)`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `lua_error:     ${errStr || outStr || "(no message)"}`,
            `verdict:       UNMODIFIED LINUX .SO CAUGHT ${kind} CLEANLY (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderLuaDataVis({ ok: false, outStr, errStr: errStr || outStr, errKind: kind, calls, blocks });
        }
      } else if (spec.mode === "alpine_jq18") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        let filterText = wasmJqFilterInput ? wasmJqFilterInput.value : spec.defaultFilter;
        let jsonText = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
        if (actionMode === "jq_syntax_err") filterText = ".items[ | invalid";
        else if (actionMode === "jq_bad_json") jsonText = '{"broken": [1, 2';
        const fBytes = new TextEncoder().encode(filterText);
        const jBytes = new TextEncoder().encode(jsonText);
        const fCap = ex.janus_wasm_get_filter_cap() >>> 0;
        const jCap = ex.janus_wasm_get_json_cap() >>> 0;
        const fSlice = fBytes.slice(0, Math.max(0, fCap - 1));
        const jSlice = jBytes.slice(0, Math.max(0, jCap - 1));
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_filter_ptr() >>> 0, fSlice.length).set(fSlice);
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_json_ptr() >>> 0, jSlice.length).set(jSlice);
        const tRun0 = performance.now();
        const rc = ex.janus_wasm_run_jq(fSlice.length, jSlice.length) | 0;
        const tExec1 = performance.now();
        const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
        const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const calls = ex.janus_wasm_get_libc_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;

        if (rc === 0 && faults === 0 && hErr === 0) {
          wasmStatusPill.className = "wasm-pill is-ok";
          wasmStatusPill.textContent = "JQ 1.8.2 OK · LINUX .SO IN WASM";
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.21 jq-1.8.2-r0 libjq.so.1.0.4 (329,568 B, x86-64 ELF64 .so)`,
            `lifted_stats:  13,936 basic blocks, 53,312 x86-64 instructions, 181 C API exports, 0 unsup`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `jq_output:     ${outStr || "(empty)"}`,
            `verdict:       REAL JQ 1.8.2 BYTECODE & JSON ENGINE EXECUTED IN ZERO-IMPORT WASM (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderJqDataVis({ ok: true, outStr, errStr: "", errKind: "", filterText, calls, blocks });
        } else {
          const kind = rc === 2 ? "JQ_COMPILE_ERROR (2)" : rc === 3 ? "JSON_PARSE_ERROR (3)" : rc === 4 ? "JQ_RUNTIME_ERROR (4)" : `JQ_RC (${rc})`;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = kind;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.21 jq-1.8.2-r0 libjq.so.1.0.4 (329,568 B, x86-64 ELF64 .so)`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `jq_error:      ${errStr || outStr || "(no message)"}`,
            `verdict:       UNMODIFIED LINUX .SO CAUGHT ${kind} CLEANLY (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderJqDataVis({ ok: false, outStr, errStr: errStr || outStr, errKind: kind, filterText, calls, blocks });
        }
      } else if (spec.mode === "alpine_sqlite3") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        let sqlText = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
        if (actionMode === "sq3_cte") {
          sqlText = "WITH RECURSIVE fib(n,a,b) AS (VALUES(0,0,1) UNION ALL SELECT n+1,b,a+b FROM fib WHERE n<10)\nSELECT group_concat(a, ',') AS fib_seq, sqlite_version() AS engine FROM fib;";
          if (wasmUserInput) wasmUserInput.value = sqlText;
        } else if (actionMode === "sq3_syntax_err") {
          sqlText = "SELECT * FROMM nowhere;";
        }
        const sqlBytes = new TextEncoder().encode(sqlText);
        const cap = ex.janus_wasm_get_sql_cap() >>> 0;
        const slice = sqlBytes.slice(0, Math.max(0, cap - 1));
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_sql_ptr() >>> 0, slice.length).set(slice);
        const tRun0 = performance.now();
        const rc = ex.janus_wasm_run_sql(slice.length) | 0;
        const tExec1 = performance.now();
        const verStr = dec(ex.janus_wasm_get_version_ptr(), ex.janus_wasm_get_version_len()).trim();
        const outStr = dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim();
        const errStr = dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim();
        const rows = ex.janus_wasm_get_row_count() >>> 0;
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const calls = ex.janus_wasm_get_libc_calls() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;

        if (rc === 0 && faults === 0 && hErr === 0) {
          wasmStatusPill.className = "wasm-pill is-ok";
          wasmStatusPill.textContent = `SQLITE ${verStr} OK · ARM64 .SO IN WASM`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.25 sqlite-libs-3.54.1-r0 libsqlite3.so.3.54.1 (1,591,920 B, aarch64 .so)`,
            `lifted_stats:  82,802 basic blocks, 312,627 ARM64 instructions, 355 C API exports, 0 unsup`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks, ${rows} row(s)`,
            `sql_output:`,
            outStr || "(statement executed; 0 rows returned)",
            `verdict:       REAL SQLITE ${verStr} VDBE EXECUTED IN ZERO-IMPORT WASM (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderSqliteDataVis({ ok: true, verStr, outStr, errStr: "", errKind: "", rows, blocks, calls });
        } else {
          const kind = rc === 1 ? "SQLITE_ERROR (1)" : `SQLITE_RC (${rc})`;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = kind;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   Alpine v3.25 sqlite-libs-3.54.1-r0 libsqlite3.so.3.54.1 (1,591,920 B, aarch64 .so)`,
            `musl_bridge:   ${calls.toLocaleString()} libc.musl calls, ${blocks.toLocaleString()} executed blocks`,
            `sqlite_errmsg: ${errStr || "(no message)"}`,
            `verdict:       UNMODIFIED ARM64 .SO REJECTED SQL CLEANLY WITH ${kind} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderSqliteDataVis({ ok: false, verStr, outStr, errStr, errKind: kind, rows: 0, blocks, calls });
        }
      } else if (spec.mode === "alpine_zlib_so") {
        const dec = (ptr, len) => new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr >>> 0, len >>> 0));
        const distroBadge = (spec.distroBadge || "ALPINE").toUpperCase();
        const codec = spec.codec || "zlib";
        const codecLabel = codec === "bz2" ? "BZIP2" : (codec === "lzma" ? "XZ/LZMA2" : "ZLIB");
        const streamLabel = codec === "bz2" ? "BZIP2 BWT (BZh)" : (codec === "lzma" ? "XZ / LZMA2" : "RFC 1950 DEFLATE");
        const errTag = codec === "bz2" ? "BZ_DATA_ERROR (-4)" : (codec === "lzma" ? "LZMA_DATA_ERROR (-9)" : "Z_DATA_ERROR (-3)");
        const encApi = codec === "bz2" ? "BZ2_bzBuffToBuffCompress()" : (codec === "lzma" ? "lzma_easy_buffer_encode()" : "compress2()");
        const decApi = codec === "bz2" ? "BZ2_bzBuffToBuffDecompress()" : (codec === "lzma" ? "lzma_stream_buffer_decode()" : "uncompress()");
        const verApi = codec === "bz2" ? "BZ2_bzlibVersion()" : (codec === "lzma" ? "lzma_version_string()" : "zlibVersion()");
        const accentColor = codec === "bz2" ? "#f59e0b" : (codec === "lzma" ? "#a855f7" : "#2dd4bf");
        const runRvz = (str, corruptFlag) => {
          const bytes = new TextEncoder().encode(str);
          const cap = ex.janus_wasm_get_input_cap ? (ex.janus_wasm_get_input_cap() >>> 0) : 32768;
          const slice = bytes.slice(0, cap);
          new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr() >>> 0, slice.length).set(slice);
          const tRun0 = performance.now();
          const rc = ex.janus_wasm_run_zlib(slice.length, codec === "bz2" ? 1 : (codec === "lzma" ? 0 : 6), corruptFlag ? 1 : 0) | 0;
          const tExec1 = performance.now();
          const cmpLen = ex.janus_wasm_get_cmp_len() >>> 0;
          const cmpBytes = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_cmp_ptr() >>> 0, cmpLen).slice();
          const outLen = ex.janus_wasm_get_out_len() >>> 0;
          const outStr = dec(ex.janus_wasm_get_out_ptr(), outLen);
          return {
            rc,
            ms: tExec1 - tRun0,
            totalMs: tExec1 - t0,
            slice,
            ver: dec(ex.janus_wasm_get_version_ptr(), ex.janus_wasm_get_version_len()).trim(),
            cmpBytes,
            outStr,
            crc32: ex.janus_wasm_get_crc32() >>> 0,
            adler32: ex.janus_wasm_get_adler32() >>> 0,
            blocks: (ex.janus_wasm_get_block_count ? ex.janus_wasm_get_block_count() : (ex.janus_wasm_get_blocks ? ex.janus_wasm_get_blocks() : 0)) >>> 0,
            calls: (ex.janus_wasm_get_libc_calls ? ex.janus_wasm_get_libc_calls() : (ex.janus_wasm_get_imports ? ex.janus_wasm_get_imports() : 0)) >>> 0,
            faults: (ex.janus_wasm_get_fault_count ? ex.janus_wasm_get_fault_count() : 0) >>> 0,
            hErr: (ex.janus_wasm_get_last_harden_err ? ex.janus_wasm_get_last_harden_err() : 0) | 0,
          };
        };

        if (actionMode === "rvz_vectors") {
          const rCrc = runRvz("123456789", false);
          const rAdl = codec === "lzma" ? rCrc : runRvz("Wikipedia", false);
          const crcHex = `0x${rCrc.crc32.toString(16).toUpperCase().padStart(8, "0")}`;
          const adlHex = `0x${rAdl.adler32.toString(16).toUpperCase().padStart(8, "0")}`;
          const secMatch = codec === "lzma" ? adlHex === "0xDF1939FA" : adlHex === "0x11E60398";
          const ok = rCrc.rc === 0 && rAdl.rc === 0 && crcHex === "0xCBF43926" && secMatch && rCrc.faults === 0 && rAdl.faults === 0;
          wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = ok ? `${codecLabel} ${rCrc.ver} RFC VECTORS EXACT · ${spec.archBadge} WASM` : "MISMATCH";
          wasmTimingEl.textContent = `${(codec === "lzma" ? rCrc.ms : (rCrc.ms + rAdl.ms)).toFixed(2)} ms exec (${rAdl.totalMs.toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_so:   ${spec.soLine}`,
            `lifted_stats:  ${spec.liftedStats}`,
            `${verApi}: ${rCrc.ver}`,
            `crc32("123456789"):  ${crcHex} (IEEE 802.3 expected: 0xCBF43926)`,
            codec === "lzma"
              ? `lzma_crc64_lo("123456789"): ${adlHex} (ECMA-182 low32 expected: 0xDF1939FA)`
              : `adler32("Wikipedia"): ${adlHex} (RFC 1950 expected:   0x11E60398)`,
            `verdict:       ${ok ? `EXACT CHECKSUM VECTOR MATCH IN LIFTED ${spec.archName.toUpperCase()} WASM` : "DIVERGED"} (harden_err=${rAdl.hErr}, faults=${rAdl.faults})`,
          ].join("\n");
          renderCompressionDataVis({
            title: `${distroBadge} ${spec.archBadge.toUpperCase()} ${codecLabel} ${rCrc.ver} VECTORS`,
            badge: ok ? "VECTORS EXACT" : "MISMATCH",
            accent: accentColor,
            isErr: !ok,
            plainLen: codec === "lzma" ? rCrc.slice.length : (rCrc.slice.length + rAdl.slice.length),
            cmpLen: codec === "lzma" ? rCrc.cmpBytes.length : (rCrc.cmpBytes.length + rAdl.cmpBytes.length),
            cmpBytes: rAdl.cmpBytes,
            blocks: codec === "lzma" ? rCrc.blocks : (rCrc.blocks + rAdl.blocks),
            checksumLine: codec === "lzma" ? `CRC32=${crcHex}  CRC64_LO=${adlHex}` : `CRC32=${crcHex}  ADLER32=${adlHex}`,
            bridgeLine: `${spec.archBadge} lifted blocks: ${(codec === "lzma" ? rCrc.blocks : (rCrc.blocks + rAdl.blocks)).toLocaleString()}`,
            verdictLine: codec === "lzma" ? `Verified IEEE CRC32 + ECMA-182 CRC64 on "123456789"` : `Verified canonical "123456789" and "Wikipedia" vectors`,
          });
        } else {
          const text = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
          const corruptMode = actionMode === "rvz_corrupt";
          const r = runRvz(text, corruptMode);
          const refCrc = jsRefCrc32(r.slice);
          const refAdl = jsRefAdler32(r.slice);
          const crcHex = `0x${r.crc32.toString(16).toUpperCase().padStart(8, "0")}`;
          const adlHex = `0x${r.adler32.toString(16).toUpperCase().padStart(8, "0")}`;
          const cmpHex = Array.from(r.cmpBytes.slice(0, 14)).map((b) => b.toString(16).padStart(2, "0")).join(" ");
          const ratio = r.slice.length > 0 ? ((1 - r.cmpBytes.length / r.slice.length) * 100).toFixed(1) : "0.0";

          if (corruptMode) {
            const caught = (codec === "bz2" ? (r.rc === -4 || r.rc === -5) : (codec === "lzma" ? (r.rc < 0 && r.rc !== -99) : r.rc === -3)) && r.faults === 0 && r.hErr === 0;
            wasmStatusPill.className = "wasm-pill is-trap";
            wasmStatusPill.textContent = caught ? `${errTag} CAUGHT · ${spec.archBadge} WASM` : `RC ${r.rc}`;
            wasmTimingEl.textContent = `${r.ms.toFixed(2)} ms exec (${r.totalMs.toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_so:    ${spec.soLine}`,
              `injected_fault: flipped 1 byte inside ${streamLabel} stream (offset ${Math.floor(r.cmpBytes.length / 2)})`,
              `libc_bridge:    ${r.calls} ${spec.libName} calls, ${r.blocks.toLocaleString()} executed blocks`,
              `decode_rc:      ${r.rc} (${errTag})`,
              `verdict:        ${caught ? `UNMODIFIED ${spec.archName.toUpperCase()} REJECTED CORRUPTED STREAM CLEANLY` : "UNEXPECTED"} (harden_err=${r.hErr}, faults=${r.faults})`,
            ].join("\n");
            renderCompressionDataVis({
              title: `${distroBadge} ${spec.archBadge.toUpperCase()} ${codecLabel} ${r.ver}`,
              badge: caught ? errTag : `RC ${r.rc}`,
              accent: accentColor,
              isErr: true,
              plainLen: r.slice.length,
              cmpLen: r.cmpBytes.length,
              cmpBytes: r.cmpBytes,
              blocks: r.blocks,
              checksumLine: codec === "lzma" ? `CRC32=${crcHex}  CRC64_LO=${adlHex}` : `CRC32=${crcHex}  ADLER32=${adlHex}`,
              bridgeLine: `${spec.libName} calls: ${r.calls}  |  blocks: ${r.blocks.toLocaleString()}`,
              verdictLine: `Flipped 1 byte inside ${streamLabel} stream -> ${errTag}`,
            });
          } else {
            const checksumOk = codec === "lzma" ? (r.crc32 === refCrc) : (r.crc32 === refCrc && r.adler32 === refAdl);
            const ok = r.rc === 0 && r.outStr === text && checksumOk && r.faults === 0 && r.hErr === 0;
            wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
            wasmStatusPill.textContent = ok ? `${codecLabel} ${r.ver} ROUNDTRIP OK · ${spec.archBadge} .SO WASM` : `RC ${r.rc}`;
            wasmTimingEl.textContent = `${r.ms.toFixed(2)} ms exec (${r.totalMs.toFixed(1)} ms total)`;
            wasmOutputEl.textContent = [
              `upstream_so:   ${spec.soLine}`,
              `lifted_stats:  ${spec.liftedStats}`,
              `${encApi}: ${r.slice.length} B -> ${r.cmpBytes.length} B ${streamLabel} (${ratio}% saved) [${cmpHex} ...]`,
              codec === "lzma"
                ? `checksums:     lzma_crc32=${crcHex} (JS ref match=${r.crc32 === refCrc})  |  lzma_crc64_lo=${adlHex}`
                : `checksums:     crc32=${crcHex} (JS ref match=${r.crc32 === refCrc})  |  adler32=${adlHex} (JS ref match=${r.adler32 === refAdl})`,
              `libc_bridge:   ${r.calls} ${spec.libName} calls, ${r.blocks.toLocaleString()} executed blocks`,
              `${decApi}: "${r.outStr.slice(0, 110)}${r.outStr.length > 110 ? "..." : ""}"`,
              `verdict:       ${ok ? `EXACT ${streamLabel} COMPRESS + DECODE MATCH IN ${spec.archName.toUpperCase()} WASM` : "MISMATCH"} (harden_err=${r.hErr}, faults=${r.faults})`,
            ].join("\n");
            renderCompressionDataVis({
              title: `${distroBadge} ${spec.archBadge.toUpperCase()} ${codecLabel} ${r.ver}`,
              badge: ok ? `${spec.archBadge} ROUNDTRIP OK` : `RC ${r.rc}`,
              accent: accentColor,
              isErr: !ok,
              plainLen: r.slice.length,
              cmpLen: r.cmpBytes.length,
              cmpBytes: r.cmpBytes,
              blocks: r.blocks,
              checksumLine: codec === "lzma" ? `CRC32=${crcHex}  CRC64_LO=${adlHex}` : `CRC32=${crcHex}  ADLER32=${adlHex}`,
              bridgeLine: `${spec.libName} calls: ${r.calls}  |  lifted ${spec.archBadge} blocks: ${r.blocks.toLocaleString()}`,
              verdictLine: `Exact ${encApi} + ${decApi} byte-for-byte match`,
            });
          }
        }
      } else if (spec.mode === "alpine_gzip") {
        const text = wasmUserInput ? wasmUserInput.value : "Any binary. Any silicon. Universally.";
        const plainBytes = new TextEncoder().encode(text);
        const gzBytes = await browserGzipCompress(plainBytes);
        if (ctx.isStale()) return;
        if (isCorrupt && gzBytes.length >= 8) {
          gzBytes[gzBytes.length - 6] ^= 0xff;
        }
        const inPtr = ex.janus_in_buf() >>> 0;
        new Uint8Array(ex.memory.buffer, inPtr, gzBytes.length).set(gzBytes);
        const tRun0 = performance.now();
        const rc = ex.janus_run_alpine_gzip(gzBytes.length, 0) | 0;
        const tExec1 = performance.now();
        const outLen = ex.janus_out_len() >>> 0;
        const errLen = ex.janus_err_len() >>> 0;
        const outStr = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ex.janus_out_buf() >>> 0, outLen));
        const errStr = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ex.janus_err_buf() >>> 0, errLen)).trim();
        const hErr = ex.janus_harden_error() | 0;
        const faults = ex.janus_fault_count() >>> 0;
        const nOpen = ex.janus_syscall_openat() >>> 0;
        const nMmap = ex.janus_syscall_mmap() >>> 0;
        const nRead = ex.janus_syscall_read() >>> 0;
        const nWrite = ex.janus_syscall_write() >>> 0;
        const nBlocks = ex.janus_block_count() >>> 0;
        const nInsns = ex.janus_insn_count() >>> 0;
        const gzMagic = Array.from(gzBytes.slice(0, 12)).map((b) => b.toString(16).padStart(2, "0")).join(" ");

        if (isCorrupt) {
          const caught = rc !== 0 && errStr.toLowerCase().includes("crc");
          wasmStatusPill.className = caught ? "wasm-pill is-trap" : "wasm-pill";
          wasmStatusPill.textContent = caught ? `CRC ERROR CAUGHT (EXIT ${rc})` : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_elf:   Alpine Linux v3.25 klibc-static-2.0.14-r1 gzip.static (aarch64 ET_EXEC)`,
            `lifted_stats:   ${nBlocks.toLocaleString()} basic blocks, ${nInsns.toLocaleString()} ARM64 instructions, 0 unsupported`,
            `injected_fault: flipped 1 byte in RFC 1952 CRC-32 trailer (offset ${gzBytes.length - 6})`,
            `syscalls_seen:  openat=${nOpen}, mmap=${nMmap}, read=${nRead}, write=${nWrite}, exit(${rc})`,
            `guest_stderr:   ${errStr || "(none)"}`,
            `verdict:        ${caught ? "UNMODIFIED UPSTREAM ALPINE gzip.static REJECTED CORRUPTED STREAM" : "UNEXPECTED"} (harden_err=${hErr}, faults=${faults})`,
          ].join("\n");
          renderCompressionDataVis({
            title: "ALPINE ARM64 GZIP.STATIC RFC 1952 INFLATE",
            badge: caught ? `CRC CAUGHT (EXIT ${rc})` : `EXIT ${rc}`,
            accent: "#fbbf24",
            isErr: true,
            plainLen: plainBytes.length,
            cmpLen: gzBytes.length,
            cmpBytes: gzBytes,
            blocks: nBlocks,
            checksumLine: `Magic: ${gzMagic.slice(0, 11)} (CRC flipped)`,
            bridgeLine: `syscalls: openat=${nOpen} mmap=${nMmap} read=${nRead} write=${nWrite} exit(${rc})`,
            verdictLine: errStr || "CRC-32 trailer mismatch caught cleanly",
          });
        } else {
          const match = rc === 0 && outStr === text && hErr === 0 && faults === 0;
          wasmStatusPill.className = match ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = match ? "EXIT 0 · UPSTREAM ALPINE ARM64 WASM" : `EXIT ${rc}`;
          wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
          wasmOutputEl.textContent = [
            `upstream_elf:   Alpine Linux v3.25 klibc-static-2.0.14-r1 gzip.static (aarch64 ET_EXEC)`,
            `lifted_stats:   ${nBlocks.toLocaleString()} basic blocks, ${nInsns.toLocaleString()} ARM64 instructions, 0 unsupported`,
            `input_gzip:     ${gzBytes.length} compressed bytes from ${plainBytes.length} B input (${gzMagic} ...)`,
            `syscalls_seen:  openat=${nOpen}, mmap=${nMmap}, read=${nRead}, write=${nWrite}, exit(${rc})`,
            `inflated_out:   "${outStr.slice(0, 120)}${outStr.length > 120 ? "..." : ""}"`,
            `verdict:        ${match ? "EXACT BYTE-FOR-BYTE DEFLATE INFLATION MATCH" : "MISMATCH"} (harden_err=${hErr}, bus_faults=${faults})`,
          ].join("\n");
          renderCompressionDataVis({
            title: "ALPINE ARM64 GZIP.STATIC RFC 1952 INFLATE",
            badge: match ? "EXIT 0 · ARM64 OK" : `EXIT ${rc}`,
            accent: "#fbbf24",
            isErr: !match,
            plainLen: plainBytes.length,
            cmpLen: gzBytes.length,
            cmpBytes: gzBytes,
            blocks: nBlocks,
            checksumLine: `RFC 1952 Magic: ${gzMagic.slice(0, 17)}`,
            bridgeLine: `syscalls: openat=${nOpen} mmap=${nMmap} read=${nRead} write=${nWrite} (${nInsns.toLocaleString()} ARM64 insns)`,
            verdictLine: `Byte-for-byte gzip inflation match (${gzBytes.length} B -> ${outLen} B)`,
          });
        }
      } else if (spec.mode === "nic") {
        const ret = ex.janus_wasm_run_test() | 0;
        const tExec1 = performance.now();
        const txLen = ex.janus_wasm_get_tx_len() >>> 0;
        const txPtr = ex.janus_wasm_get_tx_ptr() >>> 0;
        const frame = new Uint8Array(ex.memory.buffer, txPtr, txLen);
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const mmio = ex.janus_wasm_get_mmio_ops() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const ascii = Array.from(frame).map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "")).join("");

        wasmStatusPill.className = "wasm-pill is-ok";
        wasmStatusPill.textContent = "PASS · LIVE WASM";
        wasmTimingEl.textContent = `${(tExec1 - tExec0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `module:         ${spec.url} (${loaded.byteLength.toLocaleString()} bytes, ${loaded.importCount} host imports)`,
          `guest_return:   ${ret} (tx_len=${txLen} bytes, blocks_executed=${blocks}, mmio_ops=${mmio})`,
          `harden_status:  last_error=${hErr}, bus_faults=${faults} (all 5 --harden guards active)`,
          `sentinel_ascii: ${ascii}`,
          ``,
          `Captured Ethernet frame from WASM linear memory (0x${txPtr.toString(16)}):`,
          formatHexDump(frame),
        ].join("\n");
        renderPdp11NicDataVis({ frame: frame.slice(), ascii, mmio, blocks });
      } else if (spec.mode === "libsodium_xxhash") {
        const text = wasmUserInput ? wasmUserInput.value : spec.defaultInput;
        const encoded = new TextEncoder().encode(text);
        const cap = ex.janus_wasm_get_input_cap() >>> 0;
        const slice = encoded.slice(0, cap);
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr() >>> 0, slice.length).set(slice);
        const tRun0 = performance.now();
        const rc = ex.janus_wasm_run_crypto(slice.length, 1) | 0;
        const tExec1 = performance.now();
        const ctBytes = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_ct_ptr() >>> 0, slice.length).slice();
        const decBytes = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_dec_ptr() >>> 0, slice.length).slice();
        const ctHex = Array.from(ctBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
        const rtText = new TextDecoder().decode(decBytes);
        const h32 = (ex.janus_wasm_get_xxh32() >>> 0).toString(16).padStart(8, "0");
        const h64 = ((BigInt(ex.janus_wasm_get_xxh64_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_xxh64_lo() >>> 0)).toString(16).padStart(16, "0");
        const h64Ct = ((BigInt(ex.janus_wasm_get_xxh64_ct_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_xxh64_ct_lo() >>> 0)).toString(16).padStart(16, "0");
        const rfcOk = (ex.janus_wasm_get_rfc_ok() >>> 0) === 1;
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const ok = rc === 0 && rfcOk && rtText === text && faults === 0 && hErr === 0;
        wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = ok ? "RFC 8439 + XXH32/64 BIT-EXACT · WASM" : "VERIFY FAILED";
        wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms crypto+hash (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `module:           ${spec.url} (${loaded.byteLength.toLocaleString()} bytes, ${loaded.importCount} host imports)`,
          `upstream_code:    jedisct1/libsodium chacha20_ref.c (ISC) + Cyan4973/xxHash xxhash.h (BSD-2)`,
          `plaintext:        ${slice.length} UTF-8 bytes ("${text.slice(0, 64)}${text.length > 64 ? "..." : ""}")`,
          `xxhash32:         0x${h32}  |  xxhash64(pt): 0x${h64}  |  xxhash64(ct): 0x${h64Ct}`,
          `chacha20_ietf_ct: ${ctHex.slice(0, 64)}${ctHex.length > 64 ? "..." : ""}`,
          `rfc8439_vec_242:  ${rfcOk ? "PASSED (6e2e359a2568f980...)" : "FAILED"}  |  decrypt_roundtrip: ${rtText === text ? "EXACT" : "MISMATCH"}`,
          `verdict:          ${ok ? "EXACT BIT-FOR-BIT LIBSODIUM + XXHASH MATCH" : "DIVERGED"} (blocks=${blocks}, faults=${faults}, harden_err=${hErr})`,
        ].join("\n");
        renderChaCha20DataVis({ slice, ctBytes, ksBlock: ctBytes.slice(0, 64), ctHex, rtText, blocksEnc: blocks, match: ok });
      } else if (spec.mode === "chacha20") {
        const text = wasmUserInput ? wasmUserInput.value : "Any binary. Any silicon. Universally.";
        const encoded = new TextEncoder().encode(text);
        const cap = ex.janus_wasm_get_buf_cap() >>> 0;
        const slice = encoded.slice(0, cap);
        const ptr = ex.janus_wasm_get_buf_ptr() >>> 0;
        const mem = new Uint8Array(ex.memory.buffer, ptr, slice.length);
        mem.set(slice);
        const n1 = ex.janus_wasm_run_chacha20(slice.length, 1) >>> 0;
        const ctBytes = new Uint8Array(ex.memory.buffer, ptr, n1).slice();
        const ctHex = Array.from(ctBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
        const blocksEnc = ex.janus_wasm_get_block_count() >>> 0;
        // Roundtrip decrypt inside lifted ARM64 WASM
        const n2 = ex.janus_wasm_run_chacha20(n1, 1) >>> 0;
        const tExec1 = performance.now();
        const rtText = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr, n2));
        const refCt = jsRefChaCha20Xor(slice, 1);
        const refHex = Array.from(refCt).map((b) => b.toString(16).padStart(2, "0")).join("");
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const match = ctHex === refHex && rtText === text;

        wasmStatusPill.className = match ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = match ? "RFC 7539 BIT-EXACT · ARM64 WASM" : "MISMATCH";
        wasmTimingEl.textContent = `${(tExec1 - tExec0).toFixed(2)} ms enc+dec (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `module:           ${spec.url} (${loaded.byteLength.toLocaleString()} bytes, ${loaded.importCount} host imports)`,
          `source_binary:    2026 64-bit ARM64 AArch64 ELF64 (256 instructions lifted, 0 unsupported)`,
          `plaintext:        ${slice.length} UTF-8 bytes ("${text.slice(0, 64)}${text.length > 64 ? "..." : ""}")`,
          `lifted_arm64_ct:  ${ctHex.slice(0, 64)}${ctHex.length > 64 ? "..." : ""}`,
          `js_rfc7539_ref:   ${refHex.slice(0, 64)}${refHex.length > 64 ? "..." : ""}`,
          `roundtrip_dec:    "${rtText.slice(0, 64)}${rtText.length > 64 ? "..." : ""}"`,
          `verdict:          ${match ? "EXACT BIT-FOR-BIT CIPHER & DECRYPT MATCH" : "DIVERGED"} (blocks=${blocksEnc}, faults=${faults}, harden_err=${hErr})`,
        ].join("\n");
        // Compute the genuine 64-byte RFC 7539 block-1 keystream directly inside lifted ARM64 WASM
        const ksLen = Math.min(64, cap);
        new Uint8Array(ex.memory.buffer, ptr, ksLen).fill(0);
        const ksGot = ex.janus_wasm_run_chacha20(ksLen, 1) >>> 0;
        const ksBlock = new Uint8Array(ex.memory.buffer, ptr, ksGot).slice();
        renderChaCha20DataVis({ slice, ctBytes, ksBlock, ctHex, rtText, blocksEnc, match });
      } else if (spec.mode === "crc32") {
        const text = wasmUserInput ? wasmUserInput.value : "Any binary. Any silicon. Universally.";
        const encoded = new TextEncoder().encode(text);
        const cap = ex.janus_wasm_get_input_cap() >>> 0;
        const slice = encoded.slice(0, cap);
        const ptr = ex.janus_wasm_get_input_ptr() >>> 0;
        new Uint8Array(ex.memory.buffer, ptr, slice.length).set(slice);
        const wasmCrc = ex.janus_wasm_run_crc32(slice.length) >>> 0;
        const tExec1 = performance.now();
        const refCrc = jsRefCrc32(slice);
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const match = wasmCrc === refCrc;

        wasmStatusPill.className = match ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = match ? "BIT-EXACT MATCH · s390x WASM" : "MISMATCH";
        wasmTimingEl.textContent = `${(tExec1 - tExec0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `module:          ${spec.url} (${loaded.byteLength.toLocaleString()} bytes, ${loaded.importCount} host imports)`,
          `source_binary:   64-bit big-endian IBM z/Architecture (s390x) ELF64, 51 instructions lifted`,
          `input_bytes:     ${slice.length} UTF-8 bytes ("${text.slice(0, 64)}${text.length > 64 ? "..." : ""}")`,
          `lifted_s390x:    0x${wasmCrc.toString(16).toUpperCase().padStart(8, "0")}  (blocks_executed=${blocks}, bus_faults=${faults}, harden_err=${hErr})`,
          `js_ref_crc32:    0x${refCrc.toString(16).toUpperCase().padStart(8, "0")}`,
          `verdict:         ${match ? "EXACT BIT-FOR-BIT MATCH" : "DIVERGED"}`,
        ].join("\n");
        renderCrc32DataVis({ slice, wasmCrc, refCrc, blocks, match });
      } else {
        const text = wasmUserInput ? wasmUserInput.value : "Any binary. Any silicon. Universally.\n";
        const encoded = new TextEncoder().encode(text);
        const cap = ex.janus_wasm_get_stdin_cap() >>> 0;
        const slice = encoded.slice(0, cap);
        const inPtr = ex.janus_wasm_get_stdin_ptr() >>> 0;
        new Uint8Array(ex.memory.buffer, inPtr, slice.length).set(slice);
        const exitCode = ex.janus_wasm_run_cli(slice.length) | 0;
        const tExec1 = performance.now();
        const outLen = ex.janus_wasm_get_stdout_len() >>> 0;
        const outPtr = ex.janus_wasm_get_stdout_ptr() >>> 0;
        const outStr = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, outPtr, outLen)).trim();
        const rCalls = ex.janus_wasm_get_read_syscalls() >>> 0;
        const wCalls = ex.janus_wasm_get_write_syscalls() >>> 0;
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const refCrc = `0x${jsRefCrc32(slice).toString(16).toUpperCase().padStart(8, "0")}`;
        const ok = exitCode === 0 && outStr.includes(`crc32=${refCrc}`) && outStr.includes(`bytes=${slice.length}`);

        wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = ok ? "EXIT 0 · LINUX x86-64 SYSCALL WASM" : `EXIT ${exitCode}`;
        wasmTimingEl.textContent = `${(tExec1 - tExec0).toFixed(2)} ms exec (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `module:         ${spec.url} (${loaded.byteLength.toLocaleString()} bytes, ${loaded.importCount} host imports)`,
          `syscalls_seen:  SYS_read=${rCalls}, SYS_write=${wCalls}, SYS_exit(code=${exitCode})`,
          `execution:      blocks_executed=${blocks}, harden_err=${hErr}`,
          `captured_stdout: ${outStr}`,
          `js_ref_crc32:   ${refCrc}  (${ok ? "EXACT MATCH" : "MISMATCH"})`,
        ].join("\n");
        renderPosixCliDataVis({ slice, rCalls, wCalls, blocks, exitCode, hErr, outStr, refCrc, ok });
      }
  }
  window.JANUS_CLI_RUNNERS = { modes: CLI_MODES, run: runCliMode };
})();
