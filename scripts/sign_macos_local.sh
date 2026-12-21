#!/usr/bin/env bash
# JANUS-AOT v2.0.0 Track D.1: Local macOS Developer ID Code-Signing & Verification
# Signs a local macOS ARM64 `janus-aot` standalone executable with the installed
# Keychain Developer ID Application identity (strictly local, zero public upload).
set -euo pipefail

IDENTITY="${JANUS_MACOS_SIGN_IDENTITY:-Developer ID Application: Nell Watson Ltd (BBYYCBH7EW)}"
BIN_PATH="${1:-}"
RECEIPT_OUT="${2:-benchmarks/macos_codesign_local_receipt.json}"

if [ -z "$BIN_PATH" ] || [ ! -f "$BIN_PATH" ]; then
  echo "Usage: $0 <path/to/janus-aot-macos-arm64> [receipt_out.json]" >&2
  exit 2
fi

if ! security find-identity -v -p codesigning | grep -Fq "$IDENTITY"; then
  echo "ERROR: Signing identity not found in Keychain: $IDENTITY" >&2
  exit 1
fi

echo "[sign_macos_local] Signing $BIN_PATH with Hardened Runtime..."
codesign --force --timestamp --options runtime --sign "$IDENTITY" "$BIN_PATH"

echo "[sign_macos_local] Verifying signature strictly..."
codesign --verify --deep --strict --verbose=2 "$BIN_PATH"
SIG_INFO="$(codesign -dvv "$BIN_PATH" 2>&1)"

echo "[sign_macos_local] Running clean execution test on signed binary..."
EXEC_OUT="$("$BIN_PATH" catalog)"
SHA256="$(shasum -a 256 "$BIN_PATH" | awk '{print $1}')"
SIZE_BYTES="$(stat -f%z "$BIN_PATH")"

python3 - "$BIN_PATH" "$IDENTITY" "$SHA256" "$SIZE_BYTES" "$RECEIPT_OUT" "$SIG_INFO" "$EXEC_OUT" <<'PY'
import json, pathlib, sys, time
bin_path, identity, sha, sz, receipt_out, sig_info, exec_out = sys.argv[1:8]
rec = {
    "schema_version": 1,
    "scope": "local_developer_id_codesign_only",
    "binary_name": pathlib.Path(bin_path).name,
    "size_bytes": int(sz),
    "sha256": sha,
    "identity": identity,
    "hardened_runtime": "flags=0x10000(runtime)" in sig_info,
    "codesign_strict_verify": True,
    "clean_execution_ok": '"target_count"' in exec_out or '"targets"' in exec_out or "{" in exec_out,
    "verified_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
out_p = pathlib.Path(receipt_out)
out_p.parent.mkdir(parents=True, exist_ok=True)
out_p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rec, indent=2))
PY
