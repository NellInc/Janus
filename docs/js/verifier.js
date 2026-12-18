// JANUS Sprint 84: Zero-Dependency WebCrypto SHA-256 Artifact Verifier (T019, T030)

let sumsPromise = null;

export async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function loadSha256Sums(url = "assets/wasm/SHA256SUMS.txt") {
  if (!sumsPromise) {
    sumsPromise = fetch(url)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status} loading SHA256SUMS.txt`);
        return r.text();
      })
      .then((text) => {
        const map = new Map();
        for (const line of text.split(/\r?\n/)) {
          const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
          if (m) map.set(m[2].trim(), m[1].toLowerCase());
        }
        return map;
      });
  }
  return sumsPromise;
}

export async function verifyWasmBytes(fileName, buffer, expectedHex = "") {
  const actual = await sha256Hex(buffer);
  let target = String(expectedHex || "").toLowerCase();
  if (!target) {
    const sums = await loadSha256Sums();
    target = sums.get(fileName) || "";
  }
  return {
    file: fileName,
    actual,
    expected: target,
    ok: Boolean(target) && actual === target,
  };
}
