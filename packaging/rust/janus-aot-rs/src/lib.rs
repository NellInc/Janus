//! JANUS-AOT v2.1.0 Zero-Dependency Rust Host SDK (`janus-aot-rs`).
//!
//! Provides fail-closed, pure-Rust primitives for embedding and auditing JANUS-AOT artifacts:
//! - FIPS 180-4 SHA-256 (`sha256`, `sha256_hex`, `verify_sha256`)
//! - `JNST v2` portable cross-runtime checkpoint capsule codec & tamper-seal verification
//! - Zero-import WebAssembly 1.0 binary header, section, import, and export auditor
//!
//! License: Apache-2.0

use std::fmt;

/// Fixed magic bytes for `JNST v2` portable capsules.
pub const CAPSULE_MAGIC: [u8; 4] = *b"JNST";
/// Supported `JNST` format version.
pub const CAPSULE_VERSION: u32 = 2;
/// Flag bit indicating zlib-compressed guest RAM payload.
pub const CAPSULE_FLAG_ZLIB: u32 = 1 << 0;
/// Flag bit indicating universal `--harden` guards enabled.
pub const CAPSULE_FLAG_HARDENED: u32 = 1 << 1;

const HDR_SIZE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JanusError {
    Sha256Mismatch { expected: String, actual: String },
    CapsuleFormat(String),
    CapsuleTamper(String),
    WasmFormat(String),
}

impl fmt::Display for JanusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JanusError::Sha256Mismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            JanusError::CapsuleFormat(msg) => write!(f, "JNST v2 format error: {msg}"),
            JanusError::CapsuleTamper(msg) => write!(f, "JNST v2 tamper error: {msg}"),
            JanusError::WasmFormat(msg) => write!(f, "WASM format error: {msg}"),
        }
    }
}

impl std::error::Error for JanusError {}

// ---------------------------------------------------------------------------
// Pure-Rust FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute a 32-byte SHA-256 digest over arbitrary bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256(data))
}

pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<String, JanusError> {
    let actual = sha256_hex(data);
    let want = expected_hex.trim().to_ascii_lowercase();
    if actual != want {
        return Err(JanusError::Sha256Mismatch {
            expected: want,
            actual,
        });
    }
    Ok(actual)
}

// ---------------------------------------------------------------------------
// JNST v2 Portable Cross-Runtime Capsule Codec & Seal Verifier
// ---------------------------------------------------------------------------

pub fn arch_id_to_name(id: u32) -> Option<&'static str> {
    match id {
        1 => Some("x86_64"),
        2 => Some("arm64"),
        3 => Some("riscv64"),
        4 => Some("pdp11"),
        5 => Some("m68k"),
        6 => Some("x86_32"),
        7 => Some("arm32"),
        8 => Some("mips_be"),
        9 => Some("ppc_be"),
        10 => Some("s390x"),
        11 => Some("sh4"),
        12 => Some("mos6502"),
        13 => Some("z80"),
        14 => Some("pi32v2"),
        _ => None,
    }
}

pub fn arch_name_to_id(name: &str) -> Option<u32> {
    match name {
        "x86_64" => Some(1),
        "arm64" => Some(2),
        "riscv64" => Some(3),
        "pdp11" => Some(4),
        "m68k" => Some(5),
        "x86_32" => Some(6),
        "arm32" => Some(7),
        "mips_be" => Some(8),
        "ppc_be" => Some(9),
        "s390x" => Some(10),
        "sh4" => Some(11),
        "mos6502" => Some(12),
        "z80" => Some(13),
        "pi32v2" => Some(14),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleV2 {
    pub arch: String,
    pub flags: u32,
    pub step_count: u64,
    pub pc: u64,
    pub ram_base_va: u64,
    pub ram_raw_len: u32,
    pub image_sha256: [u8; 32],
    pub registers: Vec<u64>,
    pub metadata_json: String,
    pub ram_payload: Vec<u8>,
}

impl CapsuleV2 {
    pub fn is_hardened(&self) -> bool {
        (self.flags & CAPSULE_FLAG_HARDENED) != 0
    }

    pub fn is_zlib_compressed(&self) -> bool {
        (self.flags & CAPSULE_FLAG_ZLIB) != 0
    }

    pub fn image_sha256_hex(&self) -> String {
        bytes_to_hex(&self.image_sha256)
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
        buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
    ])
}

/// Encode and SHA-256 seal a `CapsuleV2` into canonical `JNST v2` binary bytes (uncompressed payload).
pub fn encode_capsule_v2_raw(cap: &CapsuleV2) -> Result<Vec<u8>, JanusError> {
    let arch_id = arch_name_to_id(&cap.arch)
        .ok_or_else(|| JanusError::CapsuleFormat(format!("unknown arch {}", cap.arch)))?;
    let flags = cap.flags & !CAPSULE_FLAG_ZLIB;
    let meta_bytes = cap.metadata_json.as_bytes();
    let mut body = Vec::with_capacity(cap.registers.len() * 8 + meta_bytes.len() + cap.ram_payload.len());
    for &r in &cap.registers {
        body.extend_from_slice(&r.to_le_bytes());
    }
    body.extend_from_slice(meta_bytes);
    body.extend_from_slice(&cap.ram_payload);

    let mut hdr = Vec::with_capacity(HDR_SIZE);
    hdr.extend_from_slice(&CAPSULE_MAGIC);
    hdr.extend_from_slice(&CAPSULE_VERSION.to_le_bytes());
    hdr.extend_from_slice(&arch_id.to_le_bytes());
    hdr.extend_from_slice(&flags.to_le_bytes());
    hdr.extend_from_slice(&cap.step_count.to_le_bytes());
    hdr.extend_from_slice(&cap.pc.to_le_bytes());
    hdr.extend_from_slice(&cap.ram_base_va.to_le_bytes());
    hdr.extend_from_slice(&(cap.ram_payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(cap.registers.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(cap.ram_payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0u64.to_le_bytes());
    debug_assert_eq!(hdr.len(), HDR_SIZE);

    let mut seal_in = Vec::with_capacity(HDR_SIZE + 32 + body.len());
    seal_in.extend_from_slice(&hdr);
    seal_in.extend_from_slice(&cap.image_sha256);
    seal_in.extend_from_slice(&body);
    let seal = sha256(&seal_in);

    let mut out = Vec::with_capacity(HDR_SIZE + 64 + body.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&cap.image_sha256);
    out.extend_from_slice(&seal);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Fail-closed parser and SHA-256 seal verifier for `JNST v2` binary capsules.
pub fn parse_and_verify_capsule_v2(
    raw: &[u8],
    expected_image_sha256: Option<&str>,
) -> Result<CapsuleV2, JanusError> {
    if raw.len() < HDR_SIZE + 64 {
        return Err(JanusError::CapsuleFormat(format!("capsule too short ({} bytes)", raw.len())));
    }
    if raw[0..4] != CAPSULE_MAGIC {
        return Err(JanusError::CapsuleFormat("invalid JNST magic".into()));
    }
    let version = read_u32_le(raw, 4);
    if version != CAPSULE_VERSION {
        return Err(JanusError::CapsuleFormat(format!("unsupported version {version}")));
    }
    let arch_id = read_u32_le(raw, 8);
    let arch = arch_id_to_name(arch_id)
        .ok_or_else(|| JanusError::CapsuleFormat(format!("unknown arch_id {arch_id}")))?;
    let flags = read_u32_le(raw, 12);
    let step_count = read_u64_le(raw, 16);
    let pc = read_u64_le(raw, 24);
    let ram_base_va = read_u64_le(raw, 32);
    let ram_raw_len = read_u32_le(raw, 40);
    let reg_cnt = read_u32_le(raw, 44) as usize;
    let meta_len = read_u32_le(raw, 48) as usize;
    let ram_pay_len = read_u32_le(raw, 52) as usize;

    let img_digest = &raw[HDR_SIZE..HDR_SIZE + 32];
    let stored_seal = &raw[HDR_SIZE + 32..HDR_SIZE + 64];
    let body = &raw[HDR_SIZE + 64..];

    let expected_body = reg_cnt
        .checked_mul(8)
        .and_then(|v| v.checked_add(meta_len))
        .and_then(|v| v.checked_add(ram_pay_len))
        .ok_or_else(|| JanusError::CapsuleFormat("payload size overflow".into()))?;
    if body.len() != expected_body {
        return Err(JanusError::CapsuleFormat(format!(
            "body length mismatch: got {}, expected {expected_body}",
            body.len()
        )));
    }

    let mut seal_in = Vec::with_capacity(HDR_SIZE + 32 + body.len());
    seal_in.extend_from_slice(&raw[..HDR_SIZE]);
    seal_in.extend_from_slice(img_digest);
    seal_in.extend_from_slice(body);
    let computed_seal = sha256(&seal_in);
    if computed_seal.as_slice() != stored_seal {
        return Err(JanusError::CapsuleTamper("SHA-256 seal mismatch".into()));
    }

    if let Some(want_hex) = expected_image_sha256 {
        let got_hex = bytes_to_hex(img_digest);
        if got_hex != want_hex.trim().to_ascii_lowercase() {
            return Err(JanusError::CapsuleTamper("guest image SHA-256 mismatch".into()));
        }
    }

    let mut pos = 0usize;
    let mut registers = Vec::with_capacity(reg_cnt);
    for _ in 0..reg_cnt {
        registers.push(read_u64_le(body, pos));
        pos += 8;
    }
    let metadata_json = std::str::from_utf8(&body[pos..pos + meta_len])
        .map_err(|_| JanusError::CapsuleFormat("non-UTF-8 metadata JSON".into()))?
        .to_string();
    pos += meta_len;
    let ram_payload = body[pos..pos + ram_pay_len].to_vec();

    let mut image_sha256 = [0u8; 32];
    image_sha256.copy_from_slice(img_digest);

    Ok(CapsuleV2 {
        arch: arch.to_string(),
        flags,
        step_count,
        pc,
        ram_base_va,
        ram_raw_len,
        image_sha256,
        registers,
        metadata_json,
        ram_payload,
    })
}

// ---------------------------------------------------------------------------
// Zero-Import WebAssembly 1.0 Binary Header & Section Auditor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmAuditReport {
    pub byte_length: usize,
    pub sha256: String,
    pub zero_imports: bool,
    pub import_count: usize,
    pub export_names: Vec<String>,
    pub section_ids: Vec<u8>,
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Result<u32, JanusError> {
    let mut val: u32 = 0;
    let mut shift: u32 = 0;
    for _ in 0..5 {
        if *pos >= data.len() {
            return Err(JanusError::WasmFormat("truncated ULEB128".into()));
        }
        let byte = data[*pos];
        *pos += 1;
        val |= ((byte & 0x7f) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(JanusError::WasmFormat("overlong ULEB128".into()))
}

/// Audit a raw WebAssembly binary for valid header, section bounds, zero host imports, and exports.
pub fn audit_wasm_zero_imports(wasm: &[u8]) -> Result<WasmAuditReport, JanusError> {
    if wasm.len() < 8 || &wasm[0..4] != b"\0asm" || &wasm[4..8] != &[1, 0, 0, 0] {
        return Err(JanusError::WasmFormat("invalid WASM 1.0 magic/version".into()));
    }
    let mut pos = 8usize;
    let mut section_ids = Vec::new();
    let mut import_count = 0usize;
    let mut export_names = Vec::new();

    while pos < wasm.len() {
        let sec_id = wasm[pos];
        pos += 1;
        if sec_id > 12 {
            return Err(JanusError::WasmFormat(format!("invalid section id {sec_id}")));
        }
        let sec_len = read_uleb128(wasm, &mut pos)? as usize;
        if pos + sec_len > wasm.len() {
            return Err(JanusError::WasmFormat("section length exceeds module bounds".into()));
        }
        section_ids.push(sec_id);
        let sec_end = pos + sec_len;
        if sec_id == 2 {
            let mut sp = pos;
            import_count = read_uleb128(wasm, &mut sp)? as usize;
        } else if sec_id == 7 {
            let mut sp = pos;
            let count = read_uleb128(wasm, &mut sp)? as usize;
            for _ in 0..count {
                let nlen = read_uleb128(wasm, &mut sp)? as usize;
                if sp + nlen + 1 > sec_end {
                    return Err(JanusError::WasmFormat("truncated export entry".into()));
                }
                let name = std::str::from_utf8(&wasm[sp..sp + nlen])
                    .map_err(|_| JanusError::WasmFormat("non-UTF-8 export name".into()))?
                    .to_string();
                sp += nlen + 1; // name + kind byte
                let _idx = read_uleb128(wasm, &mut sp)?;
                export_names.push(name);
            }
        }
        pos = sec_end;
    }

    Ok(WasmAuditReport {
        byte_length: wasm.len(),
        sha256: sha256_hex(wasm),
        zero_imports: import_count == 0,
        import_count,
        export_names,
        section_ids,
    })
}
