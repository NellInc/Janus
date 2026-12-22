use janus_aot_rs::{
    audit_wasm_zero_imports, encode_capsule_v2_raw, parse_and_verify_capsule_v2, sha256_hex,
    verify_sha256, CapsuleV2, JanusError, CAPSULE_FLAG_HARDENED,
};

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(verify_sha256(b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());
    assert!(matches!(
        verify_sha256(b"abc", "0000000000000000000000000000000000000000000000000000000000000000"),
        Err(JanusError::Sha256Mismatch { .. })
    ));
}

#[test]
fn capsule_v2_roundtrip_and_tamper_rejection() {
    let cap = CapsuleV2 {
        arch: "x86_64".to_string(),
        flags: CAPSULE_FLAG_HARDENED,
        step_count: 90,
        pc: 0x1000,
        ram_base_va: 0x2000_0000,
        ram_raw_len: 16,
        image_sha256: [0xAB; 32],
        registers: vec![0x1111, 0x2222, 0x3333, 0x4444],
        metadata_json: r#"{"source":"rust-sdk"}"#.to_string(),
        ram_payload: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    };
    let wire = encode_capsule_v2_raw(&cap).expect("encode capsule");
    let decoded = parse_and_verify_capsule_v2(&wire, Some(&cap.image_sha256_hex())).expect("decode");
    assert_eq!(decoded, cap);
    assert!(decoded.is_hardened());

    // Flip 1 bit in RAM payload -> MUST fail closed with CapsuleTamper
    let mut tampered = wire.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        parse_and_verify_capsule_v2(&tampered, None),
        Err(JanusError::CapsuleTamper(_))
    ));
}

#[test]
fn wasm_zero_import_auditor_detects_imports_and_exports() {
    // Minimal valid zero-import WASM module exporting `ok` (func 0)
    let clean_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
        0x03, 0x02, 0x01, 0x00,             // func section: 1 func of type 0
        0x07, 0x06, 0x01, 0x02, b'o', b'k', 0x00, 0x00, // export "ok"
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section: end
    ];
    let rep = audit_wasm_zero_imports(clean_wasm).expect("audit clean wasm");
    assert!(rep.zero_imports);
    assert_eq!(rep.import_count, 0);
    assert_eq!(rep.export_names, vec!["ok".to_string()]);

    // Module with 1 import section entry -> zero_imports MUST be false
    let imported_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        0x02, 0x07, 0x01, 0x01, b'e', 0x01, b'f', 0x00, 0x00,
    ];
    let imp_rep = audit_wasm_zero_imports(imported_wasm).expect("audit imported wasm");
    assert!(!imp_rep.zero_imports);
    assert_eq!(imp_rep.import_count, 1);
}
