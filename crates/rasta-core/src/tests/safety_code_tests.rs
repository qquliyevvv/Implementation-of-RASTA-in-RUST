//! Safety-code unit vectors.

use crate::core::safety_code::{Md4, SafetyCodeConfig, SafetyCodeMode};

#[test]
fn test_md4_known_vectors() {
    let empty_digest = Md4::new().finalize();
    assert_eq!(
        empty_digest,
        [
            0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0,
            0x89, 0xc0,
        ]
    );

    let mut md4 = Md4::new();
    md4.update(b"abc");
    assert_eq!(
        md4.finalize(),
        [
            0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52, 0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6,
            0x72, 0x9d,
        ]
    );
}

#[test]
fn test_safety_code_modes() {
    let pdu_data = b"rasta-pdu-payload-test-string";

    // Mode: None
    let config_none = SafetyCodeConfig {
        mode: SafetyCodeMode::None,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    assert_eq!(config_none.len(), 0);
    assert_eq!(config_none.calculate(pdu_data), [0u8; 16]);

    // Mode: Md4Low8
    let config_low8 = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Low8,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    assert_eq!(config_low8.len(), 8);
    let low8_calc = config_low8.calculate(pdu_data);
    // Calculated digest must be standard md4 since it uses standard initial value
    let mut expected_md4 = Md4::with_initial_value(SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE);
    expected_md4.update(pdu_data);
    let expected = expected_md4.finalize();
    assert_eq!(low8_calc, expected);

    // Mode: Md4Full16
    let config_full16 = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Full16,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    assert_eq!(config_full16.len(), 16);
    assert_eq!(config_full16.calculate(pdu_data), expected);
}

#[test]
fn test_custom_md4_initial_value() {
    let custom_initial = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ];
    let config = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Full16,
        md4_initial_value: custom_initial,
    };

    let pdu_data = b"hello";
    let calc = config.calculate(pdu_data);

    let mut manual_md4 = Md4::with_initial_value(custom_initial);
    manual_md4.update(pdu_data);
    let expected = manual_md4.finalize();

    assert_eq!(calc, expected);
    // Standard initial value hash should be different
    let config_std = SafetyCodeConfig::default();
    assert_ne!(calc, config_std.calculate(pdu_data));
}

#[test]
fn din_annex_a_heartbeat_vectors_match_standard_and_modified_initial_values() {
    // DIN VDE V 0831-200:2015-06 Annex A, heartbeat without its safety code.
    let heartbeat = [
        0x24, 0x00, 0x4c, 0x18, 0x3f, 0xb4, 0x96, 0x00, 0xce, 0xca, 0x23, 0x00, 0x56, 0x44, 0x33,
        0x22, 0x66, 0x55, 0x44, 0x33, 0x57, 0x01, 0x00, 0x00, 0xcb, 0x00, 0x00, 0x00,
    ];

    let standard = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Full16,
        md4_initial_value: SafetyCodeConfig::STANDARD_MD4_INITIAL_VALUE,
    };
    assert_eq!(
        standard.calculate(&heartbeat),
        [
            0x83, 0xf0, 0xd0, 0x52, 0x40, 0x6b, 0xf4, 0x92, 0xf8, 0x9f, 0x8d, 0x1e, 0x9b, 0x89,
            0xc9, 0x8d,
        ]
    );

    let modified = SafetyCodeConfig {
        mode: SafetyCodeMode::Md4Full16,
        md4_initial_value: [
            0x82, 0x67, 0xb1, 0xaf, 0xde, 0x59, 0x4c, 0x30, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ],
    };
    assert_eq!(
        modified.calculate(&heartbeat),
        [
            0x93, 0x9f, 0x1c, 0x86, 0x59, 0xcf, 0xf5, 0x03, 0x95, 0x3c, 0x4e, 0xd3, 0x25, 0x96,
            0x89, 0x5d,
        ]
    );
    assert_eq!(
        &modified.calculate(&heartbeat)[..8],
        &[0x93, 0x9f, 0x1c, 0x86, 0x59, 0xcf, 0xf5, 0x03]
    );
}
