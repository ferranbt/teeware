use teeware_tss_serde::{Tpm2b, Tpm2bOf, TssDeserialize, TssSerialize};

#[derive(TssSerialize, TssDeserialize, Debug, PartialEq)]
struct TpmGetRandomCommand {
    tag: u16,
    length: u32,
    command_code: u32,
    bytes_requested: u16,
}

#[derive(TssSerialize, TssDeserialize, Debug, PartialEq)]
struct TpmResponse {
    tag: u16,
    length: u32,
    response_code: u32,
    data: [u8; 4],
}

#[test]
fn test_serialize_command() {
    let cmd = TpmGetRandomCommand {
        tag: 0x8001,
        length: 12,
        command_code: 0x017B,
        bytes_requested: 32,
    };

    let bytes = cmd.to_tss_bytes();
    let expected = vec![
        0x80, 0x01, // tag
        0x00, 0x00, 0x00, 0x0C, // length
        0x00, 0x00, 0x01, 0x7B, // command_code
        0x00, 0x20, // bytes_requested
    ];

    assert_eq!(bytes, expected);
}

#[test]
fn test_deserialize_response() {
    let response_bytes = vec![
        0x80, 0x01, // tag
        0x00, 0x00, 0x00, 0x0E, // length
        0x00, 0x00, 0x00, 0x00, // response_code (success)
        0xAB, 0xCD, 0xEF, 0x12, // data
    ];

    let response = TpmResponse::from_tss_bytes(&response_bytes).unwrap();

    assert_eq!(response.tag, 0x8001);
    assert_eq!(response.length, 14);
    assert_eq!(response.response_code, 0);
    assert_eq!(response.data, [0xAB, 0xCD, 0xEF, 0x12]);
}

#[test]
fn test_roundtrip() {
    let original = TpmGetRandomCommand {
        tag: 0x8001,
        length: 12,
        command_code: 0x017B,
        bytes_requested: 32,
    };

    let bytes = original.to_tss_bytes();
    let decoded = TpmGetRandomCommand::from_tss_bytes(&bytes).unwrap();

    assert_eq!(original, decoded);
}

const RSASSA: u16 = 0x0014;

#[derive(TssSerialize, TssDeserialize, Debug, PartialEq)]
#[tss(selector = u16)]
enum Scheme {
    #[tss(selector = 0x0010)]
    Null,
    #[tss(selector = RSASSA)]
    Rsassa(u16),
    #[tss(selector = 0x0018)]
    Ecdsa { hash: u16, r: Tpm2b, s: Tpm2b },
}

#[derive(TssSerialize, TssDeserialize, Debug, PartialEq)]
struct Inner {
    a: u16,
    schemes: Vec<Scheme>,
}

#[test]
fn test_sized_listed_and_selected() {
    let inner = Inner {
        a: 7,
        schemes: vec![
            Scheme::Null,
            Scheme::Rsassa(0x000b),
            Scheme::Ecdsa {
                hash: 0x000b,
                r: Tpm2b(vec![1, 2]),
                s: Tpm2b(vec![]),
            },
        ],
    };
    let bytes = Tpm2bOf(inner).to_tss_bytes();
    let expected = vec![
        0x00, 0x16, // the size of what follows
        0x00, 0x07, // a
        0x00, 0x00, 0x00, 0x03, // three schemes
        0x00, 0x10, // null
        0x00, 0x14, 0x00, 0x0b, // RSASSA, its hash
        0x00, 0x18, 0x00, 0x0b, // ECDSA, its hash
        0x00, 0x02, 0x01, 0x02, // r
        0x00, 0x00, // s
    ];
    assert_eq!(bytes, expected);
    let decoded = Tpm2bOf::<Inner>::from_tss_bytes(&bytes).unwrap();
    assert_eq!(decoded.0.schemes.len(), 3);
    assert_eq!(decoded.to_tss_bytes(), expected);

    // A selector no variant has, and a buffer shorter than its size.
    assert!(Scheme::from_tss_bytes(&[0x00, 0x99]).is_err());
    assert!(Tpm2b::from_tss_bytes(&[0x00, 0x05, 1]).is_err());
}
