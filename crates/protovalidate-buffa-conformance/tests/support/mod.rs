//! Protobuf bytes for the fixtures of the test crates.

/// A length-delimited field. These fixtures only use one-byte tags and payload lengths.
pub(crate) fn bytes_field(number: u8, value: &[u8]) -> Vec<u8> {
    assert!(number < 16);
    let length = u8::try_from(value.len()).expect("payload is short");
    assert!(length < 128);
    let mut bytes = vec![(number << 3) | 2, length];
    bytes.extend_from_slice(value);
    bytes
}
