use data_encoding::BASE32;

use crate::error::CipherError;
use crate::format::{BytesFormat, decode_bytes, encode_bytes};

fn bytes_to_utf8(bytes: Vec<u8>) -> Result<String, CipherError> {
    String::from_utf8(bytes).map_err(|_| CipherError::InvalidEncoding)
}

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

pub(super) fn encode_base64(input: &str) -> String {
    encode_bytes(input.as_bytes(), BytesFormat::Base64)
}

pub(super) fn decode_base64(input: &str) -> Result<String, CipherError> {
    decode_bytes(input, BytesFormat::Base64).and_then(bytes_to_utf8)
}

pub(super) fn encode_base64url(input: &str) -> String {
    encode_bytes(input.as_bytes(), BytesFormat::Base64Url)
}

pub(super) fn decode_base64url(input: &str) -> Result<String, CipherError> {
    decode_bytes(input, BytesFormat::Base64Url).and_then(bytes_to_utf8)
}

pub(super) fn encode_hex(input: &str) -> String {
    encode_bytes(input.as_bytes(), BytesFormat::Hex)
}

pub(super) fn decode_hex(input: &str) -> Result<String, CipherError> {
    decode_bytes(input, BytesFormat::Hex).and_then(bytes_to_utf8)
}

pub(super) fn encode_base32(input: &str) -> String {
    BASE32.encode(input.as_bytes())
}

pub(super) fn decode_base32(input: &str) -> Result<String, CipherError> {
    let cleaned = strip_ascii_whitespace(input);
    BASE32
        .decode(cleaned.as_bytes())
        .map_err(|_| CipherError::InvalidEncoding)
        .and_then(bytes_to_utf8)
}
