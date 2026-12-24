use std::fmt::Write as _;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use crate::error::CipherError;

const URL_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub(super) fn encode_url(input: &str) -> String {
    utf8_percent_encode(input, URL_ENCODE_SET).to_string()
}

pub(super) fn decode_url(input: &str) -> Result<String, CipherError> {
    validate_percent_sequences(input)?;
    percent_decode_str(input)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
        .map_err(|_| CipherError::InvalidEncoding)
}

fn validate_percent_sequences(input: &str) -> Result<(), CipherError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(CipherError::InvalidEncoding);
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

pub(super) fn encode_unicode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for unit in input.encode_utf16() {
        let _ = write!(out, "\\u{unit:04x}");
    }
    out
}

pub(super) fn decode_unicode(input: &str) -> Result<String, CipherError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'u') {
            chars.next();
            let unit = parse_u16_hex(&mut chars)?;
            if (0xD800..=0xDBFF).contains(&unit) {
                if chars.next() != Some('\\') || chars.next() != Some('u') {
                    return Err(CipherError::InvalidEncoding);
                }
                let low = parse_u16_hex(&mut chars)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(CipherError::InvalidEncoding);
                }
                let code_point =
                    0x10000 + (((u32::from(unit) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                let decoded = char::from_u32(code_point).ok_or(CipherError::InvalidEncoding)?;
                out.push(decoded);
            } else if (0xDC00..=0xDFFF).contains(&unit) {
                return Err(CipherError::InvalidEncoding);
            } else {
                let decoded =
                    char::from_u32(u32::from(unit)).ok_or(CipherError::InvalidEncoding)?;
                out.push(decoded);
            }
        } else {
            out.push(ch);
        }
    }

    Ok(out)
}

fn parse_u16_hex(chars: &mut impl Iterator<Item = char>) -> Result<u16, CipherError> {
    let mut value: u16 = 0;
    for _ in 0..4 {
        let ch = chars.next().ok_or(CipherError::InvalidEncoding)?;
        let digit = ch.to_digit(16).ok_or(CipherError::InvalidEncoding)? as u16;
        value = (value << 4) | digit;
    }
    Ok(value)
}
